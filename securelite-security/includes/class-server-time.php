<?php
/**
 * Where this site's server time goes (paid-features §4 "Server usage breakdown", approved 13 Nov 2026; D67 P4 part 1).
 *
 * A small sample of requests (1 in 20 by default) records how long WordPress took to answer, how many database
 * queries it ran and its peak memory, grouped by what kind of request it was (page, login, comment post, XML-RPC,
 * admin-ajax, REST, cron, 404, search, feed, admin) and who sent it (a person, a logged-in user, a search-engine
 * crawler, an AI scraper, another bot, or a request SecureLite turned away). Totals per group per day, 14 days, in
 * the plugin's own state table. Nothing is sent anywhere, and no addresses, URLs or user names are kept.
 *
 * What it can't see, said on the card: requests answered by a page cache or a CDN before WordPress starts, and
 * server load outside WordPress. Attack Simulation's own requests are never counted.
 *
 * Also counts checkout requests that got an error answer (4xx/5xx), for "Why was this visitor blocked?": counts
 * and status classes only, never order contents or customer details.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Server_Time {

	/** State key: array( 'Y-m-d' => array( "kind|sender" => array( n, ms, queries, mem_mb ) ) ). */
	const KEY = 'server_time_days';

	/** Days kept. */
	const KEEP = 14;

	/** One request in this many is measured. */
	const SAMPLE = 20;

	/** AI crawlers named by their own user-agent token. Lower case. */
	const AI_BOTS = array( 'gptbot', 'chatgpt-user', 'oai-searchbot', 'claudebot', 'claude-web', 'anthropic-ai', 'ccbot', 'bytespider', 'perplexitybot', 'amazonbot', 'meta-externalagent', 'facebookbot', 'google-extended', 'applebot-extended', 'diffbot', 'imagesiftbot', 'omgili', 'youbot', 'cohere-ai', 'petalbot' );

	/** Search engines (named by user agent; the card says "named", it doesn't verify them on every request). */
	const SEARCH_BOTS = array( 'googlebot', 'bingbot', 'duckduckbot', 'yandexbot', 'baiduspider', 'applebot', 'google-inspectiontool', 'storebot-google', 'adsbot-google' );

	/** Kinds and senders, in the order the card shows them. */
	const KINDS   = array( 'page', 'search', '404', 'feed', 'login', 'comment', 'xmlrpc', 'ajax', 'rest', 'cron', 'admin' );
	const SENDERS = array( 'person', 'logged_in', 'search_bot', 'ai_bot', 'other_bot', 'turned_away' );

	/** @var bool */
	private $sampled = false;

	/**
	 * Register as early as possible, before anything can refuse the request, so turned-away requests are seen too.
	 */
	public function hooks() {
		$rate          = (int) apply_filters( 'securelite_server_time_sample', self::SAMPLE );
		$this->sampled = $rate > 0 && 1 === wp_rand( 1, max( 1, $rate ) );
		add_action( 'shutdown', array( $this, 'on_shutdown' ), 0 );
	}

	/** At the end of every request: count checkout errors; measure the sampled ones. */
	public function on_shutdown() {
		if ( function_exists( 'securelite_simulated_ip' ) && null !== securelite_simulated_ip() ) {
			return;
		}
		$code = (int) http_response_code();
		if ( self::is_checkout( self::path(), self::query() ) ) {
			Stats::bump( 'checkout_requests' );
			if ( $code >= 400 ) {
				Stats::bump( 'checkout_refused' );
			}
		}
		if ( ! $this->sampled ) {
			return;
		}
		$start = isset( $_SERVER['REQUEST_TIME_FLOAT'] ) ? (float) $_SERVER['REQUEST_TIME_FLOAT'] : 0.0;
		$ms    = $start > 0 ? (int) round( ( microtime( true ) - $start ) * 1000 ) : 0;
		global $wpdb;
		$queries = isset( $wpdb->num_queries ) ? (int) $wpdb->num_queries : 0;
		$mem     = (int) round( memory_get_peak_usage( true ) / 1048576 );
		self::record( self::kind(), self::sender( $code ), $ms, $queries, $mem );
	}

	/**
	 * Add one measured request to today's totals. Public for tests.
	 *
	 * @param string $kind    Request kind.
	 * @param string $sender  Sender class.
	 * @param int    $ms      Milliseconds.
	 * @param int    $queries Database queries.
	 * @param int    $mem     Peak memory, MB.
	 */
	public static function record( $kind, $sender, $ms, $queries, $mem ) {
		$day = gmdate( 'Y-m-d' );
		$all = State::get( self::KEY, array() );
		$all = is_array( $all ) ? $all : array();
		$key = $kind . '|' . $sender;
		$row = isset( $all[ $day ][ $key ] ) && is_array( $all[ $day ][ $key ] ) ? $all[ $day ][ $key ] : array( 0, 0, 0, 0 );

		$all[ $day ][ $key ] = array( (int) $row[0] + 1, (int) $row[1] + max( 0, (int) $ms ), (int) $row[2] + max( 0, (int) $queries ), max( (int) $row[3], (int) $mem ) );
		if ( count( $all ) > self::KEEP ) {
			ksort( $all );
			$all = array_slice( $all, -self::KEEP, null, true );
		}
		State::set( self::KEY, $all );
	}

	/**
	 * Totals for the last N days, for the dashboard card.
	 *
	 * @param int $days Days, today included.
	 * @return array{samples:int, ms:int, by_sender:array<string,int>, by_kind:array<string,array{n:int,ms:int,queries:int,mem:int}>}
	 */
	public static function summary( $days = 1 ) {
		$all  = State::get( self::KEY, array() );
		$from = gmdate( 'Y-m-d', time() - ( max( 1, (int) $days ) - 1 ) * DAY_IN_SECONDS );
		$out  = array(
			'samples'   => 0,
			'ms'        => 0,
			'by_sender' => array_fill_keys( self::SENDERS, 0 ),
			'by_kind'   => array(),
		);
		foreach ( is_array( $all ) ? $all : array() as $day => $rows ) {
			if ( strcmp( (string) $day, $from ) < 0 || ! is_array( $rows ) ) {
				continue;
			}
			foreach ( $rows as $key => $r ) {
				list( $kind, $sender ) = array_pad( explode( '|', (string) $key, 2 ), 2, '' );
				$n                     = (int) $r[0];
				$ms                    = (int) $r[1];
				$out['samples']       += $n;
				$out['ms']            += $ms;
				if ( isset( $out['by_sender'][ $sender ] ) ) {
					$out['by_sender'][ $sender ] += $ms;
				}
				if ( ! isset( $out['by_kind'][ $kind ] ) ) {
					$out['by_kind'][ $kind ] = array( 'n' => 0, 'ms' => 0, 'queries' => 0, 'mem' => 0 );
				}
				$out['by_kind'][ $kind ]['n']       += $n;
				$out['by_kind'][ $kind ]['ms']      += $ms;
				$out['by_kind'][ $kind ]['queries'] += (int) $r[2];
				$out['by_kind'][ $kind ]['mem']      = max( $out['by_kind'][ $kind ]['mem'], (int) $r[3] );
			}
		}
		uasort(
			$out['by_kind'],
			function ( $a, $b ) {
				return $b['ms'] <=> $a['ms'];
			}
		);
		return $out;
	}

	/* ------------------------------------------------------------- classify */

	/** What kind of request this is. */
	public static function kind() {
		$path = self::path();
		if ( defined( 'DOING_CRON' ) && DOING_CRON ) {
			return 'cron';
		}
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			return 'xmlrpc';
		}
		if ( function_exists( 'wp_doing_ajax' ) && wp_doing_ajax() ) {
			return 'ajax';
		}
		if ( ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || false !== strpos( $path, '/wp-json/' ) ) {
			return 'rest';
		}
		return self::kind_from( $path, is_admin(), function_exists( 'is_404' ) && is_404(), function_exists( 'is_search' ) && is_search(), function_exists( 'is_feed' ) && is_feed() );
	}

	/**
	 * Pure part of kind(), for tests.
	 *
	 * @param string $path   Request path.
	 * @param bool   $admin  In wp-admin.
	 * @param bool   $is404  WordPress answered 404.
	 * @param bool   $search A search.
	 * @param bool   $feed   A feed.
	 * @return string
	 */
	public static function kind_from( $path, $admin, $is404, $search, $feed ) {
		if ( false !== strpos( $path, 'wp-login.php' ) ) {
			return 'login';
		}
		if ( false !== strpos( $path, 'wp-comments-post.php' ) ) {
			return 'comment';
		}
		if ( false !== strpos( $path, 'xmlrpc.php' ) ) {
			return 'xmlrpc';
		}
		if ( $admin ) {
			return 'admin';
		}
		if ( $is404 ) {
			return '404';
		}
		if ( $search ) {
			return 'search';
		}
		if ( $feed ) {
			return 'feed';
		}
		return 'page';
	}

	/**
	 * Who sent it.
	 *
	 * @param int $code HTTP status being sent.
	 * @return string
	 */
	public static function sender( $code ) {
		$ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) ) : '';
		return self::sender_from( $ua, function_exists( 'is_user_logged_in' ) && is_user_logged_in(), (int) $code );
	}

	/**
	 * Pure part of sender(), for tests.
	 *
	 * @param string $ua        Lower-case user agent.
	 * @param bool   $logged_in Signed in.
	 * @param int    $code      HTTP status.
	 * @return string
	 */
	public static function sender_from( $ua, $logged_in, $code ) {
		if ( in_array( $code, array( 403, 429 ), true ) || ( 503 === $code && '' !== $ua && false !== strpos( $ua, 'bot' ) ) ) {
			return 'turned_away';
		}
		if ( $logged_in ) {
			return 'logged_in';
		}
		foreach ( self::AI_BOTS as $t ) {
			if ( false !== strpos( $ua, $t ) ) {
				return 'ai_bot';
			}
		}
		foreach ( self::SEARCH_BOTS as $t ) {
			if ( false !== strpos( $ua, $t ) ) {
				return 'search_bot';
			}
		}
		if ( '' === $ua || preg_match( '/bot|crawl|spider|slurp|curl|wget|python|go-http|java\/|libwww|httpclient|scrapy|headless|axios|node-fetch|okhttp/', $ua ) ) {
			return 'other_bot';
		}
		return 'person';
	}

	/**
	 * Is this a WooCommerce checkout request (the page, or its AJAX and API endpoints)?
	 *
	 * @param string $path  Request path.
	 * @param string $query Query string.
	 * @return bool
	 */
	public static function is_checkout( $path, $query ) {
		if ( ! class_exists( 'WooCommerce' ) && ! defined( 'SECURELITE_TESTING' ) ) {
			return false;
		}
		return false !== strpos( $path, '/checkout' )
			|| false !== strpos( $query, 'wc-ajax=checkout' )
			|| false !== strpos( $query, 'wc-ajax=update_order_review' )
			|| false !== strpos( $path, '/wc/store/v1/checkout' );
	}

	private static function path() {
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		return (string) wp_parse_url( $uri, PHP_URL_PATH );
	}

	private static function query() {
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		return (string) wp_parse_url( $uri, PHP_URL_QUERY );
	}
}
