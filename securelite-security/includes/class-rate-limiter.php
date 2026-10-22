<?php
/**
 * Rate_Limiter — application-layer request throttling + baseline load reducers.
 *
 * Honest scope: a PHP plugin runs *after* WordPress has started booting, so it
 * cannot stop a true volumetric DDoS (that needs the edge/CDN or the web
 * server). What it CAN do is short-circuit an abusive client as early as
 * possible — at plugins_loaded, before the theme, main query, and page render —
 * which is the expensive part. For "one source keeps hammering the site and CPU
 * hits 99%", that's the right lever and it meaningfully cuts load.
 *
 * - Per-IP request cap over a sliding window (429 when exceeded).
 * - A much stricter cap for UNauthenticated admin-ajax.php (a common flood
 *   target that bypasses page cache and runs PHP every time).
 * - Logged-in users are never limited.
 * - Verified search-engine crawlers are never limited. Throttling Googlebot is
 *   the most expensive false positive a security plugin can produce: sustained
 *   429s cost crawl budget and pages drop out of the index over weeks, with
 *   nothing in the site's own logs to explain it. Verification is
 *   forward-confirmed reverse DNS, so a spoofed user-agent gains nothing.
 * - Ships in MONITOR mode. A per-IP cap also catches shared NAT — an office, a
 *   school, a mobile carrier — so the default is to log what it would block and
 *   let the site owner look before switching it on.
 * - Tames the WP Heartbeat API to cut constant background load.
 *
 * Counter storage prefers APCu, then a persistent object cache, then transients.
 * For heavy floods, pair this with Cloudflare or server-level rate limiting —
 * see the dashboard note.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Rate_Limiter {

	public function hooks() {
		// Throttle first, as early as we can (we're already at plugins_loaded).
		$this->guard();

		// Slow the Heartbeat API (admin-ajax background pings).
		if ( securelite_setting( 'tame_heartbeat', 1 ) ) {
			add_filter(
				'heartbeat_settings',
				function ( $settings ) {
					$settings['interval'] = 60; // seconds (default 15).
					return $settings;
				}
			);
		}
	}

	/**
	 * Enforce the per-IP request cap.
	 */
	private function guard() {
		if ( $this->bypass() ) {
			return;
		}
		// Don't count our own Security Verification probes toward the limit.
		if ( Verification::is_selftest_request() ) {
			return;
		}

		$ip = securelite_client_ip();
		if ( '0.0.0.0' === $ip ) {
			return;
		}

		$window = max( 5, (int) securelite_setting( 'rate_window', 60 ) );
		$max    = max( 10, (int) securelite_setting( 'rate_max', 240 ) );

		// Unauthenticated admin-ajax gets a much tighter budget.
		if ( $this->is_ajax() ) {
			$max = max( 5, (int) floor( $max / 4 ) );
		}

		// A rolling window: this window's count plus the part of the previous
		// window still inside the last $window seconds. A fixed window restarts
		// at its boundary, so a flood timed across it got up to twice the limit
		// through; measured on a test site, 300 requests in 10 s were let
		// through entirely when they straddled the minute.
		$count = $this->hit( $ip, $window );
		$prev  = $this->peek( $ip, $window, -1 );
		$share = 1 - ( ( time() % $window ) / $window );
		$count = $count + (int) floor( $prev * $share );

		// Smart protection: a browser that has proved itself gets more room (a
		// person on a shared address is not limited for the others on it); an
		// unproven visitor showing clues of a script gets less. Only worked out
		// once the count is high enough for it to matter.
		$smart = class_exists( __NAMESPACE__ . '\\Smart' ) && Smart::enabled();
		$low   = max( 5, (int) floor( $max / Smart::CLUE_RATE_DIVISOR ) );
		if ( $smart && $count > $low ) {
			if ( Smart::passed() ) {
				$max *= Smart::PASS_RATE_FACTOR;
			} elseif ( Smart::has_clues() ) {
				$max = $low;
			}
		}
		if ( $count <= $max ) {
			return;
		}

		// Over the limit. Only NOW is it worth paying for a crawler check: the
		// verification costs two DNS lookups, and doing it on every request to
		// keep bypass() "complete" would put a network round-trip in front of
		// normal page loads. Counting a crawler is free; acting on one is not.
		$claims_crawler = $this->crawler_domains();
		if ( $claims_crawler && $this->is_verified_crawler( $ip, $claims_crawler ) ) {
			return;
		}

		// Log once per address per window, however the count arrives there.
		$flag = 'securelite_rl_logged_' . md5( securelite_ip_bucket( $ip ) . '|' . (int) floor( time() / $window ) );
		if ( false === get_transient( $flag ) ) {
			set_transient( $flag, 1, $window );
			Queue::add( 'rate_limited', array( 'count' => $count, 'window' => $window ), 2 );
			$this->record( $ip, $count );
		}

		if ( 'block' === securelite_setting( 'rate_mode', 'block' ) ) {
			// A browser gets the check page instead of a refusal: a person
			// passes it and carries on; a flood without a browser stops at a
			// tiny page that costs almost nothing to send.
			if ( $smart && ! $claims_crawler && ! Smart::passed() && Smart::is_navigation() ) {
				Smart::count( 'flood' );
				Smart::render_check( 'flood', 429 );
				return;
			}
			if ( ! headers_sent() ) {
				// A client claiming to be a crawler that did not verify is most
				// likely an impostor — but if it is a real crawler we could not
				// confirm (a DNS failure, an operator we don't know), 503 tells it
				// "temporary, come back" while 429 can be read as a durable limit.
				// Either way the request is refused; only the wording differs.
				status_header( $claims_crawler ? 503 : 429 );
				header( 'Retry-After: ' . $window );
				nocache_headers();
				header( 'Content-Type: text/plain; charset=utf-8' );
			}
			exit( 'Too many requests. Please slow down and try again shortly.' );
		}
		// Monitor mode: logged only, request proceeds.
	}

	/* ------------------------------------------------------------- crawlers */

	/**
	 * Hostname suffixes a well-known crawler must reverse-resolve to, or an
	 * empty array when this request's user-agent does not claim to be one.
	 *
	 * Matching the user-agent alone proves nothing — it is a header anyone can
	 * send — so this only decides whether verification is worth attempting.
	 *
	 * @return string[]
	 */
	private function crawler_domains() {
		$ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
		if ( '' === $ua ) {
			return array();
		}

		$known = array(
			'googlebot'        => array( '.googlebot.com', '.google.com' ),
			'google-inspectiontool' => array( '.googlebot.com', '.google.com' ),
			'storebot-google'  => array( '.googlebot.com', '.google.com' ),
			'adsbot-google'    => array( '.googlebot.com', '.google.com' ),
			'mediapartners-google' => array( '.googlebot.com', '.google.com' ),
			'bingbot'          => array( '.search.msn.com' ),
			'adidxbot'         => array( '.search.msn.com' ),
			'msnbot'           => array( '.search.msn.com' ),
			'duckduckbot'      => array( '.duckduckgo.com' ),
			'yandexbot'        => array( '.yandex.ru', '.yandex.net', '.yandex.com' ),
			'baiduspider'      => array( '.baidu.com', '.baidu.jp' ),
			'applebot'         => array( '.applebot.apple.com' ),
		);

		$ua_lower = strtolower( $ua );
		foreach ( $known as $token => $domains ) {
			if ( false !== strpos( $ua_lower, $token ) ) {
				return $domains;
			}
		}
		return array();
	}

	/**
	 * Forward-confirmed reverse DNS: the check every major search engine
	 * publishes as the way to tell its crawler from something wearing its name.
	 *
	 * Reverse-resolve the IP, require the hostname to sit under one of the
	 * operator's domains, then resolve that hostname forward and require it to
	 * come back to the same IP. Faking the first step is easy; faking both needs
	 * control of the operator's DNS.
	 *
	 * The verdict is cached for a day, and a DNS failure is cached briefly too —
	 * otherwise a resolver outage would put a slow lookup in front of every
	 * request from a busy crawler.
	 *
	 * @param string   $ip      Client IP.
	 * @param string[] $domains Acceptable hostname suffixes.
	 * @return bool
	 */
	private function is_verified_crawler( $ip, $domains ) {
		$key    = 'securelite_bot_' . md5( $ip );
		$cached = get_transient( $key );
		if ( false !== $cached ) {
			return ( '1' === $cached );
		}

		$verified = $this->reverse_forward_match( $ip, $domains );

		// A positive result is stable for a day; a negative one is re-checked
		// sooner, so a transient DNS failure cannot mislabel a real crawler for
		// long.
		set_transient( $key, $verified ? '1' : '0', $verified ? DAY_IN_SECONDS : 10 * MINUTE_IN_SECONDS );

		return $verified;
	}

	/**
	 * The DNS half of the crawler check.
	 *
	 * @param string   $ip      Client IP.
	 * @param string[] $domains Acceptable hostname suffixes.
	 * @return bool
	 */
	private function reverse_forward_match( $ip, $domains ) {
		$host = @gethostbyaddr( $ip ); // phpcs:ignore
		if ( ! $host || $host === $ip ) {
			return false;
		}
		$host = strtolower( rtrim( $host, '.' ) );

		$suffix_ok = false;
		foreach ( $domains as $domain ) {
			$len = strlen( $domain );
			if ( strlen( $host ) > $len && substr( $host, -$len ) === $domain ) {
				$suffix_ok = true;
				break;
			}
		}
		if ( ! $suffix_ok ) {
			return false;
		}

		// Forward-confirm. gethostbyname() is IPv4-only and returns the hostname
		// unchanged on failure, so IPv6 has to go through dns_get_record.
		if ( false !== strpos( $ip, ':' ) ) {
			if ( ! function_exists( 'dns_get_record' ) ) {
				return false;
			}
			$records = @dns_get_record( $host, DNS_AAAA ); // phpcs:ignore
			if ( ! is_array( $records ) ) {
				return false;
			}
			$target = @inet_pton( $ip ); // phpcs:ignore
			foreach ( $records as $record ) {
				if ( ! empty( $record['ipv6'] ) && @inet_pton( $record['ipv6'] ) === $target ) { // phpcs:ignore
					return true;
				}
			}
			return false;
		}

		return ( @gethostbyname( $host ) === $ip ); // phpcs:ignore
	}

	/**
	 * Never throttle CLI, cron, or logged-in users.
	 *
	 * @return bool
	 */
	private function bypass() {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return true;
		}
		if ( defined( 'DOING_CRON' ) && DOING_CRON ) {
			return true;
		}
		if ( securelite_ip_allowed() ) {
			return true;
		}
		// Behind a proxy SecureLite cannot see past, every visitor shares one
		// address: limiting it would limit everyone at once.
		if ( securelite_ip_is_shared() ) {
			return true;
		}

		// robots.txt and the sitemaps are how a crawler discovers what to fetch
		// and how fast to fetch it. Throttling those turns a polite crawler into
		// a confused one, and they are cheap, cacheable and useless to a flood.
		// (The REST API is deliberately NOT exempt here — it is a real flood
		// target, and the block editor's callers are logged in and already
		// bypassed below.)
		if ( $this->is_crawl_infrastructure() ) {
			return true;
		}

		// Trust a logged-in visitor — but only on a cookie that actually
		// VALIDATES. Matching the cookie name alone (as this once did) let any
		// anonymous client switch the limiter off with a forged header, which
		// defeated the entire flood protection.
		//
		// wp_validate_auth_cookie() is safe to call here: pluggable.php is
		// loaded before plugins_loaded fires, and unlike is_user_logged_in() it
		// does not set up the current user this early — doing that would cache
		// the user before other plugins can filter authentication.
		//
		// Cost note: with no cookie present it returns false immediately, so
		// the anonymous flood path (the one that matters) stays cheap.
		if ( function_exists( 'wp_validate_auth_cookie' ) && wp_validate_auth_cookie( '', 'logged_in' ) ) {
			return true;
		}

		return false;
	}

	/**
	 * robots.txt or a WordPress sitemap?
	 *
	 * @return bool
	 */
	private function is_crawl_infrastructure() {
		$uri  = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- matched against fixed patterns, never output or stored; sanitizing would alter what the server actually routes.
		$path = strtolower( (string) wp_parse_url( $uri, PHP_URL_PATH ) );
		if ( '' === $path ) {
			return false;
		}
		return ( '/robots.txt' === $path
			|| false !== strpos( $path, 'wp-sitemap' )
			|| false !== strpos( $path, 'sitemap.xml' )
			|| false !== strpos( $path, 'sitemap_index.xml' ) );
	}

	/**
	 * Is this an admin-ajax request?
	 *
	 * @return bool
	 */
	private function is_ajax() {
		if ( defined( 'DOING_AJAX' ) && DOING_AJAX ) {
			return true;
		}
		$script = isset( $_SERVER['SCRIPT_NAME'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SCRIPT_NAME'] ) ) : '';
		return false !== strpos( $script, 'admin-ajax.php' );
	}

	/**
	 * Increment and return the request count for this IP in the current window.
	 * Uses the fastest available persistent store.
	 *
	 * @param string $ip     Client IP.
	 * @param int    $window Window length (seconds).
	 * @return int
	 */
	private function hit( $ip, $window ) {
		$bucket = (int) floor( time() / $window );
		$key    = 'securelite_rl_' . md5( securelite_ip_bucket( $ip ) . '|' . $bucket );
		$ttl    = 2 * $window; // Kept into the next window, which reads it.

		// 1. APCu — in-memory, atomic, no DB.
		if ( function_exists( 'apcu_enabled' ) && apcu_enabled() ) {
			$ok  = false;
			$new = apcu_inc( $key, 1, $ok );
			if ( ! $ok || false === $new ) {
				apcu_store( $key, 1, $ttl );
				return 1;
			}
			return (int) $new;
		}

		// 2. Persistent object cache (Redis/Memcached).
		if ( function_exists( 'wp_using_ext_object_cache' ) && wp_using_ext_object_cache() ) {
			$n = (int) wp_cache_get( $key, 'securelite' );
			$n = $n ? $n + 1 : 1;
			wp_cache_set( $key, $n, 'securelite', $ttl );
			return $n;
		}

		// 3. Transient fallback (DB). Fine for single-IP abuse; for large
		// floods a persistent object cache or the edge is strongly preferred.
		$n = (int) get_transient( $key );
		$n = $n ? $n + 1 : 1;
		set_transient( $key, $n, $ttl );
		return $n;
	}

	/**
	 * Read (without counting) this IP's total for a neighbouring window.
	 *
	 * @param string $ip     Client IP.
	 * @param int    $window Window length (seconds).
	 * @param int    $offset -1 for the previous window.
	 * @return int
	 */
	private function peek( $ip, $window, $offset ) {
		$key = 'securelite_rl_' . md5( securelite_ip_bucket( $ip ) . '|' . ( (int) floor( time() / $window ) + (int) $offset ) );
		if ( function_exists( 'apcu_enabled' ) && apcu_enabled() ) {
			return (int) apcu_fetch( $key );
		}
		if ( function_exists( 'wp_using_ext_object_cache' ) && wp_using_ext_object_cache() ) {
			return (int) wp_cache_get( $key, 'securelite' );
		}
		return (int) get_transient( $key );
	}

	/**
	 * Keep a short ring buffer of recently limited IPs for the dashboard.
	 *
	 * @param string $ip    IP.
	 * @param int    $count Count that tripped the limit.
	 */
	private function record( $ip, $count ) {
		$ring = State::get( 'rate_recent', array() );
		if ( ! is_array( $ring ) ) {
			$ring = array();
		}
		array_unshift( $ring, array( 'ip' => $ip, 'count' => (int) $count, 'at' => time() ) );
		State::set( 'rate_recent', array_slice( $ring, 0, 15 ) );
		State::set( 'rate_last_at', time() );
	}
}
