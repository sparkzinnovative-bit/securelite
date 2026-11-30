<?php
/**
 * Comment shield: refuse comment spam from bots, from the moment it is installed.
 *
 * Field case (theculturefactorindia.com, Oct 2026): 285,000 spam comments, about
 * one a minute, most published automatically. SecureLite counted none of it.
 *
 * How it tells a bot from a person, with no outside service and nothing a
 * person ever sees:
 *
 *  1. The form's real comment box gets a field name only this site knows, and
 *     an invisible decoy box takes the usual name "comment". A person types
 *     into the visible box; a bot that fills "comment" fills the decoy.
 *  2. A bot that posts straight to wp-comments-post.php without ever loading
 *     the form sends neither the site's field name nor the form's marker.
 *  3. A small hourly limit stops a flood that does load the form: 5 an hour
 *     (the setting) from one person — the same name and email from one
 *     address — and 20 an hour from one address whoever they claim to be, so
 *     people sharing an office, college or mobile network address are not
 *     refused for each other's comments. Behind a proxy SecureLite cannot see
 *     past, where everyone shares one address, only the per-person limit
 *     applies.
 *  4. Trackbacks and pingbacks are switched off: on almost every site they are
 *     only ever spam.
 *
 * Works with page caching: the field name never changes, so a cached form
 * stays valid. Pages cached before SecureLite started changing the form hold
 * the old form for a while, so for the first week after the form is first
 * seen, a comment from an old form is held for moderation rather than refused,
 * and never published automatically. Only ten are held an hour across the
 * whole site, and only when sent from one of the site's own pages (a browser
 * sends the page it came from; bots posting straight to wp-comments-post.php
 * usually do not): the rest are refused, so a bot flood on day one does not
 * fill the moderation queue. Held comments send no email each; the daily
 * summary counts them — a flood of moderation emails is what uses up a
 * host's mail allowance and silences every other email from the site.
 * To keep that week short, SecureLite clears the page cache of the common
 * caching plugins once, when comment protection starts.
 * Logged-in users are not checked.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Comment_Shield {

	/** Hidden marker the shielded form sends. */
	const MARKER = 'securelite_cs';

	/** Option: when this site first rendered a shielded form. */
	const SEEN_OPTION = 'securelite_comment_form_seen';

	/** Old cached forms are held, not refused, for this long after first seen. */
	const GRACE = 7 * DAY_IN_SECONDS;

	/** Comments held an hour across the whole site during the first week. */
	const HOLD_CAP = 10;

	/** State key: hourly counts of held comments. */
	const HELD_KEY = 'comment_held_hours';

	/** Option: when (and which) page caches were cleared as protection started. */
	const CLEARED_OPTION = 'securelite_cs_cache_cleared';

	/** Default comments per person (name + email + address) per hour. */
	const DEFAULT_LIMIT = 5;

	/** Comments per address per hour, whoever posts them: at least this, or 4 x the per-person limit. */
	const ADDRESS_LIMIT = 20;

	/** State key: hourly counts of refused comments, for the daily summary. */
	const COUNT_KEY = 'comment_blocked_hours';

	/**
	 * Hold this comment for moderation (set during an old-form submission).
	 *
	 * @var bool
	 */
	private static $hold = false;

	public function hooks() {
		add_filter( 'comment_form_field_comment', array( $this, 'shield_field' ), 99 );
		// As early as a plugin can: right after all plugins have loaded, before
		// the theme and every plugin's init work. A bot's comment is turned
		// away before any of that runs. (Plugin::boot() runs at plugins_loaded
		// priority 5, so priority 6 is the next step of the same action.)
		add_action( 'plugins_loaded', array( $this, 'check_submission' ), 6 );
		add_filter( 'pre_comment_approved', array( __CLASS__, 'maybe_hold' ), 99, 2 );
		add_filter( 'notify_moderator', array( __CLASS__, 'quiet_hold' ), 99, 2 );
		add_filter( 'pings_open', '__return_false', 99 );
	}

	/**
	 * This site's private name for the real comment box. Stable, so cached
	 * pages keep working; derived from the site's own salt, so a bot cannot
	 * know it without loading the form.
	 *
	 * @return string
	 */
	public static function field_name() {
		$salt = function_exists( 'wp_salt' ) ? wp_salt( 'nonce' ) : ( defined( 'NONCE_SALT' ) ? NONCE_SALT : 'securelite' );
		return 'sl_' . substr( md5( $salt . '|securelite-comment' ), 0, 12 );
	}

	/**
	 * Rename the real box, add the decoy and the marker.
	 *
	 * @param string $html The comment field markup from comment_form().
	 * @return string
	 */
	public function shield_field( $html ) {
		$name    = self::field_name();
		$renamed = preg_replace( '/name=(["\'])comment\1/', 'name="' . $name . '"', (string) $html, 1, $count );
		if ( ! $count ) {
			return $html; // Not the standard box: leave the theme's form alone.
		}
		if ( ! get_option( self::SEEN_OPTION ) ) {
			update_option( self::SEEN_OPTION, time(), false );
		}
		$decoy = '<p class="securelite-cs" aria-hidden="true" style="position:absolute !important;left:-9999px !important;width:1px;height:1px;overflow:hidden;">'
			. '<label>' . esc_html__( 'Leave this empty', 'securelite-security' ) . '<textarea name="comment" tabindex="-1" autocomplete="off" rows="1" cols="1"></textarea></label>'
			. '</p>'
			. '<input type="hidden" name="' . esc_attr( self::MARKER ) . '" value="1" />';
		return $renamed . $decoy;
	}

	/**
	 * Decide what to do with a comment submission. Pure, so it can be tested
	 * and run by Attack Simulation without touching the site.
	 *
	 * @param array $post      Submitted fields.
	 * @param int   $seen_at   When the shielded form was first shown (0 = never).
	 * @param int   $now       Current time.
	 * @param int   $recent    Comments from this address in the last hour.
	 * @param int   $limit     Allowed comments per address per hour.
	 * @param bool  $logged_in Whether the visitor is logged in.
	 * @param int   $held      Comments held across the site in the last hour.
	 * @param bool  $from_site Whether the browser says it came from this site.
	 * @return string allow | hold | refuse:<reason>
	 */
	public static function decide( array $post, $seen_at, $now, $recent, $limit, $logged_in, $held = 0, $from_site = true ) {
		if ( $logged_in ) {
			return 'allow';
		}
		if ( (int) $recent >= max( 1, (int) $limit ) ) {
			return 'refuse:limit';
		}
		if ( ! $seen_at ) {
			// This site's theme does not use WordPress's standard comment form,
			// or no form has been shown yet: only the per-address limit applies.
			return 'allow';
		}
		$decoy  = isset( $post['comment'] ) && is_string( $post['comment'] ) ? trim( $post['comment'] ) : '';
		$marker = ! empty( $post[ self::MARKER ] );
		$real   = isset( $post[ self::field_name() ] );

		if ( $marker || $real ) {
			// Sent from the shielded form: a filled decoy means a bot.
			return '' !== $decoy ? 'refuse:decoy' : 'allow';
		}
		// No marker and no real box: a bot posting directly, or a page cached
		// before the form was shielded.
		if ( (int) $now - (int) $seen_at < self::GRACE && $from_site && (int) $held < self::HOLD_CAP ) {
			return 'hold';
		}
		return 'refuse:no_form';
	}

	/**
	 * Check a submission to wp-comments-post.php before WordPress reads it.
	 */
	public function check_submission() {
		if ( ! self::is_comment_post() ) {
			return;
		}
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- the comment form has no nonce; this is the spam check that stands in for one.
		$post   = wp_unslash( $_POST );
		$ip     = securelite_client_ip();
		$limit  = max( 1, (int) securelite_setting( 'comment_limit', self::DEFAULT_LIMIT ) );
		$shared = function_exists( 'securelite_ip_is_shared' ) && securelite_ip_is_shared();

		// Per person: the same name and email from one address.
		$who     = strtolower( trim( isset( $post['email'] ) && is_string( $post['email'] ) ? $post['email'] : '' ) ) . '|' . strtolower( trim( isset( $post['author'] ) && is_string( $post['author'] ) ? $post['author'] : '' ) );
		$who_key = 'securelite_csw_' . md5( securelite_ip_bucket( $ip ) . '|' . $who );
		// Per address, whoever they claim to be (not applied when every visitor
		// shares the address of a proxy SecureLite cannot see past).
		$key       = 'securelite_cs_' . md5( securelite_ip_bucket( $ip ) );
		$by_who    = (int) get_transient( $who_key );
		$by_ip     = $shared ? 0 : (int) get_transient( $key );
		$over      = $by_who >= $limit || $by_ip >= max( self::ADDRESS_LIMIT, 4 * $limit );
		$recent    = $over ? $limit : 0;

		$logged  = self::logged_in();
		$smart   = class_exists( __NAMESPACE__ . '\\Smart' ) && Smart::enabled() && ! $logged;
		$held    = self::hours_total( self::HELD_KEY, 1 );
		// With Smart protection the browser check decides about old cached
		// forms, so the hourly hold cap only applies to what it cannot check.
		$verdict = self::decide( (array) $post, (int) get_option( self::SEEN_OPTION, 0 ), time(), $recent, $limit, $logged, $smart ? 0 : $held, self::from_site() );

		if ( $smart && ( 'allow' === $verdict || 'hold' === $verdict ) ) {
			if ( Smart::passed() ) {
				$verdict = 'allow'; // A real browser: an old cached form needs no holding.
			} elseif ( ! empty( $post[ Smart::NOJS_FIELD ] ) ) {
				// JavaScript is off: the owner decides, within the hourly cap.
				$verdict = $held < self::HOLD_CAP ? 'hold' : 'refuse:nojs';
			} else {
				Smart::count( 'comment' );
				Smart::render_check( 'comment', 403 );
				return;
			}
		}

		if ( 0 === strpos( $verdict, 'refuse:' ) ) {
			self::count_refusal( $ip, substr( $verdict, 7 ) );
			$words = self::refusal_words();
			wp_die(
				esc_html( $words[0] ),
				esc_html( $words[1] ),
				array(
					'response'  => 403,
					'back_link' => true,
				)
			);
		}

		if ( ! $logged ) {
			set_transient( $who_key, $by_who + 1, HOUR_IN_SECONDS );
			if ( ! $shared ) {
				set_transient( $key, $by_ip + 1, HOUR_IN_SECONDS );
			}
		}

		// Hand WordPress the real comment under the name it expects.
		$name = self::field_name();
		if ( isset( $_POST[ $name ] ) ) {
			$_POST['comment'] = $_POST[ $name ]; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- passed on unchanged; WordPress sanitizes comments itself.
			unset( $_POST[ $name ], $_POST[ self::MARKER ] );
		}
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		unset( $_POST['securelite_nojs'] );
		if ( 'hold' === $verdict ) {
			self::$hold = true;
			self::hour_bump( self::HELD_KEY );
		}
	}

	/**
	 * Is the visitor logged in? Worked out from the login cookie itself, the
	 * way the rate limiter does: this runs before WordPress sets up the
	 * current user, and setting it up this early would fix the user before
	 * other plugins can take part in logging in.
	 *
	 * @return bool
	 */
	public static function logged_in() {
		if ( did_action( 'set_current_user' ) || did_action( 'init' ) ) {
			return is_user_logged_in();
		}
		return function_exists( 'wp_validate_auth_cookie' ) && false !== wp_validate_auth_cookie( '', 'logged_in' );
	}

	/**
	 * The refusal's words. Bots are refused before WordPress loads
	 * translations, so until it has, the words are in English.
	 *
	 * @return string[] Message, title.
	 */
	private static function refusal_words() {
		if ( did_action( 'after_setup_theme' ) && ! doing_action( 'after_setup_theme' ) ) {
			return array(
				__( 'Your comment could not be posted. If you are a person, please go back and try again in a little while.', 'securelite-security' ),
				__( 'Comment not posted', 'securelite-security' ),
			);
		}
		return array(
			'Your comment could not be posted. If you are a person, please go back and try again in a little while.',
			'Comment not posted',
		);
	}

	/**
	 * Did the browser say it came from one of this site's pages? Browsers send
	 * the page a form was on; bots posting directly usually send nothing, or
	 * another site.
	 *
	 * @return bool
	 */
	public static function from_site() {
		$ref = isset( $_SERVER['HTTP_REFERER'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) : '';
		if ( '' === $ref || ! function_exists( 'home_url' ) ) {
			return false;
		}
		$strip = function ( $host ) {
			$host = strtolower( (string) $host );
			return 0 === strpos( $host, 'www.' ) ? substr( $host, 4 ) : $host;
		};
		$from = $strip( wp_parse_url( $ref, PHP_URL_HOST ) );
		return '' !== $from && $from === $strip( wp_parse_url( home_url(), PHP_URL_HOST ) );
	}

	/**
	 * No moderation email for each held comment: the daily summary counts them.
	 *
	 * @param bool $notify     Whether to notify.
	 * @param int  $comment_id Comment.
	 * @return bool
	 */
	public static function quiet_hold( $notify, $comment_id = 0 ) {
		return self::$hold ? false : $notify;
	}

	/**
	 * Comments held for approval in the last N hours, for the daily summary.
	 *
	 * @param int $hours Window.
	 * @return int
	 */
	public static function held_since( $hours = 24 ) {
		return self::hours_total( self::HELD_KEY, $hours );
	}

	/**
	 * Held submissions go to moderation whatever the site's approval setting.
	 *
	 * @param int|string|\WP_Error $approved Approval status.
	 * @param array                $data     Comment data.
	 * @return int|string|\WP_Error
	 */
	public static function maybe_hold( $approved, $data = array() ) {
		if ( self::$hold && 'spam' !== $approved && 'trash' !== $approved && ! is_wp_error( $approved ) ) {
			return 0;
		}
		return $approved;
	}

	/**
	 * Once, when comment protection starts (on install, update, or switching
	 * it back on), clear the page caches of the common caching plugins, so
	 * copies of pages saved with the old comment form are replaced within
	 * minutes rather than when each cache expires. Runs on an admin page,
	 * never during a visitor's request.
	 */
	public static function maybe_clear_caches() {
		$on      = (bool) securelite_setting( 'comment_shield', 1 );
		$cleared = get_option( self::CLEARED_OPTION );
		if ( ! $on ) {
			if ( false !== $cleared ) {
				delete_option( self::CLEARED_OPTION ); // Clear again if switched back on.
			}
			return;
		}
		if ( false !== $cleared || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$done = self::clear_page_caches();
		update_option( self::CLEARED_OPTION, array( 'at' => time(), 'caches' => $done ), false );
		if ( $done ) {
			Queue::add( 'cache_cleared', array( 'caches' => implode( ', ', $done ) ), 0 );
		}
	}

	/**
	 * Ask each installed caching plugin to clear its whole page cache, using
	 * that plugin's own public function or action.
	 *
	 * @return string[] Names of the caches that were asked.
	 */
	public static function clear_page_caches() {
		$done = array();
		if ( has_action( 'litespeed_purge_all' ) ) {
			do_action( 'litespeed_purge_all' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- that cache plugin's own documented purge action.
			$done[] = 'LiteSpeed Cache';
		}
		if ( function_exists( 'rocket_clean_domain' ) ) {
			rocket_clean_domain();
			$done[] = 'WP Rocket';
		}
		if ( function_exists( 'w3tc_flush_all' ) ) {
			w3tc_flush_all();
			$done[] = 'W3 Total Cache';
		}
		if ( function_exists( 'wp_cache_clear_cache' ) ) {
			wp_cache_clear_cache();
			$done[] = 'WP Super Cache';
		}
		if ( function_exists( 'sg_cachepress_purge_cache' ) ) {
			sg_cachepress_purge_cache();
			$done[] = 'SiteGround Speed Optimizer';
		}
		if ( has_action( 'breeze_clear_all_cache' ) ) {
			do_action( 'breeze_clear_all_cache' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- that cache plugin's own documented purge action.
			$done[] = 'Breeze';
		}
		if ( has_action( 'cache_enabler_clear_complete_cache' ) ) {
			do_action( 'cache_enabler_clear_complete_cache' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- that cache plugin's own documented purge action.
			$done[] = 'Cache Enabler';
		}
		/**
		 * Clear any other page cache when SecureLite's comment protection starts.
		 */
		do_action( 'securelite_clear_page_caches' );
		return $done;
	}

	/**
	 * Is this a POST to wp-comments-post.php?
	 *
	 * @return bool
	 */
	public static function is_comment_post() {
		if ( ! isset( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) ) {
			return false;
		}
		$script = isset( $_SERVER['SCRIPT_NAME'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SCRIPT_NAME'] ) ) : '';
		return 'wp-comments-post.php' === basename( $script );
	}

	/**
	 * Count a refused comment: one log entry per address per hour (so a flood
	 * cannot push real events out of the capped log), and an exact hourly
	 * total for the daily summary.
	 *
	 * @param string $ip     Address.
	 * @param string $reason limit | decoy | no_form.
	 */
	public static function count_refusal( $ip, $reason ) {
		self::hour_bump( self::COUNT_KEY );
		Stats::bump( 'comment_blocked' );

		$seen = 'securelite_csl_' . md5( securelite_ip_bucket( $ip ) );
		if ( false === get_transient( $seen ) ) {
			set_transient( $seen, 1, HOUR_IN_SECONDS );
			Queue::add( 'comment_blocked', array( 'reason' => sanitize_key( $reason ) ), 1 );
		}
	}

	/** State key: hourly counts of refused pingbacks and trackbacks. */
	const PING_KEY = 'ping_blocked_hours';

	/**
	 * Count pingbacks and trackbacks that are refused, so the owner can see
	 * them. Pingbacks are refused when this shield or XML-RPC protection is on;
	 * trackbacks when this shield is on (it closes pings everywhere).
	 */
	public static function count_pings() {
		$shield = (bool) securelite_setting( 'comment_shield', 1 );
		$xmlrpc = securelite_setting( 'block_xmlrpc' ) && securelite_setting( 'login_protection' );

		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			// xmlrpc.php reads the request body into this global before WordPress loads.
			global $HTTP_RAW_POST_DATA;
			$raw = is_string( $HTTP_RAW_POST_DATA ) ? substr( $HTTP_RAW_POST_DATA, 0, 4096 ) : '';
			if ( ( $shield || $xmlrpc ) && false !== strpos( $raw, 'pingback.ping' ) ) {
				self::count_ping( 'pingback' );
			}
			return;
		}
		if ( $shield && self::is_post_to( 'wp-trackback.php' ) ) {
			self::count_ping( 'trackback' );
		}
	}

	/**
	 * Trackbacks sent to a post's /trackback/ address are routed through
	 * index.php, so they are recognised once WordPress knows the request.
	 */
	public static function count_routed_trackback() {
		if ( securelite_setting( 'comment_shield', 1 ) && function_exists( 'is_trackback' ) && is_trackback() && self::is_post_to( '' ) ) {
			self::count_ping( 'trackback' );
		}
	}

	/**
	 * @param string $kind pingback | trackback.
	 */
	private static function count_ping( $kind ) {
		self::hour_bump( self::PING_KEY );
		Stats::bump( $kind . '_blocked' );
		$ip   = securelite_client_ip();
		$seen = 'securelite_pgl_' . md5( securelite_ip_bucket( $ip ) );
		if ( false === get_transient( $seen ) ) {
			set_transient( $seen, 1, HOUR_IN_SECONDS );
			Queue::add( 'ping_blocked', array( 'kind' => sanitize_key( $kind ) ), 1 );
		}
	}

	/**
	 * Is this a POST, to the given script ('' = any)?
	 *
	 * @param string $script Script file name.
	 * @return bool
	 */
	private static function is_post_to( $script ) {
		if ( ! isset( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) ) {
			return false;
		}
		if ( '' === $script ) {
			return true;
		}
		$name = isset( $_SERVER['SCRIPT_NAME'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SCRIPT_NAME'] ) ) : '';
		return $script === basename( $name );
	}

	/**
	 * Add one to this hour's count under a State key (kept two days).
	 *
	 * @param string $key State key.
	 */
	private static function hour_bump( $key ) {
		$hours = State::get( $key, array() );
		$hours = is_array( $hours ) ? $hours : array();
		$hour  = (int) ( floor( time() / HOUR_IN_SECONDS ) * HOUR_IN_SECONDS );
		$hours[ $hour ] = ( isset( $hours[ $hour ] ) ? (int) $hours[ $hour ] : 0 ) + 1;
		foreach ( array_keys( $hours ) as $h ) {
			if ( (int) $h < $hour - 2 * DAY_IN_SECONDS ) {
				unset( $hours[ $h ] );
			}
		}
		State::set( $key, $hours );
	}

	/**
	 * Refused pingbacks and trackbacks in the last N hours.
	 *
	 * @param int $hours Window.
	 * @return int
	 */
	public static function pings_since( $hours = 24 ) {
		return self::hours_total( self::PING_KEY, $hours );
	}

	/**
	 * @param string $key   State key.
	 * @param int    $hours Window.
	 * @return int
	 */
	public static function hours_total( $key, $hours ) {
		$all   = State::get( $key, array() );
		$since = time() - (int) $hours * HOUR_IN_SECONDS;
		$n     = 0;
		foreach ( is_array( $all ) ? $all : array() as $h => $c ) {
			if ( (int) $h + HOUR_IN_SECONDS > $since ) {
				$n += (int) $c;
			}
		}
		return $n;
	}

	/**
	 * Refused comments in the last N hours, for the daily summary.
	 *
	 * @param int $hours Window.
	 * @return int
	 */
	public static function refused_since( $hours = 24 ) {
		return self::hours_total( self::COUNT_KEY, $hours );
	}
}
