<?php
/**
 * Smart protection: refuse only when certain; when unsure, check the browser,
 * not the person.
 *
 * A real browser proves itself by doing a small piece of work in JavaScript
 * (find a number whose SHA-256 with a signed challenge starts with enough zero
 * bits: about 16,000 tries, a fraction of a second, invisible). Scripts that
 * do not run a browser cannot. A visitor who has proved it carries a signed
 * pass cookie for a day.
 *
 * Where it is used:
 *  - Comment forms and the login page solve it in the background as the page
 *    loads, so a person never sees anything.
 *  - A comment or login sent without it (a bot posting straight at WordPress,
 *    or a page cached before SecureLite) gets a "checking your browser" page
 *    that solves it and sends the form on by itself. A person sees it for a
 *    moment; a bot is stopped there, before WordPress saves anything or checks
 *    a password. Without JavaScript, a comment can still be sent for the
 *    owner's approval; a login cannot (the login page needs it anyway only
 *    under SecureLite, so the recovery steps in Settings apply).
 *  - A browser that goes over the rate limit gets the same page instead of a
 *    refusal: a person on a shared address (office, college, mobile network)
 *    passes and carries on with a higher limit; a flood without a browser
 *    gets a tiny page that costs the server almost nothing.
 *  - Clues lower the limit for unproven visitors: no browser headers, or a
 *    recent firewall or login block from the same address.
 *
 * Nothing is sent to any outside service; there is no CAPTCHA. Honest limit:
 * a bot that drives a full browser can pass, but then every visit costs it a
 * real browser's time, and the other protections (hidden field, per-person
 * limits, lockouts) still apply.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Smart {

	/** Signed pass, set by the server once a proof checks out (HttpOnly). */
	const PASS_COOKIE = 'securelite_pass';

	/** Marker the script can read, so it does not redo the work. */
	const SEEN_COOKIE = 'securelite_passed';

	/** Proof set by the script: challenge:nonce. */
	const PROOF_COOKIE = 'securelite_proof';

	/** Leading zero bits the proof's SHA-256 must have (about 16,000 tries). */
	const BITS = 14;

	/** How long a challenge can be solved after it is issued. */
	const CHALLENGE_TTL = 600;

	/** How long a pass lasts. */
	const PASS_TTL = DAY_IN_SECONDS;

	/** Field a comment form sends from the no-JavaScript button. */
	const NOJS_FIELD = 'securelite_nojs';

	/** Pass holders get this many times the rate limit before a plain refusal. */
	const PASS_RATE_FACTOR = 4;

	/** Unproven visitors showing clues get the rate limit divided by this. */
	const CLUE_RATE_DIVISOR = 4;

	/** @var callable|null Tests only: called instead of sending the check page. */
	public static $on_check = null;

	/** @var bool Attack Simulation only: check without setting cookies. */
	public static $dry = false;

	/** @var bool|null Cached result of passed() for this request. */
	private static $passed = null;

	/**
	 * Is Smart protection switched on?
	 *
	 * @return bool
	 */
	public static function enabled() {
		return (bool) securelite_setting( 'smart_protection', 1 );
	}

	public function hooks() {
		add_action( 'rest_api_init', array( __CLASS__, 'register_route' ) );
		add_action( 'comment_form_before', array( __CLASS__, 'enqueue' ) );
		add_action( 'login_enqueue_scripts', array( __CLASS__, 'enqueue' ) );
		add_action( 'login_init', array( __CLASS__, 'check_login' ), 0 );
	}

	/* ------------------------------------------------------------ the proof */

	/**
	 * The key the challenge and pass are signed with.
	 *
	 * @return string
	 */
	private static function key() {
		$secret = get_option( 'securelite_secret' );
		if ( ! is_string( $secret ) || '' === $secret ) {
			$secret = function_exists( 'wp_salt' ) ? wp_salt( 'auth' ) : ( defined( 'AUTH_KEY' ) ? AUTH_KEY : 'securelite' );
		}
		return 'securelite-smart|' . $secret;
	}

	/**
	 * A fresh signed challenge: time.random.signature.
	 *
	 * @param int|null $now Time (for tests).
	 * @return string
	 */
	public static function challenge( $now = null ) {
		$ts   = null === $now ? time() : (int) $now;
		$rand = bin2hex( random_bytes( 8 ) );
		return $ts . '.' . $rand . '.' . substr( hash_hmac( 'sha256', $ts . '.' . $rand, self::key() ), 0, 16 );
	}

	/**
	 * Does a proof check out: a challenge we signed, still fresh, and a nonce
	 * whose SHA-256 with it starts with enough zero bits?
	 *
	 * @param string   $proof challenge:nonce.
	 * @param int|null $now   Time (for tests).
	 * @return bool
	 */
	public static function verify_proof( $proof, $now = null ) {
		$now   = null === $now ? time() : (int) $now;
		$proof = (string) $proof;
		if ( strlen( $proof ) > 80 || ! preg_match( '/^(\d{9,11})\.([0-9a-f]{16})\.([0-9a-f]{16}):(\d{1,10})$/', $proof, $m ) ) {
			return false;
		}
		$ts = (int) $m[1];
		if ( $ts > $now + 60 || $now - $ts > self::CHALLENGE_TTL ) {
			return false;
		}
		$sig = substr( hash_hmac( 'sha256', $m[1] . '.' . $m[2], self::key() ), 0, 16 );
		if ( ! hash_equals( $sig, $m[3] ) ) {
			return false;
		}
		return self::zero_bits( hash( 'sha256', $m[1] . '.' . $m[2] . '.' . $m[3] . ':' . $m[4], true ) ) >= self::BITS;
	}

	/**
	 * Leading zero bits of a binary string.
	 *
	 * @param string $bin Bytes.
	 * @return int
	 */
	public static function zero_bits( $bin ) {
		$n   = 0;
		$len = strlen( $bin );
		for ( $i = 0; $i < $len; $i++ ) {
			$byte = ord( $bin[ $i ] );
			if ( 0 === $byte ) {
				$n += 8;
				continue;
			}
			for ( $b = 7; $b >= 0 && ! ( $byte & ( 1 << $b ) ); $b-- ) {
				++$n;
			}
			break;
		}
		return $n;
	}

	/**
	 * Solve a challenge in PHP. Used by Attack Simulation to prove a real
	 * browser gets through; never on a visitor's request.
	 *
	 * @param string $challenge Challenge.
	 * @return string challenge:nonce
	 */
	public static function solve( $challenge ) {
		for ( $n = 0; $n < 10000000; $n++ ) {
			if ( self::zero_bits( hash( 'sha256', $challenge . ':' . $n, true ) ) >= self::BITS ) {
				return $challenge . ':' . $n;
			}
		}
		return $challenge . ':0';
	}

	/* ------------------------------------------------------------- the pass */

	/**
	 * What a pass for this browser looks like, expiring at $exp.
	 *
	 * @param int $exp Expiry time.
	 * @return string
	 */
	private static function pass_value( $exp ) {
		$ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- only hashed.
		return $exp . '.' . substr( hash_hmac( 'sha256', $exp . '|' . md5( $ua ), self::key() ), 0, 24 );
	}

	/**
	 * Has this browser proved itself? Accepts a valid pass, or a fresh proof
	 * (and then issues a pass).
	 *
	 * @return bool
	 */
	public static function passed() {
		if ( null !== self::$passed ) {
			return self::$passed;
		}
		$pass = isset( $_COOKIE[ self::PASS_COOKIE ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ self::PASS_COOKIE ] ) ) : '';
		if ( preg_match( '/^(\d{9,11})\.[0-9a-f]{24}$/', $pass, $m ) && (int) $m[1] > time() && hash_equals( self::pass_value( (int) $m[1] ), $pass ) ) {
			self::$passed = true;
			return true;
		}
		$proof = isset( $_COOKIE[ self::PROOF_COOKIE ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ self::PROOF_COOKIE ] ) ) : '';
		if ( '' !== $proof && self::verify_proof( $proof ) ) {
			self::issue_pass();
			self::$passed = true;
			return true;
		}
		self::$passed = false;
		return false;
	}

	/**
	 * Give this browser a pass for a day.
	 */
	private static function issue_pass() {
		$exp = time() + self::PASS_TTL;
		$val = self::pass_value( $exp );
		if ( self::$dry ) {
			return;
		}
		$_COOKIE[ self::PASS_COOKIE ] = $val;
		if ( headers_sent() ) {
			return;
		}
		$path   = defined( 'COOKIEPATH' ) && COOKIEPATH ? COOKIEPATH : '/';
		$domain = defined( 'COOKIE_DOMAIN' ) ? COOKIE_DOMAIN : '';
		$secure = function_exists( 'is_ssl' ) && is_ssl();
		setcookie( self::PASS_COOKIE, $val, array( 'expires' => $exp, 'path' => $path, 'domain' => $domain, 'secure' => $secure, 'httponly' => true, 'samesite' => 'Lax' ) );
		setcookie( self::SEEN_COOKIE, '1', array( 'expires' => $exp, 'path' => $path, 'domain' => $domain, 'secure' => $secure, 'httponly' => false, 'samesite' => 'Lax' ) );
		setcookie( self::PROOF_COOKIE, '', array( 'expires' => time() - HOUR_IN_SECONDS, 'path' => $path, 'domain' => $domain, 'secure' => $secure, 'samesite' => 'Lax' ) );
	}

	/**
	 * Forget this request's cached answer (tests, and after the cookie changes).
	 */
	public static function reset() {
		self::$passed = null;
	}

	/* ---------------------------------------------------------------- clues */

	/**
	 * Does an unproven visitor show clues that it is not a person's browser?
	 * Each alone is weak; they only lower the rate limit for visitors that
	 * have not proved themselves, and a browser passes the check page.
	 *
	 * @return bool
	 */
	public static function has_clues() {
		$ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- only inspected.
		if ( '' === trim( $ua ) ) {
			return true;
		}
		// Every browser sends the languages it accepts; most scripts do not.
		if ( preg_match( '/Mozilla\//', $ua ) && empty( $_SERVER['HTTP_ACCEPT_LANGUAGE'] ) ) {
			return true;
		}
		return self::recently_blocked( securelite_client_ip() );
	}

	/**
	 * Remember that an address was just blocked by the firewall or the login
	 * protection, for an hour.
	 *
	 * @param string $ip Address.
	 */
	public static function mark_blocked( $ip ) {
		$key = 'securelite_bad_' . md5( securelite_ip_bucket( $ip ) );
		if ( false === get_transient( $key ) ) {
			set_transient( $key, 1, HOUR_IN_SECONDS );
		}
	}

	/**
	 * @param string $ip Address.
	 * @return bool
	 */
	public static function recently_blocked( $ip ) {
		return false !== get_transient( 'securelite_bad_' . md5( securelite_ip_bucket( $ip ) ) );
	}

	/* ------------------------------------------------------------ the pages */

	/**
	 * Load the background check on pages with a comment form and the login
	 * page, so people never see the check page.
	 */
	public static function enqueue() {
		if ( ! self::enabled() || ( is_user_logged_in() && ! did_action( 'login_init' ) ) ) {
			return;
		}
		wp_enqueue_script( 'securelite-check', plugins_url( 'assets/check.js', SECURELITE_FILE ), array(), SECURELITE_VERSION, true );
		wp_localize_script(
			'securelite-check',
			'securelite_check',
			array(
				'rest' => esc_url_raw( rest_url( 'securelite/v1/check' ) ),
				'bits' => self::BITS,
			)
		);
	}

	/**
	 * GET /wp-json/securelite/v1/check — a fresh challenge. Never cached.
	 */
	public static function register_route() {
		register_rest_route(
			'securelite/v1',
			'/check',
			array(
				'methods'             => 'GET',
				'permission_callback' => '__return_true', // A public challenge; it grants nothing until solved.
				'callback'            => function () {
					$res = new \WP_REST_Response( array( 'c' => self::challenge() ) );
					$res->header( 'Cache-Control', 'no-store, max-age=0' );
					$res->header( 'X-LiteSpeed-Cache-Control', 'no-cache' );
					return $res;
				},
			)
		);
	}

	/**
	 * A POST to wp-login.php from a browser that has not proved itself gets
	 * the check page, which sends the form on by itself. Bots posting
	 * passwords straight at wp-login.php never reach the password check.
	 */
	public static function check_login() {
		if ( ! self::enabled() || ! isset( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) ) {
			return;
		}
		if ( securelite_ip_allowed() || self::passed() ) {
			return;
		}
		self::count( 'login' );
		self::render_check( 'login', 403 );
	}

	/**
	 * Count a visitor stopped at the check page (they may still pass it).
	 *
	 * @param string $where login | comment | flood.
	 */
	public static function count( $where ) {
		if ( class_exists( __NAMESPACE__ . '\\Stats' ) ) {
			Stats::bump( 'checked_' . sanitize_key( $where ) );
		}
	}

	/**
	 * Is this request a page a browser is navigating to (where a check page
	 * makes sense), rather than an API call or a file?
	 *
	 * @return bool
	 */
	public static function is_navigation() {
		if ( ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) || ( defined( 'DOING_AJAX' ) && DOING_AJAX ) || ! empty( $_FILES ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- only asks whether files were sent; nothing is read.
			return false;
		}
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- only matched.
		if ( false !== strpos( $uri, '/wp-json/' ) || false !== strpos( $uri, 'rest_route=' ) || false !== strpos( $uri, 'admin-ajax.php' ) || false !== strpos( $uri, 'xmlrpc.php' ) ) {
			return false;
		}
		$accept = isset( $_SERVER['HTTP_ACCEPT'] ) ? (string) wp_unslash( $_SERVER['HTTP_ACCEPT'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- only matched.
		return false !== strpos( $accept, 'text/html' );
	}

	/**
	 * Send the "checking your browser" page and stop. It solves a fresh
	 * challenge and repeats the visitor's request: reloads the page, or sends
	 * the same form again.
	 *
	 * @param string $why    login | comment | flood.
	 * @param int    $status HTTP status.
	 */
	public static function render_check( $why, $status = 403 ) {
		if ( is_callable( self::$on_check ) ) {
			call_user_func( self::$on_check, $why, $status );
			return;
		}
		if ( ! defined( 'DONOTCACHEPAGE' ) ) {
			define( 'DONOTCACHEPAGE', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- the constant page caches look for.
		}
		if ( ! headers_sent() ) {
			status_header( $status );
			nocache_headers();
			header( 'Cache-Control: no-store, no-cache, must-revalidate, max-age=0' );
			header( 'X-LiteSpeed-Cache-Control: no-cache' );
			header( 'X-Robots-Tag: noindex' );
			header( 'Content-Type: text/html; charset=utf-8' );
			if ( 'flood' === $why ) {
				header( 'Retry-After: 30' );
			}
		}
		$post   = 'POST' === ( isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET' );
		$action = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		$fields = $post ? self::hidden_fields( wp_unslash( $_POST ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- the visitor's own form, sent back to the same address unchanged.

		echo '<!doctype html><html lang="' . esc_attr( function_exists( 'get_bloginfo' ) ? get_bloginfo( 'language' ) : 'en' ) . '"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow">';
		$w = self::words();
		echo '<title>' . esc_html( $w['title'] ) . '</title>';
		echo '<style>body{margin:0;font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#f6f7f7;color:#1d2327;display:flex;min-height:100vh;align-items:center;justify-content:center}main{max-width:420px;padding:32px;text-align:center}button{font:inherit;padding:8px 16px;margin-top:12px;cursor:pointer}</style></head><body><main>';
		echo '<p id="securelite-msg" hidden>' . esc_html( $w['wait'] ) . '</p>';
		echo '<noscript><p>';
		if ( 'comment' === $why ) {
			echo esc_html( $w['comment'] );
		} elseif ( 'login' === $why ) {
			echo esc_html( $w['login'] );
		} else {
			echo esc_html( $w['flood'] );
		}
		echo '</p></noscript>';
		if ( $post ) {
			echo '<form id="securelite-check" method="post" action="' . esc_attr( $action ) . '">' . $fields; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built from esc_attr() in hidden_fields().
			if ( 'comment' === $why ) {
				echo '<noscript><input type="hidden" name="' . esc_attr( self::NOJS_FIELD ) . '" value="1"><button type="submit">' . esc_html( $w['send'] ) . '</button></noscript>';
			}
			echo '</form>';
		}
		$src = plugins_url( 'assets/check.js', SECURELITE_FILE ) . '?ver=' . rawurlencode( SECURELITE_VERSION );
		$att = array(
			'src'            => $src,
			'data-challenge' => self::challenge(),
			'data-bits'      => (string) self::BITS,
			'data-mode'      => 'page',
		);
		if ( function_exists( 'wp_print_script_tag' ) ) {
			wp_print_script_tag( $att );
		} else {
			echo '<script src="' . esc_url( $src ) . '" data-challenge="' . esc_attr( $att['data-challenge'] ) . '" data-bits="' . esc_attr( $att['data-bits'] ) . '" data-mode="page"></script>'; // phpcs:ignore WordPress.WP.EnqueuedResources.NonEnqueuedScript -- a standalone page outside the theme; WordPress older than 5.7 only.
		}
		echo '</main></body></html>';
		exit;
	}

	/**
	 * The check page's words. Translated once WordPress can load translations;
	 * a flood is checked before that (the rate limiter runs as early as it
	 * can), and then the page is in English.
	 *
	 * @return array<string,string>
	 */
	private static function words() {
		if ( function_exists( 'did_action' ) && did_action( 'after_setup_theme' ) && ! doing_action( 'after_setup_theme' ) ) {
			return array(
				'title'   => __( 'Checking your browser', 'securelite-security' ),
				'wait'    => __( 'One moment — checking your browser…', 'securelite-security' ),
				'comment' => __( 'JavaScript is off, so your comment cannot be checked automatically. You can send it for the site owner to approve.', 'securelite-security' ),
				'login'   => __( 'This site needs JavaScript turned on to log in. Turn it on and try again.', 'securelite-security' ),
				'flood'   => __( 'This site is getting a lot of traffic. Turn on JavaScript to continue.', 'securelite-security' ),
				'send'    => __( 'Send my comment for approval', 'securelite-security' ),
			);
		}
		return array(
			'title'   => 'Checking your browser',
			'wait'    => 'One moment — checking your browser…',
			'comment' => 'JavaScript is off, so your comment cannot be checked automatically. You can send it for the site owner to approve.',
			'login'   => 'This site needs JavaScript turned on to log in. Turn it on and try again.',
			'flood'   => 'This site is getting a lot of traffic. Turn on JavaScript to continue.',
			'send'    => 'Send my comment for approval',
		);
	}

	/**
	 * The visitor's form fields as hidden inputs, nested arrays included.
	 *
	 * @param array  $data   Fields.
	 * @param string $prefix Name prefix for nested values.
	 * @return string
	 */
	public static function hidden_fields( $data, $prefix = '' ) {
		$out = '';
		foreach ( (array) $data as $k => $v ) {
			if ( '' === $prefix && self::NOJS_FIELD === $k ) {
				continue;
			}
			$name = '' === $prefix ? (string) $k : $prefix . '[' . $k . ']';
			if ( is_array( $v ) ) {
				$out .= self::hidden_fields( $v, $name );
			} elseif ( is_scalar( $v ) ) {
				$out .= '<input type="hidden" name="' . esc_attr( $name ) . '" value="' . esc_attr( (string) $v ) . '">';
			}
		}
		return $out;
	}
}
