<?php
/**
 * Enforcer — login hardening and rule enforcement.
 * MVP scope: brute-force lockout (per-IP AND per-username), "admin" username
 * throttling, XML-RPC and user-enumeration blocking. Future: applies
 * additional firewall/session rules.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Enforcer {

	public function hooks() {
		// Block locked-out IPs/usernames before authentication runs.
		add_filter( 'authenticate', array( $this, 'pre_auth_gate' ), 5, 3 );

		// Count failures / clear on success. Two arguments: core passes the
		// WP_Error alongside the username, and we need it to tell a real bad
		// password apart from our own two-factor prompt.
		add_action( 'wp_login_failed', array( $this, 'register_failure' ), 20, 2 );
		add_action( 'wp_login', array( $this, 'clear_failures' ), 20, 2 );

		// Optional hardening.
		if ( ! empty( securelite_setting( 'block_xmlrpc' ) ) ) {
			$this->block_xmlrpc();
		}
		if ( ! empty( securelite_setting( 'disable_user_enum' ) ) ) {
			add_action( 'init', array( $this, 'block_user_enumeration' ) );
			add_filter( 'rest_endpoints', array( $this, 'restrict_users_endpoint' ) );
			// Also close the authors sitemap enumeration vector (WP 5.5+).
			add_filter( 'wp_sitemaps_add_provider', array( $this, 'drop_users_sitemap' ), 10, 2 );
		}

		// Generic auth failure message (don't reveal valid usernames).
		add_filter( 'login_errors', array( $this, 'generic_login_error' ) );
	}

	/* ----------------------------------------------------------------------
	 * Brute-force lockout — persistent, per-IP and per-username.
	 * Stored in the securelite_state table (survives object-cache flushes,
	 * unlike transients). A per-username counter throttles distributed
	 * attacks that rotate IPs against one account.
	 * -------------------------------------------------------------------- */

	private function ip_key( $ip ) {
		return 'lockout_ip_' . md5( (string) $ip );
	}

	private function user_key( $username ) {
		return 'lockout_user_' . md5( strtolower( (string) $username ) );
	}

	/**
	 * Separate counter for wrong two-factor codes.
	 *
	 * A mistyped 6-digit code is not a guessed password: the attacker already
	 * needs valid credentials to reach this step, and the legitimate owner
	 * reaches it every single time they log in. Counting both on one budget is
	 * what locks people out of their own sites, so TOTP gets its own counter and
	 * its own (much higher) threshold.
	 *
	 * @param string $ip Client IP.
	 * @return string
	 */
	private function totp_key( $ip ) {
		return 'lockout_totp_' . md5( (string) $ip );
	}

	/**
	 * Is this key currently locked?
	 *
	 * @param string $key State key.
	 * @return bool
	 */
	private function is_locked( $key ) {
		$rec = State::get( $key );
		return is_array( $rec ) && ! empty( $rec['until'] ) && (int) $rec['until'] > time();
	}

	/**
	 * Reject auth attempts from a locked-out IP or against a locked username.
	 *
	 * @param null|\WP_User|\WP_Error $user     User or error.
	 * @param string                  $username Username.
	 * @param string                  $password Password.
	 * @return null|\WP_User|\WP_Error
	 */
	public function pre_auth_gate( $user, $username, $password ) {
		if ( empty( $username ) ) {
			return $user;
		}

		$ip = securelite_client_ip();

		// Trusted IPs are never gated — including against a username lock, so a
		// distributed attack on your username cannot shut you out of your own
		// site from a known-good address.
		if ( securelite_ip_allowed( $ip ) ) {
			return $user;
		}

		if ( $this->is_locked( $this->ip_key( $ip ) ) ||
			$this->is_locked( $this->totp_key( $ip ) ) ||
			$this->is_locked( $this->user_key( $username ) ) ) {
			Queue::add( 'login_blocked', array( 'user' => sanitize_user( $username ) ), 2 );
			return new \WP_Error(
				'securelite_locked',
				__( 'Too many failed attempts. Please try again later.', 'securelite-agent' )
			);
		}

		return $user;
	}

	/**
	 * Increment failure counters for the current IP and the attempted username.
	 *
	 * Core fires wp_login_failed for ANY WP_Error returned from the authenticate
	 * chain — including the ones SecureLite returns itself. Two of those must not
	 * be counted as failed logins:
	 *
	 *  - securelite_totp_required is a prompt. The password was correct; we are
	 *    asking for the second factor. Counting it meant every 2FA login spent a
	 *    brute-force strike, and a user with 2FA on could be locked out of their
	 *    own site while typing the right password every time.
	 *  - securelite_locked is our own refusal. Counting it let a locked-out user
	 *    extend their own lockout by the full window with every retry.
	 *
	 * A wrong TOTP code IS worth counting, but on its own budget — see totp_key().
	 *
	 * @param string         $username Attempted username.
	 * @param \WP_Error|null $error    The error core is reporting, when available.
	 */
	public function register_failure( $username, $error = null ) {
		$ip = securelite_client_ip();

		// Count nothing from a trusted IP. Skipping only the IP counter would
		// still let an admin mistyping their own password lock that username
		// everywhere, which is the lockout we are trying to avoid.
		if ( securelite_ip_allowed( $ip ) ) {
			return;
		}

		$codes = is_wp_error( $error ) ? $error->get_error_codes() : array();

		if ( in_array( 'securelite_totp_required', $codes, true ) ||
			in_array( 'securelite_locked', $codes, true ) ) {
			return;
		}

		if ( in_array( 'securelite_totp_bad', $codes, true ) ) {
			$this->bump( $this->totp_key( $ip ), 1, 'totp', (int) securelite_setting( 'totp_max_attempts', 10 ) );
			return;
		}

		// "admin"/"administrator" guesses count double — classic bot behavior.
		$weight = in_array( strtolower( (string) $username ), array( 'admin', 'administrator' ), true ) ? 2 : 1;

		$this->bump( $this->ip_key( $ip ), $weight, 'ip' );
		$this->bump( $this->user_key( $username ), $weight, 'user' );
	}

	/**
	 * Add weight to a counter and trip the lock when it crosses the threshold.
	 *
	 * @param string   $key    State key.
	 * @param int      $weight Increment.
	 * @param string   $scope  'ip', 'user' or 'totp' (for the queued event).
	 * @param int|null $max    Threshold; defaults to the max_attempts setting.
	 */
	private function bump( $key, $weight, $scope, $max = null ) {
		$max    = ( null === $max ) ? (int) securelite_setting( 'max_attempts', 5 ) : max( 1, (int) $max );
		$window = max( 1, (int) securelite_setting( 'lockout_minutes', 15 ) ) * MINUTE_IN_SECONDS;
		$now    = time();

		$rec = State::get( $key );
		// Reset a stale window so counts don't accumulate forever.
		if ( ! is_array( $rec ) || empty( $rec['first'] ) || ( $now - (int) $rec['first'] ) > $window ) {
			$rec = array(
				'count' => 0,
				'first' => $now,
				'until' => 0,
			);
		}

		$rec['count'] += $weight;

		if ( $rec['count'] >= $max ) {
			$rec['until'] = $now + $window;
			Queue::add( 'ip_locked', array( 'scope' => $scope, 'count' => (int) $rec['count'] ), 2 );
		}

		State::set( $key, $rec );
	}

	/**
	 * Clear counters after a successful login (IP + this user).
	 *
	 * @param string   $user_login Username.
	 * @param \WP_User $user       User object.
	 */
	public function clear_failures( $user_login, $user ) {
		$ip = securelite_client_ip();
		State::delete( $this->ip_key( $ip ) );
		State::delete( $this->totp_key( $ip ) );
		State::delete( $this->user_key( $user_login ) );
	}

	/* ----------------------------------------------------------------------
	 * XML-RPC — hard block the whole endpoint, not just authenticated methods.
	 * The core `xmlrpc_enabled` filter only disables methods that call login();
	 * system.listMethods and friends still respond. We 403 the endpoint outright
	 * and strip the pingback advertising.
	 * -------------------------------------------------------------------- */

	public function block_xmlrpc() {
		add_filter( 'xmlrpc_enabled', '__return_false' );

		// If THIS request is hitting xmlrpc.php, refuse it before any method runs.
		// XMLRPC_REQUEST is defined by xmlrpc.php before plugins load, so this is set.
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			Queue::add( 'xmlrpc_blocked', array(), 1 );
			if ( ! headers_sent() ) {
				status_header( 403 );
				header( 'Content-Type: text/plain; charset=utf-8' );
			}
			exit( 'XML-RPC services are disabled on this site.' );
		}

		// Stop advertising pingback on normal page loads.
		add_filter(
			'wp_headers',
			function ( $headers ) {
				unset( $headers['X-Pingback'] );
				return $headers;
			}
		);
		remove_action( 'wp_head', 'rsd_link' );

		// Neuter pingback via the methods list as a belt-and-braces measure.
		add_filter(
			'xmlrpc_methods',
			function ( $methods ) {
				unset( $methods['pingback.ping'], $methods['pingback.extensions.getPingbacks'] );
				return $methods;
			}
		);
	}

	/**
	 * Block ?author=N enumeration on the front end.
	 */
	public function block_user_enumeration() {
		if ( is_admin() ) {
			return;
		}
		if ( isset( $_REQUEST['author'] ) && is_numeric( wp_unslash( $_REQUEST['author'] ) ) ) { // phpcs:ignore WordPress.Security.NonceVerification
			Queue::add( 'user_enum_blocked', array(), 1 );
			wp_safe_redirect( home_url(), 302 );
			exit;
		}
	}

	/**
	 * Restrict the REST users endpoint to authenticated requests.
	 *
	 * @param array $endpoints REST endpoints.
	 * @return array
	 */
	public function restrict_users_endpoint( $endpoints ) {
		if ( is_user_logged_in() ) {
			return $endpoints;
		}
		foreach ( array( '/wp/v2/users', '/wp/v2/users/(?P<id>[\d]+)' ) as $route ) {
			if ( isset( $endpoints[ $route ] ) ) {
				unset( $endpoints[ $route ] );
			}
		}
		return $endpoints;
	}

	/**
	 * Remove the "users" provider from the WordPress sitemap so authors can't
	 * be enumerated via /wp-sitemap-users-1.xml.
	 *
	 * @param mixed  $provider Provider instance.
	 * @param string $name     Provider name.
	 * @return mixed False to drop the users provider.
	 */
	public function drop_users_sitemap( $provider, $name ) {
		if ( 'users' === $name ) {
			return false;
		}
		return $provider;
	}

	/**
	 * Never disclose whether a username exists. Normalize any credential-error
	 * message to a single generic string, while preserving SecureLite's own
	 * messages (lockout, 2FA prompts).
	 *
	 * @param string $error Original error HTML.
	 * @return string
	 */
	public function generic_login_error( $error ) {
		if ( '' === trim( (string) $error ) ) {
			return $error;
		}

		global $errors;
		$codes = ( is_wp_error( $errors ) ) ? $errors->get_error_codes() : array();

		// Preserve our own messages (their codes start with securelite_).
		foreach ( $codes as $code ) {
			if ( 0 === strpos( (string) $code, 'securelite_' ) ) {
				return $error;
			}
		}

		$generic = __( 'The username or password you entered is incorrect.', 'securelite-agent' );

		// Any of WordPress's account-existence / credential codes -> generic.
		$disclose = array( 'invalid_username', 'incorrect_password', 'invalid_email', 'invalidcombo', 'invalid_email_password' );
		if ( array_intersect( $codes, $disclose ) ) {
			return $generic;
		}

		// Fallback for locales/versions where codes are unavailable but the
		// message still names an account.
		if ( preg_match( '/not registered|unknown (?:username|email)|is incorrect for the username|invalid username/i', $error ) ) {
			return $generic;
		}

		return $error;
	}
}
