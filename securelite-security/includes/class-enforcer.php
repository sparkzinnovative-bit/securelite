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

	/**
	 * Hard ceiling on how long a per-username lock can last, whatever the
	 * configured lockout window says. See bump().
	 */
	const USER_LOCK_MAX = 1800; // 30 minutes.

	/**
	 * Repeat-offender ladder for address locks: the first lock uses the
	 * configured window, a second within STRIKE_MEMORY lasts at least an hour,
	 * a third or later at least a day. A person who mistypes once waits the
	 * normal window; a bot that returns every time the lock lifts is reduced to
	 * a handful of guesses a day.
	 */
	const STRIKE_TIERS = array( 0, HOUR_IN_SECONDS, DAY_IN_SECONDS );

	/** How long an address's lock history is remembered. */
	const STRIKE_MEMORY = DAY_IN_SECONDS;

	public function hooks() {
		// A repeat offender posting to the login form is refused at the start of
		// init — before the login screen, the authenticate chain or any password
		// hashing runs. Not earlier: WordPress 6.7+ warns when translations load
		// before init. See maybe_refuse_early().
		add_action( 'init', array( $this, 'maybe_refuse_early' ), 0 );

		// Block locked-out IPs before authentication runs — no password is hashed
		// for an address that has already spent its budget.
		add_filter( 'authenticate', array( $this, 'pre_auth_gate' ), 5, 3 );

		// The username lock is decided AFTER the password has been checked, at 25:
		// core validates credentials at 20, and two-factor runs at 30. See
		// post_auth_gate() for why that ordering is the whole fix.
		add_filter( 'authenticate', array( $this, 'post_auth_gate' ), 25, 3 );

		// The IP lock is enforced a second time, last. WordPress's own password
		// check at priority 20 does not respect an error returned before it — it
		// looks the user up and returns them whenever the password is right — so
		// the priority-5 refusal alone was overwritten and a locked address could
		// still sign in. See ip_lock_final_gate().
		add_filter( 'authenticate', array( $this, 'ip_lock_final_gate' ), 100, 3 );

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
		return 'lockout_ip_' . md5( securelite_ip_bucket( $ip ) );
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
		return 'lockout_totp_' . md5( securelite_ip_bucket( $ip ) );
	}

	/**
	 * How many times this address has been locked recently.
	 *
	 * @param string $ip Client IP.
	 * @return string
	 */
	private function strike_key( $ip ) {
		return 'lockout_strikes_' . md5( securelite_ip_bucket( $ip ) );
	}

	/**
	 * Current strike count for an address (0 when none, or when forgotten).
	 *
	 * @param string $ip Client IP.
	 * @return int
	 */
	public function strikes( $ip ) {
		$rec = State::get( $this->strike_key( $ip ) );
		if ( ! is_array( $rec ) || empty( $rec['last'] ) || ( time() - (int) $rec['last'] ) > self::STRIKE_MEMORY ) {
			return 0;
		}
		return (int) $rec['count'];
	}

	/**
	 * Should this request be refused before WordPress does any login work?
	 *
	 * Only for an address that is locked AND is a repeat offender (second lock
	 * or later). A first lock still gets the normal login screen with its
	 * friendly message, because that is who a real owner is. Returning to a
	 * lock again and again is what bots do, and they get the cheapest answer.
	 *
	 * @return int Seconds until the lock ends, or 0 to carry on normally.
	 */
	public function early_refusal_seconds() {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : '';
		if ( 'POST' !== $method || ! isset( $_POST['log'], $_POST['pwd'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- presence check only; the login form has no nonce.
			return 0;
		}
		$ip = securelite_client_ip();
		if ( securelite_ip_allowed( $ip ) || $this->strikes( $ip ) < 2 ) {
			return 0;
		}
		$until = $this->ip_locked_until( $ip );
		return $until > time() ? $until - time() : 0;
	}

	/**
	 * Send the early refusal and stop.
	 */
	public function maybe_refuse_early() {
		$seconds = $this->early_refusal_seconds();
		if ( $seconds <= 0 ) {
			return;
		}
		Queue::add( 'login_blocked', array( 'scope' => 'ip_early' ), 2 );
		if ( ! headers_sent() ) {
			status_header( 429 );
			nocache_headers();
			header( 'Retry-After: ' . (int) $seconds );
			header( 'Content-Type: text/html; charset=utf-8' );
		}
		echo '<!doctype html><meta charset="utf-8"><title>' . esc_html__( 'Login paused', 'securelite-security' ) . '</title><p>' . wp_kses( $this->locked_error( time() + $seconds )->get_error_message(), array( 'br' => array(), 'a' => array( 'href' => array(), 'target' => array(), 'rel' => array() ) ) ) . '</p>';
		exit;
	}

	/**
	 * "15 minutes", "2 hours" — the wait in words a person reads at a glance.
	 *
	 * @param int $seconds Seconds remaining.
	 * @return string
	 */
	private function wait_in_words( $seconds ) {
		$minutes = max( 1, (int) ceil( (int) $seconds / MINUTE_IN_SECONDS ) );
		if ( $minutes < 120 ) {
			/* translators: %d: number of minutes */
			return sprintf( _n( '%d minute', '%d minutes', $minutes, 'securelite-security' ), $minutes );
		}
		$hours = (int) ceil( $minutes / 60 );
		/* translators: %d: number of hours */
		return sprintf( _n( '%d hour', '%d hours', $hours, 'securelite-security' ), $hours );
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
	 * Reject auth attempts from a locked-out address, before any password is
	 * checked.
	 *
	 * This is the cheap, unconditional half of the lockout: an address that has
	 * spent its budget gets no password hashing, no database lookup, nothing. The
	 * username lock is deliberately NOT here — see post_auth_gate().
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

		// Trusted IPs are never gated, so a lockout cannot shut you out of your
		// own site from a known-good address.
		if ( securelite_ip_allowed( $ip ) ) {
			return $user;
		}

		if ( $this->ip_is_locked( $ip ) ) {
			// Skip core's password checks for this request: a locked address gets
			// no password hashing at all. The final gate refuses the attempt
			// whatever any other authenticate filter decides.
			remove_filter( 'authenticate', 'wp_authenticate_username_password', 20 );
			remove_filter( 'authenticate', 'wp_authenticate_email_password', 20 );
			Queue::add( 'login_blocked', array( 'scope' => 'ip' ), 2 );
			return $this->locked_error( $this->ip_locked_until( $ip ) );
		}

		return $user;
	}

	/**
	 * Refuse a locked address, even if something earlier in the chain returned a
	 * valid user.
	 *
	 * Core's wp_authenticate_username_password() (and the email variant) replace
	 * any WP_Error they receive whenever a username and password were submitted.
	 * An error from pre_auth_gate() therefore never reached the login form on its
	 * own: a wrong password showed core's error, and the RIGHT password logged the
	 * locked address straight in. Running last, at 100, closes that for core and
	 * for any other plugin that authenticates users.
	 *
	 * Deliberately stricter than the username lock: an IP lock means this address
	 * spent its guesses, so even a correct password waits out the window. That is
	 * what the trusted-IP list and the wp-config.php escape hatch are for.
	 *
	 * @param null|\WP_User|\WP_Error $user     Result so far.
	 * @param string                  $username Username.
	 * @param string                  $password Password.
	 * @return null|\WP_User|\WP_Error
	 */
	public function ip_lock_final_gate( $user, $username, $password ) {
		if ( empty( $username ) ) {
			return $user;
		}
		$ip = securelite_client_ip();
		if ( securelite_ip_allowed( $ip ) || ! $this->ip_is_locked( $ip ) ) {
			return $user;
		}
		if ( is_wp_error( $user ) && in_array( 'securelite_locked', $user->get_error_codes(), true ) ) {
			return $user;
		}
		return $this->locked_error( $this->ip_locked_until( $ip ) );
	}

	/**
	 * Is this address locked by either of its counters?
	 *
	 * @param string $ip Client IP.
	 * @return bool
	 */
	private function ip_is_locked( $ip ) {
		return $this->is_locked( $this->ip_key( $ip ) ) || $this->is_locked( $this->totp_key( $ip ) );
	}

	/**
	 * When the later of this address's two locks ends (0 if neither is active).
	 *
	 * @param string $ip Client IP.
	 * @return int Unix timestamp.
	 */
	private function ip_locked_until( $ip ) {
		$until = 0;
		foreach ( array( $this->ip_key( $ip ), $this->totp_key( $ip ) ) as $key ) {
			$rec = State::get( $key );
			if ( is_array( $rec ) && ! empty( $rec['until'] ) && (int) $rec['until'] > time() ) {
				$until = max( $until, (int) $rec['until'] );
			}
		}
		return $until;
	}

	/**
	 * The refusal every lock shows.
	 *
	 * Says how long to wait, because "try again later" leaves a locked-out owner
	 * guessing — and guessing again, which is exactly what keeps them locked. The
	 * wait is not a secret worth keeping: an attacker learns it by waiting once.
	 *
	 * The help link points off-site on purpose. Everyone who is locked out sees
	 * this message, attackers included, so it carries no recovery details itself.
	 * The message is identical for an address lock and a username lock, so it
	 * never confirms that a username exists.
	 *
	 * @param int $until Unix time the lock ends.
	 * @return \WP_Error
	 */
	private function locked_error( $until = 0 ) {
		$message = sprintf(
			/* translators: %s: how long until login is allowed again, e.g. "15 minutes" or "24 hours" */
			__( 'Too many failed attempts. Login is paused for %s.', 'securelite-security' ),
			$this->wait_in_words( (int) $until - time() )
		);

		// Until SecureLite has its own site, the help page is the plugin's public
		// FAQ on WordPress.org: readable without logging in anywhere, and kept up
		// to date by the readme. Built from the folder name so a rename follows.
		$slug = defined( 'SECURELITE_BASENAME' ) ? dirname( SECURELITE_BASENAME ) : 'securelite-security';

		/**
		 * Filter the "How to get back in" help page linked from the lockout message.
		 * Return an empty string to hide the link.
		 *
		 * @param string $url Help page URL.
		 */
		$help = (string) apply_filters( 'securelite_lockout_help_url', 'https://wordpress.org/plugins/' . rawurlencode( $slug ) . '/#faq' );
		if ( '' !== $help ) {
			$message .= '<br />' . sprintf(
				/* translators: %s: link to the help page */
				__( 'Locked out of your own site? %s', 'securelite-security' ),
				'<a href="' . esc_url( $help ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'How to get back in', 'securelite-security' ) . '</a>'
			);
		}

		return new \WP_Error( 'securelite_locked', $message );
	}

	/**
	 * Apply the username lock — but only to someone who did not know the
	 * password.
	 *
	 * The per-username counter exists to slow a distributed attack that rotates
	 * addresses against one account. Enforced as a flat wall it did something
	 * else as well: anyone who knew an administrator's username could hold that
	 * account shut for everyone not on the trusted-IP list, including the real
	 * administrator on mobile data — who then could not log in to add their
	 * address to the list. A lockout that an anonymous stranger can trigger
	 * against you, from anywhere, is a denial-of-service feature.
	 *
	 * Running the check at priority 25 fixes it without weakening anything. Core
	 * has validated the credentials by then, so:
	 *
	 *  - Wrong password against a locked username: refused, exactly as before.
	 *    The attacker guessing passwords gains nothing.
	 *  - Right password against a locked username: let through, and the lock is
	 *    cleared. Someone who can supply the password has proved they are the
	 *    account holder, and an attacker in that position had already won —
	 *    there is nothing left for the username lock to protect.
	 *
	 * Two-factor still runs afterwards at priority 30 with its own counter, so
	 * this is not a way around the second factor.
	 *
	 * @param null|\WP_User|\WP_Error $user     User or error from earlier filters.
	 * @param string                  $username Username.
	 * @param string                  $password Password.
	 * @return null|\WP_User|\WP_Error
	 */
	public function post_auth_gate( $user, $username, $password ) {
		if ( empty( $username ) ) {
			return $user;
		}

		$ip = securelite_client_ip();
		if ( securelite_ip_allowed( $ip ) ) {
			return $user;
		}

		// Already refused by the address lock: keep that message. Its wait is the
		// one that matters to a person who knows the password, because the right
		// password clears a username lock but not an address lock.
		if ( is_wp_error( $user ) && in_array( 'securelite_locked', $user->get_error_codes(), true ) ) {
			return $user;
		}

		$key = $this->user_key( $username );
		if ( ! $this->is_locked( $key ) ) {
			return $user;
		}

		if ( $user instanceof \WP_User ) {
			State::delete( $key );
			Queue::add( 'user_lock_cleared', array( 'user' => sanitize_user( $username ) ), 1 );
			return $user;
		}

		Queue::add( 'login_blocked', array( 'scope' => 'user', 'user' => sanitize_user( $username ) ), 2 );
		$rec = State::get( $key );
		return $this->locked_error( is_array( $rec ) && isset( $rec['until'] ) ? (int) $rec['until'] : 0 );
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

		// A username lock is the one counter a stranger can drive up on purpose,
		// so its duration is capped regardless of the configured window. An admin
		// who sets a 24-hour lockout means it for the addresses attacking them,
		// not for their own account name.
		$lock_for = ( 'user' === $scope ) ? min( $window, self::USER_LOCK_MAX ) : $window;

		$rec = State::get( $key );
		// Reset a stale window so counts don't accumulate forever — but never
		// while a lock is still running, or a long repeat-offender lock would be
		// wiped by the next attempt after the counting window.
		$running = is_array( $rec ) && ! empty( $rec['until'] ) && (int) $rec['until'] > $now;
		if ( ! $running && ( ! is_array( $rec ) || empty( $rec['first'] ) || ( $now - (int) $rec['first'] ) > $window ) ) {
			$rec = array(
				'count' => 0,
				'first' => $now,
				'until' => 0,
			);
		}

		$rec['count'] += $weight;

		if ( $rec['count'] >= $max && ! $running ) {
			$strike = 0;
			if ( 'ip' === $scope ) {
				// Which lock is this for the address? Longer each time it comes back.
				$ip     = securelite_client_ip();
				$strike = $this->strikes( $ip ) + 1;
				State::set( $this->strike_key( $ip ), array( 'count' => $strike, 'last' => $now ) );
				$tier     = self::STRIKE_TIERS[ min( $strike, count( self::STRIKE_TIERS ) ) - 1 ];
				$lock_for = max( $lock_for, $tier );
			}
			$rec['until'] = $now + $lock_for;
			Queue::add( 'ip_locked', array( 'scope' => $scope, 'count' => (int) $rec['count'], 'strike' => $strike, 'seconds' => $lock_for ), 2 );
		}

		State::set( $key, $rec );
	}

	/**
	 * Run one login attempt through SecureLite's lockout without a request.
	 *
	 * Used by Attack Simulation when the host's own firewall refuses its test
	 * logins before WordPress sees them. Same steps, same order as a real login:
	 * the address gate at 5, a stand-in for core's credential check at 20, the
	 * username gate at 25 and the final address gate at 100, then the failure is
	 * counted the way wp_login_failed would count it.
	 *
	 * No action or filter is fired. Other plugins listening to wp_login_failed
	 * would record the CURRENT request's address, which is the administrator
	 * running the test, so this calls SecureLite's own methods and nothing else.
	 * The caller sets securelite_simulated_ip() first.
	 *
	 * Core's credential check is stood in for, not called: a made-up username
	 * gets core's invalid_username error, and $password_ok stands in for a
	 * correct password. A correct password is never counted or cleared here;
	 * the point of passing one is to check that a locked address stays locked.
	 *
	 * @param string $username    Username to try.
	 * @param bool   $password_ok Pretend the password was right.
	 * @return \WP_User|\WP_Error The result a real login would end with.
	 */
	public function simulate_attempt( $username, $password_ok = false ) {
		// Every real login is a fresh request with core's checks registered.
		// pre_auth_gate() may remove them for a locked address; note what was
		// there so it can be put back when this "request" ends.
		$core = array();
		foreach ( array( 'wp_authenticate_username_password', 'wp_authenticate_email_password' ) as $cb ) {
			$core[ $cb ] = has_filter( 'authenticate', $cb );
		}

		$result = $this->pre_auth_gate( null, $username, 'x' );

		// Core's check at 20 runs only if it is still registered, and like the
		// real one it replaces whatever came before it: that replacement is the
		// 0.2.7 bug the final gate exists for, so it is modelled, not skipped.
		// If something else had already taken core's check off this site, stand
		// in for it all the same, or the test could never record a failure.
		$refused  = is_wp_error( $result ) && in_array( 'securelite_locked', $result->get_error_codes(), true );
		$core_now = false !== has_filter( 'authenticate', 'wp_authenticate_username_password' );
		if ( $core_now || ( false === $core['wp_authenticate_username_password'] && ! $refused ) ) {
			$result = $password_ok ? new \WP_User( 0 ) : new \WP_Error( 'invalid_username', '' );
		}

		$result = $this->post_auth_gate( $result, $username, 'x' );
		$result = $this->ip_lock_final_gate( $result, $username, 'x' );

		if ( is_wp_error( $result ) ) {
			$this->register_failure( $username, $result );
		}

		foreach ( $core as $cb => $priority ) {
			if ( false !== $priority && false === has_filter( 'authenticate', $cb ) ) {
				add_filter( 'authenticate', $cb, $priority, 3 );
			}
		}
		return $result;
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
		State::delete( $this->strike_key( $ip ) );
		State::delete( $this->user_key( $user_login ) );
	}

	/* ----------------------------------------------------------------------
	 * Diagnostics.
	 *
	 * "It isn't locking me out" is the single hardest support question to
	 * answer remotely, because every cause is invisible from the outside: the
	 * address might be trusted, the feature might be off, the window might have
	 * rolled over, or another security plugin might be answering the login
	 * first. The Support screen asks these counters directly rather than
	 * guessing — see Support::system_report().
	 * -------------------------------------------------------------------- */

	/**
	 * Read one counter without side effects.
	 *
	 * @param string $key State key.
	 * @return array{count:int,first:int,until:int,locked:bool,exists:bool}
	 */
	private function counter( $key ) {
		$rec = State::get( $key );

		if ( ! is_array( $rec ) ) {
			return array(
				'count'  => 0,
				'first'  => 0,
				'until'  => 0,
				'locked' => false,
				'exists' => false,
			);
		}

		$until = isset( $rec['until'] ) ? (int) $rec['until'] : 0;

		return array(
			'count'  => isset( $rec['count'] ) ? (int) $rec['count'] : 0,
			'first'  => isset( $rec['first'] ) ? (int) $rec['first'] : 0,
			'until'  => $until,
			'locked' => ( $until > time() ),
			'exists' => true,
		);
	}

	/**
	 * A read-only snapshot of everything that decides whether the next failed
	 * login from this address locks the door.
	 *
	 * @param string|null $ip       Address to inspect, or null for the caller's.
	 * @param string      $username Account to inspect, or '' to skip.
	 * @return array
	 */
	public function lockout_snapshot( $ip = null, $username = '' ) {
		$ip = ( null === $ip ) ? securelite_client_ip() : (string) $ip;

		$snapshot = array(
			'ip'        => $ip,
			'trusted'   => securelite_ip_allowed( $ip ),
			'enabled'   => ! empty( securelite_setting( 'login_protection' ) ),
			'max'       => max( 1, (int) securelite_setting( 'max_attempts', 5 ) ),
			'totp_max'  => max( 1, (int) securelite_setting( 'totp_max_attempts', 10 ) ),
			'window'    => max( 1, (int) securelite_setting( 'lockout_minutes', 15 ) ),
			'user_lock' => (int) min(
				max( 1, (int) securelite_setting( 'lockout_minutes', 15 ) ),
				self::USER_LOCK_MAX / MINUTE_IN_SECONDS
			),
			'ip_count'  => $this->counter( $this->ip_key( $ip ) ),
			'strikes'   => $this->strikes( $ip ),
			'totp'      => $this->counter( $this->totp_key( $ip ) ),
			'user'      => null,
		);

		if ( '' !== (string) $username ) {
			$snapshot['user'] = $this->counter( $this->user_key( $username ) );
		}

		return $snapshot;
	}

	/* ----------------------------------------------------------------------
	 * XML-RPC — refuse what attackers use, keep what services use.
	 *
	 * Attackers use two things in xmlrpc.php: guessing account passwords and
	 * pingbacks. Services that connect on purpose (Jetpack, apps and tools
	 * with an application password) use neither. So instead of refusing the
	 * whole endpoint — which broke Jetpack and anything like it, with no end
	 * to the exceptions it would need — account passwords are refused on
	 * XML-RPC and pingbacks are switched off. Application passwords (core,
	 * since 5.6) and services' own signed keys keep working, with no list of
	 * services to maintain. Core already stops a multicall after its first
	 * failed login, so one request cannot carry hundreds of guesses.
	 * -------------------------------------------------------------------- */

	/** Core's account-password checks, refused on XML-RPC. */
	const XMLRPC_PASSWORD_AUTH = array( 'wp_authenticate_username_password', 'wp_authenticate_email_password' );

	public function block_xmlrpc() {
		// XMLRPC_REQUEST is defined by xmlrpc.php before plugins load, so this is set.
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			self::refuse_xmlrpc_passwords();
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

		// No pingbacks, on any request.
		add_filter( 'xmlrpc_methods', array( __CLASS__, 'remove_pingback_methods' ) );
	}

	/**
	 * Refuse account passwords for the rest of this XML-RPC request. Only an
	 * application password, or a service's own authentication, can log in.
	 */
	public static function refuse_xmlrpc_passwords() {
		foreach ( self::XMLRPC_PASSWORD_AUTH as $callback ) {
			remove_filter( 'authenticate', $callback, 20 );
		}
		add_filter( 'xmlrpc_login_error', array( __CLASS__, 'xmlrpc_login_refused' ), 10, 2 );
	}

	/**
	 * A refused XML-RPC login: counted once per request for the daily summary,
	 * and answered with a message that tells a real user what to do. It reveals
	 * the site's policy, nothing about the account.
	 *
	 * @param mixed $error Core's IXR_Error.
	 * @param mixed $user  The WP_Error from authentication.
	 * @return mixed
	 */
	public static function xmlrpc_login_refused( $error, $user = null ) {
		static $counted = false;
		if ( ! $counted ) {
			$counted = true;
			Queue::add( 'xmlrpc_blocked', array(), 1 );
		}
		if ( class_exists( 'IXR_Error' ) ) {
			return new \IXR_Error( 403, __( 'This site accepts only application passwords over XML-RPC. Create one under Users > Profile > Application Passwords.', 'securelite-security' ) );
		}
		return $error;
	}

	/**
	 * Remove the pingback methods attackers use to flood other sites and probe
	 * servers.
	 *
	 * @param array $methods XML-RPC methods.
	 * @return array
	 */
	public static function remove_pingback_methods( $methods ) {
		unset( $methods['pingback.ping'], $methods['pingback.extensions.getPingbacks'] );
		return $methods;
	}

	/**
	 * Block ?author=N enumeration on the front end.
	 */
	public function block_user_enumeration() {
		if ( is_admin() ) {
			return;
		}
		if ( self::is_enum_query( $_REQUEST ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only check on a public query var.
			Queue::add( 'user_enum_blocked', array(), 1 );
			wp_safe_redirect( home_url(), 302 );
			exit;
		}
	}

	/**
	 * Is this request asking for an author archive by number (?author=N), the
	 * classic way to read usernames off a site? Shared by the front-end check
	 * and by Attack Simulation, which asks it about a request it never sends.
	 *
	 * @param array $request Request values ($_REQUEST, or a simulated set).
	 * @return bool
	 */
	public static function is_enum_query( $request ) {
		return isset( $request['author'] ) && is_numeric( sanitize_text_field( wp_unslash( $request['author'] ) ) );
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

		$generic = __( 'The username or password you entered is incorrect.', 'securelite-security' );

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
