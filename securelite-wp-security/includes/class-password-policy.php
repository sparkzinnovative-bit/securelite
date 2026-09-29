<?php
/**
 * Password_Policy — refuse weak passwords at the moment they are set.
 *
 * WordPress core shows a strength meter and asks you to confirm a weak
 * password, but it never refuses one. That confirmation checkbox is the whole
 * defence, and people tick it.
 *
 * Two deliberate limits, both worth knowing:
 *
 *  1. This can only act when a password is SET. Existing passwords are hashed,
 *     so no plugin can grade the ones already in the database — a "password
 *     audit" that claims otherwise is either forcing resets or reading the
 *     plaintext at login.
 *
 *  2. Long passphrases are allowed to skip the character-class rules. Refusing
 *     "correct horse battery staple" because it lacks a digit would push people
 *     back toward "P@ssw0rd1", which is shorter, weaker and easier to guess.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Password_Policy {

	/** Minimum length for administrators and editors. */
	const MIN_PRIVILEGED = 12;

	/** Minimum length for everyone else. */
	const MIN_STANDARD = 8;

	/** At or above this length, the character-class rule is waived. */
	const PASSPHRASE_LENGTH = 16;

	/**
	 * User meta set when an administrator has asked an account to choose a new
	 * password. Holds the timestamp it was set, so the Users list can say when.
	 */
	const FORCE_META = 'securelite_force_password_change';

	/**
	 * Passwords common enough that length and character classes are irrelevant —
	 * they are in every wordlist, so they fall on the first guess.
	 *
	 * This is a floor, not a breach database. The genuinely thorough check needs
	 * an online breached-password list, which would mean an outbound request.
	 */
	const COMMON = array(
		'password', 'password1', 'password123', 'passw0rd', 'p@ssw0rd', 'p@ssword',
		'123456', '1234567', '12345678', '123456789', '1234567890', '12345678910',
		'qwerty', 'qwerty123', 'qwertyuiop', 'letmein', 'welcome', 'welcome1',
		'admin', 'admin123', 'administrator', 'root', 'toor', 'test', 'test123',
		'abc123', 'iloveyou', 'monkey', 'dragon', 'sunshine', 'princess',
		'football', 'baseball', 'master', 'shadow', 'superman', 'trustno1',
		'wordpress', 'wordpress1', 'wp-admin', 'changeme', 'secret', 'default',
	);

	public function hooks() {
		// Profile edits and new users created in the admin.
		add_action( 'user_profile_update_errors', array( $this, 'check_profile' ), 10, 3 );
		// The "set a new password" step of a reset.
		add_action( 'validate_password_reset', array( $this, 'check_reset' ), 10, 2 );
	}

	/* ------------------------------------------------------------- gateways */

	/**
	 * Profile update / add-new-user screens.
	 *
	 * @param \WP_Error $errors Error collector.
	 * @param bool      $update Whether this is an existing user.
	 * @param \stdClass $user   User object being written.
	 */
	public function check_profile( $errors, $update, $user ) {
		if ( ! $this->enabled() ) {
			return;
		}
		if ( empty( $user->user_pass ) ) {
			return; // No password submitted — nothing to judge.
		}

		$login = isset( $user->user_login ) ? (string) $user->user_login : '';
		$email = isset( $user->user_email ) ? (string) $user->user_email : '';
		$role  = isset( $user->role ) ? (string) $user->role : '';

		$privileged = $this->role_is_privileged( $role );

		// On an existing user the submitted role may be absent; fall back to what
		// the account can actually do.
		if ( ! $privileged && $update && ! empty( $user->ID ) ) {
			$privileged = $this->user_is_privileged( (int) $user->ID );
		}

		$this->apply( $errors, (string) $user->user_pass, $login, $email, $privileged );
	}

	/**
	 * The password-reset form.
	 *
	 * @param \WP_Error         $errors Error collector.
	 * @param \WP_User|\WP_Error $user  User being reset.
	 */
	public function check_reset( $errors, $user ) {
		if ( ! $this->enabled() || is_wp_error( $user ) || ! $user ) {
			return;
		}

		// Core has already verified the reset key and nonce by this point.
		$pass = isset( $_POST['pass1'] ) ? (string) wp_unslash( $_POST['pass1'] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- a password is checked byte-for-byte and never stored or output; sanitizing would change it.
		if ( '' === $pass ) {
			return;
		}

		$this->apply(
			$errors,
			$pass,
			(string) $user->user_login,
			(string) $user->user_email,
			$this->user_is_privileged( (int) $user->ID )
		);
	}

	/* -------------------------------------------------------------- policy */

	/**
	 * Evaluate a password and attach any failures to the error object.
	 *
	 * @param \WP_Error $errors     Error collector.
	 * @param string    $password   Candidate.
	 * @param string    $login      Username.
	 * @param string    $email      Email.
	 * @param bool      $privileged Whether this account is an admin/editor.
	 */
	private function apply( $errors, $password, $login, $email, $privileged ) {
		foreach ( $this->evaluate( $password, $login, $email, $privileged ) as $code => $message ) {
			$errors->add( 'securelite_' . $code, $message );
		}
	}

	/**
	 * The rules. Returns an array of code => message; empty means acceptable.
	 *
	 * @param string $password   Candidate.
	 * @param string $login      Username.
	 * @param string $email      Email.
	 * @param bool   $privileged Whether this account is an admin/editor.
	 * @return array<string,string>
	 */
	public function evaluate( $password, $login = '', $email = '', $privileged = false ) {
		$out    = array();
		$len    = strlen( $password );
		$min    = $privileged ? self::MIN_PRIVILEGED : self::MIN_STANDARD;
		$lower  = strtolower( $password );

		if ( $len < $min ) {
			$out['pw_short'] = sprintf(
				/* translators: %d: minimum number of characters */
				__( '<strong>Password too short.</strong> This account needs at least %d characters. A short memorable phrase of several words is easier to remember than a short complicated one, and much harder to guess.', 'securelite-wp-security' ),
				$min
			);
			return $out; // No point piling on once it is too short.
		}

		if ( in_array( $lower, self::COMMON, true ) ) {
			$out['pw_common'] = __( '<strong>That password is one of the most common in use.</strong> It appears in every attacker wordlist, so it would be guessed almost immediately regardless of its length.', 'securelite-wp-security' );
		}

		// Contains the username, or the part of the email before the @.
		$needles = array();
		if ( strlen( $login ) >= 4 ) {
			$needles[] = strtolower( $login );
		}
		if ( '' !== $email && false !== strpos( $email, '@' ) ) {
			$local = strtolower( substr( $email, 0, strpos( $email, '@' ) ) );
			if ( strlen( $local ) >= 4 ) {
				$needles[] = $local;
			}
		}
		foreach ( $needles as $needle ) {
			if ( false !== strpos( $lower, $needle ) ) {
				$out['pw_personal'] = __( '<strong>Password contains your username or email address.</strong> Those are the first things an attacker tries, so they add no strength.', 'securelite-wp-security' );
				break;
			}
		}

		// A single repeated character, or a straight run up or down.
		if ( $this->is_sequential_or_repeated( $password ) ) {
			$out['pw_pattern'] = __( '<strong>Password is a simple pattern.</strong> Repeated characters and runs like 123456 or abcdef are tried first.', 'securelite-wp-security' );
		}

		// Character classes — waived for genuine passphrases, because length
		// beats complexity and "correct horse battery staple" should pass.
		if ( $len < self::PASSPHRASE_LENGTH ) {
			$classes = 0;
			$classes += preg_match( '/[a-z]/', $password ) ? 1 : 0;
			$classes += preg_match( '/[A-Z]/', $password ) ? 1 : 0;
			$classes += preg_match( '/[0-9]/', $password ) ? 1 : 0;
			$classes += preg_match( '/[^a-zA-Z0-9]/', $password ) ? 1 : 0;

			if ( $classes < 3 ) {
				$out['pw_classes'] = sprintf(
					/* translators: %d: passphrase length that waives this rule */
					__( '<strong>Password needs more variety.</strong> Use at least three of: lower case, upper case, numbers, symbols — or simply make it %d characters or longer, which is stronger anyway.', 'securelite-wp-security' ),
					self::PASSPHRASE_LENGTH
				);
			}
		}

		return $out;
	}

	/**
	 * Is this one repeated character, or a straight ascending/descending run?
	 *
	 * @param string $password Candidate.
	 * @return bool
	 */
	private function is_sequential_or_repeated( $password ) {
		$len = strlen( $password );
		if ( $len < 4 ) {
			return false;
		}

		if ( preg_match( '/^(.)\1+$/', $password ) ) {
			return true;
		}

		$up   = true;
		$down = true;
		for ( $i = 1; $i < $len; $i++ ) {
			$step = ord( $password[ $i ] ) - ord( $password[ $i - 1 ] );
			if ( 1 !== $step ) {
				$up = false;
			}
			if ( -1 !== $step ) {
				$down = false;
			}
			if ( ! $up && ! $down ) {
				return false;
			}
		}

		return true;
	}

	/* --------------------------------------------------------------- roles */

	/**
	 * Is the policy switched on?
	 *
	 * @return bool
	 */
	public function enabled() {
		return ! empty( securelite_setting( 'password_policy', 0 ) );
	}

	/**
	 * Administrators and editors get the stricter minimum.
	 *
	 * @param string $role Role slug.
	 * @return bool
	 */
	private function role_is_privileged( $role ) {
		return in_array( $role, array( 'administrator', 'editor' ), true );
	}

	/**
	 * Same question, asked of an existing account by capability.
	 *
	 * @param int $user_id User ID.
	 * @return bool
	 */
	private function user_is_privileged( $user_id ) {
		if ( $user_id <= 0 ) {
			return false;
		}
		return user_can( $user_id, 'manage_options' ) || user_can( $user_id, 'edit_others_posts' );
	}

	/* -------------------------------------------------- require a new password */

	/**
	 * Hooks for the "require a new password" flag.
	 *
	 * Deliberately registered whether or not the policy setting is on. An admin
	 * who flags three accounts and then switches the policy off should not be
	 * left with three accounts sitting in a state that nothing enforces and
	 * nothing clears.
	 *
	 * The flag exists because a policy can only judge a password as it is being
	 * set. Every password already in the database is a hash, so switching the
	 * policy on today says nothing about the administrator who chose admin123
	 * last year — this is the only way to reach that account.
	 */
	public function force_hooks() {
		add_filter( 'user_row_actions', array( $this, 'row_action' ), 10, 2 );
		add_action( 'admin_post_securelite_force_pw', array( $this, 'handle_row_action' ) );
		add_action( 'admin_init', array( $this, 'enforce' ) );
		add_action( 'admin_notices', array( $this, 'notice' ) );

		// Clear the flag the moment a new password actually lands.
		add_action( 'profile_update', array( $this, 'clear_on_change' ), 10, 2 );
		add_action( 'after_password_reset', array( $this, 'clear_on_reset' ), 10, 2 );
	}

	/**
	 * Add the toggle to each row of the Users list.
	 *
	 * @param array    $actions Existing row actions.
	 * @param \WP_User $user    The row's user.
	 * @return array
	 */
	public function row_action( $actions, $user ) {
		if ( ! current_user_can( 'edit_user', $user->ID ) ) {
			return $actions;
		}

		$flagged = (bool) get_user_meta( $user->ID, self::FORCE_META, true );
		$url     = wp_nonce_url(
			add_query_arg(
				array(
					'action' => 'securelite_force_pw',
					'user'   => (int) $user->ID,
					'set'    => $flagged ? 0 : 1,
				),
				admin_url( 'admin-post.php' )
			),
			'securelite_force_pw_' . $user->ID
		);

		$actions['securelite_force_pw'] = sprintf(
			'<a href="%s">%s</a>',
			esc_url( $url ),
			$flagged
				? esc_html__( 'Cancel password change', 'securelite-wp-security' )
				: esc_html__( 'Require new password', 'securelite-wp-security' )
		);

		return $actions;
	}

	/**
	 * Set or clear the flag. Capability- and nonce-gated.
	 */
	public function handle_row_action() {
		$user_id = isset( $_GET['user'] ) ? (int) $_GET['user'] : 0; // phpcs:ignore WordPress.Security.NonceVerification
		$set     = ! empty( $_GET['set'] ); // phpcs:ignore WordPress.Security.NonceVerification

		if ( $user_id <= 0 || ! current_user_can( 'edit_user', $user_id ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'securelite-wp-security' ) );
		}
		check_admin_referer( 'securelite_force_pw_' . $user_id );

		if ( $set ) {
			update_user_meta( $user_id, self::FORCE_META, time() );
		} else {
			delete_user_meta( $user_id, self::FORCE_META );
		}

		$back = wp_get_referer();
		wp_safe_redirect(
			add_query_arg( 'securelite_force_pw', $set ? 'set' : 'cleared', $back ? $back : admin_url( 'users.php' ) )
		);
		exit;
	}

	/**
	 * Hold a flagged account on its own profile screen until it sets a password.
	 *
	 * This is deliberately a redirect and not a refusal to log in. Blocking the
	 * login would put the account's only way back through the reset email, and on
	 * a site with a stale address or broken mail that is a permanent lockout —
	 * the plugin would have created the incident it exists to prevent. Here the
	 * person is signed in, the fix is on screen in front of them, and logging out
	 * always works because wp-login.php never reaches admin_init.
	 */
	public function enforce() {
		if ( wp_doing_ajax() || ( defined( 'DOING_CRON' ) && DOING_CRON ) ) {
			return;
		}

		$user_id = get_current_user_id();
		if ( ! $user_id || ! get_user_meta( $user_id, self::FORCE_META, true ) ) {
			return;
		}

		global $pagenow;

		// profile.php is where they set the password (and where its form posts).
		// The other two would break the screen itself if they were blocked.
		if ( in_array( $pagenow, array( 'profile.php', 'admin-post.php', 'async-upload.php' ), true ) ) {
			return;
		}

		wp_safe_redirect( admin_url( 'profile.php' ) );
		exit;
	}

	/**
	 * The notice on the profile screen, and the confirmation on the Users list.
	 */
	public function notice() {
		$user_id = get_current_user_id();

		if ( $user_id && get_user_meta( $user_id, self::FORCE_META, true ) ) {
			printf(
				'<div class="notice notice-warning"><p><strong>%s</strong> %s</p></div>',
				esc_html__( 'A new password is required for this account.', 'securelite-wp-security' ),
				esc_html__( 'Use "Set New Password" below and save this page. The rest of the dashboard is available again once the new password is saved.', 'securelite-wp-security' )
			);
			return;
		}

		$flash = isset( $_GET['securelite_force_pw'] ) ? sanitize_key( wp_unslash( $_GET['securelite_force_pw'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification
		if ( 'set' === $flash ) {
			printf(
				'<div class="notice notice-success is-dismissible"><p>%s</p></div>',
				esc_html__( 'That account will be asked to set a new password the next time it opens the dashboard.', 'securelite-wp-security' )
			);
		} elseif ( 'cleared' === $flash ) {
			printf(
				'<div class="notice notice-success is-dismissible"><p>%s</p></div>',
				esc_html__( 'The password change requirement was removed.', 'securelite-wp-security' )
			);
		}
	}

	/**
	 * Clear the flag when the password hash actually changes on a profile save.
	 *
	 * Compares hashes rather than trusting that a password field was submitted,
	 * so saving the profile with the password left alone does not clear it.
	 *
	 * Note: wp_set_password() called directly — by WP-CLI, or by another plugin —
	 * fires neither this hook nor the reset hook below, so a password changed
	 * that way leaves the flag standing. An admin can clear it from the Users
	 * list. Silently missing it would be worse than asking twice.
	 *
	 * @param int      $user_id       User being saved.
	 * @param \WP_User $old_user_data The record as it was before the save.
	 */
	public function clear_on_change( $user_id, $old_user_data ) {
		if ( ! get_user_meta( $user_id, self::FORCE_META, true ) ) {
			return;
		}

		$user = get_userdata( $user_id );
		if ( $user && isset( $old_user_data->user_pass ) && $user->user_pass !== $old_user_data->user_pass ) {
			delete_user_meta( $user_id, self::FORCE_META );
		}
	}

	/**
	 * Clear the flag when the password is set through the reset-email flow.
	 *
	 * @param \WP_User $user     The account that was reset.
	 * @param string   $new_pass The new password (unused).
	 */
	public function clear_on_reset( $user, $new_pass ) {
		unset( $new_pass );
		if ( $user instanceof \WP_User ) {
			delete_user_meta( $user->ID, self::FORCE_META );
		}
	}

	/* ------------------------------------------------------------ counting */

	/**
	 * How many administrator accounts exist, and how many of those have not
	 * signed in for a long time.
	 *
	 * Last-login is recorded by Signal_Collector from the moment SecureLite is
	 * installed, so an account with no record has simply not logged in since —
	 * which is reported as unknown rather than as dormant.
	 *
	 * @param int $dormant_days Days without a login before an account counts as dormant.
	 * @return array{total:int,dormant:int,unknown:int}
	 */
	public static function admin_accounts( $dormant_days = 180 ) {
		$admins = get_users(
			array(
				'role'   => 'administrator',
				'fields' => array( 'ID' ),
			)
		);

		$cutoff  = time() - ( (int) $dormant_days * DAY_IN_SECONDS );
		$dormant = 0;
		$unknown = 0;

		foreach ( $admins as $a ) {
			$last = (int) get_user_meta( (int) $a->ID, 'securelite_last_login', true );
			if ( ! $last ) {
				++$unknown;
			} elseif ( $last < $cutoff ) {
				++$dormant;
			}
		}

		return array(
			'total'   => count( $admins ),
			'dormant' => $dormant,
			'unknown' => $unknown,
		);
	}
}
