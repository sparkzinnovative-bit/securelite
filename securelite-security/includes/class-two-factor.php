<?php
/**
 * Two_Factor — optional TOTP (RFC 6238) second factor.
 * Self-contained: no external libraries, no outbound requests.
 *
 * Two rules shape this file, both learned from how other plugins lock people
 * out of their own sites:
 *
 *  1. Enabling is never taken on trust. A user cannot turn 2FA on until they
 *     have typed a code their authenticator actually produced. Saving a
 *     checkbox proves nothing about whether the secret was scanned correctly
 *     or whether the device clock is in range — and the moment they find out
 *     otherwise is the moment they are locked out.
 *
 *  2. There is always a second way in. Ten single-use recovery codes are
 *     issued at enrolment and shown once. A second factor with no recovery
 *     path is a lockout waiting for a lost phone.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Two_Factor {

	const META_SECRET   = 'securelite_totp_secret';
	const META_ENABLED  = 'securelite_totp_enabled';
	const META_PENDING  = 'securelite_totp_pending';
	const META_RECOVERY = 'securelite_totp_recovery';
	const META_LAST     = 'securelite_totp_last';

	/** How many recovery codes to issue. */
	const RECOVERY_COUNT = 10;

	/** Warn the user below this many remaining codes. */
	const RECOVERY_LOW = 3;

	public function hooks() {
		// Verify TOTP after the password check passes.
		add_filter( 'authenticate', array( $this, 'verify' ), 30, 3 );

		// Enrollment UI on the user profile.
		add_action( 'show_user_profile', array( $this, 'profile_field' ) );
		add_action( 'edit_user_profile', array( $this, 'profile_field' ) );

		// Validation runs before the save and can block it; persistence runs after.
		add_action( 'user_profile_update_errors', array( $this, 'validate_profile' ), 10, 3 );
		add_action( 'personal_options_update', array( $this, 'save_profile' ) );
		add_action( 'edit_user_profile_update', array( $this, 'save_profile' ) );

		add_action( 'admin_notices', array( $this, 'low_recovery_notice' ) );
		add_action( 'admin_notices', array( $this, 'fresh_codes_notice' ) );
	}

	/* ----------------------------------------------------------------------
	 * Login
	 * -------------------------------------------------------------------- */

	/**
	 * After password auth, require a valid TOTP or recovery code.
	 *
	 * @param null|\WP_User|\WP_Error $user     User.
	 * @param string                  $username Username.
	 * @param string                  $password Password.
	 * @return null|\WP_User|\WP_Error
	 */
	public function verify( $user, $username, $password ) {
		if ( ! $user instanceof \WP_User ) {
			return $user;
		}
		if ( ! get_user_meta( $user->ID, self::META_ENABLED, true ) ) {
			return $user;
		}

		// phpcs:disable WordPress.Security.NonceVerification.Missing
		$raw = isset( $_POST['securelite_totp'] ) ? sanitize_text_field( wp_unslash( $_POST['securelite_totp'] ) ) : '';
		// phpcs:enable

		$raw = trim( $raw );

		if ( '' === $raw ) {
			add_action( 'login_form', array( $this, 'code_field' ) );
			return new \WP_Error( 'securelite_totp_required', __( 'Enter your authentication code.', 'securelite-security' ) );
		}

		// A six-digit value is a TOTP; anything else is treated as a recovery code.
		$digits = preg_replace( '/\D/', '', $raw );
		if ( 6 === strlen( $digits ) && $digits === $raw ) {
			$secret = get_user_meta( $user->ID, self::META_SECRET, true );
			// A code is good for one sign-in only (RFC 6238 section 5.2): once a
			// time step has been used, that step and earlier ones are refused, so
			// a code read over a shoulder or captured in transit cannot be replayed.
			$step = $secret ? $this->matching_step( $secret, $digits ) : false;
			if ( false !== $step && $step > (int) get_user_meta( $user->ID, self::META_LAST, true ) ) {
				update_user_meta( $user->ID, self::META_LAST, $step );
				return $user;
			}
		} elseif ( $this->consume_recovery_code( $user->ID, $raw ) ) {
			Queue::add( 'totp_recovery_used', array( 'user_id' => (int) $user->ID ), 1 );
			return $user;
		}

		Queue::add( 'totp_failed', array( 'user_id' => (int) $user->ID ), 2 );
		add_action( 'login_form', array( $this, 'code_field' ) );
		return new \WP_Error( 'securelite_totp_bad', __( 'That code was not accepted. Each code works only once, so if you have just used it, wait for the next one.', 'securelite-security' ) );
	}

	/**
	 * Render the code field on the login form.
	 */
	public function code_field() {
		// WordPress empties the username box after any error except a wrong
		// password, so without this the person would have to type it again
		// alongside the code. Put back what they typed and move to the code box.
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		$login = isset( $_POST['log'] ) ? sanitize_user( wp_unslash( $_POST['log'] ) ) : '';
		if ( '' !== $login ) {
			wp_register_script( 'securelite-login-code', false, array(), SECURELITE_VERSION, true );
			wp_enqueue_script( 'securelite-login-code' );
			wp_add_inline_script(
				'securelite-login-code',
				'(function(){var u=document.getElementById("user_login"),c=document.getElementById("securelite_totp"),p=document.getElementById("user_pass");' .
				'if(u&&!u.value){u.value=' . wp_json_encode( $login ) . ';}if(p){p.focus();}' .
				'if(c&&p){p.addEventListener("keydown",function(e){if("Enter"===e.key&&p.value&&!c.value){e.preventDefault();c.focus();}});}})();'
			);
		}
		echo '<p><label for="securelite_totp">' . esc_html__( 'Authentication code', 'securelite-security' ) .
			'<br /><input type="text" inputmode="numeric" autocomplete="one-time-code" name="securelite_totp" id="securelite_totp" class="input" value="" size="20" /></label></p>' .
			'<p class="description" style="margin-bottom:16px;">' .
			esc_html__( 'Lost your phone? Enter one of your recovery codes instead.', 'securelite-security' ) .
			'</p>';
	}

	/* ----------------------------------------------------------------------
	 * Recovery codes
	 * -------------------------------------------------------------------- */

	/**
	 * Generate a fresh set of plaintext recovery codes.
	 *
	 * Crockford-style alphabet, so a code read off a printout cannot be
	 * mistyped as 1/I or 0/O.
	 *
	 * @return string[]
	 */
	public function generate_recovery_codes() {
		$alphabet = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
		$codes    = array();
		for ( $i = 0; $i < self::RECOVERY_COUNT; $i++ ) {
			$code = '';
			for ( $c = 0; $c < 10; $c++ ) {
				if ( 5 === $c ) {
					$code .= '-';
				}
				$code .= $alphabet[ random_int( 0, 31 ) ];
			}
			$codes[] = $code;
		}
		return $codes;
	}

	/**
	 * Store recovery codes as hashes. The plaintext is never written to the
	 * database — it is shown once and then it is the user's problem, which is
	 * the only design under which a stolen database is not a stolen second
	 * factor.
	 *
	 * @param int      $user_id User ID.
	 * @param string[] $codes   Plaintext codes.
	 */
	private function store_recovery_codes( $user_id, $codes ) {
		$hashed = array();
		foreach ( $codes as $code ) {
			$hashed[] = wp_hash_password( $this->normalize_recovery( $code ) );
		}
		update_user_meta( $user_id, self::META_RECOVERY, $hashed );
	}

	/**
	 * Normalize a typed recovery code: upper case, dashes and spaces removed.
	 *
	 * @param string $code Raw input.
	 * @return string
	 */
	private function normalize_recovery( $code ) {
		return strtoupper( preg_replace( '/[^A-Za-z0-9]/', '', (string) $code ) );
	}

	/**
	 * Check a recovery code and, if it matches, spend it.
	 *
	 * @param int    $user_id User ID.
	 * @param string $input   Raw input.
	 * @return bool
	 */
	private function consume_recovery_code( $user_id, $input ) {
		$normalized = $this->normalize_recovery( $input );
		if ( strlen( $normalized ) !== 10 ) {
			return false;
		}

		$hashed = get_user_meta( $user_id, self::META_RECOVERY, true );
		if ( ! is_array( $hashed ) || ! $hashed ) {
			return false;
		}

		foreach ( $hashed as $index => $hash ) {
			if ( wp_check_password( $normalized, $hash ) ) {
				unset( $hashed[ $index ] );
				update_user_meta( $user_id, self::META_RECOVERY, array_values( $hashed ) );
				return true;
			}
		}
		return false;
	}

	/**
	 * How many recovery codes this user has left.
	 *
	 * @param int $user_id User ID.
	 * @return int
	 */
	public function recovery_remaining( $user_id ) {
		$hashed = get_user_meta( $user_id, self::META_RECOVERY, true );
		return is_array( $hashed ) ? count( $hashed ) : 0;
	}

	/**
	 * Tell a user running low on recovery codes, before they run out.
	 */
	public function low_recovery_notice() {
		// Only where it is relevant: the main Dashboard, the user's own profile
		// (where new codes are generated) and SecureLite's own screens.
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		$id     = $screen ? (string) $screen->id : '';
		if ( ! in_array( $id, array( 'dashboard', 'profile' ), true ) && false === strpos( $id, 'securelite' ) ) {
			return;
		}

		$user_id = get_current_user_id();
		if ( ! $user_id || ! get_user_meta( $user_id, self::META_ENABLED, true ) ) {
			return;
		}
		$left = $this->recovery_remaining( $user_id );
		if ( $left > self::RECOVERY_LOW ) {
			return;
		}
		printf(
			'<div class="notice notice-warning"><p>%s <a href="%s">%s</a></p></div>',
			esc_html(
				sprintf(
					/* translators: %d: number of codes remaining */
					_n(
						'You have %d SecureLite recovery code left.',
						'You have %d SecureLite recovery codes left.',
						$left,
						'securelite-security'
					),
					$left
				)
			),
			esc_url( admin_url( 'profile.php#securelite-2fa' ) ),
			esc_html__( 'Generate a new set', 'securelite-security' )
		);
	}

	/* ----------------------------------------------------------------------
	 * Enrollment UI
	 * -------------------------------------------------------------------- */

	/**
	 * The secret currently being enrolled, created once and kept.
	 *
	 * Regenerating this on every page view was a quiet trap: scan the QR,
	 * reload the page for any reason, and the code in the authenticator no
	 * longer matches anything.
	 *
	 * @param int $user_id User ID.
	 * @return string
	 */
	private function pending_secret( $user_id ) {
		$secret = get_user_meta( $user_id, self::META_PENDING, true );
		if ( ! $secret ) {
			$secret = $this->generate_secret();
			update_user_meta( $user_id, self::META_PENDING, $secret );
		}
		return $secret;
	}

	/**
	 * Profile enrollment field.
	 *
	 * @param \WP_User $user User.
	 */
	public function profile_field( $user ) {
		if ( ! current_user_can( 'edit_user', $user->ID ) ) {
			return;
		}

		$enabled = (bool) get_user_meta( $user->ID, self::META_ENABLED, true );
		$fresh   = get_transient( 'securelite_rc_' . $user->ID );

		echo '<h2 id="securelite-2fa">' . esc_html__( 'SecureLite Two-Factor', 'securelite-security' ) . '</h2>';
		wp_nonce_field( 'securelite_totp_profile', 'securelite_totp_nonce' );

		if ( is_array( $fresh ) && $fresh ) {
			$this->render_codes( $fresh );
			delete_transient( 'securelite_rc_' . $user->ID );
		}

		echo '<table class="form-table" role="presentation">';

		if ( $enabled ) {
			$this->render_enabled( $user );
		} else {
			$this->render_setup( $user );
		}

		echo '</table>';
	}

	/**
	 * The one-time display of recovery codes.
	 *
	 * @param string[] $codes Plaintext codes.
	 */
	private function render_codes( $codes ) {
		$this->enqueue_profile_script();
		$user  = wp_get_current_user();
		$site  = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$host  = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		$text  = sprintf(
			/* translators: 1: site name, 2: site address, 3: username, 4: date */
			__( "Two-factor recovery codes\nSite: %1\$s (%2\$s)\nAccount: %3\$s\nCreated: %4\$s\n\nEach code works once. If you lose your authenticator, type one of these in the Authentication code box on the login page.\n\n", 'securelite-security' ),
			$site,
			$host,
			$user && $user->exists() ? $user->user_login : '',
			wp_date( get_option( 'date_format' ) )
		) . implode( "\n", $codes ) . "\n";
		$file  = 'recovery-codes-' . sanitize_file_name( '' !== $host ? $host : 'site' ) . '.txt';

		echo '<div class="notice notice-success inline" style="padding:12px 16px;max-width:640px;">';
		echo '<p><strong>' . esc_html__( 'Save your recovery codes now. This is the only time they are shown.', 'securelite-security' ) . '</strong><br />';
		echo esc_html__( 'If you lose your phone, type any one of them in the Authentication code box on the login page. Each works once. Keep them somewhere other than your phone: printed, or in a password manager.', 'securelite-security' ) . '</p>';
		echo '<pre style="background:#fff;border:1px solid #ccd0d4;padding:12px;margin:8px 0;font-size:14px;line-height:1.8;columns:2;max-width:320px;">';
		foreach ( $codes as $code ) {
			echo esc_html( $code ) . "\n";
		}
		echo '</pre>';
		echo '<p>';
		echo '<button type="button" class="button securelite-copy" data-copy="' . esc_attr( implode( "\n", $codes ) ) . '" data-done="' . esc_attr__( 'Copied', 'securelite-security' ) . '">' . esc_html__( 'Copy codes', 'securelite-security' ) . '</button> ';
		echo '<button type="button" class="button" id="securelite-rc-download" data-file="' . esc_attr( $file ) . '" data-text="' . esc_attr( $text ) . '">' . esc_html__( 'Download as .txt', 'securelite-security' ) . '</button> ';
		echo '<button type="button" class="button securelite-print">' . esc_html__( 'Print', 'securelite-security' ) . '</button>';
		echo '</p>';
		echo '<p><label><input type="checkbox" id="securelite-rc-saved" /> ' . esc_html__( 'I have saved these codes somewhere safe', 'securelite-security' ) . '</label></p>';
		echo '</div>';
	}

	/**
	 * Panel shown once 2FA is on.
	 *
	 * @param \WP_User $user User.
	 */
	private function render_enabled( $user ) {
		$left = $this->recovery_remaining( $user->ID );
		?>
		<tr>
			<th><?php esc_html_e( 'Status', 'securelite-security' ); ?></th>
			<td>
				<p><strong><?php esc_html_e( 'Two-factor authentication is on for this account.', 'securelite-security' ); ?></strong></p>
				<p class="description">
					<?php
					echo esc_html(
						sprintf(
							/* translators: %d: number of codes remaining */
							_n( '%d recovery code remaining.', '%d recovery codes remaining.', $left, 'securelite-security' ),
							$left
						)
					);
					?>
				</p>
				<p>
					<label>
						<input type="checkbox" name="securelite_totp_regen" value="1" />
						<?php esc_html_e( 'Generate a new set of recovery codes (the old ones stop working)', 'securelite-security' ); ?>
					</label>
				</p>
				<p>
					<label>
						<input type="checkbox" name="securelite_totp_disable" value="1" />
						<?php esc_html_e( 'Turn off two-factor authentication for this account', 'securelite-security' ); ?>
					</label>
				</p>
			</td>
		</tr>
		<?php
	}

	/**
	 * After 2FA is switched on, WordPress reloads the profile at the top while
	 * the recovery codes are far down the page. Point at them.
	 */
	public function fresh_codes_notice() {
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( ! $screen || ! in_array( $screen->id, array( 'profile', 'user-edit' ), true ) ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only: which profile is on screen.
		$user_id = isset( $_GET['user_id'] ) ? absint( $_GET['user_id'] ) : get_current_user_id();
		if ( ! $user_id || ! current_user_can( 'edit_user', $user_id ) || ! get_transient( 'securelite_rc_' . $user_id ) ) {
			return;
		}
		echo '<div class="notice notice-warning"><p><strong>' . esc_html__( 'Two-factor authentication is on.', 'securelite-security' ) . '</strong> ' .
			esc_html__( 'Save your ten recovery codes before leaving this page. They are shown only once.', 'securelite-security' ) .
			' <a href="#securelite-2fa">' . esc_html__( 'Go to the codes', 'securelite-security' ) . '</a></p></div>';
	}

	/**
	 * Panel shown before 2FA is on: scan, or type the key, then prove it works.
	 *
	 * The QR code is drawn here on the server (see QR). The setup link carries
	 * the secret, so it is never handed to an outside QR image service.
	 *
	 * @param \WP_User $user User.
	 */
	private function render_setup( $user ) {
		$secret = $this->pending_secret( $user->ID );
		$site   = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$site   = '' !== trim( $site ) ? $site : (string) wp_parse_url( home_url(), PHP_URL_HOST );
		$label  = rawurlencode( str_replace( ':', ' ', $site ) ) . ':' . rawurlencode( $user->user_login );
		$uri    = 'otpauth://totp/' . $label . '?secret=' . $secret . '&issuer=' . rawurlencode( $site ) . '&algorithm=SHA1&digits=6&period=30';
		$svg    = QR::svg( $uri, 5 );
		$this->enqueue_profile_script();
		?>
		<tr>
			<th><?php esc_html_e( 'Set up two-factor', 'securelite-security' ); ?></th>
			<td>
				<ol class="securelite-2fa-steps" style="margin:0 0 0 1.2em;max-width:640px;">
					<li style="margin-bottom:16px;">
						<strong><?php esc_html_e( 'Scan this QR code with your authenticator app.', 'securelite-security' ); ?></strong><br />
						<span class="description"><?php esc_html_e( 'In Google Authenticator, Microsoft Authenticator, Authy or 2FAS, tap + and choose Scan a QR code, then point your phone at this screen.', 'securelite-security' ); ?></span>
						<?php if ( '' !== $svg ) : ?>
							<span style="display:block;margin:10px 0 6px;">
								<img src="<?php echo esc_attr( 'data:image/svg+xml,' . rawurlencode( $svg ) ); ?>" width="220" height="220" alt="<?php esc_attr_e( 'QR code for setting up your authenticator app', 'securelite-security' ); ?>" style="display:block;border:1px solid #dcdcde;image-rendering:pixelated;" />
							</span>
						<?php endif; ?>
						<details style="margin-top:6px;">
							<summary style="cursor:pointer;"><?php esc_html_e( 'Can\'t scan? Enter the key by hand instead', 'securelite-security' ); ?></summary>
							<p class="description" style="margin:8px 0 4px;"><?php esc_html_e( 'In your app choose Enter a setup key (or Enter code manually), type this key, and pick Time based:', 'securelite-security' ); ?></p>
							<code id="securelite-totp-key" style="font-size:15px;letter-spacing:1px;display:inline-block;padding:4px 6px;"><?php echo esc_html( trim( chunk_split( $secret, 4, ' ' ) ) ); ?></code>
							<button type="button" class="button button-small securelite-copy" data-copy="<?php echo esc_attr( $secret ); ?>" data-done="<?php esc_attr_e( 'Copied', 'securelite-security' ); ?>"><?php esc_html_e( 'Copy key', 'securelite-security' ); ?></button>
							<p class="description" style="margin-top:8px;"><?php esc_html_e( 'Using a password manager such as Bitwarden or 1Password? Paste the full setup link into its one-time password field:', 'securelite-security' ); ?>
								<button type="button" class="button button-small securelite-copy" data-copy="<?php echo esc_attr( $uri ); ?>" data-done="<?php esc_attr_e( 'Copied', 'securelite-security' ); ?>"><?php esc_html_e( 'Copy setup link', 'securelite-security' ); ?></button>
							</p>
						</details>
						<p class="description" style="margin-top:8px;"><?php esc_html_e( 'Keep this key private. Do not paste it into a website or send it in a message: anyone who has it can produce your codes.', 'securelite-security' ); ?></p>
					</li>
					<li style="margin-bottom:16px;">
						<label for="securelite_totp_verify"><strong><?php esc_html_e( 'Enter the 6-digit code your app shows now.', 'securelite-security' ); ?></strong></label><br />
						<input type="text" inputmode="numeric" autocomplete="one-time-code" id="securelite_totp_verify" name="securelite_totp_verify" class="regular-text" value="" style="max-width:180px;margin-top:6px;" />
					</li>
					<li>
						<label>
							<input type="checkbox" name="securelite_totp_enabled" value="1" />
							<strong><?php esc_html_e( 'Turn on two-factor authentication for this account', 'securelite-security' ); ?></strong>
						</label>
						<p class="description"><?php esc_html_e( 'Then click Update Profile. The code is checked first: if it is not accepted, nothing changes and you stay signed in. When it is accepted you get ten recovery codes to save.', 'securelite-security' ); ?></p>
					</li>
				</ol>
			</td>
		</tr>
		<?php
	}

	/**
	 * Copy buttons, the recovery-code download, and the leave-page reminder.
	 * Plain DOM code, no dependencies; printed in the footer.
	 */
	private function enqueue_profile_script() {
		static $done = false;
		if ( $done ) {
			return;
		}
		$done = true;
		wp_register_script( 'securelite-2fa-profile', false, array(), SECURELITE_VERSION, true );
		wp_enqueue_script( 'securelite-2fa-profile' );
		wp_add_inline_script(
			'securelite-2fa-profile',
			'(function(){' .
			'function copy(t,b){var done=function(){var o=b.textContent;b.textContent=b.getAttribute("data-done")||o;setTimeout(function(){b.textContent=o;},1500);};' .
			'if(navigator.clipboard&&window.isSecureContext){navigator.clipboard.writeText(t).then(done);return;}' .
			'var a=document.createElement("textarea");a.value=t;a.style.position="fixed";a.style.opacity="0";document.body.appendChild(a);a.select();try{document.execCommand("copy");done();}catch(e){}document.body.removeChild(a);}' .
			'document.querySelectorAll(".securelite-copy").forEach(function(b){b.addEventListener("click",function(){copy(b.getAttribute("data-copy"),b);});});' .
			'var dl=document.getElementById("securelite-rc-download");if(dl){dl.addEventListener("click",function(){' .
			'var blob=new Blob([dl.getAttribute("data-text")],{type:"text/plain"});var u=URL.createObjectURL(blob);var l=document.createElement("a");' .
			'l.href=u;l.download=dl.getAttribute("data-file");document.body.appendChild(l);l.click();document.body.removeChild(l);setTimeout(function(){URL.revokeObjectURL(u);},1000);});}' .
			'document.querySelectorAll(".securelite-print").forEach(function(b){b.addEventListener("click",function(){window.print();});});' .
			'var saved=document.getElementById("securelite-rc-saved");if(saved){var warn=function(e){if(!saved.checked){e.preventDefault();e.returnValue="";}};' .
			'window.addEventListener("beforeunload",warn);var f=saved.form;if(f){f.addEventListener("submit",function(){window.removeEventListener("beforeunload",warn);});}' .
			'saved.addEventListener("change",function(){if(saved.checked){window.removeEventListener("beforeunload",warn);}else{window.addEventListener("beforeunload",warn);}});}' .
			'})();'
		);
	}

	/**
	 * Is this request actually trying to switch 2FA on?
	 *
	 * @return bool
	 */
	private function wants_enable() {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		return ! empty( $_POST['securelite_totp_enabled'] );
	}

	/**
	 * Nonce check shared by both hooks.
	 *
	 * @return bool
	 */
	private function nonce_ok() {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		return isset( $_POST['securelite_totp_nonce'] ) &&
			wp_verify_nonce( sanitize_key( wp_unslash( $_POST['securelite_totp_nonce'] ) ), 'securelite_totp_profile' );
	}

	/**
	 * Block the save when someone tries to enable 2FA without proving it works.
	 *
	 * This runs on user_profile_update_errors, which fires before the user is
	 * written and aborts the update when errors are present — so a failed
	 * verification cannot leave 2FA half-enabled.
	 *
	 * @param \WP_Error $errors Errors.
	 * @param bool      $update Whether this is an existing user.
	 * @param \stdClass $user   User being saved.
	 */
	public function validate_profile( $errors, $update, $user ) {
		if ( ! isset( $user->ID ) || ! $this->nonce_ok() || ! $this->wants_enable() ) {
			return;
		}
		if ( (bool) get_user_meta( $user->ID, self::META_ENABLED, true ) ) {
			return; // Already on; nothing to verify.
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		$code   = isset( $_POST['securelite_totp_verify'] ) ? preg_replace( '/\D/', '', sanitize_text_field( wp_unslash( $_POST['securelite_totp_verify'] ) ) ) : '';
		$secret = get_user_meta( $user->ID, self::META_PENDING, true );

		if ( '' === $code ) {
			$errors->add(
				'securelite_totp_no_code',
				__( '<strong>Two-factor not enabled:</strong> enter the 6-digit code from your authenticator app to confirm it is set up correctly. Nothing else on this page was changed.', 'securelite-security' )
			);
			return;
		}

		if ( ! $secret || ! $this->check_code( $secret, $code ) ) {
			$errors->add(
				'securelite_totp_bad_code',
				__( '<strong>Two-factor not enabled:</strong> that code was not accepted. Check that you added the secret to your app, and that your phone\'s clock is set automatically. Nothing else on this page was changed.', 'securelite-security' )
			);
		}
	}

	/**
	 * Persist enrollment. Only reached once validate_profile() has passed.
	 *
	 * @param int $user_id User ID.
	 */
	public function save_profile( $user_id ) {
		if ( ! current_user_can( 'edit_user', $user_id ) || ! $this->nonce_ok() ) {
			return;
		}

		$enabled = (bool) get_user_meta( $user_id, self::META_ENABLED, true );

		// --- Turning it off.
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		if ( $enabled && ! empty( $_POST['securelite_totp_disable'] ) ) {
			delete_user_meta( $user_id, self::META_ENABLED );
			delete_user_meta( $user_id, self::META_SECRET );
			delete_user_meta( $user_id, self::META_RECOVERY );
			delete_user_meta( $user_id, self::META_PENDING );
			delete_user_meta( $user_id, self::META_LAST );
			Queue::add( 'totp_disabled', array( 'user_id' => (int) $user_id ), 1 );
			return;
		}

		// --- Re-issuing recovery codes.
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		if ( $enabled && ! empty( $_POST['securelite_totp_regen'] ) ) {
			$codes = $this->generate_recovery_codes();
			$this->store_recovery_codes( $user_id, $codes );
			set_transient( 'securelite_rc_' . $user_id, $codes, 15 * MINUTE_IN_SECONDS );
			Queue::add( 'totp_recovery_regenerated', array( 'user_id' => (int) $user_id ), 1 );
			return;
		}

		if ( $enabled || ! $this->wants_enable() ) {
			return;
		}

		// --- Turning it on. The code was already verified in validate_profile();
		// re-checking here keeps this method correct on its own, and costs a hash.
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		$code   = isset( $_POST['securelite_totp_verify'] ) ? preg_replace( '/\D/', '', sanitize_text_field( wp_unslash( $_POST['securelite_totp_verify'] ) ) ) : '';
		$secret = get_user_meta( $user_id, self::META_PENDING, true );

		if ( ! $secret || '' === $code || ! $this->check_code( $secret, $code ) ) {
			return;
		}

		update_user_meta( $user_id, self::META_SECRET, $secret );
		update_user_meta( $user_id, self::META_ENABLED, 1 );
		update_user_meta( $user_id, self::META_LAST, (int) $this->matching_step( $secret, $code ) );
		delete_user_meta( $user_id, self::META_PENDING );

		$codes = $this->generate_recovery_codes();
		$this->store_recovery_codes( $user_id, $codes );
		set_transient( 'securelite_rc_' . $user_id, $codes, 15 * MINUTE_IN_SECONDS );

		Queue::add( 'totp_enabled', array( 'user_id' => (int) $user_id ), 1 );
	}

	/* ----------------------------------------------------------------------
	 * TOTP primitives (RFC 4648 base32 + RFC 6238).
	 * -------------------------------------------------------------------- */

	/**
	 * Generate a random base32 secret.
	 *
	 * @param int $length Characters.
	 * @return string
	 */
	public function generate_secret( $length = 32 ) {
		$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$secret   = '';
		for ( $i = 0; $i < $length; $i++ ) {
			$secret .= $alphabet[ random_int( 0, 31 ) ];
		}
		return $secret;
	}

	/**
	 * Validate a code against a secret, allowing +/-1 time step for clock drift.
	 *
	 * @param string $secret Base32 secret.
	 * @param string $code   6-digit code.
	 * @return bool
	 */
	public function check_code( $secret, $code ) {
		return false !== $this->matching_step( $secret, $code );
	}

	/**
	 * The time step a code belongs to, allowing +/-1 step for clock drift.
	 *
	 * @param string $secret Base32 secret.
	 * @param string $code   6-digit code.
	 * @return int|false Time step, or false when the code does not match.
	 */
	public function matching_step( $secret, $code ) {
		$code  = str_pad( (string) $code, 6, '0', STR_PAD_LEFT );
		$slice = (int) floor( time() / 30 );
		for ( $i = -1; $i <= 1; $i++ ) {
			if ( hash_equals( $this->code_at( $secret, $slice + $i ), $code ) ) {
				return $slice + $i;
			}
		}
		return false;
	}

	/**
	 * Compute the TOTP code for a given counter.
	 *
	 * @param string $secret  Base32 secret.
	 * @param int    $counter Time counter.
	 * @return string
	 */
	private function code_at( $secret, $counter ) {
		$key    = $this->base32_decode( $secret );
		$binary = pack( 'N*', 0 ) . pack( 'N*', $counter );
		$hash   = hash_hmac( 'sha1', $binary, $key, true );
		$offset = ord( $hash[ strlen( $hash ) - 1 ] ) & 0x0F;
		$part   = substr( $hash, $offset, 4 );
		$value  = unpack( 'N', $part )[1] & 0x7FFFFFFF;
		return str_pad( (string) ( $value % 1000000 ), 6, '0', STR_PAD_LEFT );
	}

	/**
	 * Decode an RFC 4648 base32 string.
	 *
	 * @param string $b32 Base32.
	 * @return string
	 */
	private function base32_decode( $b32 ) {
		$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$b32      = strtoupper( $b32 );
		$buffer   = 0;
		$bits     = 0;
		$out      = '';
		$len      = strlen( $b32 );
		for ( $i = 0; $i < $len; $i++ ) {
			$pos = strpos( $alphabet, $b32[ $i ] );
			if ( false === $pos ) {
				continue;
			}
			$buffer = ( $buffer << 5 ) | $pos;
			$bits  += 5;
			if ( $bits >= 8 ) {
				$bits -= 8;
				$out  .= chr( ( $buffer >> $bits ) & 0xFF );
			}
		}
		return $out;
	}
}
