<?php
/**
 * Two_Factor — optional TOTP (RFC 6238) second factor for privileged users.
 * Self-contained: no external libraries. Users with the 'manage_options'
 * capability are prompted to verify a 6-digit code after password auth.
 *
 * MVP scope: enrollment via a secret shown on the user profile, verification at
 * login. Recovery codes and per-role enforcement are Phase 2.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Two_Factor {

	const META_SECRET  = 'securelite_totp_secret';
	const META_ENABLED = 'securelite_totp_enabled';

	public function hooks() {
		// Verify TOTP after the password check passes.
		add_filter( 'authenticate', array( $this, 'verify' ), 30, 3 );

		// Enrollment UI on the user profile.
		add_action( 'show_user_profile', array( $this, 'profile_field' ) );
		add_action( 'edit_user_profile', array( $this, 'profile_field' ) );
		add_action( 'personal_options_update', array( $this, 'save_profile' ) );
		add_action( 'edit_user_profile_update', array( $this, 'save_profile' ) );
	}

	/**
	 * After password auth, require a valid TOTP code for enrolled users.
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
		$code = isset( $_POST['securelite_totp'] ) ? preg_replace( '/\D/', '', wp_unslash( $_POST['securelite_totp'] ) ) : '';
		// phpcs:enable

		if ( '' === $code ) {
			// Re-render login with a code field (handled via a login error).
			add_action( 'login_form', array( $this, 'code_field' ) );
			return new \WP_Error( 'securelite_totp_required', __( 'Enter your authentication code.', 'securelite-agent' ) );
		}

		$secret = get_user_meta( $user->ID, self::META_SECRET, true );
		if ( ! $secret || ! $this->check_code( $secret, $code ) ) {
			Queue::add( 'totp_failed', array( 'user_id' => (int) $user->ID ), 2 );
			add_action( 'login_form', array( $this, 'code_field' ) );
			return new \WP_Error( 'securelite_totp_bad', __( 'Invalid authentication code.', 'securelite-agent' ) );
		}

		return $user;
	}

	/**
	 * Render the 6-digit code field on the login form.
	 */
	public function code_field() {
		echo '<p><label for="securelite_totp">' . esc_html__( 'Authentication code', 'securelite-agent' ) .
			'<br /><input type="text" inputmode="numeric" autocomplete="one-time-code" name="securelite_totp" id="securelite_totp" class="input" value="" size="20" /></label></p>';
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
		$secret  = get_user_meta( $user->ID, self::META_SECRET, true );
		if ( ! $secret ) {
			$secret = $this->generate_secret();
		}
		$issuer = rawurlencode( get_bloginfo( 'name' ) );
		$label  = rawurlencode( get_bloginfo( 'name' ) . ':' . $user->user_login );
		$uri    = "otpauth://totp/{$label}?secret={$secret}&issuer={$issuer}";
		?>
		<h2><?php esc_html_e( 'SecureLite Two-Factor', 'securelite-agent' ); ?></h2>
		<table class="form-table" role="presentation">
			<tr>
				<th><label for="securelite_totp_enabled"><?php esc_html_e( 'Enable TOTP 2FA', 'securelite-agent' ); ?></label></th>
				<td>
					<?php wp_nonce_field( 'securelite_totp_profile', 'securelite_totp_nonce' ); ?>
					<input type="hidden" name="securelite_totp_secret" value="<?php echo esc_attr( $secret ); ?>" />
					<label>
						<input type="checkbox" name="securelite_totp_enabled" id="securelite_totp_enabled" value="1" <?php checked( $enabled ); ?> />
						<?php esc_html_e( 'Require an authenticator code at login', 'securelite-agent' ); ?>
					</label>
					<p class="description">
						<?php esc_html_e( 'Add this secret to Google Authenticator, Authy, or 1Password:', 'securelite-agent' ); ?><br />
						<code><?php echo esc_html( $secret ); ?></code><br />
						<?php esc_html_e( 'Or use this otpauth URI to generate a QR code:', 'securelite-agent' ); ?><br />
						<code style="word-break:break-all;"><?php echo esc_html( $uri ); ?></code>
					</p>
				</td>
			</tr>
		</table>
		<?php
	}

	/**
	 * Persist enrollment.
	 *
	 * @param int $user_id User ID.
	 */
	public function save_profile( $user_id ) {
		if ( ! current_user_can( 'edit_user', $user_id ) ) {
			return;
		}
		if ( ! isset( $_POST['securelite_totp_nonce'] ) ||
			! wp_verify_nonce( sanitize_key( wp_unslash( $_POST['securelite_totp_nonce'] ) ), 'securelite_totp_profile' ) ) {
			return;
		}

		$secret  = isset( $_POST['securelite_totp_secret'] ) ? preg_replace( '/[^A-Z2-7]/', '', wp_unslash( $_POST['securelite_totp_secret'] ) ) : '';
		$enabled = ! empty( $_POST['securelite_totp_enabled'] );

		if ( $secret ) {
			update_user_meta( $user_id, self::META_SECRET, $secret );
		}
		update_user_meta( $user_id, self::META_ENABLED, $enabled ? 1 : 0 );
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
		$code = str_pad( $code, 6, '0', STR_PAD_LEFT );
		$slice = (int) floor( time() / 30 );
		for ( $i = -1; $i <= 1; $i++ ) {
			if ( hash_equals( $this->code_at( $secret, $slice + $i ), $code ) ) {
				return true;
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
