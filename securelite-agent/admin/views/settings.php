<?php
/**
 * Settings view.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

$o = get_option( 'securelite_settings', array() );
$g = function ( $k, $d = '' ) use ( $o ) {
	return isset( $o[ $k ] ) ? $o[ $k ] : $d;
};
?>
<div class="wrap securelite-wrap">
	<?php $sl_page = __( 'Settings', 'securelite-agent' ); require SECURELITE_DIR . 'admin/views/_header.php'; ?>

	<form method="post" action="options.php">
		<?php settings_fields( 'securelite_settings_group' ); ?>

		<h2 class="title"><?php esc_html_e( 'General', 'securelite-agent' ); ?></h2>
		<table class="form-table" role="presentation">
			<tr>
				<th scope="row"><?php esc_html_e( 'Agent enabled', 'securelite-agent' ); ?></th>
				<td><label><input type="checkbox" name="securelite_settings[enabled]" value="1" <?php checked( $g( 'enabled', 1 ), 1 ); ?> /> <?php esc_html_e( 'Run the SecureLite agent', 'securelite-agent' ); ?></label></td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Behind a proxy/CDN', 'securelite-agent' ); ?></th>
				<td><label><input type="checkbox" name="securelite_settings[behind_proxy]" value="1" <?php checked( $g( 'behind_proxy', 0 ), 1 ); ?> /> <?php esc_html_e( 'Trust forwarded IP headers (Cloudflare, reverse proxy)', 'securelite-agent' ); ?></label>
				<p class="description"><?php esc_html_e( 'Only enable if your site is genuinely behind a trusted proxy — otherwise attackers can spoof their IP.', 'securelite-agent' ); ?></p></td>
			</tr>
		</table>

		<h2 class="title"><?php esc_html_e( 'Login protection', 'securelite-agent' ); ?></h2>
		<table class="form-table" role="presentation">
			<tr>
				<th scope="row"><?php esc_html_e( 'Brute-force lockout', 'securelite-agent' ); ?></th>
				<td><label><input type="checkbox" name="securelite_settings[login_protection]" value="1" <?php checked( $g( 'login_protection', 1 ), 1 ); ?> /> <?php esc_html_e( 'Lock out IPs after repeated failures', 'securelite-agent' ); ?></label></td>
			</tr>
			<tr>
				<th scope="row"><label for="sl_max"><?php esc_html_e( 'Max attempts', 'securelite-agent' ); ?></label></th>
				<td><input id="sl_max" type="number" min="1" max="50" name="securelite_settings[max_attempts]" value="<?php echo esc_attr( $g( 'max_attempts', 5 ) ); ?>" class="small-text" />
				<p class="description"><?php esc_html_e( 'Wrong passwords only. Being asked for a two-factor code does not count against this.', 'securelite-agent' ); ?></p></td>
			</tr>
			<tr>
				<th scope="row"><label for="sl_tmax"><?php esc_html_e( 'Max two-factor codes', 'securelite-agent' ); ?></label></th>
				<td><input id="sl_tmax" type="number" min="3" max="50" name="securelite_settings[totp_max_attempts]" value="<?php echo esc_attr( $g( 'totp_max_attempts', 10 ) ); ?>" class="small-text" />
				<p class="description"><?php esc_html_e( 'Wrong authenticator codes get their own, more forgiving budget. Whoever is typing a code already had the right password, and the owner of the account types one every time they sign in.', 'securelite-agent' ); ?></p></td>
			</tr>
			<tr>
				<th scope="row"><label for="sl_lock"><?php esc_html_e( 'Lockout (minutes)', 'securelite-agent' ); ?></label></th>
				<td><input id="sl_lock" type="number" min="1" max="1440" name="securelite_settings[lockout_minutes]" value="<?php echo esc_attr( $g( 'lockout_minutes', 15 ) ); ?>" class="small-text" /></td>
			</tr>
			<tr>
				<th scope="row"><label for="sl_allow"><?php esc_html_e( 'Trusted IPs', 'securelite-agent' ); ?></label></th>
				<td>
					<textarea id="sl_allow" name="securelite_settings[allowlist_ips]" rows="4" class="large-text code" placeholder="203.0.113.45&#10;198.51.100.0/24&#10;2001:db8::/32"><?php echo esc_textarea( $g( 'allowlist_ips', '' ) ); ?></textarea>
					<p class="description"><?php esc_html_e( 'One per line — an exact IP address or a CIDR range. These addresses are never locked out and never rate limited. They are still inspected by the firewall.', 'securelite-agent' ); ?></p>
					<?php
					$sl_ip      = securelite_client_ip();
					$sl_trusted = securelite_ip_allowed( $sl_ip );
					?>
					<p class="description">
						<?php
						printf(
							/* translators: %s: the current administrator's IP address */
							esc_html__( 'You are connecting from %s.', 'securelite-agent' ),
							'<code>' . esc_html( $sl_ip ) . '</code>'
						);
						echo ' ';
						if ( $sl_trusted ) {
							echo '<strong>' . esc_html__( 'Already trusted.', 'securelite-agent' ) . '</strong>';
						} else {
							esc_html_e( 'It is not on the list yet.', 'securelite-agent' );
						}
						?>
					</p>
					<?php if ( filter_var( $sl_ip, FILTER_VALIDATE_IP ) ) : ?>
						<p>
							<button type="button"
								class="button sl-allow-my-ip"
								data-sl-ip="<?php echo esc_attr( $sl_ip ); ?>"
								data-sl-target="sl_allow"
								data-sl-mode="<?php echo $sl_trusted ? 'remove' : 'add'; ?>"
								data-sl-done="<?php echo $sl_trusted ? esc_attr__( 'Removed — now click Save', 'securelite-agent' ) : esc_attr__( 'Added — now click Save', 'securelite-agent' ); ?>">
								<?php
								if ( $sl_trusted ) {
									esc_html_e( 'Remove my IP from the list', 'securelite-agent' );
								} else {
									esc_html_e( 'Add my current IP', 'securelite-agent' );
								}
								?>
							</button>
							<span class="description" style="margin-left:8px;"><?php esc_html_e( 'Edits the box above — nothing changes until you save.', 'securelite-agent' ); ?></span>
						</p>
						<?php if ( $sl_trusted ) : ?>
							<p class="description"><em><?php esc_html_e( 'While your address is trusted, the brute-force lockout cannot be tested from this machine — the Verification screen will report that check as skipped rather than guess.', 'securelite-agent' ); ?></em></p>
						<?php elseif ( ! filter_var( $sl_ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) : ?>
							<p class="description"><em><?php esc_html_e( 'Note: this is a private/local address, so it only identifies you on this network — not from the public internet.', 'securelite-agent' ); ?></em></p>
						<?php else : ?>
							<p class="description"><em><?php esc_html_e( 'Note: most home and mobile connections get a new IP periodically. If yours changes, this entry stops matching — use a CIDR range for an office line, and keep the wp-config fallback below in mind.', 'securelite-agent' ); ?></em></p>
						<?php endif; ?>
					<?php endif; ?>
					<p class="description">
						<?php
						printf(
							/* translators: 1: PHP define() snippet, 2: wp-config.php filename */
							esc_html__( 'Already locked out and cannot reach this screen? Add %1$s to %2$s — it is merged into this list, so file access alone is enough to get back in.', 'securelite-agent' ),
							'<code>define( \'SECURELITE_ALLOW_IP\', \'1.2.3.4\' );</code>',
							'<code>wp-config.php</code>'
						);
						?>
					</p>
				</td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Password policy', 'securelite-agent' ); ?></th>
				<td>
					<label><input type="checkbox" name="securelite_settings[password_policy]" value="1" <?php checked( $g( 'password_policy', 0 ), 1 ); ?> /> <?php esc_html_e( 'Refuse weak passwords when they are set', 'securelite-agent' ); ?></label>
					<p class="description" style="max-width:72ch;">
						<?php
						printf(
							/* translators: 1: minimum length for admins and editors, 2: minimum for everyone else, 3: passphrase length */
							esc_html__( 'WordPress warns about weak passwords but still accepts them. This refuses them: at least %1$d characters for administrators and editors, %2$d for everyone else, and no passwords that are in every attacker wordlist or that contain the username. Passphrases of %3$d characters or more skip the mixed-character rule, because length beats complexity.', 'securelite-agent' ),
							12,
							8,
							16
						);
						?>
					</p>
					<p class="description"><em><?php esc_html_e( 'It can only check passwords as they are set — existing ones are hashed, so no plugin can grade the passwords already on your site.', 'securelite-agent' ); ?></em></p>
				</td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Two-factor (TOTP)', 'securelite-agent' ); ?></th>
				<td><label><input type="checkbox" name="securelite_settings[two_factor]" value="1" <?php checked( $g( 'two_factor', 0 ), 1 ); ?> /> <?php esc_html_e( 'Enable TOTP 2FA (enroll per-user on the profile page)', 'securelite-agent' ); ?></label></td>
			</tr>
		</table>

		<h2 class="title"><?php esc_html_e( 'Login URL', 'securelite-agent' ); ?></h2>
		<?php
		$cur_slug = sanitize_title( $g( 'login_slug', '' ) );
		if ( ! empty( $g( 'hide_login' ) ) && '' !== $cur_slug ) :
			$login_module = new Login_Url();
			?>
			<div class="notice notice-warning inline" style="margin:8px 0;">
				<p>
					<strong><?php esc_html_e( 'Your login URL is now:', 'securelite-agent' ); ?></strong>
					<code><?php echo esc_html( $login_module->new_login_url() ); ?></code><br />
					<?php esc_html_e( 'Bookmark it. wp-login.php and wp-admin no longer work for logged-out visitors. If you ever get locked out, deactivate SecureLite (rename its plugin folder via FTP/file manager) to restore the normal login.', 'securelite-agent' ); ?>
				</p>
			</div>
		<?php endif; ?>
		<table class="form-table" role="presentation">
			<tr>
				<th scope="row"><?php esc_html_e( 'Hide default login', 'securelite-agent' ); ?></th>
				<td><label><input type="checkbox" name="securelite_settings[hide_login]" value="1" <?php checked( $g( 'hide_login', 0 ), 1 ); ?> /> <?php esc_html_e( 'Serve login only at a secret URL; block wp-login.php and wp-admin for logged-out visitors', 'securelite-agent' ); ?></label></td>
			</tr>
			<tr>
				<th scope="row"><label for="sl_slug"><?php esc_html_e( 'Login slug', 'securelite-agent' ); ?></label></th>
				<td>
					<?php echo esc_html( trailingslashit( home_url() ) ); ?><input id="sl_slug" type="text" name="securelite_settings[login_slug]" value="<?php echo esc_attr( $cur_slug ); ?>" class="regular-text" placeholder="my-secret-login" autocomplete="off" style="width:auto;" />
					<p class="description"><?php esc_html_e( 'Letters, numbers and hyphens. Avoid reserved words (admin, login, wp-admin…). Requires a valid slug to take effect.', 'securelite-agent' ); ?></p>
				</td>
			</tr>
		</table>

		<h2 class="title"><?php esc_html_e( 'Hardening', 'securelite-agent' ); ?></h2>
		<table class="form-table" role="presentation">
			<tr>
				<th scope="row"><?php esc_html_e( 'Block XML-RPC', 'securelite-agent' ); ?></th>
				<td><label><input type="checkbox" name="securelite_settings[block_xmlrpc]" value="1" <?php checked( $g( 'block_xmlrpc', 1 ), 1 ); ?> /> <?php esc_html_e( 'Disable XML-RPC (recommended unless you use the app/Jetpack)', 'securelite-agent' ); ?></label></td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Block user enumeration', 'securelite-agent' ); ?></th>
				<td><label><input type="checkbox" name="securelite_settings[disable_user_enum]" value="1" <?php checked( $g( 'disable_user_enum', 1 ), 1 ); ?> /> <?php esc_html_e( 'Stop ?author=N scans and the public REST users list', 'securelite-agent' ); ?></label></td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'File integrity', 'securelite-agent' ); ?></th>
				<td><label><input type="checkbox" name="securelite_settings[file_integrity]" value="1" <?php checked( $g( 'file_integrity', 1 ), 1 ); ?> /> <?php esc_html_e( 'Monitor high-risk files for unexpected changes', 'securelite-agent' ); ?></label></td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Theme/plugin file editor', 'securelite-agent' ); ?></th>
				<td><label><input type="checkbox" name="securelite_settings[allow_file_edit]" value="1" <?php checked( $g( 'allow_file_edit', 0 ), 1 ); ?> /> <?php esc_html_e( 'Allow the built-in file editor (not recommended)', 'securelite-agent' ); ?></label>
				<p class="description"><?php esc_html_e( 'Off keeps the editor disabled (hardened) — the safe default. Turning it on writes DISALLOW_FILE_EDIT to wp-config.php for you and stops the posture check from flagging it. A logged-in attacker could use the editor to plant a backdoor, so leave it off unless you actively need it.', 'securelite-agent' ); ?></p></td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Malware scan', 'securelite-agent' ); ?></th>
				<td><label><input type="checkbox" name="securelite_settings[malware_scan]" value="1" <?php checked( $g( 'malware_scan', 1 ), 1 ); ?> /> <?php esc_html_e( 'Scan PHP files daily for malware signatures (run on demand from the dashboard)', 'securelite-agent' ); ?></label></td>
			</tr>
		</table>

		<h2 class="title"><?php esc_html_e( 'Firewall (request filtering)', 'securelite-agent' ); ?></h2>
		<p class="description"><?php esc_html_e( 'Inspects incoming requests for SQL injection, XSS, directory traversal, and known scanner tools. Defense-in-depth in front of vulnerable third-party plugins/themes — not a replacement for secure code. Logged-in administrators are never filtered.', 'securelite-agent' ); ?></p>
		<table class="form-table" role="presentation">
			<tr>
				<th scope="row"><?php esc_html_e( 'Enable firewall', 'securelite-agent' ); ?></th>
				<td><label><input type="checkbox" name="securelite_settings[firewall]" value="1" <?php checked( $g( 'firewall', 1 ), 1 ); ?> /> <?php esc_html_e( 'Scan query string, POST body, cookies, URL, and user-agent', 'securelite-agent' ); ?></label></td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Mode', 'securelite-agent' ); ?></th>
				<td>
					<?php $mode = ( 'block' === $g( 'firewall_mode', 'monitor' ) ) ? 'block' : 'monitor'; ?>
					<label style="display:block;margin-bottom:4px;"><input type="radio" name="securelite_settings[firewall_mode]" value="monitor" <?php checked( $mode, 'monitor' ); ?> /> <?php esc_html_e( 'Monitor — log matches only (recommended first; watch the dashboard for false positives)', 'securelite-agent' ); ?></label>
					<label style="display:block;"><input type="radio" name="securelite_settings[firewall_mode]" value="block" <?php checked( $mode, 'block' ); ?> /> <?php esc_html_e( 'Block — reject matching requests with 403 (enable once monitor logs look clean)', 'securelite-agent' ); ?></label>
				</td>
			</tr>
		</table>

		<h2 class="title"><?php esc_html_e( 'Rate limiting &amp; performance', 'securelite-agent' ); ?></h2>
		<p class="description"><?php esc_html_e( 'Throttles abusive clients early (before the page renders) to cut CPU load from floods and aggressive bots. Logged-in users are never limited. Note: a PHP plugin cannot stop a true volumetric DDoS — pair this with Cloudflare or server-level rate limiting for large attacks.', 'securelite-agent' ); ?></p>
		<table class="form-table" role="presentation">
			<tr>
				<th scope="row"><?php esc_html_e( 'Enable rate limiting', 'securelite-agent' ); ?></th>
				<td><label><input type="checkbox" name="securelite_settings[rate_limit]" value="1" <?php checked( $g( 'rate_limit', 1 ), 1 ); ?> /> <?php esc_html_e( 'Cap requests per IP; unauthenticated admin-ajax gets a tighter limit', 'securelite-agent' ); ?></label></td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Mode', 'securelite-agent' ); ?></th>
				<td>
					<?php $rmode = ( 'block' === $g( 'rate_mode', 'monitor' ) ) ? 'block' : 'monitor'; ?>
					<label style="display:block;margin-bottom:4px;"><input type="radio" name="securelite_settings[rate_mode]" value="monitor" <?php checked( $rmode, 'monitor' ); ?> /> <?php esc_html_e( 'Monitor — log what would be limited, do not block (recommended to start)', 'securelite-agent' ); ?></label>
					<label style="display:block;"><input type="radio" name="securelite_settings[rate_mode]" value="block" <?php checked( $rmode, 'block' ); ?> /> <?php esc_html_e( 'Block — refuse requests over the limit (gives CPU relief)', 'securelite-agent' ); ?></label>
					<p class="description"><?php esc_html_e( 'Run in Monitor for a few days and check the dashboard first. A per-IP cap also counts everyone sharing one address — an office, a school, a mobile network — so the log tells you whether the limit fits your traffic before it starts turning people away.', 'securelite-agent' ); ?></p>
				</td>
			</tr>
			<tr>
				<th scope="row"><label for="sl_rmax"><?php esc_html_e( 'Max requests', 'securelite-agent' ); ?></label></th>
				<td><input id="sl_rmax" type="number" min="10" max="5000" name="securelite_settings[rate_max]" value="<?php echo esc_attr( $g( 'rate_max', 240 ) ); ?>" class="small-text" /> <?php esc_html_e( 'per IP', 'securelite-agent' ); ?></td>
			</tr>
			<tr>
				<th scope="row"><label for="sl_rwin"><?php esc_html_e( 'Window (seconds)', 'securelite-agent' ); ?></label></th>
				<td><input id="sl_rwin" type="number" min="5" max="3600" name="securelite_settings[rate_window]" value="<?php echo esc_attr( $g( 'rate_window', 60 ) ); ?>" class="small-text" />
				<p class="description"><?php esc_html_e( 'Default 240 requests / 60 seconds is generous for humans; only floods trip it.', 'securelite-agent' ); ?></p></td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Search engines', 'securelite-agent' ); ?></th>
				<td><p class="description"><?php esc_html_e( 'Googlebot, Bingbot and other major crawlers are never limited. Each one is confirmed by forward-confirmed reverse DNS before it is trusted, so a spoofed user-agent gains nothing. robots.txt and your sitemaps are always served.', 'securelite-agent' ); ?></p></td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Tame WP Heartbeat', 'securelite-agent' ); ?></th>
				<td><label><input type="checkbox" name="securelite_settings[tame_heartbeat]" value="1" <?php checked( $g( 'tame_heartbeat', 1 ), 1 ); ?> /> <?php esc_html_e( 'Slow the admin Heartbeat API to every 60s (reduces constant background load)', 'securelite-agent' ); ?></label></td>
			</tr>
		</table>

		<h2 class="title"><?php esc_html_e( 'Support contact', 'securelite-agent' ); ?></h2>
		<p class="description" style="max-width:72ch;">
			<?php esc_html_e( 'Optional. If you look after this site for someone else, put your details here and they will appear on the Support screen — so whoever uses the site knows who to call. Leave it blank and the Support screen simply points at the WordPress.org forum.', 'securelite-agent' ); ?>
		</p>
		<table class="form-table" role="presentation">
			<tr>
				<th scope="row"><label for="sl_sup_name"><?php esc_html_e( 'Who to contact', 'securelite-agent' ); ?></label></th>
				<td><input id="sl_sup_name" type="text" name="securelite_settings[support_name]" value="<?php echo esc_attr( $g( 'support_name' ) ); ?>" class="regular-text" placeholder="<?php esc_attr_e( 'Your agency name', 'securelite-agent' ); ?>" /></td>
			</tr>
			<tr>
				<th scope="row"><label for="sl_sup_link"><?php esc_html_e( 'Link or email', 'securelite-agent' ); ?></label></th>
				<td>
					<input id="sl_sup_link" type="text" name="securelite_settings[support_link]" value="<?php echo esc_attr( $g( 'support_link' ) ); ?>" class="regular-text" placeholder="https://example.com/support" />
					<p class="description"><?php esc_html_e( 'A web address or an email address — either works.', 'securelite-agent' ); ?></p>
				</td>
			</tr>
			<tr>
				<th scope="row"><label for="sl_sup_note"><?php esc_html_e( 'One line of context', 'securelite-agent' ); ?></label></th>
				<td>
					<input id="sl_sup_note" type="text" name="securelite_settings[support_note]" value="<?php echo esc_attr( $g( 'support_note' ) ); ?>" class="large-text" maxlength="200" placeholder="<?php esc_attr_e( 'e.g. Covered by your monthly care plan — reply within one business day.', 'securelite-agent' ); ?>" />
				</td>
			</tr>
		</table>

		<h2 class="title"><?php esc_html_e( 'Data and privacy', 'securelite-agent' ); ?></h2>
		<p class="description" style="max-width:72ch;">
			<?php esc_html_e( 'SecureLite makes no outbound connections. Security events are written to a table in this site\'s own database, capped at the most recent entries, and are never transmitted anywhere. Uninstalling the plugin drops them.', 'securelite-agent' ); ?>
		</p>

		<?php submit_button(); ?>
	</form>
</div>
