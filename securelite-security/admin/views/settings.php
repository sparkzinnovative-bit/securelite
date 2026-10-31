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

// Views are required from inside Admin/Verification/Support methods, so every
// variable below is local to that method's scope, not a global.
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound

$o = get_option( 'securelite_settings', array() );
$g = function ( $k, $d = '' ) use ( $o ) {
	return isset( $o[ $k ] ) ? $o[ $k ] : $d;
};
?>
<div class="wrap securelite-wrap">
	<?php $sl_page = __( 'Settings', 'securelite-security' ); require SECURELITE_DIR . 'admin/views/_header.php'; ?>

	<?php
	// WordPress prints "Settings saved." and the save's warnings by itself only
	// on pages under its own Settings menu. Without this, saving here showed
	// nothing, so it was unclear whether anything had been saved.
	settings_errors();
	?>

	<form method="post" action="options.php">
		<?php settings_fields( 'securelite_settings_group' ); ?>

		<?php
		$sl_weaker   = Admin::weaker_than_recommended( $o );
		$sl_adv_open = ! empty( $sl_weaker['advanced'] );
		$sl_all      = array_merge( $sl_weaker['visible'], $sl_weaker['advanced'] );
		?>
		<div class="sl-settings-status <?php echo $sl_all ? 'is-changed' : 'is-recommended'; ?>" role="status">
			<?php if ( ! $sl_all ) : ?>
				<p><strong><?php esc_html_e( 'Recommended protection is on.', 'securelite-security' ); ?></strong> <?php esc_html_e( 'The settings below are what most sites need. Everything else is under “Show all settings”.', 'securelite-security' ); ?></p>
			<?php else : ?>
				<p><strong>
					<?php
					printf(
						/* translators: %d: number of settings */
						esc_html( _n( '%d setting differs from recommended:', '%d settings differ from recommended:', count( $sl_all ), 'securelite-security' ) ),
						count( $sl_all )
					);
					?>
				</strong></p>
				<ul>
					<?php foreach ( $sl_all as $sl_anchor => $sl_what ) : ?>
						<li><a href="#<?php echo esc_attr( $sl_anchor ); ?>"><?php echo esc_html( $sl_what ); ?></a></li>
					<?php endforeach; ?>
				</ul>
				<p class="description"><?php esc_html_e( 'If you changed these on purpose, nothing needs doing. Otherwise switch them back on and save.', 'securelite-security' ); ?></p>
			<?php endif; ?>
		</div>

		<h2 class="title"><?php esc_html_e( 'Bot protection', 'securelite-security' ); ?></h2>
		<table class="form-table" role="presentation">
			<tr id="sl-row-smart_protection">
				<th scope="row"><?php esc_html_e( 'Smart protection', 'securelite-security' ); ?></th>
				<td><label class="sl-toggle"><input type="checkbox" name="securelite_settings[smart_protection]" value="1" <?php checked( $g( 'smart_protection', 1 ), 1 ); ?> /><span class="sl-toggle-track" aria-hidden="true"></span><span class="sl-toggle-text"><?php esc_html_e( 'Smart protection (recommended)', 'securelite-security' ); ?></span></label>
				<p class="description"><?php esc_html_e( 'Stops spam bots, password-guessing bots and traffic floods. When SecureLite is not sure a visitor is a person, it checks their browser instead of refusing them: a real browser passes in a moment, usually without the person noticing; a bot is stopped before WordPress does any work. No puzzles, no outside service.', 'securelite-security' ); ?></p></td>
			</tr>
		</table>

		<h2 class="title"><?php esc_html_e( 'Login safety', 'securelite-security' ); ?></h2>
		<?php $sl_rec = securelite_recovery_instructions( securelite_client_ip() ); ?>
		<details class="sl-recovery">
			<summary><?php esc_html_e( 'If you ever get locked out: 3 ways back in', 'securelite-security' ); ?></summary>
			<div class="sl-recovery-body">
				<ol>
					<li>
						<?php $sl_rec_ip = securelite_client_ip(); ?>
						<?php if ( securelite_ip_in_config_constant( $sl_rec_ip ) ) : ?>
							<?php
							printf(
								/* translators: 1: IP address, 2: wp-config.php filename */
								esc_html__( 'Done: your IP %1$s is trusted in %2$s, so a lockout can never block it.', 'securelite-security' ),
								'<code>' . esc_html( $sl_rec_ip ) . '</code>',
								'<code>wp-config.php</code>'
							);
							?>
						<?php else : ?>
							<?php
							printf(
								/* translators: %s: wp-config.php filename */
								esc_html__( 'Trust your current IP in %s, so a lockout can never block it, even when you cannot reach this screen.', 'securelite-security' ),
								'<code>wp-config.php</code>'
							);
							?>
							<span class="sl-recovery-copy">
								<a class="button button-small" href="<?php echo esc_url( Admin::trust_ip_config_url() ); ?>" onclick="return confirm('<?php echo esc_js( __( 'Add your current IP to wp-config.php? Unsaved changes on this page will be lost.', 'securelite-security' ) ); ?>');"><?php esc_html_e( 'Add my IP to wp-config.php', 'securelite-security' ); ?></a>
								<span class="description"><?php esc_html_e( 'or add it yourself:', 'securelite-security' ); ?></span>
								<input type="text" id="sl_rec_define" class="code" readonly value="<?php echo esc_attr( $sl_rec['define'] ); ?>" />
								<button type="button" class="button button-small sl-copy" data-sl-copy="sl_rec_define" data-sl-done="<?php esc_attr_e( 'Copied', 'securelite-security' ); ?>"><?php esc_html_e( 'Copy', 'securelite-security' ); ?></button>
							</span>
						<?php endif; ?>
					</li>
					<li>
						<?php
						printf(
							/* translators: 1: plugin folder path, 2: renamed folder path */
							esc_html__( 'Or rename %1$s to %2$s with FTP or your host’s file manager.', 'securelite-security' ),
							'<code>' . esc_html( $sl_rec['folder'] ) . '</code>',
							'<code>' . esc_html( $sl_rec['folder_off'] ) . '</code>'
						);
						?>
					</li>
					<li>
						<?php
						printf(
							/* translators: %s: WP-CLI command */
							esc_html__( 'Or, with SSH access, run %s', 'securelite-security' ),
							'<code>' . esc_html( $sl_rec['cli'] ) . '</code>'
						);
						?>
					</li>
				</ol>
			</div>
		</details>
		<table class="form-table" role="presentation">
			<tr>
				<th scope="row"><?php esc_html_e( 'Two-factor (TOTP)', 'securelite-security' ); ?></th>
				<td><label class="sl-toggle"><input type="checkbox" name="securelite_settings[two_factor]" value="1" <?php checked( $g( 'two_factor', 0 ), 1 ); ?> /><span class="sl-toggle-track" aria-hidden="true"></span><span class="sl-toggle-text"><?php esc_html_e( 'Enable TOTP 2FA (enroll per-user on the profile page)', 'securelite-security' ); ?></span></label></td>
			</tr>
		</table>

		<h2 class="title"><?php esc_html_e( 'Notifications', 'securelite-security' ); ?></h2>
		<p class="description"><?php esc_html_e( 'Sent by your own site, to you. Nothing is transmitted anywhere else. SecureLite never emails one message per blocked request — that traffic is counted and summarised, never itemised.', 'securelite-security' ); ?></p>
		<table class="form-table" role="presentation">
			<tr>
				<th scope="row"><label for="sl_notify_email"><?php esc_html_e( 'Send to', 'securelite-security' ); ?></label></th>
				<td>
					<input id="sl_notify_email" type="email" multiple class="regular-text" name="securelite_settings[notify_email]" value="<?php echo esc_attr( $g( 'notify_email', '' ) ); ?>" placeholder="<?php echo esc_attr( get_option( 'admin_email' ) ); ?>"
						data-sl-email-max="<?php echo esc_attr( (string) SECURELITE_EMAIL_MAX ); ?>"
						data-sl-email-saved="<?php echo esc_attr( $g( 'notify_email', '' ) ); ?>"
						<?php /* translators: 1: maximum number of addresses, 2: number entered, 3: how many to remove */ ?>
						data-sl-email-too-many="<?php echo esc_attr( __( 'Alerts can go to at most %1$d addresses. You have entered %2$d: remove %3$d to save. Nothing on this page has been saved yet.', 'securelite-security' ) ); ?>"
						aria-describedby="sl_notify_email_limit" />
					<p id="sl_notify_email_limit" class="sl-email-limit" role="alert" style="color:#b32d2e;font-weight:600;margin:6px 0 0;" hidden></p>
					<p class="description">
						<?php
						/* translators: %d: maximum number of addresses */
						echo esc_html( sprintf( __( 'Leave blank to use the site administrator address shown above. To send to several people, separate the addresses with commas (up to %d).', 'securelite-security' ), SECURELITE_EMAIL_MAX ) );
						?>
					</p>
					<?php $sl_saved_emails = securelite_email_list( $g( 'notify_email', '' ), SECURELITE_EMAIL_MAX_SAVED ); ?>
					<?php if ( count( $sl_saved_emails['valid'] ) > SECURELITE_EMAIL_MAX ) : ?>
						<div class="notice notice-warning inline"><p>
							<?php
							/* translators: 1: number of saved addresses, 2: maximum number of addresses */
							echo esc_html( sprintf( __( '%1$d addresses are saved here. SecureLite now allows %2$d. All of them still get alerts until you change this setting: remove the extra ones and save.', 'securelite-security' ), count( $sl_saved_emails['valid'] ), SECURELITE_EMAIL_MAX ) );
							?>
						</p></div>
					<?php endif; ?>
					<p>
						<a class="button" href="<?php echo esc_url( Admin::test_email_url() ); ?>" onclick="return confirm('<?php echo esc_js( __( 'Send a test email to the saved addresses? Unsaved changes on this page will be lost.', 'securelite-security' ) ); ?>');"><?php esc_html_e( 'Send test email', 'securelite-security' ); ?></a>
						<span class="description"><?php esc_html_e( 'Goes to the saved addresses. Save first if you just changed them.', 'securelite-security' ); ?></span>
					</p>
				</td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'How much', 'securelite-security' ); ?></th>
				<td>
					<?php $nmode = $g( 'notify_mode', 'digest' ); $nmode = in_array( $nmode, array( 'digest', 'critical', 'off' ), true ) ? $nmode : 'digest'; ?>
					<label style="display:block;margin-bottom:4px;"><input type="radio" name="securelite_settings[notify_mode]" value="digest" <?php checked( $nmode, 'digest' ); ?> /> <?php esc_html_e( 'A daily summary, plus an immediate email if malware is found or a watched file changes', 'securelite-security' ); ?></label>
					<label style="display:block;margin-bottom:4px;"><input type="radio" name="securelite_settings[notify_mode]" value="critical" <?php checked( $nmode, 'critical' ); ?> /> <?php esc_html_e( 'Only the two immediate alerts — no daily summary', 'securelite-security' ); ?></label>
					<label style="display:block;"><input type="radio" name="securelite_settings[notify_mode]" value="off" <?php checked( $nmode, 'off' ); ?> /> <?php esc_html_e( 'No email at all (the local security log keeps recording either way)', 'securelite-security' ); ?></label>
					<p class="description"><?php esc_html_e( 'On a quiet day no summary is sent — an email that says nothing happened is how people learn to ignore the sender. Immediate alerts are limited to one per hour and only fire for a finding that is new.', 'securelite-security' ); ?></p>
				</td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Status', 'securelite-security' ); ?></th>
				<td>
					<?php
					$sl_notify_status = ( new Notifier() )->status_lines(
						function ( $t ) {
							return wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $t );
						}
					);
					?>
					<ul style="margin:0;">
						<?php foreach ( $sl_notify_status as $sl_line ) : ?>
							<li><?php echo esc_html( $sl_line ); ?></li>
						<?php endforeach; ?>
					</ul>
				</td>
			</tr>
		</table>

		<details class="sl-advanced" id="securelite-advanced"<?php echo $sl_adv_open ? ' open data-sl-forced="1"' : ''; ?>>
			<summary>
				<span class="sl-advanced-show"><?php esc_html_e( 'Show all settings', 'securelite-security' ); ?></span>
				<span class="sl-advanced-hide"><?php esc_html_e( 'Hide detailed settings', 'securelite-security' ); ?></span>
				<span class="description"><?php esc_html_e( 'Firewall, login limits, login address, hardening, comment and traffic limits, proxy, support contact', 'securelite-security' ); ?></span>
			</summary>
			<div class="sl-advanced-body">

		<h2 class="title"><?php esc_html_e( 'General', 'securelite-security' ); ?></h2>
		<table class="form-table" role="presentation">
			<tr id="sl-row-enabled">
				<th scope="row"><?php esc_html_e( 'Agent enabled', 'securelite-security' ); ?></th>
				<td><label class="sl-toggle"><input type="checkbox" name="securelite_settings[enabled]" value="1" <?php checked( $g( 'enabled', 1 ), 1 ); ?> /><span class="sl-toggle-track" aria-hidden="true"></span><span class="sl-toggle-text"><?php esc_html_e( 'Run the SecureLite agent', 'securelite-security' ); ?></span></label></td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Behind a proxy/CDN', 'securelite-security' ); ?></th>
				<td><label class="sl-toggle"><input type="checkbox" name="securelite_settings[behind_proxy]" value="1" <?php checked( $g( 'behind_proxy', 0 ), 1 ); ?> /><span class="sl-toggle-track" aria-hidden="true"></span><span class="sl-toggle-text"><?php esc_html_e( 'Trust forwarded IP headers (Cloudflare, reverse proxy)', 'securelite-security' ); ?></span></label>
				<p class="description"><?php esc_html_e( 'Turn on if visitors reach your site through Cloudflare, a CDN, a load balancer or a reverse proxy. Forwarded IP headers are only believed when the connection comes from a trusted proxy, so turning this on cannot let an attacker fake their address.', 'securelite-security' ); ?></p></td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Cloudflare', 'securelite-security' ); ?></th>
				<td><label class="sl-toggle"><input type="checkbox" name="securelite_settings[proxy_cloudflare]" value="1" <?php checked( $g( 'proxy_cloudflare', 0 ), 1 ); ?> /><span class="sl-toggle-track" aria-hidden="true"></span><span class="sl-toggle-text"><?php esc_html_e( 'Trust Cloudflare’s published edge addresses', 'securelite-security' ); ?></span></label>
				<p class="description"><?php esc_html_e( 'Cloudflare is now recognised automatically, with or without these switches. They matter only if something else sits between Cloudflare and your site.', 'securelite-security' ); ?></p></td>
			</tr>
			<tr>
				<th scope="row"><label for="sl_proxies"><?php esc_html_e( 'Trusted proxies', 'securelite-security' ); ?></label></th>
				<td>
					<textarea id="sl_proxies" name="securelite_settings[trusted_proxies]" rows="3" class="large-text code" placeholder="203.0.113.10&#10;198.51.100.0/24"><?php echo esc_textarea( $g( 'trusted_proxies', '' ) ); ?></textarea>
					<p class="description"><?php esc_html_e( 'Public addresses of any other proxy or load balancer in front of your site, one per line. Private and local network addresses (10.x, 172.16–31.x, 192.168.x, 127.x) are always trusted in proxy mode.', 'securelite-security' ); ?></p>
					<?php $sl_diag = securelite_ip_diagnostic(); ?>
					<p class="description">
						<?php
						printf(
							/* translators: 1: connecting address, 2: detected visitor IP, 3: where it was read from */
							esc_html__( 'This page was requested from %1$s. SecureLite sees your IP as %2$s (read from %3$s).', 'securelite-security' ),
							'<code>' . esc_html( $sl_diag['remote'] ) . '</code>',
							'<code>' . esc_html( $sl_diag['ip'] ) . '</code>',
							esc_html( $sl_diag['source'] )
						);
						?>
					</p>
					<?php if ( $g( 'behind_proxy', 0 ) && $sl_diag['forwarded'] && ! $sl_diag['remote_trusted'] ) : ?>
						<p class="description"><strong><?php esc_html_e( 'A forwarded IP header arrived, but the connection did not come from a trusted proxy, so it was ignored. If you use Cloudflare, turn on the preset above; otherwise add your proxy’s address.', 'securelite-security' ); ?></strong></p>
					<?php elseif ( 'CF-Connecting-IP' === $sl_diag['source'] ) : ?>
						<p class="description"><?php esc_html_e( 'This request came through Cloudflare. SecureLite recognised it and is using your real address.', 'securelite-security' ); ?></p>
					<?php elseif ( securelite_ip_is_shared() ) : ?>
						<p class="description"><strong><?php esc_html_e( 'This request came through a proxy or load balancer that SecureLite cannot see past, so every visitor looks the same. Rate limiting and the hourly comment limit are paused until you turn on “Behind a proxy/CDN” above.', 'securelite-security' ); ?></strong></p>
					<?php endif; ?>
				</td>
			</tr>
		</table>

		<h2 class="title"><?php esc_html_e( 'Login protection', 'securelite-security' ); ?></h2>
		<table class="form-table" role="presentation">
			<tr id="sl-row-login_protection">
				<th scope="row"><?php esc_html_e( 'Brute-force lockout', 'securelite-security' ); ?></th>
				<td><label class="sl-toggle"><input type="checkbox" name="securelite_settings[login_protection]" value="1" <?php checked( $g( 'login_protection', 1 ), 1 ); ?> /><span class="sl-toggle-track" aria-hidden="true"></span><span class="sl-toggle-text"><?php esc_html_e( 'Lock out IPs after repeated failures', 'securelite-security' ); ?></span></label></td>
			</tr>
			<tr>
				<th scope="row"><label for="sl_max"><?php esc_html_e( 'Max attempts', 'securelite-security' ); ?></label></th>
				<td><input id="sl_max" type="number" min="1" max="50" name="securelite_settings[max_attempts]" value="<?php echo esc_attr( $g( 'max_attempts', 5 ) ); ?>" class="small-text" />
				<p class="description"><?php esc_html_e( 'Wrong passwords only. Being asked for a two-factor code does not count against this.', 'securelite-security' ); ?></p></td>
			</tr>
			<tr>
				<th scope="row"><label for="sl_tmax"><?php esc_html_e( 'Max two-factor codes', 'securelite-security' ); ?></label></th>
				<td><input id="sl_tmax" type="number" min="3" max="50" name="securelite_settings[totp_max_attempts]" value="<?php echo esc_attr( $g( 'totp_max_attempts', 10 ) ); ?>" class="small-text" />
				<p class="description"><?php esc_html_e( 'Wrong authenticator codes get their own, more forgiving budget. Whoever is typing a code already had the right password, and the owner of the account types one every time they sign in.', 'securelite-security' ); ?></p></td>
			</tr>
			<tr>
				<th scope="row"><label for="sl_lock"><?php esc_html_e( 'Lockout (minutes)', 'securelite-security' ); ?></label></th>
				<td><input id="sl_lock" type="number" min="1" max="1440" name="securelite_settings[lockout_minutes]" value="<?php echo esc_attr( $g( 'lockout_minutes', 15 ) ); ?>" class="small-text" />
				<p class="description"><?php esc_html_e( 'For a first lockout. An address locked again within a day waits at least 1 hour, and after that at least 24 hours. Signing in successfully from that address clears its history.', 'securelite-security' ); ?></p></td>
			</tr>
			<tr>
				<th scope="row"><label for="sl_allow"><?php esc_html_e( 'Trusted IPs', 'securelite-security' ); ?></label></th>
				<td>
					<textarea id="sl_allow" name="securelite_settings[allowlist_ips]" rows="4" class="large-text code" placeholder="203.0.113.45&#10;198.51.100.0/24&#10;2001:db8::/32"><?php echo esc_textarea( $g( 'allowlist_ips', '' ) ); ?></textarea>
					<p class="description"><?php esc_html_e( 'One per line — an exact IP address or a CIDR range. These addresses are never locked out and never rate limited. They are still inspected by the firewall.', 'securelite-security' ); ?></p>
					<?php
					$sl_ip      = securelite_client_ip();
					$sl_trusted = securelite_ip_allowed( $sl_ip );
					// IPv6: offer the /64 block, because the address itself changes by itself.
					$sl_add     = securelite_ip_bucket( $sl_ip );
					$sl_block   = $sl_add !== $sl_ip;
					?>
					<p class="description">
						<?php
						printf(
							/* translators: %s: the current administrator's IP address */
							esc_html__( 'You are connecting from %s.', 'securelite-security' ),
							'<code>' . esc_html( $sl_ip ) . '</code>'
						);
						echo ' ';
						if ( $sl_trusted ) {
							echo '<strong>' . esc_html__( 'Already trusted.', 'securelite-security' ) . '</strong>';
						} else {
							esc_html_e( 'It is not on the list yet.', 'securelite-security' );
						}
						if ( $sl_block ) {
							echo ' ';
							printf(
								/* translators: %s: the administrator's IPv6 network block, e.g. 2001:db8:1:2::/64 */
								esc_html__( 'This is an IPv6 address, which your device changes by itself from time to time, so trust your network block %s instead — it keeps matching.', 'securelite-security' ),
								'<code>' . esc_html( $sl_add ) . '</code>'
							);
						}
						?>
					</p>
					<?php if ( filter_var( $sl_ip, FILTER_VALIDATE_IP ) ) : ?>
						<p>
							<button type="button"
								class="button sl-allow-my-ip"
								data-sl-ip="<?php echo esc_attr( ( ! $sl_trusted || in_array( $sl_add, securelite_allowlist(), true ) ) ? $sl_add : $sl_ip ); ?>"
								data-sl-target="sl_allow"
								data-sl-mode="<?php echo $sl_trusted ? 'remove' : 'add'; ?>"
								data-sl-done="<?php echo $sl_trusted ? esc_attr__( 'Removed — now click Save', 'securelite-security' ) : esc_attr__( 'Added — now click Save', 'securelite-security' ); ?>">
								<?php
								if ( $sl_trusted ) {
									esc_html_e( 'Remove my IP from the list', 'securelite-security' );
								} else {
									if ( $sl_block ) {
										esc_html_e( 'Add my network block', 'securelite-security' );
									} else {
										esc_html_e( 'Add my current IP', 'securelite-security' );
									}
								}
								?>
							</button>
							<span class="description" style="margin-left:8px;"><?php esc_html_e( 'Edits the box above — nothing changes until you save.', 'securelite-security' ); ?></span>
						</p>
						<?php if ( $sl_trusted ) : ?>
							<p class="description"><em><?php esc_html_e( 'Your address is trusted, so it is never locked out. Attack Simulation still tests the lockout: it runs from a reserved test address, not yours.', 'securelite-security' ); ?></em></p>
						<?php elseif ( ! filter_var( $sl_ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) : ?>
							<p class="description"><em><?php esc_html_e( 'Note: this is a private/local address, so it only identifies you on this network — not from the public internet.', 'securelite-security' ); ?></em></p>
						<?php else : ?>
							<p class="description"><em><?php esc_html_e( 'Note: most home and mobile connections get a new IP periodically. If yours changes, this entry stops matching — use a CIDR range for an office line, and keep the wp-config fallback below in mind.', 'securelite-security' ); ?></em></p>
						<?php endif; ?>
					<?php endif; ?>
					<p class="description">
						<?php
						printf(
							/* translators: 1: PHP define() snippet, 2: wp-config.php filename */
							esc_html__( 'Already locked out and cannot reach this screen? Add %1$s to %2$s — it is merged into this list, so file access alone is enough to get back in. On a site running on your own computer, your address is ::1 or 127.0.0.1; separate several addresses with commas.', 'securelite-security' ),
							'<code>define( \'SECURELITE_ALLOW_IP\', \'1.2.3.4\' );</code>',
							'<code>wp-config.php</code>'
						);
						?>
					</p>
				</td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Password policy', 'securelite-security' ); ?></th>
				<td>
					<label class="sl-toggle"><input type="checkbox" name="securelite_settings[password_policy]" value="1" <?php checked( $g( 'password_policy', 0 ), 1 ); ?> /><span class="sl-toggle-track" aria-hidden="true"></span><span class="sl-toggle-text"><?php esc_html_e( 'Refuse weak passwords when they are set', 'securelite-security' ); ?></span></label>
					<p class="description" style="max-width:72ch;">
						<?php
						printf(
							/* translators: 1: minimum length for admins and editors, 2: minimum for everyone else, 3: passphrase length */
							esc_html__( 'WordPress warns about weak passwords but still accepts them. This refuses them: at least %1$d characters for administrators and editors, %2$d for everyone else, and no passwords that are in every attacker wordlist or that contain the username. Passphrases of %3$d characters or more skip the mixed-character rule, because length beats complexity.', 'securelite-security' ),
							12,
							8,
							16
						);
						?>
					</p>
					<p class="description"><em><?php esc_html_e( 'It can only check passwords as they are set — existing ones are hashed, so no plugin can grade the passwords already on your site.', 'securelite-security' ); ?></em></p>
				</td>
			</tr>
		</table>

		<h2 class="title"><?php esc_html_e( 'Login URL', 'securelite-security' ); ?></h2>
		<?php
		$cur_slug = sanitize_title( $g( 'login_slug', '' ) );
		if ( ! empty( $g( 'hide_login' ) ) && '' !== $cur_slug ) :
			$login_module = new Login_Url();
			?>
			<div class="notice notice-warning inline" style="margin:8px 0;">
				<p>
					<strong><?php esc_html_e( 'Your login URL is now:', 'securelite-security' ); ?></strong>
					<code><?php echo esc_html( $login_module->new_login_url() ); ?></code><br />
					<?php esc_html_e( 'Bookmark it. wp-login.php and wp-admin no longer work for logged-out visitors. If you ever get locked out, deactivate SecureLite (rename its plugin folder via FTP/file manager) to restore the normal login.', 'securelite-security' ); ?>
				</p>
			</div>
		<?php endif; ?>
		<table class="form-table" role="presentation">
			<tr>
				<th scope="row"><?php esc_html_e( 'Hide default login', 'securelite-security' ); ?></th>
				<td><label class="sl-toggle"><input type="checkbox" name="securelite_settings[hide_login]" value="1" <?php checked( $g( 'hide_login', 0 ), 1 ); ?> /><span class="sl-toggle-track" aria-hidden="true"></span><span class="sl-toggle-text"><?php esc_html_e( 'Serve login only at a secret URL; block wp-login.php and wp-admin for logged-out visitors', 'securelite-security' ); ?></span></label></td>
			</tr>
			<tr>
				<th scope="row"><label for="sl_slug"><?php esc_html_e( 'Login slug', 'securelite-security' ); ?></label></th>
				<td>
					<?php echo esc_html( trailingslashit( home_url() ) ); ?><input id="sl_slug" type="text" name="securelite_settings[login_slug]" value="<?php echo esc_attr( $cur_slug ); ?>" class="regular-text" placeholder="my-secret-login" autocomplete="off" style="width:auto;" />
					<p class="description"><?php esc_html_e( 'Letters, numbers and hyphens. Avoid reserved words (admin, login, wp-admin…). Requires a valid slug to take effect.', 'securelite-security' ); ?></p>
				</td>
			</tr>
		</table>

		<h2 class="title"><?php esc_html_e( 'Hardening', 'securelite-security' ); ?></h2>
		<table class="form-table" role="presentation">
			<tr id="sl-row-block_xmlrpc">
				<th scope="row"><?php esc_html_e( 'XML-RPC protection', 'securelite-security' ); ?></th>
				<td><label class="sl-toggle"><input type="checkbox" name="securelite_settings[block_xmlrpc]" value="1" <?php checked( $g( 'block_xmlrpc', 1 ), 1 ); ?> /><span class="sl-toggle-track" aria-hidden="true"></span><span class="sl-toggle-text"><?php esc_html_e( 'Stop password guessing through XML-RPC', 'securelite-security' ); ?></span></label>
					<p class="description"><?php esc_html_e( 'XML-RPC is an older way for apps to connect to WordPress, and bots use it to guess passwords. With this on, your normal password does not work there, so bots get nowhere. Jetpack, and apps that connect with an application password, keep working. If a tool asks for your password to connect, give it an application password instead (Users > Profile > Application Passwords).', 'securelite-security' ); ?></p>
				</td>
			</tr>
			<tr id="sl-row-disable_user_enum">
				<th scope="row"><?php esc_html_e( 'Block user enumeration', 'securelite-security' ); ?></th>
				<td><label class="sl-toggle"><input type="checkbox" name="securelite_settings[disable_user_enum]" value="1" <?php checked( $g( 'disable_user_enum', 1 ), 1 ); ?> /><span class="sl-toggle-track" aria-hidden="true"></span><span class="sl-toggle-text"><?php esc_html_e( 'Stop ?author=N scans and the public REST users list', 'securelite-security' ); ?></span></label></td>
			</tr>
			<tr id="sl-row-file_integrity">
				<th scope="row"><?php esc_html_e( 'File integrity', 'securelite-security' ); ?></th>
				<td><label class="sl-toggle"><input type="checkbox" name="securelite_settings[file_integrity]" value="1" <?php checked( $g( 'file_integrity', 1 ), 1 ); ?> /><span class="sl-toggle-track" aria-hidden="true"></span><span class="sl-toggle-text"><?php esc_html_e( 'Monitor high-risk files for unexpected changes', 'securelite-security' ); ?></span></label></td>
			</tr>
			<tr id="sl-row-allow_file_edit">
				<th scope="row"><?php esc_html_e( 'Theme/plugin file editor', 'securelite-security' ); ?></th>
				<td>
				<?php
				// DISALLOW_FILE_EDIT is a constant any plugin can write, and PHP
				// keeps whichever definition it sees first. If someone else owns
				// it, our toggle would flip in the interface and change nothing
				// on the site — a switch that lies is worse than no switch, so
				// it locks and says who holds it instead.
				$sl_want_allow = (bool) $g( 'allow_file_edit', 0 );
				$sl_fe_locked  = defined( 'DISALLOW_FILE_EDIT' ) && ( (bool) DISALLOW_FILE_EDIT === $sl_want_allow );
				$sl_fe_state   = $sl_fe_locked ? ! (bool) DISALLOW_FILE_EDIT : $sl_want_allow;
				?>
				<label class="sl-toggle"><input type="checkbox" name="securelite_settings[allow_file_edit]" value="1" <?php checked( $sl_fe_state, true ); ?> <?php disabled( $sl_fe_locked, true ); ?> /><span class="sl-toggle-track" aria-hidden="true"></span><span class="sl-toggle-text"><?php esc_html_e( 'Allow the built-in file editor (not recommended)', 'securelite-security' ); ?></span></label>
				<?php if ( $sl_fe_locked ) : ?>
					<span class="sl-managed"><?php esc_html_e( 'Set elsewhere', 'securelite-security' ); ?></span>
					<p class="description"><?php esc_html_e( 'Another plugin, or a line added by hand, already defines DISALLOW_FILE_EDIT in wp-config.php. PHP keeps the first definition it reads, so changing it here would have no effect — the switch above shows what is actually true on your site. Change it where it is defined, or remove that line and reload this page.', 'securelite-security' ); ?></p>
				<?php else : ?>
					<p class="description"><?php esc_html_e( 'Off keeps the editor disabled (hardened) — the safe default. Turning it on writes DISALLOW_FILE_EDIT to wp-config.php for you and stops the posture check from flagging it. A logged-in attacker could use the editor to plant a backdoor, so leave it off unless you actively need it.', 'securelite-security' ); ?></p>
				<?php endif; ?>
				</td>
			</tr>
			<tr id="sl-row-malware_scan">
				<th scope="row"><?php esc_html_e( 'Malware scan', 'securelite-security' ); ?></th>
				<td><label class="sl-toggle"><input type="checkbox" name="securelite_settings[malware_scan]" value="1" <?php checked( $g( 'malware_scan', 1 ), 1 ); ?> /><span class="sl-toggle-track" aria-hidden="true"></span><span class="sl-toggle-text"><?php esc_html_e( 'Scan PHP files daily for malware signatures (run on demand from the dashboard)', 'securelite-security' ); ?></span></label></td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'On deactivation', 'securelite-security' ); ?></th>
				<td>
					<label class="sl-toggle"><input type="checkbox" name="securelite_settings[revert_on_deactivate]" value="1" <?php checked( $g( 'revert_on_deactivate', 1 ), 1 ); ?> /><span class="sl-toggle-track" aria-hidden="true"></span><span class="sl-toggle-text"><?php esc_html_e( 'Hand back the changes made outside this plugin', 'securelite-security' ); ?></span></label>
					<p class="description"><?php esc_html_e( 'Two protections are not settings in a database — the DISALLOW_FILE_EDIT line and your trusted IP line in wp-config.php — and they keep working after the plugin stops. With this on, deactivating SecureLite takes them back out, and activating it again puts them back exactly as they were. Your settings, your trusted IPs and the security log are never touched by deactivation.', 'securelite-security' ); ?></p>
					<p class="description"><?php esc_html_e( 'SecureLite only ever removes what it added. A DISALLOW_FILE_EDIT line that was in wp-config.php before you installed this plugin is restored to its original text, and one that another plugin manages is left alone entirely.', 'securelite-security' ); ?></p>
				</td>
			</tr>
		</table>

		<h2 class="title"><?php esc_html_e( 'Firewall (request filtering)', 'securelite-security' ); ?></h2>
		<p class="description"><?php esc_html_e( 'Checks every visit for common hacking attempts and blocks them before they reach your site. It is an extra layer of protection, not a replacement for keeping plugins and themes up to date. Administrators are never blocked.', 'securelite-security' ); ?></p>
		<table class="form-table" role="presentation">
			<tr id="sl-row-firewall">
				<th scope="row"><?php esc_html_e( 'Enable firewall', 'securelite-security' ); ?></th>
				<td><label class="sl-toggle"><input type="checkbox" name="securelite_settings[firewall]" value="1" <?php checked( $g( 'firewall', 1 ), 1 ); ?> /><span class="sl-toggle-track" aria-hidden="true"></span><span class="sl-toggle-text"><?php esc_html_e( 'Scan query string, POST body, cookies, URL, and user-agent', 'securelite-security' ); ?></span></label></td>
			</tr>
			<tr id="sl-row-firewall_mode">
				<th scope="row"><?php esc_html_e( 'Mode', 'securelite-security' ); ?></th>
				<td>
					<?php $mode = ( 'monitor' === $g( 'firewall_mode', 'block' ) ) ? 'monitor' : 'block'; ?>
					<label style="display:block;margin-bottom:4px;"><input type="radio" name="securelite_settings[firewall_mode]" value="block" <?php checked( $mode, 'block' ); ?> /> <?php esc_html_e( 'Block attacks (recommended)', 'securelite-security' ); ?></label>
					<label style="display:block;"><input type="radio" name="securelite_settings[firewall_mode]" value="monitor" <?php checked( $mode, 'monitor' ); ?> /> <?php esc_html_e( 'Watch only: record attacks but let them through. Use this only while you check something you think was blocked by mistake.', 'securelite-security' ); ?></label>
					<p class="description"><?php esc_html_e( 'Administrators are never blocked, and your editors and authors can save their posts normally.', 'securelite-security' ); ?></p>
				</td>
			</tr>
		</table>

		<h2 class="title"><?php esc_html_e( 'Comment spam', 'securelite-security' ); ?></h2>
		<p class="description"><?php esc_html_e( 'Stops bots from flooding your site with spam comments. Nothing is sent to any outside service.', 'securelite-security' ); ?></p>
		<table class="form-table" role="presentation">
			<tr id="sl-row-comment_shield">
				<th scope="row"><?php esc_html_e( 'Spam comments', 'securelite-security' ); ?></th>
				<td>
					<label class="sl-toggle"><input type="checkbox" name="securelite_settings[comment_shield]" value="1" <?php checked( $g( 'comment_shield', 1 ), 1 ); ?> /><span class="sl-toggle-track" aria-hidden="true"></span><span class="sl-toggle-text"><?php esc_html_e( 'Block spam comments from bots', 'securelite-security' ); ?></span></label>
					<p class="description"><?php esc_html_e( 'Real visitors see no change, and logged-in users are never checked. In the first week, a few comments may wait for your approval instead of appearing straight away. Nothing is lost.', 'securelite-security' ); ?></p>
				</td>
			</tr>
			<tr>
				<th scope="row"><label for="sl_climit"><?php esc_html_e( 'Comments per hour', 'securelite-security' ); ?></label></th>
				<td>
					<input id="sl_climit" type="number" min="1" max="100" class="small-text" name="securelite_settings[comment_limit]" value="<?php echo esc_attr( (int) $g( 'comment_limit', 5 ) ); ?>" />
					<span class="description"><?php esc_html_e( 'from one visitor. A real person rarely posts more than one or two; a spam bot posts hundreds.', 'securelite-security' ); ?></span>
				</td>
			</tr>
		</table>

		<h2 class="title"><?php esc_html_e( 'Rate limiting &amp; performance', 'securelite-security' ); ?></h2>
		<p class="description"><?php esc_html_e( 'Stops a single visitor from flooding your site with requests, so one bot cannot slow it down for everyone. It cannot stop a very large attack coming from thousands of addresses at once; for that, use Cloudflare or ask your host.', 'securelite-security' ); ?></p>
		<table class="form-table" role="presentation">
			<tr id="sl-row-rate_limit">
				<th scope="row"><?php esc_html_e( 'Enable rate limiting', 'securelite-security' ); ?></th>
				<td><label class="sl-toggle"><input type="checkbox" name="securelite_settings[rate_limit]" value="1" <?php checked( $g( 'rate_limit', 1 ), 1 ); ?> /><span class="sl-toggle-track" aria-hidden="true"></span><span class="sl-toggle-text"><?php esc_html_e( 'Cap requests per IP; unauthenticated admin-ajax gets a tighter limit', 'securelite-security' ); ?></span></label></td>
			</tr>
			<tr id="sl-row-rate_mode">
				<th scope="row"><?php esc_html_e( 'Mode', 'securelite-security' ); ?></th>
				<td>
					<?php $rmode = ( 'monitor' === $g( 'rate_mode', 'block' ) ) ? 'monitor' : 'block'; ?>
					<label style="display:block;margin-bottom:4px;"><input type="radio" name="securelite_settings[rate_mode]" value="block" <?php checked( $rmode, 'block' ); ?> /> <?php esc_html_e( 'Block visitors who go over the limit (recommended)', 'securelite-security' ); ?></label>
					<label style="display:block;"><input type="radio" name="securelite_settings[rate_mode]" value="monitor" <?php checked( $rmode, 'monitor' ); ?> /> <?php esc_html_e( 'Watch only: record who goes over the limit but let them through', 'securelite-security' ); ?></label>
					<p class="description"><?php esc_html_e( 'Logged-in users are never limited, and Google and Bing are checked and let through. The limit is far above what a person browsing can reach. If many people share one internet connection, such as a large office, raise the limit instead of switching to watch only.', 'securelite-security' ); ?></p>
				</td>
			</tr>
			<tr>
				<th scope="row"><label for="sl_rmax"><?php esc_html_e( 'Max requests', 'securelite-security' ); ?></label></th>
				<td><input id="sl_rmax" type="number" min="10" max="5000" name="securelite_settings[rate_max]" value="<?php echo esc_attr( $g( 'rate_max', 240 ) ); ?>" class="small-text" /> <?php esc_html_e( 'per IP', 'securelite-security' ); ?></td>
			</tr>
			<tr>
				<th scope="row"><label for="sl_rwin"><?php esc_html_e( 'Window (seconds)', 'securelite-security' ); ?></label></th>
				<td><input id="sl_rwin" type="number" min="5" max="3600" name="securelite_settings[rate_window]" value="<?php echo esc_attr( $g( 'rate_window', 60 ) ); ?>" class="small-text" />
				<p class="description"><?php esc_html_e( 'Default 240 requests / 60 seconds is generous for humans; only floods trip it.', 'securelite-security' ); ?></p></td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Search engines', 'securelite-security' ); ?></th>
				<td><p class="description"><?php esc_html_e( 'Googlebot, Bingbot and other major crawlers are never limited. Each one is confirmed by forward-confirmed reverse DNS before it is trusted, so a spoofed user-agent gains nothing. robots.txt and your sitemaps are always served.', 'securelite-security' ); ?></p></td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Tame WP Heartbeat', 'securelite-security' ); ?></th>
				<td><label class="sl-toggle"><input type="checkbox" name="securelite_settings[tame_heartbeat]" value="1" <?php checked( $g( 'tame_heartbeat', 1 ), 1 ); ?> /><span class="sl-toggle-track" aria-hidden="true"></span><span class="sl-toggle-text"><?php esc_html_e( 'Slow the admin Heartbeat API to every 60s (reduces constant background load)', 'securelite-security' ); ?></span></label></td>
			</tr>
		</table>

		<h2 class="title"><?php esc_html_e( 'Support contact', 'securelite-security' ); ?></h2>
		<p class="description" style="max-width:72ch;">
			<?php esc_html_e( 'Optional. If you look after this site for someone else, put your details here and they will appear on the Support screen — so whoever uses the site knows who to call. Leave it blank and the Support screen simply points at the WordPress.org forum.', 'securelite-security' ); ?>
		</p>
		<table class="form-table" role="presentation">
			<tr>
				<th scope="row"><label for="sl_sup_name"><?php esc_html_e( 'Who to contact', 'securelite-security' ); ?></label></th>
				<td><input id="sl_sup_name" type="text" name="securelite_settings[support_name]" value="<?php echo esc_attr( $g( 'support_name' ) ); ?>" class="regular-text" placeholder="<?php esc_attr_e( 'Your agency name', 'securelite-security' ); ?>" /></td>
			</tr>
			<tr>
				<th scope="row"><label for="sl_sup_link"><?php esc_html_e( 'Link or email', 'securelite-security' ); ?></label></th>
				<td>
					<input id="sl_sup_link" type="text" name="securelite_settings[support_link]" value="<?php echo esc_attr( $g( 'support_link' ) ); ?>" class="regular-text" placeholder="https://example.com/support" />
					<p class="description"><?php esc_html_e( 'A web address or an email address — either works.', 'securelite-security' ); ?></p>
				</td>
			</tr>
			<tr>
				<th scope="row"><label for="sl_sup_note"><?php esc_html_e( 'One line of context', 'securelite-security' ); ?></label></th>
				<td>
					<input id="sl_sup_note" type="text" name="securelite_settings[support_note]" value="<?php echo esc_attr( $g( 'support_note' ) ); ?>" class="large-text" maxlength="200" placeholder="<?php esc_attr_e( 'e.g. Covered by your monthly care plan — reply within one business day.', 'securelite-security' ); ?>" />
				</td>
			</tr>
		</table>

		<h2 class="title"><?php esc_html_e( 'Data and privacy', 'securelite-security' ); ?></h2>
		<p class="description" style="max-width:72ch;">
			<?php esc_html_e( 'SecureLite makes no outbound connections. Security events are written to a table in this site\'s own database, capped at the most recent entries, and are never transmitted anywhere. Uninstalling the plugin drops them.', 'securelite-security' ); ?>
		</p>

			</div>
		</details>

		<?php submit_button(); ?>
	</form>
</div>
