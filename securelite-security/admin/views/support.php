<?php
/**
 * Support view.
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

$sl_support = new Support();
$sl_contact = $sl_support->contact();
$sl_report  = $sl_support->system_report();
?>
<div class="wrap securelite-wrap">
	<?php $sl_page = __( 'Support', 'securelite-security' ); require SECURELITE_DIR . 'admin/views/_header.php'; ?>

	<p class="description" style="max-width:74ch;">
		<?php esc_html_e( 'Most problems have a short answer below. If you do need to ask someone, send the system report with your first message — it saves a round of questions.', 'securelite-security' ); ?>
	</p>

	<!-- ---------------------------------------------------------- report -->
	<div class="securelite-card">
		<h2><?php esc_html_e( 'System report', 'securelite-security' ); ?></h2>
		<p class="description" style="max-width:74ch;">
			<?php esc_html_e( 'Versions, which protections are on, your latest results, the live state of the login lockout, and anything unusual about this environment. It contains nothing you cannot see elsewhere on these screens, and deliberately leaves out your trusted IP addresses and any usernames — the one address it prints is your own.', 'securelite-security' ); ?>
		</p>

		<p>
			<button type="button" class="button button-primary sl-copy" data-sl-copy="sl_report" data-sl-done="<?php esc_attr_e( 'Copied', 'securelite-security' ); ?>">
				<?php esc_html_e( 'Copy system report', 'securelite-security' ); ?>
			</button>
			<span class="description" style="margin-left:8px;"><?php esc_html_e( 'Paste it into your support message.', 'securelite-security' ); ?></span>
		</p>

		<textarea id="sl_report" readonly rows="18" class="large-text code" style="font-size:12px;line-height:1.6;" onclick="this.select();"><?php echo esc_textarea( $sl_report ); ?></textarea>
	</div>

	<!-- ------------------------------------------------------------- faq -->
	<div class="securelite-card">
		<h2><?php esc_html_e( 'Common problems', 'securelite-security' ); ?></h2>

		<?php $sl_rec = securelite_recovery_instructions( securelite_client_ip() ); ?>
		<details id="sl-locked-out" style="border-bottom:1px solid var(--sl-border);padding:12px 0;">
			<summary style="cursor:pointer;font-weight:600;"><?php esc_html_e( 'I am locked out of my own site', 'securelite-security' ); ?></summary>
			<div class="description" style="margin-top:10px;max-width:74ch;">
				<p><?php esc_html_e( 'Lockouts expire on their own after the window set in Settings (15 minutes by default). If you cannot wait, or cannot reach the login page at all, any one of these works without logging in:', 'securelite-security' ); ?></p>
				<ol style="margin-left:1.2em;">
					<li>
						<?php
						printf(
							/* translators: 1: wp-config.php filename, 2: define() line */
							esc_html__( 'Add %2$s to %1$s. That address is trusted immediately, with every protection still active for everyone else. The IP shown is the one you are using now; use the address you will be locked out from.', 'securelite-security' ),
							'<code>wp-config.php</code>',
							'<code>' . esc_html( $sl_rec['define'] ) . '</code>'
						);
						?>
					</li>
					<li>
						<?php
						printf(
							/* translators: 1: plugin folder path, 2: renamed folder path */
							esc_html__( 'Rename %1$s to %2$s with FTP or your host’s file manager. SecureLite switches off and the normal login returns.', 'securelite-security' ),
							'<code>' . esc_html( $sl_rec['folder'] ) . '</code>',
							'<code>' . esc_html( $sl_rec['folder_off'] ) . '</code>'
						);
						?>
					</li>
					<li>
						<?php
						printf(
							/* translators: %s: WP-CLI command */
							esc_html__( 'With SSH access, run %s', 'securelite-security' ),
							'<code>' . esc_html( $sl_rec['cli'] ) . '</code>'
						);
						?>
					</li>
				</ol>
				<p>
					<?php
					printf(
						/* translators: %s: define() line for a local site */
						esc_html__( 'Site running on your own computer (localhost, XAMPP, Local)? Your browser reaches it as ::1 or 127.0.0.1, not your internet address, so trust those too: %s. Separate several addresses with commas.', 'securelite-security' ),
						'<code>define( \'SECURELITE_ALLOW_IP\', \'::1, 127.0.0.1\' );</code>'
					);
					?>
				</p>
				<?php if ( ! securelite_ip_in_config_constant( securelite_client_ip() ) ) : ?>
					<p><a class="button" href="<?php echo esc_url( Admin::trust_ip_config_url() ); ?>"><?php esc_html_e( 'Add my current IP to wp-config.php now', 'securelite-security' ); ?></a></p>
				<?php endif; ?>
			</div>
		</details>

		<details style="border-bottom:1px solid var(--sl-border);padding:12px 0;">
			<summary style="cursor:pointer;font-weight:600;"><?php esc_html_e( 'I entered the wrong password several times and was not locked out', 'securelite-security' ); ?></summary>
			<div class="description" style="margin-top:10px;max-width:74ch;">
				<p><?php esc_html_e( 'The Lockout state section of the system report above answers this directly. It shows your own address, whether that address is trusted, the live failure count, and every plugin that has a hand in your login.', 'securelite-security' ); ?></p>
				<p><?php esc_html_e( 'The usual causes, in the order they turn out to be true: your address is on the trusted list, so nothing is counted; you stopped one attempt early, because the attempt that reaches the threshold is the one that sets the lock and the next attempt is the first to be refused; more than the lockout window passed between attempts, so the counter started again; or another security plugin answers the login before SecureLite sees it.', 'securelite-security' ); ?></p>
			</div>
		</details>

		<details style="border-bottom:1px solid var(--sl-border);padding:12px 0;">
			<summary style="cursor:pointer;font-weight:600;"><?php esc_html_e( 'Something legitimate is being blocked', 'securelite-security' ); ?></summary>
			<div class="description" style="margin-top:10px;max-width:74ch;">
				<p><?php esc_html_e( 'Switch the firewall to Monitor mode in Settings. It keeps logging what it would have blocked without blocking anything, so you can see exactly which rule matched and on which parameter before deciding.', 'securelite-security' ); ?></p>
				<p><?php esc_html_e( 'Logged-in administrators are never filtered, so if the problem affects you while logged in, the firewall is not the cause.', 'securelite-security' ); ?></p>
			</div>
		</details>

		<details style="border-bottom:1px solid var(--sl-border);padding:12px 0;">
			<summary style="cursor:pointer;font-weight:600;"><?php esc_html_e( 'The scanner found something — what now?', 'securelite-security' ); ?></summary>
			<div class="description" style="margin-top:10px;max-width:74ch;">
				<p><?php esc_html_e( 'Do not delete anything yet. These are heuristic matches, and some legitimate plugins genuinely use the functions being flagged, so a finding is a reason to look rather than proof of a compromise.', 'securelite-security' ); ?></p>
				<p><?php esc_html_e( 'Open the file and read the flagged line. Then check Recovery: if the file changed on its own, without a plugin install or update around the same time, that is the pattern worth taking seriously. SecureLite never deletes or modifies a file for you.', 'securelite-security' ); ?></p>
			</div>
		</details>

		<details style="border-bottom:1px solid var(--sl-border);padding:12px 0;">
			<summary style="cursor:pointer;font-weight:600;"><?php esc_html_e( 'A setting will not stick, or seems to do nothing', 'securelite-security' ); ?></summary>
			<div class="description" style="margin-top:10px;max-width:74ch;">
				<p><?php esc_html_e( 'Check the environment notes in the system report above. If another security plugin is active, it may already own the same wp-config constant — PHP keeps only the first definition, so whichever plugin wrote it second appears to do nothing.', 'securelite-security' ); ?></p>
				<p><?php esc_html_e( 'SecureLite refuses to write a constant another plugin manages, and will name that plugin when it declines. Change it there, or deactivate one of them.', 'securelite-security' ); ?></p>
			</div>
		</details>

		<details style="padding:12px 0;">
			<summary style="cursor:pointer;font-weight:600;"><?php esc_html_e( 'A check says Skipped instead of Passed', 'securelite-security' ); ?></summary>
			<div class="description" style="margin-top:10px;max-width:74ch;">
				<p><?php esc_html_e( 'A skipped check is one that could not run honestly — most often a server check (PHP in uploads, .git, readme.html) when the site cannot reach itself over HTTP, or the brute-force test when its reserved test range, 192.0.2.0/24, is on your trusted-IP list. Skipped checks are not counted in the score, because a test that could not run is not a protection needing attention.', 'securelite-security' ); ?></p>
			</div>
		</details>
	</div>

	<!-- --------------------------------------------------------- contact -->
	<div class="securelite-card">
		<h2><?php esc_html_e( 'Getting help', 'securelite-security' ); ?></h2>

		<?php if ( $sl_contact ) : ?>
			<?php $sl_href = $sl_support->contact_href( $sl_contact['link'] ); ?>
			<p style="font-size:15px;">
				<strong><?php echo esc_html( $sl_contact['name'] ); ?></strong>
				<?php esc_html_e( 'looks after this site.', 'securelite-security' ); ?>
			</p>
			<?php if ( '' !== $sl_contact['note'] ) : ?>
				<p class="description" style="max-width:74ch;"><?php echo esc_html( $sl_contact['note'] ); ?></p>
			<?php endif; ?>
			<?php if ( '' !== $sl_href ) : ?>
				<p>
					<a class="button button-primary" href="<?php echo esc_url( $sl_href ); ?>" rel="noopener noreferrer" target="_blank">
						<?php esc_html_e( 'Contact them', 'securelite-security' ); ?>
					</a>
				</p>
			<?php endif; ?>
			<hr style="border:0;border-top:1px solid var(--sl-border);margin:18px 0;" />
		<?php endif; ?>

		<p class="description" style="max-width:74ch;">
			<?php esc_html_e( 'SecureLite is free and community supported. Questions, bug reports and feature requests go to the plugin support forum on WordPress.org — asking there also means the next person with the same problem finds the answer.', 'securelite-security' ); ?>
		</p>
		<p>
			<a class="button" href="https://wordpress.org/support/plugin/securelite-security/" rel="noopener noreferrer" target="_blank">
				<?php esc_html_e( 'Open the support forum', 'securelite-security' ); ?>
			</a>
		</p>

		<?php $sl_help = Support::help_line( 'support' ); ?>
		<?php if ( '' !== $sl_help ) : ?>
			<p class="description sl-help-line" style="max-width:74ch;"><?php echo wp_kses( $sl_help, Support::HELP_KSES ); ?></p>
		<?php endif; ?>

		<?php if ( ! $sl_contact ) : ?>
			<p class="description" style="margin-top:16px;max-width:74ch;">
				<em><?php esc_html_e( 'Managing this site for someone else? Add your details under Settings → Support contact and they will appear here instead, so the person using the site knows who to call.', 'securelite-security' ); ?></em>
			</p>
		<?php endif; ?>
	</div>
</div>
