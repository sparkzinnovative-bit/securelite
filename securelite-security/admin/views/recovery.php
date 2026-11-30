<?php
/**
 * Recovery (post-hack) view.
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

$ph      = new Post_Hack();
$status  = isset( $_GET['sl_recovery'] ) ? sanitize_key( wp_unslash( $_GET['sl_recovery'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification
$msg     = get_transient( 'securelite_recovery_msg' );
if ( $msg ) {
	delete_transient( 'securelite_recovery_msg' );
}
$admins  = $ph->admin_users();
$recent  = $ph->recent_changes( 7 );
$post    = esc_url( admin_url( 'admin-post.php' ) );
?>
<div class="wrap securelite-wrap">
	<?php $sl_page = __( 'Recovery', 'securelite-security' ); require SECURELITE_DIR . 'admin/views/_header.php'; ?>

	<?php if ( 'logout' === $status ) : ?>
		<div class="notice notice-success"><p><?php echo esc_html( sprintf( /* translators: %s: count */ __( 'Logged out %s other user session(s).', 'securelite-security' ), $msg ) ); ?></p></div>
	<?php
	elseif ( 'reset' === $status ) :
		$sl_r      = is_string( $msg ) ? json_decode( $msg, true ) : null;
		$sl_n      = is_array( $sl_r ) && isset( $sl_r['n'] ) ? (int) $sl_r['n'] : 0;
		$sl_sent   = is_array( $sl_r ) && isset( $sl_r['sent'] ) ? (int) $sl_r['sent'] : 0;
		$sl_failed = is_array( $sl_r ) && isset( $sl_r['failed'] ) ? (int) $sl_r['failed'] : 0;
		$sl_notify = is_array( $sl_r ) && ! empty( $sl_r['notify'] );
		?>
		<div class="notice <?php echo $sl_failed ? 'notice-warning' : 'notice-success'; ?>">
			<p><strong>
				<?php
				echo esc_html(
					sprintf(
						/* translators: %d: number of accounts */
						_n( 'Reset the password for %d account and signed it out everywhere.', 'Reset the passwords for %d accounts and signed them out everywhere.', $sl_n, 'securelite-security' ),
						$sl_n
					)
				);
				?>
			</strong>
			<?php
			if ( $sl_notify && $sl_sent && ! $sl_failed ) {
				esc_html_e( 'Each one was emailed a link to choose a new password.', 'securelite-security' );
			} elseif ( $sl_notify && $sl_failed ) {
				echo esc_html(
					sprintf(
						/* translators: 1: emails sent, 2: emails that failed */
						__( '%1$d reset email(s) sent, %2$d could not be sent — this server may not be able to send mail. Those users cannot use "Lost your password?" either, so set a password for them under Users → Edit → Set New Password and give it to them directly.', 'securelite-security' ),
						$sl_sent,
						$sl_failed
					)
				);
			} else {
				esc_html_e( 'No emails were sent. Those users need "Lost your password?" on the login screen, or you can set a password for them under Users → Edit.', 'securelite-security' );
			}
			?>
			</p>
		</div>
	<?php elseif ( 'reset_none' === $status ) : ?>
		<div class="notice notice-info"><p>
			<?php
			if ( 'all' === $msg ) {
				esc_html_e( 'Nothing was reset: you are the only user on this site, and this tool never changes your own password.', 'securelite-security' );
			} else {
				esc_html_e( 'Nothing was reset: you are the only administrator on this site, and this tool never changes your own password.', 'securelite-security' );
			}
			?>
			<a href="<?php echo esc_url( admin_url( 'profile.php#password' ) ); ?>"><?php esc_html_e( 'Change your own password', 'securelite-security' ); ?></a>
		</p></div>
	<?php elseif ( 'renamed' === $status ) : ?>
		<div class="notice notice-success"><p><?php echo esc_html( sprintf( /* translators: %s: new login */ __( 'Username changed to "%s". If you renamed your own account, sign in again with the new name.', 'securelite-security' ), $msg ) ); ?></p></div>
	<?php elseif ( 'error' === $status ) : ?>
		<div class="notice notice-error"><p><?php echo esc_html( $msg ? $msg : __( 'Something went wrong.', 'securelite-security' ) ); ?></p></div>
	<?php endif; ?>

	<p class="description" style="max-width:70ch;">
		<?php esc_html_e( 'Use these tools during or right after a compromise. They are destructive by design — read each one before clicking. Your own session and password are never affected by the actions below.', 'securelite-security' ); ?>
	</p>

	<div class="securelite-card">
		<h2><?php esc_html_e( 'Evict intruders', 'securelite-security' ); ?></h2>

		<h3><?php esc_html_e( '1. Force-log-out all other sessions', 'securelite-security' ); ?></h3>
		<p class="description"><?php esc_html_e( 'Destroys every logged-in session except yours. Instantly kicks out anyone using a stolen login cookie.', 'securelite-security' ); ?></p>
		<form method="post" action="<?php echo esc_url( $post ); ?>" style="margin-bottom:22px;">
			<input type="hidden" name="action" value="securelite_logout_all" />
			<?php wp_nonce_field( 'securelite_logout_all' ); ?>
			<button type="submit" class="button button-primary"><?php esc_html_e( 'Log out all other sessions', 'securelite-security' ); ?></button>
		</form>

		<h3><?php esc_html_e( '2. Regenerate secret keys &amp; salts', 'securelite-security' ); ?></h3>
		<p class="description"><?php esc_html_e( 'Rewrites the keys/salts in wp-config.php. The file is changed in place and checked afterwards; no copy of it is ever saved. This invalidates EVERY login cookie site-wide — including yours — so everyone, including you, must log in again. Use this if you suspect cookies were stolen.', 'securelite-security' ); ?></p>
		<form method="post" action="<?php echo esc_url( $post ); ?>" onsubmit="return confirm('<?php echo esc_js( __( 'This logs everyone out (including you) and you will need to sign in again. Continue?', 'securelite-security' ) ); ?>');" style="margin-bottom:22px;">
			<input type="hidden" name="action" value="securelite_regen_salts" />
			<?php wp_nonce_field( 'securelite_regen_salts' ); ?>
			<button type="submit" class="button sl-danger"><?php esc_html_e( 'Regenerate keys &amp; salts', 'securelite-security' ); ?></button>
		</form>

		<h3><?php esc_html_e( '3. Reset other users’ passwords', 'securelite-security' ); ?></h3>
		<p class="description"><?php esc_html_e( 'Gives the selected accounts a new random password, signs them out everywhere and deletes their application passwords, so an attacker using one of those accounts is shut out. Your own account is never included.', 'securelite-security' ); ?></p>
		<?php
		$sl_scopes = array(
			'admins' => $ph->reset_targets( 'admins' ),
			'all'    => $ph->reset_targets( 'all' ),
		);
		if ( ! empty( $sl_scopes['all'] ) ) :
			?>
			<p class="description">
				<?php esc_html_e( 'Want to change your own password?', 'securelite-security' ); ?>
				<a href="<?php echo esc_url( admin_url( 'profile.php#password' ) ); ?>"><?php esc_html_e( 'Do it from your profile', 'securelite-security' ); ?></a>
			</p>
		<?php endif; ?>
		<?php if ( empty( $sl_scopes['all'] ) ) : ?>
			<div class="sl-empty-note">
				<strong><?php esc_html_e( 'There are no other accounts to reset.', 'securelite-security' ); ?></strong>
				<?php esc_html_e( 'You are the only user on this site. If you think your own password is known to someone else, change it from your profile.', 'securelite-security' ); ?>
				<a class="button" href="<?php echo esc_url( admin_url( 'profile.php#password' ) ); ?>"><?php esc_html_e( 'Change my password', 'securelite-security' ); ?></a>
			</div>
		<?php else : ?>
			<form method="post" action="<?php echo esc_url( $post ); ?>" class="sl-reset-form" onsubmit="var o=this.scope.options[this.scope.selectedIndex];return !o.disabled &amp;&amp; confirm(o.getAttribute('data-confirm'));">
				<input type="hidden" name="action" value="securelite_reset_pw" />
				<?php wp_nonce_field( 'securelite_reset_pw' ); ?>
				<select name="scope">
					<?php
					$sl_first = empty( $sl_scopes['admins'] ) ? 'all' : 'admins';
					foreach ( $sl_scopes as $sl_key => $sl_list ) :
						$sl_count = count( $sl_list );
						$sl_names = wp_list_pluck( array_slice( $sl_list, 0, 5 ), 'login' );
						$sl_more  = $sl_count - count( $sl_names );
						$sl_who   = implode( ', ', $sl_names ) . ( $sl_more > 0 ? ' ' . sprintf( /* translators: %d: further accounts */ __( 'and %d more', 'securelite-security' ), $sl_more ) : '' );
						if ( 'admins' === $sl_key ) {
							/* translators: %d: number of accounts */
							$sl_label = 0 === $sl_count ? __( 'Other administrators — none on this site', 'securelite-security' ) : sprintf( _n( 'Other administrators (%d)', 'Other administrators (%d)', $sl_count, 'securelite-security' ), $sl_count );
						} else {
							/* translators: %d: number of accounts */
							$sl_label = sprintf( _n( 'All other users (%d)', 'All other users (%d)', $sl_count, 'securelite-security' ), $sl_count );
						}
						/* translators: %s: comma-separated usernames */
						$sl_confirm = sprintf( __( 'Reset the password for %s? They will be signed out and cannot log in until they set a new password.', 'securelite-security' ), $sl_who );
						?>
						<option value="<?php echo esc_attr( $sl_key ); ?>" data-confirm="<?php echo esc_attr( $sl_confirm ); ?>" <?php disabled( 0 === $sl_count ); ?> <?php selected( $sl_first, $sl_key ); ?>><?php echo esc_html( $sl_label ); ?></option>
					<?php endforeach; ?>
				</select>
				<label class="sl-reset-notify"><input type="checkbox" name="notify" value="1" checked="checked" /> <?php esc_html_e( 'Email each of them a link to choose a new password', 'securelite-security' ); ?></label>
				<button type="submit" class="button sl-danger"><?php esc_html_e( 'Reset passwords', 'securelite-security' ); ?></button>
			</form>
		<?php endif; ?>
	</div>

	<div class="securelite-card">
		<h2><?php esc_html_e( 'Change a username', 'securelite-security' ); ?></h2>
		<p class="description"><?php esc_html_e( 'WordPress won’t let you rename a login from its own screens — SecureLite can. Use it to get rid of a predictable name like "admin". Renaming your own account signs you out; log back in with the new name.', 'securelite-security' ); ?></p>
		<form method="post" action="<?php echo esc_url( $post ); ?>">
			<input type="hidden" name="action" value="securelite_rename_user" />
			<?php wp_nonce_field( 'securelite_rename_user' ); ?>
			<select name="user_id">
				<?php foreach ( $ph->all_users() as $u ) : ?>
					<option value="<?php echo (int) $u['id']; ?>"><?php echo esc_html( $u['login'] . ( $u['role'] ? ' (' . $u['role'] . ')' : '' ) ); ?></option>
				<?php endforeach; ?>
			</select>
			<span style="margin:0 6px;">&rarr;</span>
			<input type="text" name="new_login" placeholder="<?php esc_attr_e( 'new username', 'securelite-security' ); ?>" autocomplete="off" />
			<button type="submit" class="button button-primary"><?php esc_html_e( 'Rename', 'securelite-security' ); ?></button>
		</form>
	</div>

	<div class="securelite-card">
		<h2><?php esc_html_e( 'Administrator accounts', 'securelite-security' ); ?></h2>
		<p class="description"><?php esc_html_e( 'Check this list for any account you do not recognize — attackers often create a hidden admin.', 'securelite-security' ); ?></p>
		<table class="widefat striped">
			<thead><tr>
				<th><?php esc_html_e( 'ID', 'securelite-security' ); ?></th>
				<th><?php esc_html_e( 'Username', 'securelite-security' ); ?></th>
				<th><?php esc_html_e( 'Email', 'securelite-security' ); ?></th>
				<th><?php esc_html_e( 'Registered', 'securelite-security' ); ?></th>
			</tr></thead>
			<tbody>
			<?php foreach ( $admins as $a ) : ?>
				<tr>
					<td><?php echo (int) $a['id']; ?></td>
					<td><strong><?php echo esc_html( $a['login'] ); ?></strong></td>
					<td><?php echo esc_html( $a['email'] ); ?></td>
					<td><?php echo esc_html( $a['registered'] ); ?></td>
				</tr>
			<?php endforeach; ?>
			</tbody>
		</table>
	</div>

	<div class="securelite-card">
		<h2><?php esc_html_e( 'Recently modified files (last 7 days)', 'securelite-security' ); ?></h2>
		<p class="description" style="max-width:78ch;"><?php esc_html_e( 'A file changed around the time of an incident is often the injection point. Changes are grouped by what owns them, because installing a plugin rewrites every file it ships and would otherwise bury the one file that matters. Uploads are skipped — use the malware scanner for those.', 'securelite-security' ); ?></p>
		<?php
		$sl_groups = isset( $recent['groups'] ) ? $recent['groups'] : array();
		if ( empty( $sl_groups ) ) :
			?>
			<p class="securelite-ok"><?php esc_html_e( 'No code files modified in the last 7 days.', 'securelite-security' ); ?></p>
		<?php else : ?>
			<table class="widefat striped">
				<thead><tr>
					<th style="width:120px;"><?php esc_html_e( 'Pattern', 'securelite-security' ); ?></th>
					<th><?php esc_html_e( 'Where', 'securelite-security' ); ?></th>
					<th style="width:150px;"><?php esc_html_e( 'Most recent', 'securelite-security' ); ?></th>
				</tr></thead>
				<tbody>
				<?php foreach ( $sl_groups as $g ) : ?>
					<tr>
						<td>
							<?php
							$sl_official_all = ! empty( $g['official_all'] );
							$sl_differs      = isset( $g['differs'] ) ? (int) $g['differs'] : 0;
							$sl_official     = isset( $g['official'] ) ? (int) $g['official'] : 0;
							$sl_remaining    = isset( $g['remaining'] ) ? (int) $g['remaining'] : (int) $g['changed'];
							$sl_whole        = ( empty( $g['bulk'] ) && ! $sl_official_all && (int) $g['changed'] === (int) $g['total'] );
							?>
							<?php if ( $sl_official_all ) : ?>
								<span class="securelite-sev"><?php esc_html_e( 'Update', 'securelite-security' ); ?></span>
							<?php elseif ( $sl_differs > 0 ) : ?>
								<span class="securelite-sev sev-2"><?php esc_html_e( 'Altered', 'securelite-security' ); ?></span>
							<?php elseif ( $sl_whole ) : ?>
								<span class="securelite-sev sev-1"><?php esc_html_e( 'Check', 'securelite-security' ); ?></span>
							<?php elseif ( empty( $g['bulk'] ) ) : ?>
								<span class="securelite-sev sev-1"><?php esc_html_e( 'Targeted', 'securelite-security' ); ?></span>
							<?php else : ?>
								<span class="securelite-sev"><?php esc_html_e( 'Bulk copy', 'securelite-security' ); ?></span>
							<?php endif; ?>
						</td>
						<td>
							<strong><?php echo esc_html( $g['label'] ); ?></strong><br />
							<span class="description">
								<?php
								printf(
									/* translators: 1: number of changed files, 2: total files in that location */
									esc_html__( '%1$d of %2$d files changed.', 'securelite-security' ),
									(int) $g['changed'],
									(int) $g['total']
								);
								echo ' ';
								if ( $sl_official_all ) {
									printf(
										/* translators: %s: release, such as "WordPress 7.1.1" */
										esc_html__( 'Every one is identical to the official %s files, so this was an update, not an edit.', 'securelite-security' ),
										esc_html( $g['release'] )
									);
								} else {
									if ( $sl_official > 0 ) {
										printf(
											/* translators: 1: number of files, 2: release, such as "WordPress 7.1.1" */
											esc_html( _n( '%1$d is identical to the official %2$s file (an update).', '%1$d are identical to the official %2$s files (an update).', $sl_official, 'securelite-security' ) ),
											(int) $sl_official,
											esc_html( $g['release'] )
										);
										echo ' ';
										printf(
											/* translators: %d: number of files still listed */
											esc_html( _n( 'The other %d is listed below.', 'The other %d are listed below.', $sl_remaining, 'securelite-security' ) ),
											(int) $sl_remaining
										);
										echo ' ';
									}
									if ( $sl_differs > 0 ) {
										printf(
											/* translators: 1: number of files, 2: release, such as "WordPress 7.1.1" */
											esc_html( _n( '%1$d file differs from the official %2$s copy, so it was edited after it was installed. Open it now.', '%1$d files differ from the official %2$s copies, so they were edited after they were installed. Open them now.', $sl_differs, 'securelite-security' ) ),
											(int) $sl_differs,
											esc_html( $g['release'] )
										);
									} elseif ( $sl_whole ) {
									esc_html_e( 'Everything here changed, but there are too few files to tell an update from an edit. Check whether you or your host changed it at that time; if not, open it.', 'securelite-security' );
									} elseif ( $sl_official > 0 && empty( $g['bulk'] ) ) {
										esc_html_e( 'Anything listed is not part of that release; check whether you or your host changed it.', 'securelite-security' );
									} elseif ( empty( $g['bulk'] ) ) {
										esc_html_e( 'Only part of this location changed — that is what an injection into existing code looks like. Worth opening.', 'securelite-security' );
									} else {
										esc_html_e( 'Nearly everything here was written at once, which is an install or an update rather than an edit.', 'securelite-security' );
									}
									if ( ! empty( $g['no_sums'] ) ) {
										echo ' ';
										esc_html_e( 'Run a malware scan and reload this page to compare these files with the official WordPress release.', 'securelite-security' );
									}
								}
								?>
							</span>
							<div style="margin-top:7px;">
								<?php foreach ( $g['samples'] as $sl_path => $sl_m ) : ?>
									<code style="display:block;word-break:break-all;font-size:11px;margin:2px 0;"><?php echo esc_html( $sl_path ); ?></code>
								<?php endforeach; ?>
								<?php if ( $sl_remaining > count( $g['samples'] ) ) : ?>
									<span class="description" style="font-size:11px;">
										<?php
										printf(
											/* translators: %d: number of further changed files not listed */
											esc_html__( '…and %d more', 'securelite-security' ),
											(int) ( $sl_remaining - count( $g['samples'] ) )
										);
										?>
									</span>
								<?php endif; ?>
							</div>
						</td>
						<td><?php echo esc_html( human_time_diff( (int) $g['newest'] ) . ' ' . __( 'ago', 'securelite-security' ) ); ?></td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table>
		<?php endif; ?>
	</div>
</div>
