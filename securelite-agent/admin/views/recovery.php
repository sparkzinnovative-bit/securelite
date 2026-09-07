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
	<?php $sl_page = __( 'Recovery', 'securelite-agent' ); require SECURELITE_DIR . 'admin/views/_header.php'; ?>

	<?php if ( 'logout' === $status ) : ?>
		<div class="notice notice-success"><p><?php echo esc_html( sprintf( /* translators: %s: count */ __( 'Logged out %s other user session(s).', 'securelite-agent' ), $msg ) ); ?></p></div>
	<?php elseif ( 'reset' === $status ) : ?>
		<div class="notice notice-success"><p><?php echo esc_html( sprintf( /* translators: %s: count */ __( 'Reset %s password(s). Those users must use "Lost your password?" to set a new one.', 'securelite-agent' ), $msg ) ); ?></p></div>
	<?php elseif ( 'renamed' === $status ) : ?>
		<div class="notice notice-success"><p><?php echo esc_html( sprintf( /* translators: %s: new login */ __( 'Username changed to "%s". If you renamed your own account, sign in again with the new name.', 'securelite-agent' ), $msg ) ); ?></p></div>
	<?php elseif ( 'error' === $status ) : ?>
		<div class="notice notice-error"><p><?php echo esc_html( $msg ? $msg : __( 'Something went wrong.', 'securelite-agent' ) ); ?></p></div>
	<?php endif; ?>

	<p class="description" style="max-width:70ch;">
		<?php esc_html_e( 'Use these tools during or right after a compromise. They are destructive by design — read each one before clicking. Your own session and password are never affected by the actions below.', 'securelite-agent' ); ?>
	</p>

	<div class="securelite-card">
		<h2><?php esc_html_e( 'Evict intruders', 'securelite-agent' ); ?></h2>

		<h3><?php esc_html_e( '1. Force-log-out all other sessions', 'securelite-agent' ); ?></h3>
		<p class="description"><?php esc_html_e( 'Destroys every logged-in session except yours. Instantly kicks out anyone using a stolen login cookie.', 'securelite-agent' ); ?></p>
		<form method="post" action="<?php echo $post; ?>" style="margin-bottom:22px;">
			<input type="hidden" name="action" value="securelite_logout_all" />
			<?php wp_nonce_field( 'securelite_logout_all' ); ?>
			<button type="submit" class="button button-primary"><?php esc_html_e( 'Log out all other sessions', 'securelite-agent' ); ?></button>
		</form>

		<h3><?php esc_html_e( '2. Regenerate secret keys &amp; salts', 'securelite-agent' ); ?></h3>
		<p class="description"><?php esc_html_e( 'Rewrites the keys/salts in wp-config.php (a backup is made first). This invalidates EVERY login cookie site-wide — including yours — so everyone, including you, must log in again. Use this if you suspect cookies were stolen.', 'securelite-agent' ); ?></p>
		<form method="post" action="<?php echo $post; ?>" onsubmit="return confirm('<?php echo esc_js( __( 'This logs everyone out (including you) and you will need to sign in again. Continue?', 'securelite-agent' ) ); ?>');" style="margin-bottom:22px;">
			<input type="hidden" name="action" value="securelite_regen_salts" />
			<?php wp_nonce_field( 'securelite_regen_salts' ); ?>
			<button type="submit" class="button sl-danger"><?php esc_html_e( 'Regenerate keys &amp; salts', 'securelite-agent' ); ?></button>
		</form>

		<h3><?php esc_html_e( '3. Reset passwords', 'securelite-agent' ); ?></h3>
		<p class="description"><?php esc_html_e( 'Sets a new random password for the selected users (never your own). They will need "Lost your password?" to regain access. Resetting administrators first shuts out any account the attacker controls.', 'securelite-agent' ); ?></p>
		<form method="post" action="<?php echo $post; ?>" onsubmit="return confirm('<?php echo esc_js( __( 'Reset passwords now? Affected users will be locked out until they reset.', 'securelite-agent' ) ); ?>');">
			<input type="hidden" name="action" value="securelite_reset_pw" />
			<?php wp_nonce_field( 'securelite_reset_pw' ); ?>
			<select name="scope">
				<option value="admins"><?php esc_html_e( 'All administrators (except me)', 'securelite-agent' ); ?></option>
				<option value="all"><?php esc_html_e( 'All users (except me)', 'securelite-agent' ); ?></option>
			</select>
			<button type="submit" class="button sl-danger"><?php esc_html_e( 'Reset passwords', 'securelite-agent' ); ?></button>
		</form>
	</div>

	<div class="securelite-card">
		<h2><?php esc_html_e( 'Change a username', 'securelite-agent' ); ?></h2>
		<p class="description"><?php esc_html_e( 'WordPress won’t let you rename a login from its own screens — SecureLite can. Use it to get rid of a predictable name like "admin". Renaming your own account signs you out; log back in with the new name.', 'securelite-agent' ); ?></p>
		<form method="post" action="<?php echo $post; ?>">
			<input type="hidden" name="action" value="securelite_rename_user" />
			<?php wp_nonce_field( 'securelite_rename_user' ); ?>
			<select name="user_id">
				<?php foreach ( $ph->all_users() as $u ) : ?>
					<option value="<?php echo (int) $u['id']; ?>"><?php echo esc_html( $u['login'] . ( $u['role'] ? ' (' . $u['role'] . ')' : '' ) ); ?></option>
				<?php endforeach; ?>
			</select>
			<span style="margin:0 6px;">&rarr;</span>
			<input type="text" name="new_login" placeholder="<?php esc_attr_e( 'new username', 'securelite-agent' ); ?>" autocomplete="off" />
			<button type="submit" class="button button-primary"><?php esc_html_e( 'Rename', 'securelite-agent' ); ?></button>
		</form>
	</div>

	<div class="securelite-card">
		<h2><?php esc_html_e( 'Administrator accounts', 'securelite-agent' ); ?></h2>
		<p class="description"><?php esc_html_e( 'Check this list for any account you do not recognize — attackers often create a hidden admin.', 'securelite-agent' ); ?></p>
		<table class="widefat striped">
			<thead><tr>
				<th><?php esc_html_e( 'ID', 'securelite-agent' ); ?></th>
				<th><?php esc_html_e( 'Username', 'securelite-agent' ); ?></th>
				<th><?php esc_html_e( 'Email', 'securelite-agent' ); ?></th>
				<th><?php esc_html_e( 'Registered', 'securelite-agent' ); ?></th>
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
		<h2><?php esc_html_e( 'Recently modified files (last 7 days)', 'securelite-agent' ); ?></h2>
		<p class="description" style="max-width:78ch;"><?php esc_html_e( 'A file changed around the time of an incident is often the injection point. Changes are grouped by what owns them, because installing a plugin rewrites every file it ships and would otherwise bury the one file that matters. Uploads are skipped — use the malware scanner for those.', 'securelite-agent' ); ?></p>
		<?php
		$sl_groups = isset( $recent['groups'] ) ? $recent['groups'] : array();
		if ( empty( $sl_groups ) ) :
			?>
			<p class="securelite-ok"><?php esc_html_e( 'No code files modified in the last 7 days.', 'securelite-agent' ); ?></p>
		<?php else : ?>
			<table class="widefat striped">
				<thead><tr>
					<th style="width:120px;"><?php esc_html_e( 'Pattern', 'securelite-agent' ); ?></th>
					<th><?php esc_html_e( 'Where', 'securelite-agent' ); ?></th>
					<th style="width:150px;"><?php esc_html_e( 'Most recent', 'securelite-agent' ); ?></th>
				</tr></thead>
				<tbody>
				<?php foreach ( $sl_groups as $g ) : ?>
					<tr>
						<td>
							<?php if ( empty( $g['bulk'] ) ) : ?>
								<span class="securelite-sev sev-1"><?php esc_html_e( 'Targeted', 'securelite-agent' ); ?></span>
							<?php else : ?>
								<span class="securelite-sev"><?php esc_html_e( 'Bulk copy', 'securelite-agent' ); ?></span>
							<?php endif; ?>
						</td>
						<td>
							<strong><?php echo esc_html( $g['label'] ); ?></strong><br />
							<span class="description">
								<?php
								printf(
									/* translators: 1: number of changed files, 2: total files in that location */
									esc_html__( '%1$d of %2$d files changed.', 'securelite-agent' ),
									(int) $g['changed'],
									(int) $g['total']
								);
								echo ' ';
								if ( empty( $g['bulk'] ) ) {
									esc_html_e( 'Only part of this location changed — that is what an injection into existing code looks like. Worth opening.', 'securelite-agent' );
								} else {
									esc_html_e( 'Nearly everything here was written at once, which is an install or an update rather than an edit.', 'securelite-agent' );
								}
								?>
							</span>
							<div style="margin-top:7px;">
								<?php foreach ( $g['samples'] as $sl_path => $sl_m ) : ?>
									<code style="display:block;word-break:break-all;font-size:11px;margin:2px 0;"><?php echo esc_html( $sl_path ); ?></code>
								<?php endforeach; ?>
								<?php if ( (int) $g['changed'] > count( $g['samples'] ) ) : ?>
									<span class="description" style="font-size:11px;">
										<?php
										printf(
											/* translators: %d: number of further changed files not listed */
											esc_html__( '…and %d more', 'securelite-agent' ),
											(int) $g['changed'] - count( $g['samples'] )
										);
										?>
									</span>
								<?php endif; ?>
							</div>
						</td>
						<td><?php echo esc_html( human_time_diff( (int) $g['newest'] ) . ' ' . __( 'ago', 'securelite-agent' ) ); ?></td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table>
		<?php endif; ?>
	</div>
</div>
