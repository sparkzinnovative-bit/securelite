<?php
/**
 * Security Verification view.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

$results = State::get( 'verification_results', array() );
$error   = State::get( 'verification_error', '' );
$at      = State::get( 'verification_at', null );
$passed  = (int) State::get( 'verification_passed', 0 );
$total   = (int) State::get( 'verification_total', 0 );
$skipped = (int) State::get( 'verification_skipped', 0 );
if ( ! is_array( $results ) ) {
	$results = array();
}
$post = esc_url( admin_url( 'admin-post.php' ) );

$labels = array(
	'passed'      => array( __( 'Passed', 'securelite-agent' ), '#1d7a49', '#e5f3ea' ),
	'not_enabled' => array( __( 'Not enabled', 'securelite-agent' ), '#a8620a', '#fbf1e2' ),
	'failed'      => array( __( 'Failed', 'securelite-agent' ), '#c02f1d', '#fbeae7' ),
	'error'       => array( __( 'Skipped', 'securelite-agent' ), '#5a6472', '#eceef2' ),
);
?>
<div class="wrap securelite-wrap">
	<?php $sl_page = __( 'Verification', 'securelite-agent' ); require SECURELITE_DIR . 'admin/views/_header.php'; ?>

	<p class="description" style="max-width:72ch;">
		<?php esc_html_e( 'Run a safe attack simulation against your own site to prove each protection is live. The tests use harmless payloads, never save anything, and clean up after themselves. Results are honest — a protection only "passes" if it actually blocked the attack.', 'securelite-agent' ); ?>
	</p>

	<p>
		<form method="post" action="<?php echo $post; ?>" style="display:inline;">
			<input type="hidden" name="action" value="securelite_run_simulation" />
			<?php wp_nonce_field( 'securelite_run_simulation' ); ?>
			<button type="submit" class="button button-primary button-hero"><?php esc_html_e( 'Run Attack Simulation', 'securelite-agent' ); ?></button>
		</form>
		<?php if ( ! empty( $results ) ) : ?>
			<button type="button" class="button" onclick="window.print()" style="margin-left:8px;"><?php esc_html_e( 'Print / save report', 'securelite-agent' ); ?></button>
		<?php endif; ?>
	</p>

	<?php if ( $error ) : ?>
		<div class="notice notice-warning"><p><?php echo esc_html( $error ); ?></p></div>
	<?php endif; ?>

	<?php if ( ! empty( $results ) ) : ?>
		<?php
		$all_pass  = ( $passed === $total );
		$attention = $total - $passed;
		$fixable   = Verification::FIXABLE;
		?>
		<div class="sl-verify-hero <?php echo $all_pass ? 'is-pass' : ''; ?>">
			<?php if ( $all_pass ) : ?>
				<svg class="sl-check" viewBox="0 0 52 52" aria-hidden="true"><circle cx="26" cy="26" r="24"/><path d="M15 27l7 7 15-16"/></svg>
				<div class="sl-head"><?php esc_html_e( 'You’re fully protected', 'securelite-agent' ); ?></div>
				<div class="sl-score-big" style="color:var(--sl-ok);"><?php echo esc_html( $passed . ' / ' . $total ); ?></div>
				<p class="sl-subhead"><?php esc_html_e( 'All protections are active and blocking live attacks.', 'securelite-agent' ); ?></p>
			<?php else : ?>
				<div class="sl-score-big"><?php echo esc_html( $passed ); ?><span style="color:var(--sl-faint);font-weight:600;"> / <?php echo esc_html( $total ); ?></span></div>
				<div class="sl-head" style="font-size:16px;"><?php echo esc_html( sprintf( /* translators: %d: count */ _n( '%d protection needs attention', '%d protections need attention', $attention, 'securelite-agent' ), $attention ) ); ?></div>
				<p class="sl-subhead"><?php esc_html_e( 'Use the Enable buttons below — no settings to hunt through.', 'securelite-agent' ); ?></p>
			<?php endif; ?>
			<?php if ( $skipped > 0 ) : ?>
				<p class="sl-subhead" style="margin-top:6px;">
					<?php
					echo esc_html(
						sprintf(
							/* translators: %d: number of checks that could not run */
							_n( '%d check could not run and is not counted — see the table.', '%d checks could not run and are not counted — see the table.', $skipped, 'securelite-agent' ),
							$skipped
						)
					);
					?>
				</p>
			<?php endif; ?>
			<?php if ( $at ) : ?>
				<div class="sl-verified-line"><?php echo esc_html( sprintf( /* translators: 1: site, 2: date */ __( 'Verified for %1$s on %2$s', 'securelite-agent' ), wp_parse_url( home_url(), PHP_URL_HOST ), wp_date( 'M j, Y H:i', (int) $at ) ) ); ?></div>
			<?php endif; ?>
			<?php if ( $all_pass ) : ?>
				<button type="button" class="button button-primary" onclick="window.print()"><?php esc_html_e( 'Download verification report', 'securelite-agent' ); ?></button>
			<?php endif; ?>
		</div>

		<div class="securelite-card">
			<table class="widefat">
				<thead><tr>
					<th style="width:120px;"><?php esc_html_e( 'Result', 'securelite-agent' ); ?></th>
					<th><?php esc_html_e( 'Protection', 'securelite-agent' ); ?></th>
					<th><?php esc_html_e( 'Detail', 'securelite-agent' ); ?></th>
				</tr></thead>
				<tbody>
				<?php
				foreach ( $results as $r ) :
					$st       = isset( $labels[ $r['status'] ] ) ? $labels[ $r['status'] ] : $labels['error'];
					$can_fix  = ( 'passed' !== $r['status'] && 'error' !== $r['status'] && isset( $fixable[ $r['key'] ] ) );
					?>
					<tr class="sl-result-row">
						<td><span style="display:inline-block;font-weight:700;font-size:11px;padding:3px 11px;border-radius:999px;color:<?php echo esc_attr( $st[1] ); ?>;background:<?php echo esc_attr( $st[2] ); ?>;"><?php echo esc_html( $st[0] ); ?></span></td>
						<td><strong><?php echo esc_html( $r['label'] ); ?></strong></td>
						<td class="description">
							<?php echo esc_html( $r['detail'] ); ?>
							<?php if ( $can_fix ) : ?>
								<form method="post" action="<?php echo $post; ?>" style="display:inline;">
									<input type="hidden" name="action" value="securelite_verify_fix" />
									<input type="hidden" name="check" value="<?php echo esc_attr( $r['key'] ); ?>" />
									<?php wp_nonce_field( 'securelite_verify_fix' ); ?>
									<button type="submit" class="button sl-enable"><?php esc_html_e( 'Enable &amp; re-test', 'securelite-agent' ); ?></button>
								</form>
							<?php endif; ?>
						</td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table>
			<p class="description" style="margin-top:14px;">
				<?php esc_html_e( 'This verifies known attack patterns against your current settings. It is not a guarantee against zero-day or novel attacks, a stolen password, or a vulnerability in another plugin.', 'securelite-agent' ); ?>
			</p>
		</div>
	<?php elseif ( ! $error ) : ?>
		<div class="securelite-card">
			<p class="securelite-ok"><?php esc_html_e( 'No simulation has run yet. Click "Run Attack Simulation" to verify your protections.', 'securelite-agent' ); ?></p>
		</div>
	<?php endif; ?>
</div>
