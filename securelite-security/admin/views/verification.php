<?php
/**
 * Security Verification view.
 *
 * The finished report uses the same layout as the live run, so the page the
 * owner lands on after "Run Attack Simulation" or "Enable & re-test" looks like
 * the run they just watched — not a different screen.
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

$results = State::get( 'verification_results', array() );
$error   = State::get( 'verification_error', '' );
$at      = State::get( 'verification_at', null );
$passed  = (int) State::get( 'verification_passed', 0 );
$total   = (int) State::get( 'verification_total', 0 );
$skipped = (int) State::get( 'verification_skipped', 0 );
if ( ! is_array( $results ) ) {
	$results = array();
}
$post    = admin_url( 'admin-post.php' );
$fixable = Verification::fixable_now( $results );

$states = array(
	'passed'      => array( 'passed', __( 'Passed', 'securelite-security' ) ),
	'not_enabled' => array( 'off', __( 'Not enabled', 'securelite-security' ) ),
	'failed'      => array( 'failed', __( 'Failed', 'securelite-security' ) ),
	'error'       => array( 'error', __( 'Skipped', 'securelite-security' ) ),
);
$icons = array(
	'passed' => '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M5 10.5l3.2 3.2L15 7"/></svg>',
	'failed' => '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M6.5 6.5l7 7M13.5 6.5l-7 7"/></svg>',
	'off'    => '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M10 5.5v5.5"/><circle cx="10" cy="14.3" r=".6"/></svg>',
	'error'  => '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M6 10h8"/></svg>',
);
$svg_allowed = array(
	'svg'    => array( 'viewbox' => true, 'aria-hidden' => true ),
	'path'   => array( 'd' => true ),
	'circle' => array( 'cx' => true, 'cy' => true, 'r' => true ),
);
?>
<div class="wrap securelite-wrap">
	<?php $sl_page = __( 'Verification', 'securelite-security' ); require SECURELITE_DIR . 'admin/views/_header.php'; ?>

	<p class="description sl-no-print" style="max-width:72ch;">
		<?php esc_html_e( 'Run a safe attack simulation to prove each protection is live. Every attack runs against SecureLite\'s real rules inside WordPress, so nothing is sent to your site, nothing your host or other plugins could react to, and nothing is left behind — it is built to run on a live site. Results are honest — a protection only "passes" if it would actually refuse the attack.', 'securelite-security' ); ?>
	</p>

	<p class="sl-no-print">
		<form method="post" action="<?php echo esc_url( $post ); ?>" style="display:inline;" data-sl-sim>
			<input type="hidden" name="action" value="securelite_run_simulation" />
			<?php wp_nonce_field( 'securelite_run_simulation' ); ?>
			<button type="submit" class="button button-primary button-hero">
				<?php echo empty( $results ) ? esc_html__( 'Run Attack Simulation', 'securelite-security' ) : esc_html__( 'Run again', 'securelite-security' ); ?>
			</button>
		</form>
	</p>

	<div id="sl-sim-live" hidden></div>

	<div id="sl-sim-report">
	<?php if ( $error ) : ?>
		<div class="notice notice-warning"><p><?php echo esc_html( $error ); ?></p></div>
	<?php endif; ?>

	<?php if ( ! empty( $results ) ) : ?>
		<?php $all_pass = ( $total > 0 && $passed === $total ); ?>
		<div class="sl-sim is-static <?php echo $all_pass ? 'is-pass' : 'is-attention'; ?>">
			<div class="sl-sim-head">
				<div class="sl-sim-radar" aria-hidden="true"><svg viewBox="0 0 48 48"><path d="M24 5l15 6v11c0 10-6.5 18-15 21-8.5-3-15-11-15-21V11z"/></svg></div>
				<div class="sl-sim-heading">
					<div class="sl-sim-title">
						<?php
						if ( $all_pass ) {
							esc_html_e( 'Every attack was blocked', 'securelite-security' );
						} else {
							/* translators: 1: protections that held, 2: total */
							echo esc_html( sprintf( __( '%1$d of %2$d protections held', 'securelite-security' ), $passed, $total ) );
						}
						?>
					</div>
					<div class="sl-sim-sub">
						<?php
						if ( $at ) {
							/* translators: 1: site host, 2: date and time */
							echo esc_html( sprintf( __( 'Verified for %1$s on %2$s', 'securelite-security' ), wp_parse_url( home_url(), PHP_URL_HOST ), wp_date( 'M j, Y H:i', (int) $at ) ) );
						}
						if ( $skipped > 0 ) {
							echo ' · ' . esc_html(
								sprintf(
									/* translators: %d: number of checks that could not run */
									_n( '%d check could not run and is not counted.', '%d checks could not run and are not counted.', $skipped, 'securelite-security' ),
									$skipped
								)
							);
						}
						?>
					</div>
				</div>
				<div class="sl-sim-count"><?php echo esc_html( $passed . ' / ' . $total ); ?></div>
			</div>
			<div class="sl-sim-bar"><span style="width:100%"></span></div>
			<?php if ( count( $fixable ) > 1 ) : ?>
				<form method="post" action="<?php echo esc_url( $post ); ?>" class="sl-sim-fixall sl-no-print">
					<input type="hidden" name="action" value="securelite_verify_fix" />
					<input type="hidden" name="check" value="all" />
					<?php wp_nonce_field( 'securelite_verify_fix' ); ?>
					<span>
						<?php
						echo esc_html(
							sprintf(
								/* translators: %1$d: number of protections that can be turned on */
								__( '%1$d protections can be turned on with one click.', 'securelite-security' ),
								count( $fixable )
							)
						);
						?>
					</span>
					<button type="submit" class="button button-primary"><?php esc_html_e( 'Enable all & re-test', 'securelite-security' ); ?></button>
				</form>
			<?php endif; ?>
			<ol class="sl-sim-list">
				<?php
				foreach ( $results as $r ) :
					$st = isset( $states[ $r['status'] ] ) ? $states[ $r['status'] ] : $states['error'];
					?>
					<li class="sl-sim-row is-<?php echo esc_attr( $st[0] ); ?>" data-key="<?php echo esc_attr( $r['key'] ); ?>">
						<span class="sl-sim-icon"><?php echo wp_kses( $icons[ $st[0] ], $svg_allowed ); ?></span>
						<span class="sl-sim-text">
							<span class="sl-sim-label"><?php echo esc_html( $r['label'] ); ?></span>
							<span class="sl-sim-detail"><?php echo esc_html( Verification::display_detail( $r ) ); ?></span>
							<?php if ( in_array( $r['key'], $fixable, true ) ) : ?>
								<form method="post" action="<?php echo esc_url( $post ); ?>" class="sl-sim-fix sl-no-print">
									<input type="hidden" name="action" value="securelite_verify_fix" />
									<input type="hidden" name="check" value="<?php echo esc_attr( $r['key'] ); ?>" />
									<?php wp_nonce_field( 'securelite_verify_fix' ); ?>
									<button type="submit" class="button sl-enable"><?php esc_html_e( 'Enable & re-test', 'securelite-security' ); ?></button>
								</form>
							<?php elseif ( 'uploads_exec' === $r['key'] && 'failed' === $r['status'] ) : ?>
								<a class="button sl-no-print" href="<?php echo esc_url( admin_url( 'admin.php?page=securelite#securelite-uploads-protection' ) ); ?>"><?php esc_html_e( 'Show the rule to add', 'securelite-security' ); ?></a>
								<?php $sl_help = Support::help_line( 'server' ); ?>
								<?php if ( '' !== $sl_help ) : ?>
									<span class="sl-help-line sl-no-print"><?php echo wp_kses( $sl_help, Support::HELP_KSES ); ?></span>
								<?php endif; ?>
							<?php endif; ?>
						</span>
						<span class="sl-sim-chip"><?php echo esc_html( $st[1] ); ?></span>
					</li>
				<?php endforeach; ?>
			</ol>
			<div class="sl-sim-actions sl-no-print">
				<button type="button" class="button" onclick="window.print()"><?php esc_html_e( 'Print / save report', 'securelite-security' ); ?></button>
			</div>
		</div>
		<?php if ( $all_pass && Verification::review_should_ask() ) : ?>
			<p class="sl-help-line sl-review-ask sl-no-print">
				<?php esc_html_e( 'Glad SecureLite is working for you? A short review on WordPress.org helps other site owners find it.', 'securelite-security' ); ?>
				<a href="<?php echo esc_url( Verification::review_url( 'leave' ) ); ?>" target="_blank" rel="noopener noreferrer" data-sl-review-answer><?php esc_html_e( 'Leave a review', 'securelite-security' ); ?></a>
				&middot;
				<a href="<?php echo esc_url( Verification::review_url( 'dismiss' ) ); ?>"><?php esc_html_e( 'Not now', 'securelite-security' ); ?></a>
			</p>
		<?php endif; ?>
		<p class="description sl-sim-scope" style="max-width:900px;"><?php echo esc_html( Verification::scope_text() ); ?></p>
		<p class="description" style="max-width:900px;">
			<?php esc_html_e( 'This verifies known attack patterns against your current settings. It is not a guarantee against zero-day or novel attacks, a stolen password, or a vulnerability in another plugin.', 'securelite-security' ); ?>
		</p>
	<?php elseif ( ! $error ) : ?>
		<div class="securelite-card">
			<p class="securelite-ok"><?php esc_html_e( 'No simulation has run yet. Click "Run Attack Simulation" to verify your protections.', 'securelite-security' ); ?></p>
		</div>
	<?php endif; ?>
	</div><!-- #sl-sim-report -->
</div>
