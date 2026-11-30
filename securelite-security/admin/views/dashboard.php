<?php
/**
 * Dashboard view.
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

$score        = State::get( 'posture_score', null );
$findings     = State::get( 'posture_findings', array() );
$last_hb      = State::get( 'posture_scanned_at', null );
$last_changes = State::get( 'integrity_last_changes', array() );
$pending      = Queue::pending();

$rl_on        = securelite_setting( 'rate_limit', 1 );
$rl_mode      = ( 'monitor' === securelite_setting( 'rate_mode', 'block' ) ) ? 'monitor' : 'block';
$rl_recent    = State::get( 'rate_recent', array() );
if ( ! is_array( $rl_recent ) ) {
	$rl_recent = array();
}

$fw_on        = securelite_setting( 'firewall' );
$fw_mode      = ( 'block' === securelite_setting( 'firewall_mode', 'block' ) ) ? 'block' : 'monitor';
$fw_recent    = State::get( 'firewall_recent', array() );
if ( ! is_array( $fw_recent ) ) {
	$fw_recent = array();
}

$mal_on       = securelite_setting( 'malware_scan', 1 );
$mal_findings = State::get( 'malware_findings', array() );
$mal_at       = State::get( 'malware_scanned_at', null );
$mal_files    = State::get( 'malware_scanned_files', null );
$mal_partial  = (bool) State::get( 'malware_scan_partial', false );
$mal_core     = State::get( 'malware_core', array() );
$mal_verified = State::get( 'malware_verified', array() );
if ( ! is_array( $mal_core ) ) {
	$mal_core = array();
}
if ( ! is_array( $mal_verified ) ) {
	$mal_verified = array();
}
if ( ! is_array( $mal_findings ) ) {
	$mal_findings = array();
}
$scan_done    = isset( $_GET['sl_scan'] ) && 'done' === $_GET['sl_scan']; // phpcs:ignore WordPress.Security.NonceVerification

$hardening    = new Hardening();
$uploads_safe = $hardening->is_protected();
// The Attack Simulation measures the server itself, so a block in the host's
// own configuration (which SecureLite cannot read) still counts.
$uploads_state = Hardening::uploads_state( $uploads_safe, State::get( 'verification_results', array() ) );
$uploads_at    = (int) State::get( 'verification_at', 0 );
$uploads_rel  = Paths::relative( Paths::uploads() );
$hard_status  = isset( $_GET['sl_hardening'] ) ? sanitize_key( wp_unslash( $_GET['sl_hardening'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification
$hard_msg     = get_transient( 'securelite_hardening_msg' );
if ( $hard_msg ) {
	delete_transient( 'securelite_hardening_msg' );
}

$score_class = 'good';
$ring_color  = '#16a34a';
$grade       = array( __( 'Good', 'securelite-security' ), '#16a34a', '#e8f6ee' );
if ( null !== $score ) {
	if ( $score < 60 ) {
		$score_class = 'bad';
		$ring_color  = '#dc2626';
		$grade       = array( __( 'At risk', 'securelite-security' ), '#dc2626', '#fdeaea' );
	} elseif ( $score < 85 ) {
		$score_class = 'warn';
		$ring_color  = '#c2740a';
		$grade       = array( __( 'Fair', 'securelite-security' ), '#c2740a', '#fdf3e2' );
	}
} else {
	$ring_color = '#8a97a5';
	$grade      = array( __( 'Not scanned', 'securelite-security' ), '#8a97a5', '#f0f2f4' );
}
$sl_circ   = 2 * M_PI * 54;
$sl_offset = ( null === $score ) ? $sl_circ : $sl_circ * ( 1 - ( max( 0, min( 100, (int) $score ) ) / 100 ) );
?>
<div class="wrap securelite-wrap">
	<?php $sl_page = __( 'Dashboard', 'securelite-security' ); require SECURELITE_DIR . 'admin/views/_header.php'; ?>

	<div class="securelite-grid">
		<div class="securelite-card sl-score-card">
			<div class="sl-ring">
				<svg viewBox="0 0 132 132">
					<circle class="sl-ring-bg" cx="66" cy="66" r="54"></circle>
					<circle class="sl-ring-fg" cx="66" cy="66" r="54" stroke="<?php echo esc_attr( $ring_color ); ?>" stroke-dasharray="<?php echo esc_attr( round( $sl_circ, 2 ) ); ?>" stroke-dashoffset="<?php echo esc_attr( round( $sl_offset, 2 ) ); ?>"></circle>
				</svg>
				<div class="sl-ring-num">
					<b style="color:<?php echo esc_attr( $ring_color ); ?>;"><?php echo null === $score ? '&mdash;' : esc_html( (int) $score ); ?></b>
					<small><?php esc_html_e( '/ 100', 'securelite-security' ); ?></small>
				</div>
			</div>
			<div class="sl-score-label"><?php esc_html_e( 'Security posture', 'securelite-security' ); ?></div>
			<span class="sl-grade" style="color:<?php echo esc_attr( $grade[1] ); ?>;background:<?php echo esc_attr( $grade[2] ); ?>;"><?php echo esc_html( $grade[0] ); ?></span>
		</div>

		<div class="securelite-card">
			<h2><?php esc_html_e( 'Agent status', 'securelite-security' ); ?></h2>
			<p>
				<strong><?php esc_html_e( 'Mode:', 'securelite-security' ); ?></strong>
				<?php esc_html_e( 'Local only — no data leaves this site', 'securelite-security' ); ?>
			</p>
			<p>
				<strong><?php esc_html_e( 'Last posture scan:', 'securelite-security' ); ?></strong>
				<?php echo $last_hb ? esc_html( human_time_diff( $last_hb ) . ' ' . __( 'ago', 'securelite-security' ) ) : esc_html__( 'never', 'securelite-security' ); ?>
			</p>
			<p><strong><?php esc_html_e( 'Events logged:', 'securelite-security' ); ?></strong> <?php echo esc_html( $pending ); ?></p>
		</div>
	</div>

	<?php
	// Scored findings drive the number. Advisories are shown separately and
	// never move it — see Posture's class docblock.
	$sl_scored     = array();
	$sl_advisories = array();
	foreach ( (array) $findings as $sl_f ) {
		if ( empty( $sl_f['scored'] ) ) {
			$sl_advisories[] = $sl_f;
		} else {
			$sl_scored[] = $sl_f;
		}
	}
	?>
	<div class="securelite-card">
		<h2><?php esc_html_e( 'Posture findings', 'securelite-security' ); ?></h2>
		<?php if ( empty( $sl_scored ) ) : ?>
			<p class="securelite-ok"><?php esc_html_e( 'Everything under your control is set correctly.', 'securelite-security' ); ?></p>
		<?php else : ?>
			<table class="widefat striped">
				<thead><tr>
					<th><?php esc_html_e( 'Severity', 'securelite-security' ); ?></th>
					<th><?php esc_html_e( 'Finding', 'securelite-security' ); ?></th>
					<th><?php esc_html_e( 'Recommended fix', 'securelite-security' ); ?></th>
				</tr></thead>
				<tbody>
				<?php
				$fix_actions = array( 'file_edit', 'xmlrpc' );
				foreach ( $sl_scored as $f ) :
					?>
					<tr>
						<td><span class="securelite-sev sev-<?php echo (int) $f['severity']; ?>"><?php echo 2 === (int) $f['severity'] ? esc_html__( 'High', 'securelite-security' ) : esc_html__( 'Medium', 'securelite-security' ); ?></span></td>
						<td><?php echo esc_html( $f['message'] ); ?></td>
						<td>
							<?php echo esc_html( $f['fix'] ); ?>
							<?php if ( in_array( $f['id'], $fix_actions, true ) ) : ?>
								<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline;">
									<input type="hidden" name="action" value="securelite_posture_fix" />
									<input type="hidden" name="fix" value="<?php echo esc_attr( $f['id'] ); ?>" />
									<?php wp_nonce_field( 'securelite_posture_fix' ); ?>
									<button type="submit" class="button sl-enable"><?php esc_html_e( 'Fix now', 'securelite-security' ); ?></button>
								</form>
							<?php elseif ( 'admin_user' === $f['id'] ) : ?>
								<a class="button sl-enable" href="<?php echo esc_url( admin_url( 'admin.php?page=securelite-recovery' ) ); ?>" style="text-decoration:none;"><?php esc_html_e( 'Rename user', 'securelite-security' ); ?></a>
							<?php endif; ?>
						</td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table>
		<?php endif; ?>
	</div>

	<?php if ( ! empty( $sl_advisories ) ) : ?>
		<div class="securelite-card">
			<h2><?php esc_html_e( 'Recommended improvements', 'securelite-security' ); ?></h2>
			<p class="description" style="max-width:74ch;">
				<?php esc_html_e( 'Worth doing when you get the chance. These do not affect your posture score — they depend on your host or on a decision about what to remove, and a score you can never clear is a score you stop reading.', 'securelite-security' ); ?>
			</p>
			<table class="widefat striped">
				<thead><tr>
					<th style="width:110px;"><?php esc_html_e( 'Type', 'securelite-security' ); ?></th>
					<th><?php esc_html_e( 'Observation', 'securelite-security' ); ?></th>
					<th><?php esc_html_e( 'Suggestion', 'securelite-security' ); ?></th>
				</tr></thead>
				<tbody>
				<?php foreach ( $sl_advisories as $a ) : ?>
					<tr>
						<td><span class="securelite-sev"><?php esc_html_e( 'Advisory', 'securelite-security' ); ?></span></td>
						<td><?php echo esc_html( $a['message'] ); ?></td>
						<td class="description">
							<?php echo esc_html( $a['fix'] ); ?>
							<?php if ( ! empty( $a['link']['url'] ) ) : ?>
								<a href="<?php echo esc_url( $a['link']['url'] ); ?>"><?php echo esc_html( $a['link']['label'] ); ?></a>
							<?php endif; ?>
						</td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table>
		</div>
	<?php endif; ?>

	<div class="securelite-card">
		<h2><?php esc_html_e( 'Malware scan', 'securelite-security' ); ?></h2>

		<?php if ( $scan_done ) : ?>
			<div class="notice notice-success inline"><p><?php esc_html_e( 'Scan complete.', 'securelite-security' ); ?></p></div>
		<?php endif; ?>

		<p>
			<strong><?php esc_html_e( 'Last scan:', 'securelite-security' ); ?></strong>
			<?php echo $mal_at ? esc_html( human_time_diff( (int) $mal_at ) . ' ' . __( 'ago', 'securelite-security' ) ) : esc_html__( 'never', 'securelite-security' ); ?>
			<?php if ( null !== $mal_files ) : ?>
				<span class="description">(<?php echo esc_html( sprintf( /* translators: %d: file count */ __( '%d files scanned', 'securelite-security' ), (int) $mal_files ) ); ?>)</span>
			<?php endif; ?>
		</p>

		<?php if ( $mal_at && ! empty( $mal_core['status'] ) ) : ?>
			<p>
				<strong><?php esc_html_e( 'WordPress core:', 'securelite-security' ); ?></strong>
				<?php
				if ( 'ok' !== $mal_core['status'] ) {
					esc_html_e( 'could not be compared with the official release (WordPress.org unreachable, or a development version). Core folders were not checked.', 'securelite-security' );
				} elseif ( empty( $mal_core['problems'] ) ) {
					echo esc_html(
						sprintf(
							/* translators: 1: number of files, 2: WordPress version */
							__( 'all %1$d files match the official WordPress %2$s release, and no files were added to core folders.', 'securelite-security' ),
							(int) $mal_core['checked'],
							$mal_core['version']
						)
					);
				} else {
					echo esc_html(
						sprintf(
							/* translators: 1: number of findings, 2: WordPress version */
							_n( '%1$d finding when compared with the official WordPress %2$s release — listed below.', '%1$d findings when compared with the official WordPress %2$s release — listed below.', (int) $mal_core['problems'], 'securelite-security' ),
							(int) $mal_core['problems'],
							$mal_core['version']
						)
					);
				}
				?>
			</p>
		<?php endif; ?>

		<?php if ( ! empty( $mal_verified['cleared'] ) ) : ?>
			<p class="description">
				<?php
				echo esc_html(
					sprintf(
						/* translators: %d: number of files */
						_n( '%d plugin file matched a pattern but is identical to the official WordPress.org release, so it is not listed.', '%d plugin files matched a pattern but are identical to the official WordPress.org release, so they are not listed.', (int) $mal_verified['cleared'], 'securelite-security' ),
						(int) $mal_verified['cleared']
					)
				);
				?>
			</p>
		<?php endif; ?>

		<?php if ( $mal_partial ) : ?>
			<div class="notice notice-warning inline"><p><?php esc_html_e( 'The last scan stopped at its time or file limit before reaching every file. Run it again; results are not a full all-clear.', 'securelite-security' ); ?></p></div>
		<?php endif; ?>

		<?php if ( empty( $mal_findings ) ) : ?>
			<p class="securelite-ok"><?php echo $mal_at ? esc_html__( 'No malware signatures detected.', 'securelite-security' ) : esc_html__( 'Run a scan to check your files.', 'securelite-security' ); ?></p>
		<?php else : ?>
			<table class="widefat striped">
				<thead><tr>
					<th><?php esc_html_e( 'Severity', 'securelite-security' ); ?></th>
					<th><?php esc_html_e( 'Location (file or database)', 'securelite-security' ); ?></th>
					<th><?php esc_html_e( 'Why it was flagged', 'securelite-security' ); ?></th>
				</tr></thead>
				<tbody>
				<?php foreach ( $mal_findings as $f ) : ?>
					<tr>
						<td><span class="securelite-sev sev-<?php echo (int) $f['severity']; ?>"><?php echo 2 === (int) $f['severity'] ? esc_html__( 'Critical', 'securelite-security' ) : esc_html__( 'Suspicious', 'securelite-security' ); ?></span></td>
						<td><code style="word-break:break-all;"><?php echo esc_html( $f['path'] ); ?></code><?php echo ! empty( $f['line'] ) ? esc_html( ':' . (int) $f['line'] ) : ''; ?></td>
						<td><?php echo esc_html( implode( ', ', (array) $f['rules'] ) ); ?></td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table>
			<p class="description"><?php esc_html_e( 'Heuristic matches can include false positives (some legitimate plugins use these functions). Review each file before acting — SecureLite never deletes files automatically.', 'securelite-security' ); ?></p>
		<?php endif; ?>

		<?php if ( $mal_on ) : ?>
			<p>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline;" data-sl-scan
					data-sl-busy="<?php esc_attr_e( 'Scanning…', 'securelite-security' ); ?>"
					data-sl-status="<?php esc_attr_e( 'Checking WordPress core against the official release, then plugins, themes and the database. This can take up to a minute — keep this page open.', 'securelite-security' ); ?>"
					data-sl-elapsed="<?php /* translators: %d: seconds */ esc_attr_e( '%d s elapsed', 'securelite-security' ); ?>">
					<input type="hidden" name="action" value="securelite_scan_now" />
					<?php wp_nonce_field( 'securelite_scan_now' ); ?>
					<button type="submit" class="button button-primary"><?php esc_html_e( 'Scan now', 'securelite-security' ); ?></button>
				</form>
				<span class="description sl-scan-status" role="status" aria-live="polite" style="margin-left:8px;"><?php esc_html_e( 'A full scan usually takes a few seconds.', 'securelite-security' ); ?></span>
			</p>
		<?php else : ?>
			<p class="description"><?php esc_html_e( 'Malware scanning is disabled. Enable it in Settings > Hardening.', 'securelite-security' ); ?></p>
		<?php endif; ?>
	</div>
	<?php if ( ! empty( $mal_findings ) ) : ?>
		<?php $sl_help = Support::help_line( 'malware' ); ?>
		<?php if ( '' !== $sl_help ) : ?>
			<p class="sl-help-line sl-help-below"><?php echo wp_kses( $sl_help, Support::HELP_KSES ); ?></p>
		<?php endif; ?>
	<?php endif; ?>

	<?php
	$st      = Server_Time::summary( 1 );
	$st_days = 1;
	if ( $st['samples'] < 20 ) {
		$st      = Server_Time::summary( 7 );
		$st_days = 7;
	}
	$st_names = array(
		'person'      => __( 'People', 'securelite-security' ),
		'logged_in'   => __( 'Logged-in users', 'securelite-security' ),
		'search_bot'  => __( 'Search engines', 'securelite-security' ),
		'ai_bot'      => __( 'AI scrapers', 'securelite-security' ),
		'other_bot'   => __( 'Other bots and scripts', 'securelite-security' ),
		'turned_away' => __( 'Turned away by SecureLite', 'securelite-security' ),
	);
	$st_kinds = array(
		'page'    => __( 'Pages', 'securelite-security' ),
		'search'  => __( 'Searches', 'securelite-security' ),
		'404'     => __( 'Pages not found (404)', 'securelite-security' ),
		'feed'    => __( 'Feeds', 'securelite-security' ),
		'login'   => __( 'Login page', 'securelite-security' ),
		'comment' => __( 'Comment posts', 'securelite-security' ),
		'xmlrpc'  => __( 'XML-RPC', 'securelite-security' ),
		'ajax'    => __( 'admin-ajax', 'securelite-security' ),
		'rest'    => __( 'REST API', 'securelite-security' ),
		'cron'    => __( 'Scheduled tasks (cron)', 'securelite-security' ),
		'admin'   => __( 'Admin screens', 'securelite-security' ),
	);
	$st_total = max( 1, (int) $st['ms'] );
	?>
	<div class="securelite-card">
		<h2><?php esc_html_e( 'Where your server time went', 'securelite-security' ); ?></h2>
		<?php if ( $st['samples'] < 20 ) : ?>
			<p class="description">
				<?php
				echo esc_html(
					sprintf(
						/* translators: %d: number of requests measured so far */
						_n( 'Collecting: %d request measured so far. This fills in as visitors arrive.', 'Collecting: %d requests measured so far. This fills in as visitors arrive.', (int) $st['samples'], 'securelite-security' ),
						(int) $st['samples']
					)
				);
				?>
			</p>
		<?php else : ?>
			<p class="description">
				<?php
				echo esc_html(
					1 === $st_days
						/* translators: %d: requests measured */
						? sprintf( __( 'Today, from %d measured requests.', 'securelite-security' ), (int) $st['samples'] )
						/* translators: %d: requests measured */
						: sprintf( __( 'Last 7 days, from %d measured requests.', 'securelite-security' ), (int) $st['samples'] )
				);
				?>
			</p>
			<table class="widefat striped">
				<thead><tr><th><?php esc_html_e( 'Who used it', 'securelite-security' ); ?></th><th><?php esc_html_e( 'Share of server time', 'securelite-security' ); ?></th></tr></thead>
				<tbody>
				<?php foreach ( $st['by_sender'] as $st_k => $st_ms ) : ?>
					<?php
					if ( $st_ms <= 0 ) {
						continue;
					}
					$st_pct = (int) round( 100 * $st_ms / $st_total );
					?>
					<tr><td><?php echo esc_html( $st_names[ $st_k ] ); ?></td><td><span style="display:inline-block;height:8px;border-radius:4px;background:#1d7a49;vertical-align:middle;width:<?php echo (int) max( 2, $st_pct ); ?>px;max-width:100px"></span> <?php echo esc_html( max( 1, $st_pct ) . '%' ); ?></td></tr>
				<?php endforeach; ?>
				</tbody>
			</table>
			<table class="widefat striped" style="margin-top:10px">
				<thead><tr><th><?php esc_html_e( 'Kind of request', 'securelite-security' ); ?></th><th><?php esc_html_e( 'Share', 'securelite-security' ); ?></th><th><?php esc_html_e( 'Average time', 'securelite-security' ); ?></th><th><?php esc_html_e( 'Average queries', 'securelite-security' ); ?></th></tr></thead>
				<tbody>
				<?php foreach ( array_slice( $st['by_kind'], 0, 5, true ) as $st_k => $st_r ) : ?>
					<tr>
						<td><?php echo esc_html( isset( $st_kinds[ $st_k ] ) ? $st_kinds[ $st_k ] : $st_k ); ?></td>
						<td><?php echo esc_html( max( 1, (int) round( 100 * $st_r['ms'] / $st_total ) ) . '%' ); ?></td>
						<td><?php echo esc_html( (int) round( $st_r['ms'] / max( 1, $st_r['n'] ) ) . ' ms' ); ?></td>
						<td><?php echo esc_html( (int) round( $st_r['queries'] / max( 1, $st_r['n'] ) ) ); ?></td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table>
			<?php if ( $st['by_sender']['ai_bot'] / $st_total >= 0.25 ) : ?>
				<p><strong><?php esc_html_e( 'AI scrapers are a large share.', 'securelite-security' ); ?></strong> <?php esc_html_e( 'If your site is on Cloudflare, its free plan can block AI crawlers before they reach your server (Security, then Bots).', 'securelite-security' ); ?></p>
			<?php endif; ?>
		<?php endif; ?>
		<p class="description"><?php esc_html_e( 'Measured on one request in 20 that reaches WordPress. Pages answered by a page cache or a CDN such as Cloudflare, and load outside WordPress, are not seen here. Nothing about these requests leaves your site.', 'securelite-security' ); ?></p>
	</div>

	<div class="securelite-card">
		<h2><?php esc_html_e( 'Rate limiting', 'securelite-security' ); ?></h2>
		<p>
			<strong><?php esc_html_e( 'Status:', 'securelite-security' ); ?></strong>
			<?php if ( ! $rl_on ) : ?>
				<span class="securelite-sev sev-1"><?php esc_html_e( 'Disabled', 'securelite-security' ); ?></span>
			<?php elseif ( 'block' === $rl_mode ) : ?>
				<span class="securelite-sev sev-0" style="background:#e5f3ea;color:#1d7a49;padding:2px 8px;border-radius:999px;"><?php esc_html_e( 'Blocking floods', 'securelite-security' ); ?></span>
			<?php else : ?>
				<span class="securelite-sev sev-1" style="background:#fbf1e2;color:#a8620a;padding:2px 8px;border-radius:999px;"><?php esc_html_e( 'Watch only (not blocking)', 'securelite-security' ); ?></span>
			<?php endif; ?>
			<?php if ( $rl_on ) : ?>
				<span class="description"><?php echo esc_html( sprintf( /* translators: 1: request count, 2: seconds */ __( '(limit: %1$d requests / %2$ds per IP)', 'securelite-security' ), (int) securelite_setting( 'rate_max', 120 ), (int) securelite_setting( 'rate_window', 60 ) ) ); ?></span>
			<?php endif; ?>
		</p>
		<?php if ( empty( $rl_recent ) ) : ?>
			<p class="securelite-ok"><?php esc_html_e( 'No IPs have hit the rate limit.', 'securelite-security' ); ?></p>
		<?php else : ?>
			<table class="widefat striped">
				<thead><tr>
					<th><?php esc_html_e( 'When', 'securelite-security' ); ?></th>
					<th><?php esc_html_e( 'IP', 'securelite-security' ); ?></th>
					<th><?php esc_html_e( 'Requests in window', 'securelite-security' ); ?></th>
				</tr></thead>
				<tbody>
				<?php foreach ( $rl_recent as $r ) : ?>
					<tr>
						<td><?php echo esc_html( isset( $r['at'] ) ? human_time_diff( (int) $r['at'] ) . ' ' . __( 'ago', 'securelite-security' ) : '—' ); ?></td>
						<td><?php echo esc_html( isset( $r['ip'] ) ? $r['ip'] : '' ); ?></td>
						<td><?php echo esc_html( isset( $r['count'] ) ? (int) $r['count'] : '' ); ?></td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table>
		<?php endif; ?>
		<p class="description"><?php esc_html_e( 'A plugin can only throttle after WordPress starts loading. For large volumetric attacks, add Cloudflare or server-level rate limiting in front of the site.', 'securelite-security' ); ?></p>
	</div>

	<div class="securelite-card">
		<h2><?php esc_html_e( 'Firewall', 'securelite-security' ); ?></h2>
		<p>
			<strong><?php esc_html_e( 'Status:', 'securelite-security' ); ?></strong>
			<?php if ( ! $fw_on ) : ?>
				<span class="securelite-sev sev-1"><?php esc_html_e( 'Disabled', 'securelite-security' ); ?></span>
			<?php elseif ( 'block' === $fw_mode ) : ?>
				<span class="securelite-sev sev-0" style="background:#e5f3ea;color:#1d7a49;padding:2px 8px;border-radius:999px;"><?php esc_html_e( 'Blocking', 'securelite-security' ); ?></span>
			<?php else : ?>
				<span class="securelite-sev sev-1" style="background:#fbf1e2;color:#a8620a;padding:2px 8px;border-radius:999px;"><?php esc_html_e( 'Watch only (not blocking)', 'securelite-security' ); ?></span>
			<?php endif; ?>
		</p>
		<?php if ( $fw_on && 'monitor' === $fw_mode ) : ?>
			<p class="description"><?php esc_html_e( 'The firewall is set to watch only, so the attacks below were recorded but not stopped. Switch it back to Block in Settings once you have checked them.', 'securelite-security' ); ?></p>
		<?php endif; ?>

		<?php if ( empty( $fw_recent ) ) : ?>
			<p class="securelite-ok"><?php esc_html_e( 'No suspicious requests recorded.', 'securelite-security' ); ?></p>
		<?php else : ?>
			<table class="widefat striped">
				<thead><tr>
					<th><?php esc_html_e( 'When', 'securelite-security' ); ?></th>
					<th><?php esc_html_e( 'Type', 'securelite-security' ); ?></th>
					<th><?php esc_html_e( 'Where', 'securelite-security' ); ?></th>
					<th><?php esc_html_e( 'Payload (sample)', 'securelite-security' ); ?></th>
					<th><?php esc_html_e( 'IP', 'securelite-security' ); ?></th>
					<th><?php esc_html_e( 'Action', 'securelite-security' ); ?></th>
				</tr></thead>
				<tbody>
				<?php foreach ( $fw_recent as $m ) : ?>
					<tr>
						<td><?php echo esc_html( isset( $m['at'] ) ? human_time_diff( (int) $m['at'] ) . ' ' . __( 'ago', 'securelite-security' ) : '—' ); ?></td>
						<td><code><?php echo esc_html( isset( $m['category'] ) ? $m['category'] : '' ); ?></code></td>
						<td><?php echo esc_html( isset( $m['param'] ) ? $m['param'] : '' ); ?></td>
						<td><code style="word-break:break-all;"><?php echo esc_html( isset( $m['sample'] ) ? $m['sample'] : '' ); ?></code></td>
						<td><?php echo esc_html( isset( $m['ip'] ) ? $m['ip'] : '' ); ?></td>
						<td><?php echo ! empty( $m['blocked'] ) ? esc_html__( 'blocked', 'securelite-security' ) : esc_html__( 'logged', 'securelite-security' ); ?></td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table>
		<?php endif; ?>
	</div>

	<div class="securelite-card" id="securelite-uploads-protection">
		<h2><?php esc_html_e( 'File protection', 'securelite-security' ); ?></h2>

		<?php if ( 'fixed' === $hard_status ) : ?>
			<div class="notice notice-success inline"><p><?php esc_html_e( 'Fixed.', 'securelite-security' ); ?></p></div>
		<?php elseif ( 'error' === $hard_status ) : ?>
			<div class="notice notice-error inline"><p><?php echo esc_html( $hard_msg ? $hard_msg : __( 'The change could not be made.', 'securelite-security' ) ); ?></p></div>
		<?php endif; ?>

		<p>
			<strong><?php esc_html_e( 'PHP in the uploads folder:', 'securelite-security' ); ?></strong>
			<?php if ( 'enforced' === $uploads_state ) : ?>
				<span class="securelite-sev sev-0" style="background:#e5f3ea;color:#1d7a49;padding:2px 8px;border-radius:999px;"><?php echo esc_html( $uploads_safe ? __( 'Rule found and enforced', 'securelite-security' ) : __( 'Blocked by your server', 'securelite-security' ) ); ?></span>
			<?php elseif ( 'runs' === $uploads_state ) : ?>
				<span class="securelite-sev sev-2"><?php esc_html_e( 'PHP runs here', 'securelite-security' ); ?></span>
			<?php elseif ( 'rule' === $uploads_state ) : ?>
				<span class="securelite-sev sev-0" style="background:#e5f3ea;color:#1d7a49;padding:2px 8px;border-radius:999px;"><?php esc_html_e( 'Rule found', 'securelite-security' ); ?></span>
			<?php else : ?>
				<span class="securelite-sev sev-1"><?php esc_html_e( 'No rule found', 'securelite-security' ); ?></span>
			<?php endif; ?>
		</p>
		<?php if ( 'enforced' === $uploads_state ) : ?>
		<p class="description">
			<?php
			echo esc_html(
				sprintf(
					$uploads_safe
						/* translators: 1: uploads folder, 2: how long ago the Attack Simulation ran */
						? __( 'The Attack Simulation (%2$s ago) confirmed your server refuses PHP in %1$s. Nothing to do.', 'securelite-security' )
						/* translators: 1: uploads folder, 2: how long ago the Attack Simulation ran */
						: __( 'The Attack Simulation (%2$s ago) confirmed your server refuses PHP in %1$s. The block is in your server\'s own setup, not in the uploads .htaccess, so there is nothing to add. Run the simulation again after moving host or changing server settings.', 'securelite-security' ),
					$uploads_rel,
					$uploads_at ? human_time_diff( $uploads_at ) : __( 'recently', 'securelite-security' )
				)
			);
			?>
		</p>
		<details>
			<summary><?php esc_html_e( 'Show the rules anyway (for another server or host)', 'securelite-security' ); ?></summary>
		<?php else : ?>
		<p class="description">
			<?php
			if ( 'runs' === $uploads_state ) {
				esc_html_e( 'The last Attack Simulation found that PHP runs in this folder, so a file an attacker drops there would run too. Add one of the rules below (or ask your host to), then run the Attack Simulation again.', 'securelite-security' );
			} else {
				printf(
					/* translators: %s: the uploads folder, relative to the WordPress folder */
					esc_html__( 'Almost every break-in ends with a PHP file dropped into %s. Refusing PHP there stops it running. This is server configuration, so SecureLite does not change it for you: add one of the rules below (or ask your host to), then run the Attack Simulation to confirm the server enforces it. Some hosts already block it in their own setup; the Attack Simulation will show that too.', 'securelite-security' ),
					'<code>' . esc_html( $uploads_rel ) . '</code>'
				);
			}
			?>
		</p>
		<?php endif; ?>
		<p><strong><?php esc_html_e( 'Apache or LiteSpeed', 'securelite-security' ); ?></strong> —
			<?php
			printf(
				/* translators: %s: path of the uploads .htaccess file */
				esc_html__( 'add to %s:', 'securelite-security' ),
				'<code>' . esc_html( $uploads_rel . '.htaccess' ) . '</code>'
			);
			?>
		</p>
		<textarea readonly rows="11" class="large-text code" onclick="this.select();"><?php echo esc_textarea( implode( "\n", $hardening->rules() ) ); ?></textarea>
		<p><strong><?php esc_html_e( 'nginx', 'securelite-security' ); ?></strong> — <?php esc_html_e( 'add to the site\'s server block, above the PHP location, then reload nginx:', 'securelite-security' ); ?></p>
		<textarea readonly rows="3" class="large-text code" onclick="this.select();"><?php echo esc_textarea( implode( "\n", $hardening->nginx_rules() ) ); ?></textarea>
		<?php if ( 'enforced' === $uploads_state ) : ?>
		</details>
		<?php endif; ?>
		<p>
			<a class="button" href="<?php echo esc_url( admin_url( 'admin.php?page=securelite-verify' ) ); ?>"><?php esc_html_e( 'Check with Attack Simulation', 'securelite-security' ); ?></a>
		</p>
	</div>

	<div class="securelite-card">
		<h2><?php esc_html_e( 'Recent file-integrity changes', 'securelite-security' ); ?></h2>
		<?php if ( empty( $last_changes ) ) : ?>
			<p class="securelite-ok"><?php esc_html_e( 'No unexpected file changes detected.', 'securelite-security' ); ?></p>
		<?php else : ?>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<ul class="securelite-changes">
			<?php foreach ( $last_changes as $c ) : ?>
				<?php
				$sl_is_update = isset( $c['kind'] ) && 'update' === $c['kind'];
				$sl_verbs     = array(
					'modified' => __( 'modified', 'securelite-security' ),
					'new'      => __( 'added', 'securelite-security' ),
					'deleted'  => __( 'deleted', 'securelite-security' ),
				);
				?>
				<li>
					<label>
					<input type="checkbox" name="approve[<?php echo esc_attr( md5( (string) $c['path'] ) ); ?>]" value="<?php echo esc_attr( isset( $c['hash'] ) ? $c['hash'] : '' ); ?>" />
					<code><?php echo esc_html( $c['path'] ); ?></code></label> —
					<?php
					if ( $sl_is_update ) {
						/* translators: 1: old version, 2: new version */
						echo esc_html( sprintf( __( 'version %1$s → %2$s, most likely an update (no malware signature matched; who made it is not verified)', 'securelite-security' ), $c['from'], $c['to'] ) );
					} else {
						echo esc_html( isset( $sl_verbs[ $c['change'] ] ) ? $sl_verbs[ $c['change'] ] : $c['change'] );
					}
					?>
					<?php if ( ! empty( $c['mtime'] ) ) : ?>
						<span class="description">
							<?php
							/* translators: 1: date and time, 2: how long ago */
							echo esc_html( sprintf( __( 'on %1$s (%2$s ago)', 'securelite-security' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $c['mtime'] ), human_time_diff( (int) $c['mtime'] ) ) );
							?>
						</span>
					<?php endif; ?>
					<?php if ( ! empty( $c['details'] ) ) : ?>
						<ul style="margin:4px 0 0 18px;list-style:disc;">
						<?php foreach ( (array) $c['details'] as $sl_detail ) : ?>
							<li style="margin:0;<?php echo ! empty( $c['warn'] ) ? 'color:#b32d2e;' : ''; ?>"><?php echo esc_html( $sl_detail ); ?></li>
						<?php endforeach; ?>
						</ul>
					<?php endif; ?>
					<?php if ( isset( $c['note'] ) && 'auto_accepted' === $c['note'] ) : ?>
						<br /><span class="description"><?php esc_html_e( 'Accepted automatically by SecureLite 0.2.25 without proof of who made it. Please confirm it once.', 'securelite-security' ); ?></span>
					<?php endif; ?>
				</li>
			<?php endforeach; ?>
			</ul>
			<p class="description" style="max-width:74ch;"><?php esc_html_e( 'Tick each file you, your host or an update changed, and mark it as expected; the others stay listed. If you do not know who changed a file, open it and look before doing anything else. A higher version number alone does not prove a file is safe: anyone who can change the file can change its version too.', 'securelite-security' ); ?></p>
				<input type="hidden" name="action" value="securelite_accept_changes" />
				<?php wp_nonce_field( 'securelite_accept_changes' ); ?>
				<button type="submit" class="button"><?php esc_html_e( 'Mark selected as expected', 'securelite-security' ); ?></button>
			</form>
		<?php endif; ?>
		<?php
		$sl_accepted = array_slice( (array) State::get( 'integrity_accepted', array() ), 0, 5 );
		if ( $sl_accepted ) :
			?>
			<p class="description" style="margin-top:12px;"><?php esc_html_e( 'Recently marked as expected:', 'securelite-security' ); ?></p>
			<ul class="securelite-changes">
			<?php foreach ( $sl_accepted as $a ) : ?>
				<li class="description">
					<code><?php echo esc_html( $a['path'] ); ?></code>
					<?php
					$sl_by = '' !== (string) $a['by'] ? (string) $a['by'] : __( 'unknown', 'securelite-security' );
					/* translators: 1: user name, 2: how long ago, 3: short file fingerprint */
					echo esc_html( sprintf( __( 'by %1$s, %2$s ago (contents %3$s)', 'securelite-security' ), $sl_by, human_time_diff( (int) $a['at'] ), '' !== (string) $a['hash'] ? substr( (string) $a['hash'], 0, 8 ) : __( 'deleted', 'securelite-security' ) ) );
					if ( isset( $a['trust'] ) && 'package_matched' === $a['trust'] ) {
						echo ' — ' . esc_html__( 'matched the WordPress update package (not independently verified)', 'securelite-security' );
					}
					?>
				</li>
			<?php endforeach; ?>
			</ul>
		<?php endif; ?>
	</div>

	<p class="description">
		<?php esc_html_e( 'Every protection above runs on this site. Nothing is sent anywhere, and there is no account to create — which also means no third party can see your security events, and no outage elsewhere can affect your site.', 'securelite-security' ); ?>
	</p>
</div>
