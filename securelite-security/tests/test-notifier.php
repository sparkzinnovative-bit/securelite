<?php
/**
 * Standalone harness for Notifier.
 *
 *   php tests/test-notifier.php
 */

namespace {
	define( 'ABSPATH', __DIR__ . '/' );
	define( 'HOUR_IN_SECONDS', 3600 );
	define( 'MINUTE_IN_SECONDS', 60 );
	define( 'DAY_IN_SECONDS', 86400 );

	$GLOBALS['opts']       = array();
	$GLOBALS['state']      = array();
	$GLOBALS['transients'] = array();
	$GLOBALS['sent']       = array();
	$GLOBALS['counts']     = array();
	$GLOBALS['ips']        = array();

	function securelite_setting( $k, $d = null ) { return isset( $GLOBALS['opts'][ $k ] ) ? $GLOBALS['opts'][ $k ] : $d; }
	function get_option( $k, $d = '' ) { return 'admin_email' === $k ? 'owner@example.com' : $d; }
	function is_email( $e ) { return (bool) filter_var( $e, FILTER_VALIDATE_EMAIL ); }
	function get_transient( $k ) { return isset( $GLOBALS['transients'][ $k ] ) ? $GLOBALS['transients'][ $k ] : false; }
	function set_transient( $k, $v, $t ) { $GLOBALS['transients'][ $k ] = $v; return true; }
	// The mailer. Set $GLOBALS['mail_fail'] to an error message to make it fail
	// the way WordPress does: wp_mail() returns false and fires wp_mail_failed.
	$GLOBALS['mail_fail'] = '';
	$GLOBALS['hooks']     = array();
	class WP_Error { private $m; public function __construct( $c = '', $m = '' ) { $this->m = $m; } public function get_error_message() { return $this->m; } }
	function is_wp_error( $t ) { return $t instanceof WP_Error; }
	// HTML mail: WordPress passes the Content-Type header through and runs
	// phpmailer_init, where SecureLite puts the plain-text twin in AltBody. The
	// stub does the same, and records the text part as 'body' so every check
	// written against the plain-text email still reads the plain text.
	function wp_mail( $to, $subject, $body, $headers = array() ) {
		if ( '' !== $GLOBALS['mail_fail'] || ( isset( $GLOBALS['mail_fail_for'] ) && $GLOBALS['mail_fail_for'] === $to ) ) {
			foreach ( (array) ( $GLOBALS['hooks']['wp_mail_failed'] ?? array() ) as $cb ) { $cb( new WP_Error( 'wp_mail_failed', $GLOBALS['mail_fail'] ) ); }
			return false;
		}
		$is_html = false !== stripos( implode( "\n", (array) $headers ), 'text/html' );
		$mailer  = new Stub_Mailer();
		foreach ( (array) ( $GLOBALS['hooks']['phpmailer_init'] ?? array() ) as $cb ) { $cb( $mailer ); }
		$html   = $is_html ? $body : '';
		$body   = $is_html ? $mailer->AltBody : $body;
		$images = $mailer->embedded;
		$GLOBALS['sent'][] = compact( 'to', 'subject', 'body', 'html', 'images' );
		return true;
	}
	class Stub_Mailer {
		public $AltBody = '';
		public $embedded = array();
		public function addEmbeddedImage( $path, $cid, $name = '', $enc = 'base64', $type = '' ) { $this->embedded[ $cid ] = $path; return is_readable( $path ); }
	}
	define( 'SECURELITE_DIR', dirname( __DIR__ ) . '/' );
	function wp_next_scheduled( $h ) { return $GLOBALS['next'][ $h ] ?? false; }
	function get_bloginfo( $k ) { return 'Example Clinic'; }
	function wp_specialchars_decode( $s, $q = null ) { return $s; }
	function admin_url( $p = '' ) { return 'https://example.com/wp-admin/' . $p; }
	function home_url( $p = '' ) { return 'https://example.com' . $p; }
	function number_format_i18n( $n ) { return number_format( $n ); }
	function __( $s, $d = null ) { return $s; }
	function _n( $a, $b, $n, $d = null ) { return 1 === $n ? $a : $b; }
	function add_action( $tag, $cb = null ) { if ( in_array( $tag, array( 'wp_mail_failed', 'phpmailer_init' ), true ) ) { $GLOBALS['hooks'][ $tag ][] = $cb; } }
	function remove_action( $tag, $cb = null ) { $GLOBALS['hooks'][ $tag ] = array_values( array_filter( (array) ( $GLOBALS['hooks'][ $tag ] ?? array() ), function ( $x ) use ( $cb ) { return $x !== $cb; } ) ); }
	function sanitize_key( $v ) { return strtolower( preg_replace( '/[^a-z0-9_\-]/i', '', (string) $v ) ); }
}

namespace SecureLite {
	class State {
		public static function get( $k, $d = null ) { return isset( $GLOBALS['state'][ $k ] ) ? $GLOBALS['state'][ $k ] : $d; }
		public static function set( $k, $v ) { $GLOBALS['state'][ $k ] = $v; }
		public static function delete( $k ) { unset( $GLOBALS['state'][ $k ] ); }
	}
	class Queue {
		public static function counts_since( $h = 24 ) { return $GLOBALS['counts']; }
		public static function distinct_ips( $t, $h = 24 ) { return isset( $GLOBALS['ips'][ $t ] ) ? $GLOBALS['ips'][ $t ] : 0; }
		public static function distinct_ips_in( array $t, $h = 24 ) { return $GLOBALS['sources'] ?? 0; }
	}
}

namespace {
	// The real address-list helper, lifted out of helpers.php (the rest of that
	// file needs WordPress).
	$sl_helpers = file_get_contents( __DIR__ . '/../includes/helpers.php' );
	preg_match( "/if \\( ! defined\\( 'SECURELITE_EMAIL_MAX' \\) \\).*?\\n}\\n\\n\\/\\*\\*.*?function securelite_email_list.*?\\n}\\n/s", $sl_helpers, $sl_m );
	eval( $sl_m[0] ); // phpcs:ignore
	function sanitize_email( $e ) { return $e; }
	require __DIR__ . '/../includes/class-email-layout.php';
	require __DIR__ . '/../includes/class-notifier.php';

	$pass = 0; $fail = 0;
	function ok( $c, $l ) {
		global $pass, $fail;
		if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; }
	}
	function reset_all( $mode = 'digest' ) {
		$GLOBALS['state'] = array();
		$GLOBALS['transients'] = array();
		$GLOBALS['sent'] = array();
		$GLOBALS['counts'] = array();
		$GLOBALS['ips'] = array();
		$GLOBALS['opts'] = array( 'notify_mode' => $mode, 'notify_email' => '' );
		$GLOBALS['mail_fail'] = '';
		$GLOBALS['mail_fail_for'] = '';
		$GLOBALS['hooks'] = array();
		$GLOBALS['next'] = array();
		$GLOBALS['sources'] = 0;
	}
	function last_body() { return $GLOBALS['sent'] ? end( $GLOBALS['sent'] )['body'] : ''; }
	function last_images() { return $GLOBALS['sent'] ? end( $GLOBALS['sent'] )['images'] : array(); }
	function last_html() { return $GLOBALS['sent'] ? end( $GLOBALS['sent'] )['html'] : ''; }
	function last_subject() { return $GLOBALS['sent'] ? end( $GLOBALS['sent'] )['subject'] : ''; }
	function sent_count() { return count( $GLOBALS['sent'] ); }

	$n = new SecureLite\Notifier();

	echo "\nRecipient\n";
	reset_all();
	ok( 'owner@example.com' === $n->recipient(), 'blank setting falls back to the site administrator' );
	$GLOBALS['opts']['notify_email'] = 'security@agency.example';
	ok( 'security@agency.example' === $n->recipient(), 'a configured address is used' );
	$GLOBALS['opts']['notify_email'] = 'not-an-address';
	ok( '' === $n->recipient(), 'a malformed address sends nowhere rather than erroring' );

	echo "\nDigest — silence when nothing happened\n";
	reset_all();
	$n->send_digest();
	ok( 0 === sent_count(), 'a quiet day sends NO email' );

	reset_all();
	$GLOBALS['state']['posture_score'] = 80;
	$GLOBALS['state']['digest_last_posture'] = 80;
	$n->send_digest();
	ok( 0 === sent_count(), 'an unchanged score is not news either' );

	echo "\nDigest — counts, never lists\n";
	reset_all();
	$GLOBALS['counts'] = array( 'firewall_blocked' => 412, 'ip_locked' => 6, 'rate_limited' => 3 );
	$GLOBALS['ips'] = array( 'firewall_blocked' => 47, 'ip_locked' => 6 );
	$n->send_digest();
	ok( 1 === sent_count(), 'a busy day sends one email' );
	$b = last_body();
	ok( false !== strpos( $b, '412' ), 'the count is reported' );
	ok( false !== strpos( $b, 'from 47 addresses' ), 'scale is reported as a number of addresses' );
	ok( 0 === preg_match( '/\b\d{1,3}(\.\d{1,3}){3}\b/', $b ), 'the body contains NO IP addresses' );
	ok( 1 === substr_count( $b, 'malicious requests blocked' ), 'each category appears once, not once per event' );
	ok( false !== strpos( $b, 'no action is needed' ) || false !== strpos( $b, 'No action is needed' ), 'routine traffic is described in routine language' );
	ok( false === stripos( $b, 'under attack' ) && false === stripos( $b, 'your site was attacked' ), 'no alarm language for routine blocks' );
	ok( false !== strpos( $b, 'turn this off' ), 'every email says how to make it stop' );
	ok( false !== strpos( end( $GLOBALS['sent'] )['subject'], 'Example Clinic' ), 'the site name is in the subject' );

	echo "\nDigest — score movement is news on its own\n";
	reset_all();
	$GLOBALS['state']['posture_score'] = 62;
	$GLOBALS['state']['digest_last_posture'] = 80;
	$n->send_digest();
	ok( 1 === sent_count(), 'a score change alone is worth one email' );
	ok( false !== strpos( last_body(), 'from 80 to 62' ), 'the movement is stated' );

	echo "\nModes\n";
	reset_all( 'off' );
	$GLOBALS['counts'] = array( 'firewall_blocked' => 500 );
	$n->send_digest();
	$GLOBALS['state']['malware_findings'] = array( array( 'severity' => 2, 'path' => 'wp-content/x.php' ) );
	$n->check_critical();
	ok( 0 === sent_count(), 'mode "off" sends nothing at all' );

	reset_all( 'critical' );
	$GLOBALS['counts'] = array( 'firewall_blocked' => 500 );
	$n->send_digest();
	ok( 0 === sent_count(), 'mode "critical" sends no digest' );
	$GLOBALS['state']['malware_findings'] = array( array( 'severity' => 2, 'path' => 'wp-content/x.php' ) );
	$n->check_critical();
	ok( 1 === sent_count(), 'mode "critical" still sends the critical alert' );

	echo "\nCritical — malware\n";
	reset_all();
	$GLOBALS['state']['malware_findings'] = array(
		array( 'severity' => 2, 'path' => 'wp-content/uploads/shell.php' ),
		array( 'severity' => 1, 'path' => 'wp-content/themes/x/a.php' ),
	);
	$n->check_critical();
	ok( 1 === sent_count(), 'a severity-2 finding alerts immediately' );
	ok( false !== strpos( last_body(), 'shell.php' ), 'the matched file is named' );
	ok( false === strpos( last_body(), 'themes/x/a.php' ), 'a severity-1 finding does not trigger the alert' );

	$n->check_critical();
	ok( 1 === sent_count(), 'the SAME finding does not alert again' );

	// A genuinely new finding, with the cooldown cleared.
	$GLOBALS['transients'] = array();
	$GLOBALS['state']['malware_findings'][] = array( 'severity' => 2, 'path' => 'wp-content/uploads/second.php' );
	$n->check_critical();
	ok( 2 === sent_count(), 'a NEW finding alerts again' );

	// Cooldown.
	$GLOBALS['state']['malware_findings'][] = array( 'severity' => 2, 'path' => 'wp-content/uploads/third.php' );
	$n->check_critical();
	ok( 2 === sent_count(), 'a third finding inside the hour is held by the cooldown' );

	// Cleared findings reset the memo, so a recurrence later is news again.
	$GLOBALS['transients'] = array();
	$GLOBALS['state']['malware_findings'] = array();
	$n->check_critical();
	ok( 2 === sent_count(), 'a clean scan sends nothing' );
	ok( ! isset( $GLOBALS['state']['notified_malware'] ), 'a clean scan clears the memo' );

	echo "\nCritical — file integrity\n";
	reset_all();
	$GLOBALS['state']['integrity_last_changes'] = array(
		array( 'path' => 'wp-config.php', 'change' => 'modified' ),
	);
	$n->check_critical();
	ok( 1 === sent_count(), 'a watched-file change alerts' );
	ok( false !== strpos( last_body(), 'wp-config.php' ), 'the file is named' );
	ok( false !== stripos( last_body(), 'it is expected' ), 'the alert allows for the innocent explanation' );
	$n->check_critical();
	ok( 1 === sent_count(), 'the same change does not alert twice' );

	echo "\nNo recipient\n";
	reset_all();
	$GLOBALS['opts']['notify_email'] = 'broken@@example';
	$GLOBALS['counts'] = array( 'firewall_blocked' => 10 );
	$n->send_digest();
	ok( 0 === sent_count(), 'nothing is sent when there is nowhere valid to send' );

	echo "\nThe emails say what happened to them (0.2.22)\n";
	$fmt = function ( $t ) { return '@' . $t; };
	reset_all();
	$n->send_digest();
	$run = $GLOBALS['state']['digest_last_run'] ?? null;
	ok( is_array( $run ) && 'quiet' === $run['result'] && 0 === sent_count(), 'a quiet day sends nothing and records "quiet"' );
	ok( false !== strpos( implode( ' ', $n->status_lines( $fmt ) ), 'nothing happened' ), 'status explains a quiet day in plain words' );

	reset_all();
	$GLOBALS['counts'] = array( 'firewall_blocked' => 12 );
	$n->send_digest();
	ok( 'sent' === ( $GLOBALS['state']['digest_last_run']['result'] ?? '' ) && 1 === sent_count(), 'a summary that went out records "sent"' );
	ok( ! empty( $GLOBALS['state']['mail_last_ok'] ) && ! isset( $GLOBALS['state']['mail_last_failure'] ), 'a successful send is remembered, and no failure is recorded' );

	reset_all();
	$GLOBALS['counts'] = array( 'firewall_blocked' => 12 );
	$GLOBALS['mail_fail'] = 'SMTP Error: Could not authenticate.';
	$n->send_digest();
	$f = $GLOBALS['state']['mail_last_failure'] ?? null;
	ok( 'failed' === ( $GLOBALS['state']['digest_last_run']['result'] ?? '' ), 'a summary the mailer refused records "failed"' );
	ok( is_array( $f ) && 'SMTP Error: Could not authenticate.' === $f['error'] && 'All clear, 12 harmful requests stopped' === $f['what'], 'the mailer\'s own error is kept, with what was being sent' );
	$st = implode( ' | ', $n->status_lines( $fmt ) );
	ok( false !== strpos( $st, 'The last email failed' ) && false !== strpos( $st, 'Could not authenticate' ), 'status shows the failure and its reason' );
	ok( array() === ( $GLOBALS['hooks']['wp_mail_failed'] ?? array() ), 'the error listener is removed after each send (nothing left hooked)' );

	$GLOBALS['mail_fail'] = '';
	$GLOBALS['state']['mail_last_failure']['at'] = time() - 10;
	$GLOBALS['counts'] = array( 'firewall_blocked' => 3 );
	$n->send_digest();
	ok( false === strpos( implode( ' ', $n->status_lines( $fmt ) ), 'The last email failed' ), 'once a later email goes through, the old failure is no longer shown' );

	reset_all();
	$GLOBALS['mail_fail'] = 'Connection timed out';
	$r = $n->send_test();
	ok( is_wp_error( $r ) && false !== strpos( $r->get_error_message(), 'Connection timed out' ), 'the test email still reports the mailer\'s error to the person who clicked it' );

	reset_all();
	ok( false !== strpos( implode( ' ', $n->status_lines( $fmt ) ), 'not scheduled' ), 'a missing daily schedule is shown, not hidden' );
	$GLOBALS['next'][ SecureLite\Notifier::CRON_DIGEST ] = 1800000000;
	ok( false !== strpos( implode( ' ', $n->status_lines( $fmt ) ), 'Next daily summary check: @1800000000' ), 'when scheduled, the next run is shown' );
	$GLOBALS['state']['schedule_repaired'] = array( 'at' => time() - 60, 'hooks' => array( 'securelite_daily_digest' ) );
	ok( false !== strpos( implode( ' ', $n->status_lines( $fmt ) ), 'set up again' ), 'a recent self-repair of the schedule is reported' );
	$GLOBALS['opts']['notify_mode'] = 'critical';
	ok( false !== strpos( implode( ' ', $n->status_lines( $fmt ) ), 'Daily summary: off' ), 'alerts-only mode says the summary is off by choice' );

	echo "\nBranded HTML summary (0.2.24)\n";
	reset_all();
	$GLOBALS['counts']  = array( 'firewall_blocked' => 94, 'login_blocked' => 286, 'ip_locked' => 6 );
	$GLOBALS['ips']     = array( 'firewall_blocked' => 21, 'login_blocked' => 30 );
	$GLOBALS['sources'] = 47;
	$GLOBALS['state']['malware_scanned_at'] = time() - 3600;
	$n->send_digest();
	$h = last_html();
	$t = last_body();
	ok( '' !== $h && false !== strpos( $h, '<table' ), 'the summary is sent as HTML' );
	ok( false !== strpos( $t, 'No action is needed' ) && false === strpos( $t, '<' ), 'a complete plain-text twin goes with it' );
	ok( false !== strpos( $h, 'cid:securelite-logo' ), 'the logo is in the header' );
	ok( 0 === preg_match( '/src="https?:/', $h ), 'no image is fetched from anywhere when the email is opened' );
	$imgs = last_images();
	ok( isset( $imgs['securelite-logo'], $imgs['securelite-wall'], $imgs['securelite-band-green'] ) && is_readable( $imgs['securelite-logo'] ), 'the logo, row icons and band icon are embedded in the email' );
	ok( ! isset( $imgs['securelite-band-red'] ), 'only the images this email uses are embedded' );
	ok( false !== strpos( $h, 'All clear on Example Clinic' ) && false !== strpos( $h, '#EAF3DE' ), 'a normal day gets the green all-clear band' );
	ok( false !== strpos( $h, '>386<' ), 'the hero shows the total stopped (logins + firewall + lockouts)' );
	ok( false !== strpos( $h, 'harmful requests from 47 sources' ), 'the hero gives one sources number' );
	ok( false !== strpos( $h, 'text-align:center' ), 'the hero is centred' );
	ok( false !== strpos( $h, 'cid:securelite-wall' ) && false !== strpos( $h, 'cid:securelite-lock' ) && false !== strpos( $h, 'cid:securelite-ban' ), 'each row has its own icon' );
	ok( false !== strpos( $h, 'Malware scan' ) && false !== strpos( $h, 'Clean' ), 'a recent clean scan is shown as Clean' );
	ok( 0 === preg_match( '/\b\d{1,3}(\.\d{1,3}){3}\b/', $h ), 'the HTML contains NO IP addresses either' );
	ok( false !== strpos( last_subject(), 'All clear, 386 harmful requests stopped' ), 'the subject says how the day went' );
	ok( false !== strpos( $h, 'Change or turn off these emails' ), 'the HTML says how to make it stop' );
	ok( false === strpos( $h, 'on the day before' ), 'no trend on the first summary — nothing to compare with' );
	ok( 386 === $GLOBALS['state']['digest_last_stopped'], 'the total is kept for tomorrow\'s comparison' );
	ok( array() === ( $GLOBALS['hooks']['phpmailer_init'] ?? array() ), 'the text-twin hook is removed after the send' );

	$GLOBALS['counts'] = array( 'firewall_blocked' => 412 );
	$GLOBALS['state']['digest_last_stopped'] = 300;
	$n->send_digest();
	ok( false !== strpos( last_html(), 'Up 37% on the day before' ), 'the trend is shown against the day before' );
	ok( false !== strpos( last_body(), 'Up 37% on the day before' ), 'and in the text part' );
	$GLOBALS['counts'] = array( 'firewall_blocked' => 206 );
	$n->send_digest();
	ok( false !== strpos( last_html(), 'Down 50% on the day before' ), 'a drop is shown as down' );

	reset_all();
	$GLOBALS['state']['digest_last_stopped'] = 300;
	$n->send_digest();
	ok( 0 === $GLOBALS['state']['digest_last_stopped'], 'a quiet day resets the comparison to zero' );
	$GLOBALS['counts'] = array( 'firewall_blocked' => 50 );
	$n->send_digest();
	ok( false === strpos( last_html(), 'on the day before' ), 'after a quiet day there is no percentage at all' );

	echo "\nBad days are not all clear\n";
	reset_all();
	$GLOBALS['counts'] = array( 'firewall_blocked' => 25 );
	$GLOBALS['state']['malware_findings'] = array( array( 'severity' => 2, 'path' => 'wp-content/uploads/x.php' ) );
	$n->send_digest();
	$h = last_html();
	ok( false !== strpos( $h, 'Suspicious code found in 1 file' ) && false !== strpos( $h, '#FCEBEB' ), 'malware turns the band red' );
	ok( false !== strpos( $h, 'Review the finding' ) && false !== strpos( $h, 'cid:securelite-file-alert' ), 'the button and the malware row change with it' );
	ok( false === strpos( $h, 'All clear' ), 'a day with malware is never called all clear' );
	ok( false !== strpos( last_subject(), 'Action needed' ), 'the subject says action is needed' );
	ok( 0 === strpos( last_body(), 'Suspicious code found' ), 'the text part leads with it too' );

	reset_all();
	$GLOBALS['counts'] = array( 'firewall_alert' => 9 );
	$n->send_digest();
	ok( false !== strpos( last_html(), 'Something needs a look' ) && false !== strpos( last_html(), '#FAEEDA' ), 'requests only logged in watch-only mode turn the band amber' );
	ok( false === strpos( last_html(), 'In the last 24 hours SecureLite stopped' ), 'nothing stopped means no "stopped" number' );

	reset_all();
	$GLOBALS['counts'] = array( 'firewall_blocked' => 5 );
	$GLOBALS['state']['integrity_last_changes'] = array( array( 'path' => 'wp-config.php', 'change' => 'modified', 'mtime' => 1761400920, 'first_seen' => time() - 600 ) );
	$n->send_digest();
	ok( false !== strpos( last_html(), 'Something needs a look' ), 'a file changed in the last 24 hours turns the band amber' );
	ok( false !== strpos( last_html(), '1 watched file changed.' ), 'the alert stays one short line' );
	ok( strpos( last_html(), 'Modified on' ) > strpos( last_html(), '1 watched file changed.' ), 'the file and when it changed are listed under the alert' );
	ok( strpos( last_html(), 'Modified on' ) < strpos( last_html(), 'In the last 24 hours SecureLite stopped' ), 'the list sits right under the alert, above the numbers' );
	ok( false !== strpos( last_body(), 'wp-config.php — modified on' ), 'the text part lists it too' );

	reset_all();
	$GLOBALS['counts'] = array( 'login_url_blocked' => 303 );
	$GLOBALS['state']['integrity_last_changes'] = array( array( 'path' => 'wp-content/mu-plugins/hostinger-auto-updates.php', 'change' => 'modified', 'mtime' => time() - 2 * 86400, 'first_seen' => time() - 2 * 86400 ) );
	$n->send_digest();
	ok( false !== strpos( last_html(), 'All clear' ), 'a change noticed two days ago is not reported again as news' );
	ok( false === strpos( last_html() . last_body(), 'hostinger-auto-updates.php' ), 'the old change is left to the dashboard, not repeated in the email' );

	reset_all();
	$GLOBALS['counts'] = array( 'firewall_blocked' => 3 );
	$GLOBALS['state']['integrity_last_changes'] = array( array( 'path' => 'wp-config.php', 'change' => 'modified' ) );
	$n->send_digest();
	ok( false !== strpos( last_html(), 'All clear' ), 'an undated change from before 0.2.24 is not news after the update' );

	reset_all();
	$GLOBALS['counts'] = array( 'firewall_blocked' => 3 );
	$GLOBALS['state']['integrity_last_changes'] = array(
		array( 'path' => 'wp-config.php', 'change' => 'modified', 'mtime' => time() - 60, 'first_seen' => time() - 60 ),
		array( 'path' => '.htaccess', 'change' => 'modified', 'mtime' => time() - 60, 'first_seen' => time() - 60 ),
	);
	$n->send_digest();
	ok( false !== strpos( last_html(), '2 watched files changed' ) && false !== strpos( last_html(), '>.htaccess<' ), 'several changed files are listed with their times' );

	reset_all();
	$GLOBALS['counts'] = array( 'firewall_blocked' => 3 );
	$ten = array();
	for ( $i = 1; $i <= 10; $i++ ) { $ten[] = array( 'path' => "wp-content/mu-plugins/f$i.php", 'change' => 'modified', 'mtime' => time() - 60, 'first_seen' => time() - 60 ); }
	$GLOBALS['state']['integrity_last_changes'] = $ten;
	$n->send_digest();
	$h = last_html();
	ok( 3 === substr_count( $h, 'Modified on' ), 'ten changed files show only three in the email' );
	ok( false !== strpos( $h, 'And 7 more — the dashboard lists them all' ), 'the rest are summed up in one line' );
	ok( 10 === substr_count( last_body(), '— modified on' ), 'the plain-text part keeps the full list' );

	echo "\nLikely updates are reported calmly, never hidden (0.2.26)\n";
	reset_all();
	$GLOBALS['counts'] = array( 'login_url_blocked' => 303 );
	$GLOBALS['state']['integrity_last_changes'] = array( array( 'path' => 'wp-content/mu-plugins/hostinger-auto-updates.php', 'change' => 'modified', 'kind' => 'update', 'from' => '1.2', 'to' => '1.3', 'mtime' => time() - 600, 'first_seen' => time() - 600 ) );
	$n->send_digest();
	$h = last_html();
	ok( false === strpos( $h, 'All clear' ), 'a likely update is NOT all clear: it still needs the owner' );
	ok( false !== strpos( $h, '1 watched file changed, most likely by an update. Not verified' ), 'the band says most likely an update, not verified' );
	ok( false !== strpos( $h, 'from version 1.2 to 1.3' ), 'the versions are named' );
	ok( false !== strpos( $h, 'Something needs a look' ) && false !== strpos( $h, '#FAEEDA' ), 'it is amber, not red' );
	ok( false !== strpos( last_body(), 'updated from version 1.2 to 1.3 (most likely an update, not verified)' ), 'the text part says the same' );

	reset_all();
	$GLOBALS['state']['integrity_last_changes'] = array( array( 'path' => 'wp-content/mu-plugins/x.php', 'change' => 'modified', 'kind' => 'update', 'from' => '1', 'to' => '2', 'mtime' => time(), 'first_seen' => time() ) );
	$n->check_critical();
	ok( 1 === sent_count(), 'a likely update still sends the immediate alert' );
	ok( false !== strpos( last_body(), 'most likely an update' ) && false !== strpos( last_body(), 'cannot confirm who made it' ), 'worded calmly, without claiming it is safe' );

	reset_all();
	$GLOBALS['state']['integrity_last_changes'] = array(
		array( 'path' => 'wp-content/mu-plugins/x.php', 'change' => 'modified', 'kind' => 'update', 'from' => '1', 'to' => '2', 'mtime' => time(), 'first_seen' => time() ),
		array( 'path' => 'wp-config.php', 'change' => 'modified', 'mtime' => time(), 'first_seen' => time() ),
	);
	$n->check_critical();
	ok( false === strpos( last_body(), 'cannot confirm who made it' ) && false !== strpos( last_body(), 'worth looking at now' ), 'one plain change among them keeps the normal wording' );

	reset_all();
	$GLOBALS['state']['integrity_last_changes'] = array( array( 'path' => 'wp-content/mu-plugins/hostinger-auto-updates.php', 'change' => 'modified', 'kind' => 'update', 'from' => '1.2', 'to' => '1.3', 'mtime' => time() - 5 * 86400, 'first_seen' => 1, 'note' => 'auto_accepted' ) );
	$n->check_critical();
	ok( 0 === sent_count(), 'changes 0.2.25 accepted by itself wait on the dashboard: no alert after the update' );
	$GLOBALS['counts'] = array( 'firewall_blocked' => 3 );
	$n->send_digest();
	ok( false !== strpos( last_html(), 'All clear' ), 'and they are not news in the daily summary either' );

	echo "\nIcons\n";
	ok( 'shield' === SecureLite\Email_Layout::icon( 'something-new' ), 'a row with an unknown icon falls back to the shield' );
	$ref = new ReflectionMethod( 'SecureLite\\Notifier', 'icons' );
	$ref->setAccessible( true );
	$missing = array();
	foreach ( array_merge( array_values( $ref->invoke( $n ) ), array( 'logo', 'shield', 'file-search', 'file-alert', 'file-diff', 'chart-line', 'band-green', 'band-amber', 'band-red' ) ) as $ic ) {
		if ( ! is_readable( __DIR__ . '/../assets/email/' . $ic . '.png' ) ) { $missing[] = $ic; }
	}
	ok( array() === $missing, 'every icon the emails use ships in assets/email (' . ( $missing ? implode( ', ', $missing ) : 'all present' ) . ')' );
	$ref2 = new ReflectionMethod( 'SecureLite\\Notifier', 'labels' );
	$ref2->setAccessible( true );
	ok( array() === array_diff( array_keys( $ref2->invoke( $n ) ), array_keys( $ref->invoke( $n ) ) ), 'every row type in the summary has an icon of its own' );

	echo "\nAlerts and the test email are branded too\n";
	reset_all();
	$GLOBALS['state']['malware_findings'] = array( array( 'severity' => 2, 'path' => 'wp-content/uploads/shell.php' ) );
	$n->check_critical();
	ok( false !== strpos( last_html(), 'shell.php' ) && false !== strpos( last_html(), '#FCEBEB' ), 'the malware alert is red and names the file' );
	ok( false !== strpos( last_body(), 'shell.php' ), 'the alert still has its plain-text part' );
	reset_all();
	$n->send_test();
	ok( false !== strpos( last_html(), 'Your site can send its security emails' ) && isset( last_images()['securelite-logo'] ), 'the test email shows the real design' );

	echo "\nOne-time emails use the same frame (recovery guide, new login address)\n";
	reset_all( 'digest' );
	$rec = array(
		'define'     => "define( 'SECURELITE_ALLOW_IP', '2406:7400:1c3:c3b2::/64' );",
		'folder'     => 'wp-content/plugins/securelite-security',
		'folder_off' => 'wp-content/plugins/securelite-security-off',
		'cli'        => 'wp plugin deactivate securelite-security',
	);
	ok( true === $n->send_recovery_guide( 'new@agency.example', $rec ), 'the recovery guide is sent' );
	$h = last_html();
	ok( 'new@agency.example' === end( $GLOBALS['sent'] )['to'], 'it goes to the address being saved, not only the stored one' );
	ok( '' !== $h && isset( last_images()['securelite-logo'] ), 'it is HTML with the embedded logo, not bare text' );
	ok( false !== strpos( $h, "SECURELITE_ALLOW_IP&#039;, &#039;2406:7400:1c3:c3b2::/64" ), 'the define() line is in the HTML' );
	ok( false !== strpos( $h, 'securelite-security-off' ) && false !== strpos( $h, 'wp plugin deactivate securelite-security' ), 'all three ways back in are in the HTML' );
	$b = last_body();
	ok( false !== strpos( $b, $rec['define'] ) && false !== strpos( $b, $rec['folder'] . '  ->  ' . $rec['folder_off'] ) && false !== strpos( $b, $rec['cli'] ), 'the plain-text part carries all three, unescaped' );
	ok( false === strpos( $h, 'You only get a summary' ), 'it does not claim to be the daily summary' );
	ok( '[Example Clinic] Keep this: how to get back in if SecureLite locks you out' === last_subject(), 'subject keeps the site prefix once' );
	ok( false === $n->send_recovery_guide( 'not-an-address', $rec ), 'a bad address is refused' );

	reset_all( 'digest' );
	ok( true === $n->send_login_url( 'https://example.com/clinic-door/' ), 'the new login address email is sent' );
	ok( 'owner@example.com' === end( $GLOBALS['sent'] )['to'], 'it goes to the site administrator' );
	ok( false !== strpos( last_html(), 'https://example.com/clinic-door/' ) && isset( last_images()['securelite-logo'] ), 'it is branded and shows the address' );
	ok( false !== strpos( last_body(), 'https://example.com/clinic-door/' ), 'the plain-text part shows the address' );


	echo "\nSeveral alert addresses\n";
	reset_all();
	$GLOBALS['opts']['notify_email'] = 'a@agency.example, b@client.example';
	ok( 'a@agency.example, b@client.example' === $n->recipient(), 'two addresses are both used' );
	$GLOBALS['opts']['notify_email'] = "a@agency.example;b@client.example  c@x.example";
	ok( 'a@agency.example, b@client.example, c@x.example' === $n->recipient(), 'semicolons and spaces separate too' );
	$GLOBALS['opts']['notify_email'] = 'a@agency.example, not-an-address';
	ok( 'a@agency.example' === $n->recipient(), 'a bad entry is skipped, the good one kept' );
	$GLOBALS['opts']['notify_email'] = 'a@x.example, A@x.example, b@x.example, c@x.example, d@x.example, e@x.example, f@x.example';
	ok( 5 === count( explode( ', ', $n->recipient() ) ), 'a list saved under 0.2.31 keeps up to 5 addresses (duplicates removed) until it is edited' );
	$l = securelite_email_list( 'a@x.example, b@x.example, c@x.example, d@x.example' );
	ok( 3 === SECURELITE_EMAIL_MAX && 3 === count( $l['valid'] ) && 1 === $l['dropped'] && 4 === $l['count'], 'what is typed is limited to 3, and a 4th is reported (the settings screen refuses the change)' );
	ok( 0 === securelite_email_list( 'a@x.example, b@x.example, A@x.example, c@x.example' )['dropped'], 'a repeated address does not count towards the limit' );
	$GLOBALS['opts']['notify_email'] = 'a@agency.example, b@client.example';
	$n->send_test();
	ok( array( 'a@agency.example', 'b@client.example' ) === array_column( $GLOBALS['sent'], 'to' ), 'the test email goes to each of them, as a separate message' );
	ok( 0 === count( array_filter( array_column( $GLOBALS['sent'], 'to' ), function ( $t ) { return false !== strpos( $t, ',' ); } ) ), 'no message is addressed to more than one person (nobody sees the others)' );
	reset_all();
	$GLOBALS['opts']['notify_email'] = 'a@agency.example, b@client.example, c@x.example';
	$GLOBALS['mail_fail_for'] = 'b@client.example';
	$GLOBALS['state']['malware_findings'] = array( array( 'severity' => 2, 'path' => 'wp-content/uploads/shell.php' ) );
	$n->check_critical();
	ok( array( 'a@agency.example', 'c@x.example' ) === array_column( $GLOBALS['sent'], 'to' ), 'one address failing does not stop the others' );
	ok( false !== strpos( $GLOBALS['state']['mail_last_failure']['error'] ?? '', 'b@client.example' ), 'the failure names the address that failed' );
	ok( isset( $GLOBALS['state']['notified_malware'] ), 'the alert counts as sent, so it is not repeated to everyone next time' );
	$GLOBALS['sent'] = array();
	$r = $n->send_test();
	ok( $r instanceof WP_Error && false !== strpos( $r->get_error_message(), 'b@client.example' ), 'the test email reports which address did not get it' );
	$GLOBALS['mail_fail_for'] = '';
	$l = securelite_email_list( 'x@y.example, oops, z@y.example' );
	ok( array( 'oops' ) === $l['invalid'] && 2 === count( $l['valid'] ), 'the settings screen can say which entry was dropped' );

	echo "\nThe recovery email names what was turned on\n";
	reset_all();
	$n->send_recovery_guide( 'o@x.example', $rec, array( 'two_factor' ) );
	ok( false !== strpos( last_html(), 'Two-factor login is on. Keep this email.' ) && false !== strpos( last_body(), 'You have turned on two-factor login for Example Clinic' ), 'only two-factor: says two-factor, not login protection' );
	ok( false === stripos( last_html(), 'login protection' ), 'and does not mention login protection anywhere' );
	$n->send_recovery_guide( 'o@x.example', $rec, array( 'login_protection', 'two_factor', 'hide_login' ) );
	ok( false !== strpos( last_html(), 'Login protection, two-factor login and a custom login address are on.' ), 'all three, in one sentence: ' . ( preg_match( '/>([^<]*are on[^<]*)</', last_html(), $mm ) ? $mm[1] : '?' ) );
	ok( false !== strpos( last_body(), 'They keep attackers out' ), 'plural wording for several' );
	$n->send_recovery_guide( 'o@x.example, p@x.example', $rec, array( 'hide_login' ) );
	$tos = array_column( array_slice( $GLOBALS['sent'], -2 ), 'to' );
	ok( array( 'o@x.example', 'p@x.example' ) === $tos && false !== strpos( last_html(), 'A custom login address is on.' ), 'hidden login only, one message to each of two addresses' );

	echo "\nThe alert says what changed inside wp-config.php\n";
	reset_all();
	$GLOBALS['state']['integrity_last_changes'] = array( array( 'path' => 'wp-config.php', 'change' => 'modified', 'mtime' => 0, 'first_seen' => time(), 'hash' => 'h1', 'details' => array( "Added a line that loads another file: include __DIR__ . '/wp-content/uploads/favicon.ico'" ), 'warn' => true ) );
	$n->check_critical();
	ok( false !== strpos( last_body(), "      - Added a line that loads another file: include __DIR__ . '/wp-content/uploads/favicon.ico'" ), 'the plain text lists the line under the file' );
	ok( false !== strpos( last_html(), 'favicon.ico' ) && false !== strpos( last_html(), '#FCEBEB' ), 'the HTML shows it and the band turns red' );
	ok( false !== strpos( last_html(), 'not a normal setting' ), 'and says to look now' );
	reset_all();
	$GLOBALS['state']['integrity_last_changes'] = array( array( 'path' => 'wp-config.php', 'change' => 'modified', 'mtime' => 0, 'first_seen' => time(), 'hash' => 'h2', 'details' => array( 'Added: SECURELITE_ALLOW_IP' ), 'warn' => false ) );
	$n->check_critical();
	ok( false !== strpos( last_html(), 'Added: SECURELITE_ALLOW_IP' ) && false !== strpos( last_html(), '#FAEEDA' ), 'a plain setting stays amber, with the name shown' );

	echo "\nWhich file changes are emailed (0.2.32)\n";
	reset_all();
	$chg = function ( $path, $hash ) { return array( 'path' => $path, 'change' => 'modified', 'mtime' => 0, 'first_seen' => time(), 'hash' => $hash ); };
	$GLOBALS['state']['integrity_last_changes'] = array( $chg( 'wp-config.php', 'h1' ), $chg( 'wp-content/mu-plugins/host.php', 'm1' ) );
	$n->check_critical();
	ok( 1 === count( $GLOBALS['sent'] ), 'two changed files: one email' );
	$GLOBALS['transients'] = array(); // past the one-hour cooldown
	$GLOBALS['state']['integrity_last_changes'] = array( $chg( 'wp-config.php', 'h1' ) ); // the owner ticked and accepted host.php only
	$n->check_critical();
	ok( 1 === count( $GLOBALS['sent'] ), 'accepting one of two files does not re-send the other as news' );
	$GLOBALS['state']['integrity_last_changes'] = array( $chg( 'wp-config.php', 'h2' ) ); // changed AGAIN while listed
	$n->check_critical();
	ok( 2 === count( $GLOBALS['sent'] ) && false !== strpos( last_body(), 'wp-config.php' ), 'a listed file that changes again is emailed again' );
	$GLOBALS['transients'] = array();
	$n->check_critical();
	ok( 2 === count( $GLOBALS['sent'] ), 'and only once' );
	$GLOBALS['state']['integrity_last_changes'] = array( $chg( 'wp-config.php', 'h2' ), $chg( 'wp-content/mu-plugins/host.php', 'm1' ) );
	$n->check_critical();
	ok( 3 === count( $GLOBALS['sent'] ), 'an accepted file that changes back later is news again' );

	reset_all();
	$GLOBALS['state']['integrity_last_changes'] = array( $chg( 'wp-config.php', 'h1' ), $chg( 'wp-content/mu-plugins/host.php', 'm1' ) );
	$GLOBALS['state']['notified_integrity']     = md5( 'wp-config.php:modified|wp-content/mu-plugins/host.php:modified' ); // stored by 0.2.31
	$n->check_critical();
	ok( 0 === count( $GLOBALS['sent'] ) && is_array( $GLOBALS['state']['notified_integrity'] ), 'after updating from 0.2.31, changes it already emailed are not emailed again' );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
