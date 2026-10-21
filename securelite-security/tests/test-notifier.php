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
	function wp_mail( $to, $subject, $body ) {
		if ( '' !== $GLOBALS['mail_fail'] ) {
			foreach ( (array) ( $GLOBALS['hooks']['wp_mail_failed'] ?? array() ) as $cb ) { $cb( new WP_Error( 'wp_mail_failed', $GLOBALS['mail_fail'] ) ); }
			return false;
		}
		$GLOBALS['sent'][] = compact( 'to', 'subject', 'body' );
		return true;
	}
	function wp_next_scheduled( $h ) { return $GLOBALS['next'][ $h ] ?? false; }
	function get_bloginfo( $k ) { return 'Example Clinic'; }
	function wp_specialchars_decode( $s, $q = null ) { return $s; }
	function admin_url( $p = '' ) { return 'https://example.com/wp-admin/' . $p; }
	function number_format_i18n( $n ) { return number_format( $n ); }
	function __( $s, $d = null ) { return $s; }
	function _n( $a, $b, $n, $d = null ) { return 1 === $n ? $a : $b; }
	function add_action( $tag, $cb = null ) { if ( 'wp_mail_failed' === $tag ) { $GLOBALS['hooks'][ $tag ][] = $cb; } }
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
	}
}

namespace {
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
		$GLOBALS['hooks'] = array();
		$GLOBALS['next'] = array();
	}
	function last_body() { return $GLOBALS['sent'] ? end( $GLOBALS['sent'] )['body'] : ''; }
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
	ok( false !== stripos( last_body(), 'this is expected' ), 'the alert allows for the innocent explanation' );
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
	ok( is_array( $f ) && 'SMTP Error: Could not authenticate.' === $f['error'] && 'Daily security summary' === $f['what'], 'the mailer\'s own error is kept, with what was being sent' );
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

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
