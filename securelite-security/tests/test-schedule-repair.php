<?php
/**
 * Scheduled tasks that go missing are put back (0.2.22).
 *
 * On theculturefactorindia.com the daily summary stopped after 17 Oct 2026
 * while every other email from the site still went out: SecureLite's own task
 * was gone from the schedule, and only activation ever created it. These tests
 * hold the fix: Activator::ensure_schedules(), run on admin visits, recreates
 * any missing task, records that it did, and does nothing when all is well.
 *
 * Plain PHP, no WordPress. Run: php tests/test-schedule-repair.php
 */

namespace {
	define( 'ABSPATH', __DIR__ . '/' );
	define( 'HOUR_IN_SECONDS', 3600 );
	define( 'MINUTE_IN_SECONDS', 60 );
	define( 'DAY_IN_SECONDS', 86400 );

	$GLOBALS['cron']  = array();
	$GLOBALS['state'] = array();
	$GLOBALS['added'] = array();

	$GLOBALS['wpopts'] = array();
	function get_option( $k, $d = false ) { return $GLOBALS['wpopts'][ $k ] ?? $d; }
	function update_option( $k, $v, $a = null ) { $GLOBALS['wpopts'][ $k ] = $v; return true; }
	function wp_next_scheduled( $hook ) { return $GLOBALS['cron'][ $hook ]['at'] ?? false; }
	function wp_schedule_event( $at, $recurrence, $hook ) {
		$GLOBALS['cron'][ $hook ] = array( 'at' => $at, 'every' => $recurrence );
		$GLOBALS['added'][]       = $hook;
		return true;
	}
}

namespace SecureLite {
	class State {
		public static function get( $k, $d = null ) { return $GLOBALS['state'][ $k ] ?? $d; }
		public static function set( $k, $v ) { $GLOBALS['state'][ $k ] = $v; }
		public static function delete( $k ) { unset( $GLOBALS['state'][ $k ] ); }
	}
}

namespace {
	require __DIR__ . '/../includes/class-notifier.php';
	require __DIR__ . '/../includes/class-activator.php';

	$pass = 0; $fail = 0;
	function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }

	$all = array( 'securelite_heartbeat', 'securelite_integrity_sweep', 'securelite_malware_scan', 'securelite_daily_digest' );

	echo "\nEverything scheduled: nothing changes\n";
	foreach ( $all as $h ) { $GLOBALS['cron'][ $h ] = array( 'at' => 1800000000, 'every' => 'daily' ); }
	$before = $GLOBALS['cron'];
	$r = SecureLite\Activator::ensure_schedules();
	ok( array() === $r && array() === $GLOBALS['added'], 'no task is added when none is missing' );
	ok( $before === $GLOBALS['cron'], 'existing times are left exactly as they were (no task is moved)' );
	ok( ! isset( $GLOBALS['state']['schedule_repaired'] ), 'and no repair is recorded' );

	echo "\nThe daily summary went missing (the field case)\n";
	unset( $GLOBALS['cron']['securelite_daily_digest'] );
	$t = time();
	$r = SecureLite\Activator::ensure_schedules();
	ok( array( 'securelite_daily_digest' ) === $r, 'the missing summary task is reported as missing' );
	ok( isset( $GLOBALS['cron']['securelite_daily_digest'] ) && 'daily' === $GLOBALS['cron']['securelite_daily_digest']['every'], 'it is scheduled again, daily' );
	ok( $GLOBALS['cron']['securelite_daily_digest']['at'] >= $t + 6 * HOUR_IN_SECONDS - 5, 'its first run is six hours out, after the daily scan, as on activation' );
	ok( array( 'securelite_daily_digest' ) === $GLOBALS['added'], 'only the missing task is added; the others are not duplicated' );
	$rep = $GLOBALS['state']['schedule_repaired'] ?? null;
	ok( is_array( $rep ) && array( 'securelite_daily_digest' ) === $rep['hooks'] && $rep['at'] >= $t, 'the repair is recorded with what was missing and when' );

	echo "\nEverything gone (deactivated without the hooks, cron option damaged)\n";
	$GLOBALS['cron'] = array(); $GLOBALS['added'] = array();
	$r = SecureLite\Activator::ensure_schedules();
	sort( $r ); $exp = $all; sort( $exp );
	ok( $exp === $r, 'all four tasks are reported missing' );
	foreach ( $all as $h ) { if ( ! isset( $GLOBALS['cron'][ $h ] ) ) { ok( false, "$h scheduled again" ); } }
	ok( 4 === count( $GLOBALS['cron'] ), 'all four are scheduled again' );
	ok( 'securelite_5min' === $GLOBALS['cron']['securelite_heartbeat']['every'], 'the heartbeat keeps its five-minute interval' );

	echo "\nIt is wired to admin visits\n";
	$main = file_get_contents( __DIR__ . '/../securelite-security.php' );
	ok( false !== strpos( $main, "add_action( 'admin_init', array( 'SecureLite\\\\Activator', 'ensure_schedules' )" ), 'ensure_schedules runs on admin_init' );

	echo "\nUpdating to 0.2.22 switches protection to Block\n";
	$mig = new ReflectionMethod( 'SecureLite\\Activator', 'run_migrations' ); $mig->setAccessible( true );
	$GLOBALS['wpopts']['securelite_settings'] = array( 'firewall' => 1, 'firewall_mode' => 'monitor', 'rate_limit' => 0, 'rate_mode' => 'monitor', 'notify_mode' => 'digest' );
	$mig->invoke( null, '0.2.21' );
	$o = $GLOBALS['wpopts']['securelite_settings'];
	ok( 'block' === $o['firewall_mode'] && 'block' === $o['rate_mode'], 'an existing site in watch-only mode is switched to Block' );
	ok( 1 === $o['firewall'] && 0 === $o['rate_limit'] && 'digest' === $o['notify_mode'], 'what the owner switched on or off stays exactly as it was' );
	ok( ! empty( $GLOBALS['state']['switched_to_block_at'] ), 'the switch is recorded' );
	$GLOBALS['wpopts']['securelite_settings']['firewall_mode'] = 'monitor';
	$mig->invoke( null, '0.2.22' );
	ok( 'monitor' === $GLOBALS['wpopts']['securelite_settings']['firewall_mode'], 'after that, an owner who chooses watch-only for troubleshooting keeps it' );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
