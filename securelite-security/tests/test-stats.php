<?php
/**
 * "What SecureLite stopped": daily totals for the dashboard (0.2.22).
 *
 * Plain PHP, no WordPress. Run: php tests/test-stats.php
 */

namespace {
	define( 'ABSPATH', __DIR__ . '/' );
	define( 'DAY_IN_SECONDS', 86400 );
	define( 'HOUR_IN_SECONDS', 3600 );
	$GLOBALS['state'] = array();
	$GLOBALS['sim']   = null;
	function __( $s, $d = null ) { return $s; }
	function sanitize_key( $s ) { return strtolower( preg_replace( '/[^a-z0-9_\-]/i', '', (string) $s ) ); }
	function securelite_simulated_ip( $ip = false ) { return $GLOBALS['sim']; }
}

namespace SecureLite {
	class State { public static function get( $k, $d = null ) { return $GLOBALS['state'][ $k ] ?? $d; } public static function set( $k, $v ) { $GLOBALS['state'][ $k ] = $v; } }
}

namespace {
	require __DIR__ . '/../includes/class-stats.php';
	use SecureLite\Stats;

	$pass = 0; $fail = 0;
	function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }
	$day = function ( $ago ) { return gmdate( 'Y-m-d', time() - $ago * DAY_IN_SECONDS ); };

	echo "\nNothing yet\n";
	ok( array() === Stats::table() && '' === Stats::since(), 'a new site shows no lines and no start date' );

	echo "\nCounting and windows\n";
	Stats::bump( 'firewall_blocked' ); Stats::bump( 'firewall_blocked' ); Stats::bump( 'comment_blocked', 5 );
	$GLOBALS['state'][ Stats::KEY ][ $day( 3 ) ]  = array( 'firewall_blocked' => 10, 'login_blocked' => 4 );
	$GLOBALS['state'][ Stats::KEY ][ $day( 20 ) ] = array( 'firewall_blocked' => 100, 'xmlrpc_blocked' => 7 );
	$GLOBALS['state'][ Stats::KEY ][ $day( 45 ) ] = array( 'firewall_blocked' => 1000 );
	$rows = array_column( Stats::table(), null, 'label' );
	$fw   = $rows['Hacking attempts blocked'] ?? null;
	ok( $fw && 2 === $fw['today'] && 12 === $fw['week'] && 112 === $fw['month'], 'today, last 7 and last 30 days add up correctly (45-day-old counts excluded)' );
	$lg = $rows['Password-guessing attempts refused'] ?? null;
	ok( $lg && 4 === $lg['week'] && 11 === $lg['month'], 'login refusals and XML-RPC password guesses share one plain line' );
	ok( 5 === ( $rows['Spam comments refused']['today'] ?? 0 ), 'spam comments counted with their exact number' );
	ok( ! isset( $rows['Visitors slowed for flooding the site'] ), 'lines with nothing in 30 days are left out' );
	ok( $day( 45 ) === Stats::since(), 'the start date is the first day anything was counted' );

	echo "\nOnly real traffic\n";
	$before = Stats::totals( 1 );
	$GLOBALS['sim'] = '192.0.2.1';
	Stats::bump( 'firewall_blocked', 50 );
	$GLOBALS['sim'] = null;
	ok( $before === Stats::totals( 1 ), 'Attack Simulation\'s in-process tests never add to the counts' );

	echo "\nKept small\n";
	$GLOBALS['state'][ Stats::KEY ] = array();
	for ( $i = 120; $i >= 1; $i-- ) { $GLOBALS['state'][ Stats::KEY ][ $day( $i ) ] = array( 'firewall_blocked' => 1 ); }
	Stats::bump( 'firewall_blocked' );
	ok( Stats::KEEP === count( $GLOBALS['state'][ Stats::KEY ] ) && isset( $GLOBALS['state'][ Stats::KEY ][ $day( 0 ) ] ), 'only the last 90 days are kept, today included' );

	echo "\nWired to the log\n";
	$q = file_get_contents( __DIR__ . '/../includes/class-queue.php' );
	$add = substr( $q, strpos( $q, 'public static function add(' ), 2500 );
	ok( strpos( $add, 'securelite_simulated_ip' ) < strpos( $add, 'Stats::bump' ), 'logged blocks are counted, after the simulation guard' );
	foreach ( array( 'firewall_blocked', 'login_blocked', 'ip_locked', 'xmlrpc_blocked', 'rate_limited' ) as $t ) {
		if ( ! in_array( $t, Stats::FROM_LOG, true ) ) { ok( false, "$t is counted from the log" ); }
	}
	ok( ! in_array( 'comment_blocked', Stats::FROM_LOG, true ), 'comments are not double-counted from the log (it keeps one row per address per hour; the shield counts each one itself)' );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
