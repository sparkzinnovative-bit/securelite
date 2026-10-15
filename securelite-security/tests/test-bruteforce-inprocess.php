<?php
/**
 * Brute-force check when the host blocks Attack Simulation's test logins.
 *
 * On LiteSpeed / Imunify360 hosts the simulation's test logins get the host's
 * own 403 before WordPress sees them, so the check used to end "Skipped" and
 * SecureLite's lockout was never tested. It now runs the lockout inside the
 * admin request instead. These tests hold the two things that must never
 * change about that:
 *
 *  - It runs as a reserved documentation address, never the administrator's.
 *    The admin's own counters stay untouched, and the override is gone after.
 *  - It runs SecureLite's real lockout in the real order, so a lockout that
 *    is broken (the 0.2.8 "right password gets in" bug) still fails.
 *
 * Loads the real helpers.php and class-enforcer.php. Plain PHP, no WordPress.
 *
 * Run: php tests/test-bruteforce-inprocess.php
 */
namespace {
	define( 'ABSPATH', '/x/' );
	define( 'MINUTE_IN_SECONDS', 60 );
	define( 'HOUR_IN_SECONDS', 3600 );
	define( 'DAY_IN_SECONDS', 86400 );

	$GLOBALS['opts']    = array( 'login_protection' => 1, 'max_attempts' => 5, 'lockout_minutes' => 15, 'allowlist_ips' => '' );
	$GLOBALS['state']   = array();
	$GLOBALS['filters'] = array();
	$GLOBALS['actions'] = 0;
	$_SERVER['REMOTE_ADDR'] = '203.0.113.7'; // the administrator running the test

	function get_option( $k, $d = false ) { return 'securelite_settings' === $k ? $GLOBALS['opts'] : $d; }
	function wp_unslash( $v ) { return $v; }
	function sanitize_user( $u ) { return (string) $u; }
	function __( $s, $d = null ) { return $s; }
	function _n( $s, $p, $n, $d = null ) { return 1 === (int) $n ? $s : $p; }
	function esc_url( $u ) { return (string) $u; }
	function esc_html__( $s, $d = null ) { return $s; }
	function apply_filters( $t, $v ) { return $v; }
	function do_action() { $GLOBALS['actions']++; } // must never be called by the in-process test
	function add_action() {}
	function is_wp_error( $t ) { return $t instanceof WP_Error; }
	// Like WordPress, adding the same callback at the same priority twice is a no-op.
	function add_filter( $tag, $cb, $prio = 10, $args = 1 ) {
		if ( ! in_array( $cb, (array) ( $GLOBALS['filters'][ $tag ][ $prio ] ?? array() ), true ) ) { $GLOBALS['filters'][ $tag ][ $prio ][] = $cb; }
		return true;
	}
	function has_filter( $tag, $cb ) {
		foreach ( (array) ( $GLOBALS['filters'][ $tag ] ?? array() ) as $prio => $cbs ) {
			if ( in_array( $cb, $cbs, true ) ) { return $prio; }
		}
		return false;
	}
	function remove_filter( $tag, $cb, $prio = 10 ) {
		$i = array_search( $cb, (array) ( $GLOBALS['filters'][ $tag ][ $prio ] ?? array() ), true );
		if ( false === $i ) { return false; }
		unset( $GLOBALS['filters'][ $tag ][ $prio ][ $i ] );
		return true;
	}

	class WP_Error {
		private $codes = array(); public $message = '';
		public function __construct( $c = '', $m = '' ) { if ( '' !== $c ) { $this->codes[] = $c; } $this->message = $m; }
		public function get_error_codes() { return $this->codes; }
	}
	class WP_User { public $ID; public function __construct( $id = 0 ) { $this->ID = $id; } }
}
namespace SecureLite {
	class State {
		public static function get( $k, $d = null ) { return isset( $GLOBALS['state'][ $k ] ) ? $GLOBALS['state'][ $k ] : $d; }
		public static function set( $k, $v ) { $GLOBALS['state'][ $k ] = $v; }
		public static function delete( $k ) { unset( $GLOBALS['state'][ $k ] ); }
	}
	class Queue { public static function add( $type, $payload = array(), $sev = 0 ) { $GLOBALS['queued'][] = array( $type, securelite_client_ip() ); } }
	class Verification { public static function is_selftest_request() { return false; } }
}
namespace {
	require __DIR__ . '/../includes/helpers.php';
	require __DIR__ . '/../includes/class-enforcer.php';

	set_error_handler( function ( $no, $msg, $file, $line ) { global $fail; $fail++; echo "  FAIL  PHP warning: $msg ($file:$line)\n"; return true; } );
	$pass = 0; $fail = 0;
	function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }
	function locked( $r ) { return is_wp_error( $r ) && in_array( 'securelite_locked', $r->get_error_codes(), true ); }
	function admin_keys() {
		return array_filter( array_keys( $GLOBALS['state'] ), function ( $k ) { return false !== strpos( $k, md5( '203.0.113.7' ) ); } );
	}

	/** The same loop Verification::bruteforce_inprocess() runs. */
	function run( $e, $max, $user = 'sl_selftest_in_abc123', $fresh = 'sl_selftest_fresh_def456' ) {
		$tripped = 0;
		for ( $i = 1; $i <= $max + 1; $i++ ) {
			if ( locked( $e->simulate_attempt( $user ) ) ) { $tripped = $i - 1; break; }
		}
		return array(
			'tripped' => $tripped,
			'fresh'   => $tripped && locked( $e->simulate_attempt( $fresh ) ),
			'right'   => $tripped && locked( $e->simulate_attempt( $user, true ) ),
		);
	}

	echo "\nThe address override\n";
	ok( '203.0.113.7' === securelite_client_ip(), 'normally the client is the administrator' );
	securelite_simulated_ip( '192.0.2.77' );
	ok( '192.0.2.77' === securelite_client_ip(), 'during the test the client is the documentation address' );
	securelite_simulated_ip( null );
	ok( '203.0.113.7' === securelite_client_ip(), 'cleared afterwards' );
	securelite_simulated_ip( 'not-an-ip' );
	ok( '203.0.113.7' === securelite_client_ip(), 'anything that is not an address is refused' );
	$_SERVER['HTTP_X_SECURELITE_SIMULATED_IP'] = '192.0.2.5';
	$_GET['securelite_simulated_ip'] = '192.0.2.5';
	ok( '203.0.113.7' === securelite_client_ip(), 'no header or parameter can set it' );
	unset( $_SERVER['HTTP_X_SECURELITE_SIMULATED_IP'], $_GET['securelite_simulated_ip'] );

	echo "\nA working lockout passes\n";
	add_filter( 'authenticate', 'wp_authenticate_username_password', 20, 3 );
	add_filter( 'authenticate', 'wp_authenticate_email_password', 20, 3 );
	$e = new SecureLite\Enforcer();
	securelite_simulated_ip( '192.0.2.77' );
	$r = run( $e, 5 );
	securelite_simulated_ip( null );
	ok( 5 === $r['tripped'], 'locks after exactly the configured 5 failures' );
	ok( $r['fresh'], 'a different username from the locked address is refused' );
	ok( $r['right'], 'a correct password from the locked address is refused' );
	ok( 0 === $GLOBALS['actions'], 'no WordPress action fired, so no other plugin recorded anything' );

	echo "\nThe administrator is never touched\n";
	ok( array() === admin_keys(), 'no lockout counter exists for the administrator\'s address' );
	ok( isset( $GLOBALS['state'][ 'lockout_ip_' . md5( '192.0.2.77' ) ] ), 'the lock is on the documentation address' );
	$events = array_unique( array_column( $GLOBALS['queued'], 1 ) );
	ok( array( '192.0.2.77' ) === array_values( $events ), 'every logged event names the documentation address, not the admin' );
	ok( 'securelite_locked' !== ( is_wp_error( $x = $e->simulate_attempt( 'naveen' ) ) ? $x->get_error_codes()[0] : '' ), 'afterwards the administrator is not locked' );
	unset( $GLOBALS['state'][ 'lockout_user_' . md5( 'naveen' ) ], $GLOBALS['state'][ 'lockout_ip_' . md5( '203.0.113.7' ) ] );

	echo "\nEach attempt behaves like a fresh request\n";
	ok( 20 === has_filter( 'authenticate', 'wp_authenticate_username_password' ), 'core\'s password check is registered again after the test' );
	ok( 20 === has_filter( 'authenticate', 'wp_authenticate_email_password' ), 'and the email variant' );

	echo "\nA broken lockout still fails\n";
	// The 0.2.7 bug: the address gate refused at 5, core\'s check at 20 replaced
	// that refusal with the user, and there was no final gate.
	class Lockout_0_2_7 extends SecureLite\Enforcer {
		public function pre_auth_gate( $user, $username, $password ) {
			$r = parent::pre_auth_gate( $user, $username, $password );
			add_filter( 'authenticate', 'wp_authenticate_username_password', 20, 3 ); // 0.2.7 did not remove core's check
			return $r;
		}
		public function ip_lock_final_gate( $user, $username, $password ) { return $user; }
	}
	$GLOBALS['state'] = array();
	securelite_simulated_ip( '192.0.2.78' );
	$r = run( new Lockout_0_2_7(), 5 );
	securelite_simulated_ip( null );
	ok( ! $r['right'], 'the 0.2.7 lockout fails the correct-password check' );

	class No_Final_Gate extends SecureLite\Enforcer { public function ip_lock_final_gate( $user, $username, $password ) { return $user; } }
	$GLOBALS['state'] = array();
	securelite_simulated_ip( '192.0.2.82' );
	$r = run( new No_Final_Gate(), 5 );
	securelite_simulated_ip( null );
	ok( $r['right'], 'today\'s address gate alone still refuses (core\'s check is skipped for a locked address)' );

	$GLOBALS['filters'] = array(); // another plugin took core's check off the site
	$GLOBALS['state']   = array();
	securelite_simulated_ip( '192.0.2.83' );
	$r = run( new SecureLite\Enforcer(), 5 );
	securelite_simulated_ip( null );
	ok( 5 === $r['tripped'] && $r['fresh'] && $r['right'], 'still testable when core\'s check is not registered at all' );
	add_filter( 'authenticate', 'wp_authenticate_username_password', 20, 3 );
	add_filter( 'authenticate', 'wp_authenticate_email_password', 20, 3 );

	class Never_Counts extends SecureLite\Enforcer { public function register_failure( $username, $error = null ) {} }
	$GLOBALS['state'] = array();
	securelite_simulated_ip( '192.0.2.79' );
	$r = run( new Never_Counts(), 5 );
	securelite_simulated_ip( null );
	ok( 0 === $r['tripped'], 'a lockout that never counts never trips' );

	echo "\nSettings are respected\n";
	$GLOBALS['state'] = array();
	$GLOBALS['opts']['max_attempts'] = 3;
	securelite_simulated_ip( '192.0.2.80' );
	$r = run( new SecureLite\Enforcer(), 3 );
	securelite_simulated_ip( null );
	ok( 3 === $r['tripped'], 'Max attempts = 3 locks after 3' );
	$GLOBALS['opts']['max_attempts'] = 5;

	$GLOBALS['state'] = array();
	$GLOBALS['opts']['allowlist_ips'] = '192.0.2.0/24';
	securelite_simulated_ip( '192.0.2.81' );
	$r = run( new SecureLite\Enforcer(), 5 );
	securelite_simulated_ip( null );
	ok( 0 === $r['tripped'], 'a trusted test range is never locked (the caller reports it instead of failing)' );
	ok( securelite_ip_allowed( '192.0.2.81' ), 'and securelite_ip_allowed() says so, which is what the caller checks' );
	$GLOBALS['opts']['allowlist_ips'] = '';

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
