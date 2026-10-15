<?php
/**
 * Attack Simulation on hosts with their own firewall (db89 field test).
 *
 * On LiteSpeed / Imunify360 hosts the probes never reached WordPress: the
 * traversal probe got HTTP 444, the author scan had its connection dropped, and
 * test logins got LiteSpeed's own 403 page. The old code reported all three as
 * SecureLite failures with "Enable & re-test" buttons that could not help.
 * WordPress now tags its answers to probes with a header; an answer without it
 * came from the host.
 *
 * Run: php tests/test-sim-upstream.php
 */
namespace {
	define( 'ABSPATH', '/x/' );
	set_error_handler( function ( $no, $str, $file, $line ) { echo "  PHP WARNING  $str ($file:$line)\n"; $GLOBALS['fail']++; return true; } );
	function __( $s, $d = null ) { return $s; }
	function is_wp_error( $t ) { return $t instanceof WP_Error; }
	function securelite_setting( $k, $d = null ) { return isset( $GLOBALS['opts'][ $k ] ) ? $GLOBALS['opts'][ $k ] : $d; }
	function wp_remote_retrieve_header( $r, $h ) { $h = strtolower( $h ); return isset( $r['headers'][ $h ] ) ? $r['headers'][ $h ] : ''; }
	function wp_remote_retrieve_response_code( $r ) { return isset( $r['response']['code'] ) ? $r['response']['code'] : ''; }
	class WP_Error { private $m; public function __construct( $c = '', $m = '' ) { $this->m = $m; } public function get_error_message() { return $this->m; } }
}
namespace SecureLite {
	class State { public static function get( $k, $d = null ) { return $d; } }
}
namespace {
	require __DIR__ . '/../includes/class-verification.php';
	use SecureLite\Verification as V;

	$pass = 0; $fail = 0;
	function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }
	function res( $code, $seen ) { return array( 'response' => array( 'code' => $code ), 'headers' => $seen ? array( 'x-securelite-selftest-seen' => '1' ) : array() ); }

	echo "\nAnswered by WordPress\n";
	ok( V::reached_wordpress( res( 403, true ) ), 'tagged response reached WordPress' );
	ok( null === V::upstream_outcome( res( 403, true ) ), 'SecureLite\'s own 403 is evaluated normally' );
	ok( null === V::upstream_outcome( res( 200, true ) ), 'an unblocked WordPress page is evaluated normally (can still fail)' );
	ok( null === V::upstream_outcome( res( 302, true ) ), 'WordPress redirect evaluated normally' );

	echo "\nAnswered by the host\n";
	$o = V::upstream_outcome( res( 444, false ) );
	ok( 'host_blocked' === $o['kind'] && 444 === $o['code'], 'LiteSpeed 444 = blocked by the host' );
	ok( false !== strpos( $o['detail'], 'HTTP 444' ) && false !== strpos( $o['detail'], 'hosting server' ), 'detail names the code and the host' );
	$o = V::upstream_outcome( res( 403, false ) );
	ok( 'host_blocked' === $o['kind'], 'LiteSpeed\'s own 403 page = blocked by the host, not by SecureLite' );
	ok( 'host_blocked' === V::upstream_outcome( res( 406, false ) )['kind'], 'ModSecurity 406 = blocked by the host' );
	$o = V::upstream_outcome( new WP_Error( 'http_request_failed', 'cURL error 52: Empty reply from server' ) );
	ok( 'host_dropped' === $o['kind'] && false !== strpos( $o['detail'], 'Empty reply' ), 'dropped connection = could not test, with the transport error shown' );
	$o = V::upstream_outcome( res( 200, false ) );
	ok( 'cache' === $o['kind'] && false !== strpos( $o['detail'], 'cache' ), 'a 200 without the tag = cache or challenge page, could not test' );
	ok( 'cache' === V::upstream_outcome( res( 301, false ) )['kind'], 'a redirect without the tag is not credited to SecureLite' );

	echo "\nNo Enable button for things a setting cannot change\n";
	$rows = array(
		array( 'key' => 'lfi', 'status' => 'passed' ),        // host blocked
		array( 'key' => 'user_enum', 'status' => 'error' ),   // dropped
		array( 'key' => 'bruteforce', 'status' => 'error' ),  // host filters logins
		array( 'key' => 'sqli', 'status' => 'failed' ),       // a real SecureLite failure
	);
	ok( array( 'sqli' ) === V::fixable_now( $rows ), 'only the genuine failure gets Enable & re-test' );

	$GLOBALS['opts'] = array( 'login_protection' => 1 );
	ok( array() === V::fixable_now( array( array( 'key' => 'bruteforce', 'status' => 'failed' ) ) ), 'a brute-force failure with login protection already on gets no Enable button' );
	$GLOBALS['opts'] = array( 'login_protection' => 0 );
	ok( array( 'bruteforce' ) === V::fixable_now( array( array( 'key' => 'bruteforce', 'status' => 'not_enabled' ) ) ), 'with it off, Enable & re-test is offered' );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
