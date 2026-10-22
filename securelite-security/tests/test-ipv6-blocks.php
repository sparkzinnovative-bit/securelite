<?php
/**
 * IPv6 (0.2.23): limits and lockouts count each /64 block as one visitor.
 *
 * Plain PHP, no WordPress. Run: php tests/test-ipv6-blocks.php
 */

namespace {
	define( 'ABSPATH', __DIR__ . '/' );
	define( 'MINUTE_IN_SECONDS', 60 );
	define( 'HOUR_IN_SECONDS', 3600 );
	define( 'DAY_IN_SECONDS', 86400 );
	define( 'NONCE_SALT', 'test-salt' );

	$GLOBALS['opts'] = array(); $GLOBALS['transients'] = array(); $GLOBALS['state'] = array(); $GLOBALS['settings'] = array( 'smart_protection' => 0 );
	function get_option( $k, $d = false ) { return $GLOBALS['opts'][ $k ] ?? $d; }
	function update_option( $k, $v, $a = null ) { $GLOBALS['opts'][ $k ] = $v; return true; }
	function get_transient( $k ) { return $GLOBALS['transients'][ $k ] ?? false; }
	function set_transient( $k, $v, $t = 0 ) { $GLOBALS['transients'][ $k ] = $v; return true; }
	function wp_unslash( $v ) { return $v; }
	function sanitize_text_field( $s ) { return trim( (string) $s ); }
	function sanitize_key( $s ) { return strtolower( preg_replace( '/[^a-z0-9_\-]/i', '', (string) $s ) ); }
	function esc_html( $s ) { return (string) $s; }
	function __( $s, $d = null ) { return $s; }
	function is_user_logged_in() { return false; }
	function did_action( $t ) { return 'init' === $t ? 1 : 0; }
	function doing_action( $t ) { return false; }
	function is_wp_error( $t ) { return false; }
	function securelite_setting( $k, $d = null ) { return $GLOBALS['settings'][ $k ] ?? $d; }
	function securelite_client_ip() { return $GLOBALS['ip']; }
	function securelite_ip_is_shared() { return false; }
	function securelite_simulated_ip( $ip = false ) { return null; }
	function home_url( $p = '' ) { return 'https://example.org' . $p; }
	function wp_parse_url( $u, $c = -1 ) { return parse_url( $u, $c ); }
	function add_filter( $t, $cb, $p = 10, $a = 1 ) {}
	function add_action( $t, $cb, $p = 10, $a = 1 ) {}
	class Died extends Exception {}
	function wp_die( $m, $t = '', $a = array() ) { throw new Died( $m ); }
}

namespace SecureLite {
	class State { public static function get( $k, $d = null ) { return $GLOBALS['state'][ $k ] ?? $d; } public static function set( $k, $v ) { $GLOBALS['state'][ $k ] = $v; } }
	class Queue { public static function add( $t, $p = array(), $s = 0 ) {} }
}

namespace {
	// The real helper, straight from helpers.php.
	require_once __DIR__ . '/_ip-bucket.php';
	require __DIR__ . '/../includes/class-stats.php';
	require __DIR__ . '/../includes/class-smart.php';
	require __DIR__ . '/../includes/class-comment-shield.php';
	require __DIR__ . '/../includes/class-enforcer.php';
	use SecureLite\Comment_Shield as CS;

	$pass = 0; $fail = 0;
	function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }

	echo "\nWhich visitor an address belongs to\n";
	ok( '2406:7400:1c3:ae3::/64' === securelite_ip_bucket( '2406:7400:1c3:ae3:cd9a:2003:2688:9195' ), 'an IPv6 address counts as its /64 block' );
	ok( securelite_ip_bucket( '2406:7400:1c3:ae3::1' ) === securelite_ip_bucket( '2406:7400:1c3:ae3:ffff:ffff:ffff:ffff' ), 'every address in the block is the same visitor' );
	ok( securelite_ip_bucket( '2406:7400:1c3:ae3::1' ) !== securelite_ip_bucket( '2406:7400:1c3:ae4::1' ), 'the next block is a different visitor' );
	ok( securelite_ip_bucket( '2406:7400:01c3:0ae3::1' ) === securelite_ip_bucket( '2406:7400:1c3:ae3:0:0:0:1' ), 'however the address is written' );
	ok( '203.0.113.5' === securelite_ip_bucket( '203.0.113.5' ), 'IPv4 is unchanged' );
	ok( '203.0.113.5' === securelite_ip_bucket( '::ffff:203.0.113.5' ), 'IPv4 written in IPv6 form is IPv4' );
	ok( 'not-an-ip' === securelite_ip_bucket( 'not-an-ip' ), 'anything else counts as itself' );

	echo "\nLogin lockouts\n";
	$e = ( new ReflectionClass( 'SecureLite\\Enforcer' ) )->newInstanceWithoutConstructor();
	$k = function ( $m, $ip ) use ( $e ) { $r = new ReflectionMethod( $e, $m ); $r->setAccessible( true ); return $r->invoke( $e, $ip ); };
	foreach ( array( 'ip_key', 'totp_key', 'strike_key' ) as $m ) {
		ok( $k( $m, '2001:db8:1:2::a' ) === $k( $m, '2001:db8:1:2:dead:beef:0:1' ) && $k( $m, '2001:db8:1:2::a' ) !== $k( $m, '2001:db8:1:3::a' ), "$m: one counter per IPv6 block, separate blocks separate" );
	}
	ok( $k( 'ip_key', '198.51.100.7' ) !== $k( 'ip_key', '198.51.100.8' ), 'IPv4 addresses still count one by one' );

	echo "\nComments: a bot rotating addresses inside one block\n";
	$F = CS::field_name();
	$GLOBALS['opts'][ CS::SEEN_OPTION ] = time() - 30 * DAY_IN_SECONDS;
	$_SERVER['REQUEST_METHOD'] = 'POST'; $_SERVER['SCRIPT_NAME'] = '/wp-comments-post.php'; $_SERVER['HTTP_REFERER'] = 'https://example.org/p/';
	$send = function ( $ip, $who ) use ( $F ) {
		$GLOBALS['ip'] = $ip;
		$_POST = array( $F => 'text ' . $who, 'comment' => '', 'securelite_cs' => '1', 'author' => $who, 'email' => $who . '@example.com', 'comment_post_ID' => '7' );
		try { ( new CS() )->check_submission(); return 'ok'; } catch ( Died $e ) { return 'refused'; }
	};
	$r = array();
	for ( $i = 1; $i <= 25; $i++ ) { $r[] = $send( '2001:db8:aa:bb:' . dechex( $i ) . ':1:2:3', 'name' . $i ); }
	ok( 20 === count( array_keys( $r, 'ok', true ) ) && 'refused' === $r[20], '25 comments from 25 addresses in one block, each with a new name: 20 through, then refused (the address limit)' );
	ok( 'ok' === $send( '2001:db8:aa:cc::1', 'neighbour' ), 'a visitor in the next block is not affected' );
	$r = array();
	for ( $i = 1; $i <= 6; $i++ ) { $r[] = $send( '2001:db8:dd:ee:' . dechex( $i ) . '::9', 'same-person' ); }
	ok( 'refused' === $r[5] && 5 === count( array_keys( $r, 'ok', true ) ), 'one person changing address inside their block: still 5 an hour' );

	echo "\nSmart protection's \"blocked recently\" clue\n";
	SecureLite\Smart::mark_blocked( '2001:db8:ff:1::1' );
	ok( SecureLite\Smart::recently_blocked( '2001:db8:ff:1:9999::5' ) && ! SecureLite\Smart::recently_blocked( '2001:db8:ff:2::1' ), 'a block blocked by the firewall gets less room on its next address too' );

	echo "\nRecovery steps\n";
	$src = file_get_contents( __DIR__ . '/../includes/helpers.php' );
	ok( false !== strpos( $src, "? securelite_ip_bucket( \$ip ) : '203.0.113.45'" ), 'the wp-config recovery line offers the IPv6 block, which keeps matching when the address changes' );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
