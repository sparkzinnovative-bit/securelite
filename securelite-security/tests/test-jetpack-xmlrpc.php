<?php
/**
 * "Block XML-RPC" keeps Jetpack working (0.2.22).
 *
 * Field case (theculturefactorindia.com, 21 Oct 2026): with XML-RPC blocked,
 * Site Health reported "WordPress.com reached your site but the request was
 * blocked (HTTP 403)" and the Jetpack connection (also used by WooCommerce)
 * broke. Enforcer::is_jetpack_request() now lets through only a request that
 * Jetpack signed, from WordPress.com's published ranges, on a site that uses
 * a Jetpack connection. These tests hold each of those three conditions.
 *
 * Plain PHP, no WordPress. Run: php tests/test-jetpack-xmlrpc.php
 */

namespace {
	define( 'ABSPATH', __DIR__ . '/' );
	$GLOBALS['filters'] = array();
	function apply_filters( $tag, $value ) { return isset( $GLOBALS['filters'][ $tag ] ) ? call_user_func( $GLOBALS['filters'][ $tag ], $value ) : $value; }
	function get_option( $k, $d = false ) { return $d; }
	function wp_unslash( $v ) { return $v; }
	function sanitize_text_field( $s ) { return trim( (string) $s ); }

	require __DIR__ . '/../includes/helpers.php';
	require __DIR__ . '/../includes/class-enforcer.php';

	$pass = 0; $fail = 0;
	function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }

	$J      = function ( $ip, $q, $active = true ) { return SecureLite\Enforcer::is_jetpack_request( $ip, $q, $active ); };
	$signed = array( 'for' => 'jetpack', 'token' => 'abc:1:2', 'timestamp' => '1792600000', 'nonce' => 'n0nce', 'body-hash' => 'h', 'signature' => 's1g' );

	echo "\nGenuine Jetpack requests get through\n";
	ok( $J( '192.0.84.10', $signed ), 'signed request from 192.0.64.0/18 (the main WordPress.com block)' );
	ok( $J( '195.234.109.1', $signed ), 'signed request from 195.234.108.0/22' );
	ok( $J( '122.248.245.244', $signed ), 'signed request from a single listed address' );
	$nobody = $signed; unset( $nobody['body-hash'] );
	ok( $J( '192.0.84.10', $nobody ), 'a GET without a body hash still qualifies (only the documented signing fields are required)' );

	echo "\nEverything else is still refused\n";
	ok( ! $J( '192.0.84.10', $signed, false ), 'site without a Jetpack connection: refused even from WordPress.com' );
	ok( ! $J( '203.0.113.9', $signed ), 'perfectly signed query from an address outside the ranges: refused' );
	ok( ! $J( '192.0.63.255', $signed ), 'one address below the /18: refused' );
	ok( ! $J( '192.0.128.0', $signed ), 'one address above the /18: refused' );
	ok( ! $J( '192.0.84.10', array() ), 'WordPress.com address with no query at all (e.g. a brute-force bot on a shared range): refused' );
	foreach ( array( 'for', 'token', 'timestamp', 'nonce', 'signature' ) as $k ) {
		$q = $signed; unset( $q[ $k ] );
		ok( ! $J( '192.0.84.10', $q ), "missing $k: refused" );
	}
	$q = $signed; $q['for'] = 'jetpack2';
	ok( ! $J( '192.0.84.10', $q ), 'for= anything but "jetpack": refused' );
	$q = $signed; $q['signature'] = array( 'x' );
	ok( ! $J( '192.0.84.10', $q ), 'array-valued signature (parameter tampering): refused' );
	ok( ! $J( 'not-an-ip', $signed ) && ! $J( '', $signed ), 'an invalid or empty client address: refused' );
	ok( ! $J( '2001:db8::1', $signed ), 'IPv6 (WordPress.com connects over IPv4 only): refused' );

	echo "\nThe list can be updated without a release, and nothing is fetched\n";
	$GLOBALS['filters']['securelite_jetpack_ranges'] = function ( $r ) { $r[] = '198.51.100.0/24'; return $r; };
	ok( $J( '198.51.100.7', $signed ), 'a range added through the securelite_jetpack_ranges filter is honoured' );
	unset( $GLOBALS['filters']['securelite_jetpack_ranges'] );
	$src = file_get_contents( __DIR__ . '/../includes/helpers.php' );
	$fn  = substr( $src, strpos( $src, 'function securelite_jetpack_ranges' ), 1200 );
	ok( false === strpos( $fn, 'wp_remote' ) && false === strpos( $fn, 'jetpack.com/ips' ), 'the ranges are built in: no network request is made to get them' );

	echo "\nThe block itself checks Jetpack first\n";
	$enf = file_get_contents( __DIR__ . '/../includes/class-enforcer.php' );
	$body = substr( $enf, strpos( $enf, 'public function block_xmlrpc()' ), 2000 );
	ok( strpos( $body, 'is_jetpack_request' ) < strpos( $body, "add_filter( 'xmlrpc_enabled'" ) && strpos( $body, 'is_jetpack_request' ) < strpos( $body, 'status_header( 403 )' ), 'the Jetpack check runs before XML-RPC is switched off and before the 403' );
	ok( false !== strpos( $body, 'securelite_client_ip()' ), 'it uses the resolved client address, not a raw forwarded header' );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
