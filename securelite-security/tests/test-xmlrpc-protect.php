<?php
/**
 * XML-RPC protection: refuse what attackers use, keep what services use (0.2.22).
 *
 * Field case (theculturefactorindia.com, 21 Oct 2026): "Block XML-RPC" answered
 * every xmlrpc.php request with 403, so Jetpack (and WooCommerce's Jetpack
 * connection) broke. An exception per service would never end, so the rule
 * changed: on XML-RPC, account passwords are refused and pingbacks are off.
 * Application passwords and services' own signed keys keep working.
 *
 * This file plays an XML-RPC request: XMLRPC_REQUEST is defined, as xmlrpc.php
 * does before plugins load. Plain PHP, no WordPress.
 * Run: php tests/test-xmlrpc-protect.php
 */

namespace {
	define( 'ABSPATH', __DIR__ . '/' );
	define( 'XMLRPC_REQUEST', true );
	define( 'MINUTE_IN_SECONDS', 60 );
	define( 'HOUR_IN_SECONDS', 3600 );
	define( 'DAY_IN_SECONDS', 86400 );

	$GLOBALS['wp_filter'] = array();
	$GLOBALS['queued']    = array();
	$GLOBALS['exited']    = false;

	function __( $s, $d = null ) { return $s; }
	function add_filter( $tag, $cb, $prio = 10, $args = 1 ) { $GLOBALS['wp_filter'][ $tag ][ $prio ][] = $cb; return true; }
	function add_action( $tag, $cb, $prio = 10, $args = 1 ) { return add_filter( $tag, $cb, $prio, $args ); }
	function has_filter( $tag, $cb ) {
		foreach ( (array) ( $GLOBALS['wp_filter'][ $tag ] ?? array() ) as $prio => $list ) {
			foreach ( $list as $f ) { if ( $f === $cb ) { return $prio; } }
		}
		return false;
	}
	function remove_filter( $tag, $cb, $prio = 10 ) {
		foreach ( (array) ( $GLOBALS['wp_filter'][ $tag ][ $prio ] ?? array() ) as $i => $f ) {
			if ( $f === $cb ) { unset( $GLOBALS['wp_filter'][ $tag ][ $prio ][ $i ] ); return true; }
		}
		return false;
	}
	function remove_action( $tag, $cb, $prio = 10 ) { return remove_filter( $tag, $cb, $prio ); }
	function apply_filters( $tag, $value, ...$args ) {
		$all = (array) ( $GLOBALS['wp_filter'][ $tag ] ?? array() );
		ksort( $all );
		foreach ( $all as $list ) { foreach ( $list as $f ) { $value = call_user_func( $f, $value, ...$args ); } }
		return $value;
	}
	function status_header( $c ) { $GLOBALS['status'] = $c; }

	class IXR_Error { public $code; public $message; public function __construct( $c, $m ) { $this->code = $c; $this->message = $m; } }
	class WP_Error { public function __construct( $c = '' ) {} }

	// Core's login chain, as wp-includes/default-filters.php sets it up.
	foreach ( array( 'wp_authenticate_username_password', 'wp_authenticate_email_password', 'wp_authenticate_application_password' ) as $f ) {
		add_filter( 'authenticate', $f, 20, 3 );
	}
	add_filter( 'authenticate', 'wp_authenticate_spam_check', 99 );
}

namespace SecureLite {
	class Queue { public static function add( $type, $p = array(), $s = 0 ) { $GLOBALS['queued'][] = $type; } }
	class State { public static function get( $k, $d = null ) { return $d; } public static function set( $k, $v ) {} public static function delete( $k ) {} }
}

namespace {
	require __DIR__ . '/../includes/class-enforcer.php';

	$pass = 0; $fail = 0;
	function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }

	$e = ( new ReflectionClass( 'SecureLite\\Enforcer' ) )->newInstanceWithoutConstructor();
	$e->block_xmlrpc();
	$GLOBALS['exited'] = false; // reaching this line at all means the request was not cut off

	echo "\nThe endpoint stays open for services\n";
	ok( ! isset( $GLOBALS['status'] ), 'no 403: xmlrpc.php is not refused outright any more' );
	ok( false === has_filter( 'xmlrpc_enabled', '__return_false' ), 'XML-RPC is not switched off, so authenticated methods still work for application passwords and service keys' );

	echo "\nAccount passwords are refused on XML-RPC\n";
	ok( false === has_filter( 'authenticate', 'wp_authenticate_username_password' ), 'username + account password is no longer accepted' );
	ok( false === has_filter( 'authenticate', 'wp_authenticate_email_password' ), 'email + account password is no longer accepted' );
	ok( 20 === has_filter( 'authenticate', 'wp_authenticate_application_password' ), 'application passwords are still accepted (core, WordPress 5.6+)' );
	ok( 99 === has_filter( 'authenticate', 'wp_authenticate_spam_check' ), 'the rest of the login chain is untouched' );

	echo "\nA refused login explains itself and is counted once\n";
	$err1 = apply_filters( 'xmlrpc_login_error', new IXR_Error( 403, 'Incorrect username or password.' ), new WP_Error() );
	$err2 = apply_filters( 'xmlrpc_login_error', new IXR_Error( 403, 'Incorrect username or password.' ), new WP_Error() );
	ok( $err1 instanceof IXR_Error && 403 === $err1->code && false !== strpos( $err1->message, 'application password' ), 'the client is told to use an application password' );
	ok( false === strpos( $err1->message, 'username' ) && false === strpos( $err1->message, 'exist' ), 'the message says nothing about whether the account exists' );
	ok( array( 'xmlrpc_blocked' ) === $GLOBALS['queued'], 'counted once per request, however many logins a multicall carries' );

	echo "\nPingbacks are off\n";
	$m = apply_filters( 'xmlrpc_methods', array( 'pingback.ping' => 1, 'pingback.extensions.getPingbacks' => 1, 'wp.getUsersBlogs' => 1, 'jetpack.verifyAction' => 1 ) );
	ok( ! isset( $m['pingback.ping'] ) && ! isset( $m['pingback.extensions.getPingbacks'] ), 'both pingback methods are removed' );
	ok( isset( $m['wp.getUsersBlogs'] ) && isset( $m['jetpack.verifyAction'] ), 'every other method, including services\' own, is left alone' );
	$h = apply_filters( 'wp_headers', array( 'X-Pingback' => 'https://example.com/xmlrpc.php', 'X-Other' => '1' ) );
	ok( ! isset( $h['X-Pingback'] ) && isset( $h['X-Other'] ), 'pages stop advertising pingbacks' );

	echo "\nNo list of services anywhere\n";
	$src = file_get_contents( __DIR__ . '/../includes/class-enforcer.php' );
	ok( false === stripos( $src, 'jetpack_ranges' ) && false === stripos( $src, '192.0.64' ), 'no per-service exception or IP list to maintain' );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
