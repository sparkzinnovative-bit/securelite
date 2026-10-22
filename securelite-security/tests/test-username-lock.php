<?php
/**
 * Standalone harness for SL-07 — the per-username lock.
 *
 *   php tests/test-username-lock.php
 */

namespace {
	define( 'ABSPATH', __DIR__ . '/' );
	define( 'MINUTE_IN_SECONDS', 60 );
	define( 'HOUR_IN_SECONDS', 3600 );
	define( 'DAY_IN_SECONDS', 86400 );

	$GLOBALS['opts']  = array();
	$GLOBALS['state'] = array();
	$GLOBALS['allow'] = array();
	$GLOBALS['ip']    = '198.51.100.9';

	function securelite_setting( $k, $d = null ) { return isset( $GLOBALS['opts'][ $k ] ) ? $GLOBALS['opts'][ $k ] : $d; }
	function securelite_client_ip() { return $GLOBALS['ip']; }
	function securelite_ip_allowed( $ip = null ) {
		$ip = ( null === $ip ) ? securelite_client_ip() : $ip;
		return in_array( $ip, $GLOBALS['allow'], true );
	}
	function sanitize_user( $u ) { return preg_replace( '/[^A-Za-z0-9_.\-@ ]/', '', (string) $u ); }
	function __( $s, $d = null ) { return $s; }
	function _n( $s, $p, $n, $d = null ) { return 1 === (int) $n ? $s : $p; }
	function esc_url( $u ) { return (string) $u; }
	function esc_html__( $s, $d = null ) { return $s; }
	function apply_filters( $t, $v ) { return $v; }
	function add_filter() {}
	function remove_filter() { return true; }
	function add_action() {}
	function is_wp_error( $t ) { return $t instanceof WP_Error; }

	class WP_Error {
		private $codes = array(); public $message;
		public function __construct( $c = '', $m = '' ) { if ( '' !== $c ) { $this->codes[] = $c; } $this->message = $m; }
		public function get_error_codes() { return $this->codes; }
		public function get_error_code() { return $this->codes ? $this->codes[0] : ''; }
	}
	class WP_User {
		public $user_login;
		public function __construct( $l = 'naveen' ) { $this->user_login = $l; }
	}
}

namespace SecureLite {
	class State {
		public static function get( $k, $d = null ) { return isset( $GLOBALS['state'][ $k ] ) ? $GLOBALS['state'][ $k ] : $d; }
		public static function set( $k, $v ) { $GLOBALS['state'][ $k ] = $v; }
		public static function delete( $k ) { unset( $GLOBALS['state'][ $k ] ); }
	}
	class Queue {
		public static function add( $t, $d = array(), $s = 1 ) { $GLOBALS['events'][] = array( $t, $d ); }
	}
}

namespace {
	require_once __DIR__ . '/_ip-bucket.php';
	require __DIR__ . '/../includes/class-enforcer.php';

	$pass = 0; $fail = 0;
	function ok( $c, $l ) {
		global $pass, $fail;
		if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; }
	}

	function reset_all( $minutes = 15 ) {
		$GLOBALS['state']  = array();
		$GLOBALS['allow']  = array();
		$GLOBALS['events'] = array();
		$GLOBALS['ip']     = '198.51.100.9';
		$GLOBALS['opts']   = array(
			'login_protection'  => 1,
			'max_attempts'      => 5,
			'lockout_minutes'   => $minutes,
			'totp_max_attempts' => 10,
		);
	}

	function user_key( $u ) { return 'lockout_user_' . md5( strtolower( $u ) ); }
	function ip_key( $ip ) { return 'lockout_ip_' . md5( $ip ); }

	/** Drive a username into the locked state the way an attacker would. */
	function lock_username( $e, $username, $times = 5 ) {
		for ( $i = 0; $i < $times; $i++ ) {
			$e->register_failure( $username, new WP_Error( 'incorrect_password', 'nope' ) );
		}
	}

	$e = new SecureLite\Enforcer();

	echo "\nThe attack this fixes\n";
	reset_all();
	lock_username( $e, 'naveen' );
	ok( ! empty( $GLOBALS['state'][ user_key( 'naveen' ) ]['until'] ), 'five wrong passwords lock the username' );

	// The victim, from a different address, with the RIGHT password.
	$GLOBALS['ip'] = '203.0.113.77';
	$out = $e->pre_auth_gate( null, 'naveen', 'correct-horse' );
	ok( ! is_wp_error( $out ), 'the early gate no longer refuses on the username alone' );

	$out = $e->post_auth_gate( new WP_User( 'naveen' ), 'naveen', 'correct-horse' );
	ok( $out instanceof WP_User, 'the real account holder gets in' );
	ok( ! isset( $GLOBALS['state'][ user_key( 'naveen' ) ] ), 'and the lock is cleared, because it did its job and was wrong' );

	echo "\nThe attacker still gets nothing\n";
	reset_all();
	lock_username( $e, 'naveen' );
	$GLOBALS['ip'] = '203.0.113.77';
	$out = $e->post_auth_gate( new WP_Error( 'incorrect_password', 'nope' ), 'naveen', 'guess' );
	ok( is_wp_error( $out ), 'a wrong password against a locked username is refused' );
	ok( in_array( 'securelite_locked', $out->get_error_codes(), true ), 'with our own error code, so it is not counted as a fresh failure' );
	ok( ! empty( $GLOBALS['state'][ user_key( 'naveen' ) ]['until'] ), 'and the lock stays on' );

	echo "\nThe address lock is untouched\n";
	reset_all();
	for ( $i = 0; $i < 5; $i++ ) {
		$e->register_failure( 'someone', new WP_Error( 'incorrect_password', 'nope' ) );
	}
	ok( ! empty( $GLOBALS['state'][ ip_key( '198.51.100.9' ) ]['until'] ), 'five failures lock the address' );
	$out = $e->pre_auth_gate( null, 'anyone-at-all', 'x' );
	ok( is_wp_error( $out ), 'and the address is still refused before any password is checked' );

	// Even a correct password does not get past an address lock.
	$out = $e->pre_auth_gate( null, 'naveen', 'correct-horse' );
	ok( is_wp_error( $out ), 'a locked address is refused whatever it types' );

	echo "\nTrusted addresses bypass both gates\n";
	reset_all();
	lock_username( $e, 'naveen' );
	$GLOBALS['allow'] = array( '203.0.113.77' );
	$GLOBALS['ip']    = '203.0.113.77';
	ok( ! is_wp_error( $e->pre_auth_gate( null, 'naveen', 'x' ) ), 'the early gate lets a trusted address through' );
	$out = $e->post_auth_gate( new WP_Error( 'incorrect_password', 'nope' ), 'naveen', 'x' );
	ok( ! in_array( 'securelite_locked', $out->get_error_codes(), true ), 'and the late one never turns a trusted address away' );

	echo "\nA username lock cannot be stretched into an outage\n";
	reset_all( 1440 );   // admin set a 24-hour lockout window
	lock_username( $e, 'naveen' );
	$user_until = $GLOBALS['state'][ user_key( 'naveen' ) ]['until'] - time();
	$ip_until   = $GLOBALS['state'][ ip_key( '198.51.100.9' ) ]['until'] - time();
	ok( $user_until <= 1800 + 2, 'the username lock is capped at 30 minutes' );
	ok( $ip_until > 1800, 'the address lock still honours the full configured window' );

	reset_all( 5 );      // a window shorter than the cap
	lock_username( $e, 'naveen' );
	$user_until = $GLOBALS['state'][ user_key( 'naveen' ) ]['until'] - time();
	ok( $user_until <= 300 + 2 && $user_until > 240, 'a window shorter than the cap is used as-is, not raised to 30 minutes' );

	echo "\nAn unlocked username is not gated at all\n";
	reset_all();
	$out = $e->post_auth_gate( new WP_Error( 'incorrect_password', 'nope' ), 'naveen', 'x' );
	ok( is_wp_error( $out ) && in_array( 'incorrect_password', $out->get_error_codes(), true ), 'an ordinary wrong password passes through unchanged' );
	ok( empty( $GLOBALS['events'] ), 'and nothing is logged for it' );

	echo "\nAn empty username is never gated\n";
	reset_all();
	lock_username( $e, '' );
	ok( ! is_wp_error( $e->pre_auth_gate( null, '', 'x' ) ), 'the early gate ignores it' );
	$out = $e->post_auth_gate( new WP_Error( 'empty_username', '' ), '', 'x' );
	ok( ! in_array( 'securelite_locked', $out->get_error_codes(), true ), 'and the late one passes the original error straight back' );

	echo "\nSuccess still clears everything\n";
	reset_all();
	lock_username( $e, 'naveen' );
	$e->clear_failures( 'naveen', new WP_User( 'naveen' ) );
	ok( ! isset( $GLOBALS['state'][ user_key( 'naveen' ) ] ), 'the username counter is cleared' );
	ok( ! isset( $GLOBALS['state'][ ip_key( '198.51.100.9' ) ] ), 'and the address counter with it' );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
