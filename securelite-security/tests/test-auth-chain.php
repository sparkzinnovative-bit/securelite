<?php
/**
 * The lockout run through a real authenticate filter chain, with a faithful
 * copy of core's password check at priority 20.
 *
 * The other lockout harnesses call the gates directly, which is how a bug hid:
 * core's wp_authenticate_username_password() discards any error it is handed
 * when a username and password were submitted, so the IP lock at priority 5 was
 * overwritten and a locked address could log in with the right password.
 *
 *   php tests/test-auth-chain.php
 */
namespace {
	define( 'ABSPATH', __DIR__ . '/' );
	define( 'MINUTE_IN_SECONDS', 60 );
	define( 'HOUR_IN_SECONDS', 3600 );
	define( 'DAY_IN_SECONDS', 86400 );

	$GLOBALS['filters'] = array();
	$GLOBALS['state']   = array();
	$GLOBALS['allow']   = array();
	$GLOBALS['ip']      = '198.51.100.9';
	$GLOBALS['opts']    = array( 'max_attempts' => 5, 'lockout_minutes' => 15, 'totp_max_attempts' => 10 );
	$GLOBALS['users']   = array( 'naveen' => 'correct-horse' );

	function securelite_setting( $k, $d = null ) { return isset( $GLOBALS['opts'][ $k ] ) ? $GLOBALS['opts'][ $k ] : $d; }
	function securelite_client_ip() { return $GLOBALS['ip']; }
	function securelite_ip_allowed( $ip = null ) { return in_array( null === $ip ? $GLOBALS['ip'] : $ip, $GLOBALS['allow'], true ); }
	function sanitize_user( $u ) { return (string) $u; }
	function __( $s, $d = null ) { return $s; }
	function _n( $s, $p, $n, $d = null ) { return 1 === (int) $n ? $s : $p; }
	function esc_url( $u ) { return (string) $u; }
	function esc_html__( $s, $d = null ) { return $s; }
	function apply_filters( $t, $v ) { return $v; }
	function add_action() {}
	function is_wp_error( $t ) { return $t instanceof WP_Error; }

	// Minimal, ordered filter registry — enough to run the chain honestly.
	function add_filter( $tag, $cb, $prio = 10, $args = 1 ) { $GLOBALS['filters'][ $tag ][ $prio ][] = array( $cb, $args ); return true; }
	function remove_filter( $tag, $cb, $prio = 10 ) {
		if ( empty( $GLOBALS['filters'][ $tag ][ $prio ] ) ) { return false; }
		foreach ( $GLOBALS['filters'][ $tag ][ $prio ] as $i => $f ) {
			if ( $f[0] === $cb ) { unset( $GLOBALS['filters'][ $tag ][ $prio ][ $i ] ); return true; }
		}
		return false;
	}
	function apply_authenticate( $username, $password ) {
		$chain = $GLOBALS['filters']['authenticate'];
		ksort( $chain );
		$value = null;
		foreach ( array_keys( $chain ) as $prio ) {
			// Re-read: a callback may remove later callbacks during the run.
			foreach ( (array) ( $GLOBALS['filters']['authenticate'][ $prio ] ?? array() ) as $f ) {
				$value = call_user_func( $f[0], $value, $username, $password );
			}
		}
		return $value;
	}

	class WP_Error {
		private $codes = array(); public $message = '';
		public function __construct( $c = '', $m = '' ) { if ( '' !== $c ) { $this->codes[] = $c; } $this->message = $m; }
		public function get_error_codes() { return $this->codes; }
	}
	class WP_User { public $user_login; public function __construct( $l ) { $this->user_login = $l; } }

	/** Same decisions as core's wp_authenticate_username_password(). */
	function wp_authenticate_username_password( $user, $username, $password ) {
		if ( $user instanceof WP_User ) { return $user; }
		if ( empty( $username ) || empty( $password ) ) { return is_wp_error( $user ) ? $user : new WP_Error( 'empty' ); }
		if ( ! isset( $GLOBALS['users'][ $username ] ) ) { return new WP_Error( 'invalid_username' ); }
		if ( $GLOBALS['users'][ $username ] !== $password ) { return new WP_Error( 'incorrect_password' ); }
		return new WP_User( $username );
	}
	function wp_authenticate_email_password( $user, $username, $password ) { return $user; }
}
namespace SecureLite {
	class State {
		public static function get( $k, $d = null ) { return isset( $GLOBALS['state'][ $k ] ) ? $GLOBALS['state'][ $k ] : $d; }
		public static function set( $k, $v ) { $GLOBALS['state'][ $k ] = $v; }
		public static function delete( $k ) { unset( $GLOBALS['state'][ $k ] ); }
	}
	class Queue { public static function add() {} }
}
namespace {
	require_once __DIR__ . '/_ip-bucket.php';
	require __DIR__ . '/../includes/class-enforcer.php';

	set_error_handler( function ( $no, $msg ) { if ( ! ( error_reporting() & $no ) ) { return false; } global $fail; $fail++; echo "  FAIL  PHP warning: $msg\n"; return true; } );
	$pass = 0; $fail = 0;
	function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }
	function code( $r ) { return is_wp_error( $r ) ? implode( ',', $r->get_error_codes() ) : ( $r instanceof WP_User ? 'user' : 'null' ); }

	function boot() {
		$GLOBALS['filters'] = array();
		$GLOBALS['state']   = array();
		$GLOBALS['allow']   = array();
		$GLOBALS['ip']      = '198.51.100.9';
		add_filter( 'authenticate', 'wp_authenticate_username_password', 20, 3 );
		add_filter( 'authenticate', 'wp_authenticate_email_password', 20, 3 );
		$e = new SecureLite\Enforcer();
		$e->hooks();
		return $e;
	}
	/** One login attempt — a fresh request, so filters are registered anew. */
	function attempt( $e, $u, $p ) {
		$GLOBALS['filters'] = array();
		add_filter( 'authenticate', 'wp_authenticate_username_password', 20, 3 );
		add_filter( 'authenticate', 'wp_authenticate_email_password', 20, 3 );
		$e->hooks();
		$r = apply_authenticate( $u, $p );
		if ( is_wp_error( $r ) ) { $e->register_failure( $u, $r ); }
		if ( $r instanceof WP_User ) { $e->clear_failures( $u, $r ); } // core's wp_login action
		return $r;
	}

	echo "The reported bug: IP locked, right password\n";
	$e = boot();
	for ( $i = 0; $i < 5; $i++ ) { attempt( $e, 'naveen', 'wrong' . $i ); }
	ok( 'securelite_locked' === code( attempt( $e, 'naveen', 'correct-horse' ) ), 'locked address is refused even with the correct password' );
	ok( 'securelite_locked' === code( attempt( $e, 'someone-else', 'x' ) ), 'locked address cannot switch to another username' );
	ok( 'securelite_locked' === code( attempt( $e, 'naveen', 'wrong-again' ) ), 'wrong password shows the lock message, not core\'s error' );
	ok( 1 === ( $GLOBALS['state'][ 'lockout_ip_' . md5( '198.51.100.9' ) ]['count'] >= 5 ? 1 : 0 ), 'refused attempts do not extend the count' );

	echo "\nThe message\n";
	$r = attempt( $e, 'naveen', 'wrong-again' );
	ok( false !== strpos( $r->message, 'Login is paused for 15 minutes.' ), 'says how long: ' . strip_tags( $r->message ) );
	ok( false !== strpos( $r->message, 'href="https://wordpress.org/plugins/securelite-security/#faq"' ) && false !== strpos( $r->message, 'How to get back in' ), 'links to the public FAQ on WordPress.org' );
	ok( false === stripos( $r->message, 'SECURELITE_ALLOW_IP' ) && false === stripos( $r->message, 'wp-config' ), 'carries no recovery details itself' );
	$GLOBALS['state'][ 'lockout_ip_' . md5( '198.51.100.9' ) ]['until'] = time() + 30;
	$r = attempt( $e, 'naveen', 'wrong-again' );
	ok( false !== strpos( $r->message, 'paused for 1 minute.' ), 'under a minute left: "1 minute", singular' );
	$GLOBALS['state'][ 'lockout_ip_' . md5( '198.51.100.9' ) ]['until'] = time() + 900;

	echo "\nSL-07 still holds: username lock never blocks the owner from another address\n";
	$GLOBALS['ip'] = '203.0.113.50';
	$r = attempt( $e, 'naveen', 'still-wrong' );
	ok( 'securelite_locked' === code( $r ) && false !== strpos( $r->message, 'Login is paused for' ), 'username lock shows the same message from another address' );
	$e->clear_failures( 'x', null ); // no-op for naveen's lock on a new IP
	$GLOBALS['state'][ 'lockout_ip_' . md5( '203.0.113.50' ) ] = null;
	ok( 'user' === code( attempt( $e, 'naveen', 'correct-horse' ) ), 'right password from a different address gets in' );
	ok( ! isset( $GLOBALS['state'][ 'lockout_user_' . md5( 'naveen' ) ] ), 'and clears the username lock' );

	echo "\nEscape hatches\n";
	$e = boot();
	for ( $i = 0; $i < 5; $i++ ) { attempt( $e, 'naveen', 'wrong' . $i ); }
	$GLOBALS['allow'] = array( '198.51.100.9' );
	ok( 'user' === code( attempt( $e, 'naveen', 'correct-horse' ) ), 'trusted IP gets in despite the lock' );
	$GLOBALS['allow'] = array();
	$GLOBALS['state'][ 'lockout_ip_' . md5( '198.51.100.9' ) ]['until'] = time() - 1;
	$GLOBALS['state'][ 'lockout_user_' . md5( 'naveen' ) ]['until'] = time() - 1;
	ok( 'user' === code( attempt( $e, 'naveen', 'correct-horse' ) ), 'after the window expires the right password works' );

	echo "\nNot locked: nothing changes\n";
	$e = boot();
	ok( 'user' === code( attempt( $e, 'naveen', 'correct-horse' ) ), 'normal login works' );
	ok( 'incorrect_password' === code( attempt( $e, 'naveen', 'nope' ) ), 'wrong password shows core\'s error below the threshold' );
	ok( 'user' === code( attempt( $e, 'naveen', 'correct-horse' ) ), 'one mistake then the right password works' );

	echo "\nRepeat offenders are locked longer\n";
	function ipkey() { return 'lockout_ip_' . md5( $GLOBALS['ip'] ); }
	function lock_for( $e, $round ) {
		for ( $i = 0; $i < 5; $i++ ) { attempt( $e, 'bot' . $round . '_' . $i, 'guess' ); }
		$rec = $GLOBALS['state'][ ipkey() ];
		return (int) $rec['until'] - time();
	}
	function expire() {
		$GLOBALS['state'][ ipkey() ]['until'] = time() - 1;
		$GLOBALS['state'][ ipkey() ]['first'] = time() - 3600;
	}
	function near( $a, $b ) { return abs( $a - $b ) <= 5; }
	$e = boot();
	ok( near( lock_for( $e, 1 ), 900 ), 'first lock: the configured 15 minutes' );
	ok( false !== strpos( attempt( $e, 'naveen', 'x' )->message, 'paused for 15 minutes.' ), 'message: 15 minutes' );
	expire();
	ok( near( lock_for( $e, 2 ), 3600 ), 'second lock within a day: 1 hour' );
	expire();
	ok( near( lock_for( $e, 3 ), 86400 ), 'third lock: 24 hours' );
	ok( false !== strpos( attempt( $e, 'naveen', 'x' )->message, 'paused for 24 hours.' ), 'message: 24 hours' );
	expire();
	ok( near( lock_for( $e, 4 ), 86400 ), 'fourth lock: still capped at 24 hours' );

	$GLOBALS['state'][ ipkey() ]['first'] = time() - 3600;
	attempt( $e, 'late_bot', 'guess' );
	ok( (int) $GLOBALS['state'][ ipkey() ]['until'] > time() + 80000, 'attempts during a long lock do not wipe it' );

	echo "\nEarly refusal for repeat offenders\n";
	$_SERVER['REQUEST_METHOD'] = 'POST'; $_POST = array( 'log' => 'bot', 'pwd' => 'x' );
	function sanitize_key( $k ) { return strtolower( preg_replace( '/[^a-z0-9_\-]/i', '', (string) $k ) ); }
	function wp_unslash( $v ) { return $v; }
	ok( $e->early_refusal_seconds() > 80000, 'locked repeat offender posting a login: refused early' );
	$_SERVER['REQUEST_METHOD'] = 'GET';
	ok( 0 === $e->early_refusal_seconds(), 'GET of the login page: not refused early' );
	$_SERVER['REQUEST_METHOD'] = 'POST';
	$GLOBALS['allow'] = array( '198.51.100.9' );
	ok( 0 === $e->early_refusal_seconds(), 'trusted address: never refused early' );
	$GLOBALS['allow'] = array();

	$e = boot();
	lock_for( $e, 'first' );
	ok( 0 === $e->early_refusal_seconds(), 'first-time lock: normal login screen, not the early refusal' );
	unset( $_SERVER['REQUEST_METHOD'] ); $_POST = array();

	echo "\nHistory clears\n";
	$e = boot();
	lock_for( $e, 'a' ); expire();
	lock_for( $e, 'b' ); expire();
	ok( 'user' === code( attempt( $e, 'naveen', 'correct-horse' ) ), 'owner signs in after the lock ends' );
	ok( near( lock_for( $e, 'c' ), 900 ), 'successful sign-in reset the ladder: back to 15 minutes' );
	expire();
	$GLOBALS['state'][ 'lockout_strikes_' . md5( '198.51.100.9' ) ]['last'] = time() - 90000;
	ok( near( lock_for( $e, 'd' ), 900 ), 'history older than a day is forgotten' );

	echo "\nUsername locks never escalate\n";
	$e = boot();
	for ( $r = 0; $r < 4; $r++ ) {
		$GLOBALS['ip'] = '192.0.2.' . ( 10 + $r );
		for ( $i = 0; $i < 5; $i++ ) { attempt( $e, 'naveen', 'guess' . $i ); }
		$u = $GLOBALS['state'][ 'lockout_user_' . md5( 'naveen' ) ];
		$u['until'] = time() - 1; $u['first'] = time() - 3600;
		$GLOBALS['state'][ 'lockout_user_' . md5( 'naveen' ) ] = $u;
	}
	for ( $i = 0; $i < 5; $i++ ) { attempt( $e, 'naveen', 'again' . $i ); }
	$u = $GLOBALS['state'][ 'lockout_user_' . md5( 'naveen' ) ];
	ok( (int) $u['until'] - time() <= 1800, 'username lock stays capped at 30 minutes after repeated locks' );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
