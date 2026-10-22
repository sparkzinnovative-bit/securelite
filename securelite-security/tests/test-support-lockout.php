<?php
/**
 * Standalone harness for the Support screen's lockout diagnostic.
 *
 *   php tests/test-support-lockout.php
 */

namespace {
	define( 'ABSPATH', '/var/www/html/' );
	define( 'WP_PLUGIN_DIR', dirname( __DIR__, 2 ) );   // .../sl  -> slug "securelite-security"
	define( 'MINUTE_IN_SECONDS', 60 );
	define( 'HOUR_IN_SECONDS', 3600 );
	define( 'DAY_IN_SECONDS', 86400 );
	define( 'SECURELITE_VERSION', '0.2.7' );

	$GLOBALS['wp_version'] = '7.1';
	$GLOBALS['opts']       = array();
	$GLOBALS['state']      = array();
	$GLOBALS['allow']      = array();
	$GLOBALS['ip']         = '203.0.113.45';
	$GLOBALS['login']      = 'naveen_admin';
	$GLOBALS['active']     = array();
	$GLOBALS['wp_filter']  = array();

	function securelite_setting( $k, $d = null ) { return isset( $GLOBALS['opts'][ $k ] ) ? $GLOBALS['opts'][ $k ] : $d; }
	function securelite_client_ip() { return $GLOBALS['ip']; }
	function securelite_allowlist() { return $GLOBALS['allow']; }
	function securelite_ip_allowed( $ip = null ) {
		$ip = ( null === $ip ) ? securelite_client_ip() : $ip;
		return in_array( $ip, $GLOBALS['allow'], true );
	}
	function get_option( $k, $d = '' ) {
		if ( 'securelite_settings' === $k ) { return $GLOBALS['opts']; }
		if ( 'active_plugins' === $k ) { return $GLOBALS['active']; }
		return $d;
	}
	function home_url( $p = '' ) { return 'https://example.test' . $p; }
	function is_multisite() { return false; }
	function get_site_option( $k, $d = '' ) { return $d; }
	function sanitize_text_field( $s ) { return $s; }
	function wp_normalize_path( $p ) { return str_replace( '\\', '/', (string) $p ); }
	function trailingslashit( $p ) { return rtrim( (string) $p, '/\\' ) . '/'; }
	function get_theme_root() { return '/var/www/html/wp-content/themes'; }
	function __( $s, $d = null ) { return $s; }
	function add_action() {}
	function add_submenu_page() {}
	function is_email( $e ) { return (bool) filter_var( $e, FILTER_VALIDATE_EMAIL ); }
	function esc_url_raw( $u ) { return $u; }
	function sanitize_email( $e ) { return $e; }

	class Fake_User {
		public $user_login;
		private $exists;
		public function __construct( $login, $exists = true ) { $this->user_login = $login; $this->exists = $exists; }
		public function exists() { return $this->exists; }
	}
	function wp_get_current_user() { return new Fake_User( $GLOBALS['login'], '' !== $GLOBALS['login'] ); }

	/** Minimal stand-in for WP_Hook — only ->callbacks is read. */
	class Fake_Hook {
		public $callbacks = array();
		public function __construct( $callbacks ) { $this->callbacks = $callbacks; }
	}
}

namespace SecureLite {
	class State {
		public static function get( $k, $d = null ) { return isset( $GLOBALS['state'][ $k ] ) ? $GLOBALS['state'][ $k ] : $d; }
		public static function set( $k, $v ) { $GLOBALS['state'][ $k ] = $v; }
		public static function delete( $k ) { unset( $GLOBALS['state'][ $k ] ); }
	}
	class Queue {
		public static function add( $t, $d = array(), $s = 1 ) {}
	}
}

namespace {
	require __DIR__ . '/wp-paths-stub.php';
	require_once __DIR__ . '/_ip-bucket.php';
	require __DIR__ . '/../includes/class-enforcer.php';
	require __DIR__ . '/../includes/class-support.php';
	require __DIR__ . '/../includes/class-notifier.php';
	require __DIR__ . '/../includes/class-stats.php';
	if ( ! function_exists( 'wp_next_scheduled' ) ) {
		function wp_next_scheduled( $h ) { return false; }
	}

	$pass = 0; $fail = 0;
	function ok( $c, $l ) {
		global $pass, $fail;
		if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; }
	}

	function reset_all() {
		$GLOBALS['state']  = array();
		$GLOBALS['allow']  = array();
		$GLOBALS['ip']     = '203.0.113.45';
		$GLOBALS['login']  = 'naveen_admin';
		$GLOBALS['active'] = array();
		$GLOBALS['wp_filter'] = array();
		$GLOBALS['opts']   = array(
			'enabled'           => 1,
			'login_protection'  => 1,
			'max_attempts'      => 5,
			'lockout_minutes'   => 15,
			'totp_max_attempts' => 10,
			'rate_limit'        => 1,
		);
	}

	/** Pull the "## Lockout state" block out of the full report. */
	function lockout_block() {
		$r = ( new SecureLite\Support() )->system_report();
		$a = strpos( $r, '## Lockout state' );
		$b = strpos( $r, '## Environment notes' );
		return substr( $r, $a, $b - $a );
	}

	function ip_key( $ip ) { return 'lockout_ip_' . md5( $ip ); }
	function user_key( $u ) { return 'lockout_user_' . md5( strtolower( $u ) ); }
	function totp_key( $ip ) { return 'lockout_totp_' . md5( $ip ); }

	/* ------------------------------------------------------------------- */

	echo "\nThe section exists and is placed in the report\n";
	reset_all();
	$report = ( new SecureLite\Support() )->system_report();
	ok( false !== strpos( $report, '## Lockout state' ), 'the report has a lockout section' );
	ok( strpos( $report, '## Lockout state' ) > strpos( $report, '## Results' ), 'it comes after the results' );
	ok( strpos( $report, '## Lockout state' ) < strpos( $report, '## Environment notes' ), 'and before the environment notes' );
	ok( false !== strpos( $report, '## Notifications' ) && false !== strpos( $report, 'not scheduled' ), 'the report has a Notifications section that says when the daily summary is not scheduled (0.2.22)' );

	echo "\nStale defaults are gone\n";
	reset_all();
	$report = ( new SecureLite\Support() )->system_report();
	ok( false !== strpos( $report, 'block, 240/60s' ), 'rate limiting reports the shipped defaults (Block since 0.2.22), not the old ones' );
	ok( false === strpos( $report, '120/60s' ), 'the superseded 120/min default is not reported' );

	echo "\nA clean install\n";
	reset_all();
	$b = lockout_block();
	ok( false !== strpos( $b, 'Login protection: on' ), 'login protection is reported on' );
	ok( false !== strpos( $b, '203.0.113.45' ), 'the reader is shown their own address' );
	ok( false === strpos( $b, '[TRUSTED]' ), 'an ordinary address is not marked trusted' );
	ok( 3 === substr_count( $b, 'no failures recorded' ), 'all three counters read as empty' );
	ok( false !== strpos( $b, '5 failed logins' ), 'the threshold is stated' );
	ok( false !== strpos( $b, '10 wrong 2FA codes' ), 'the separate 2FA budget is stated' );
	ok( false !== strpos( $b, 'Lock duration:    15 min by address, 15 min by account' ), 'and how long a lock lasts, by address and by account' );

	echo "\nThe usual reason the lockout seems dead\n";
	reset_all();
	$GLOBALS['allow'] = array( '203.0.113.45' );
	$b = lockout_block();
	ok( false !== strpos( $b, '[TRUSTED]' ), 'a trusted address is marked' );
	ok( false !== strpos( $b, 'never locked out' ), 'and the consequence is spelled out, not left to be inferred' );

	reset_all();
	$GLOBALS['opts']['login_protection'] = 0;
	$b = lockout_block();
	ok( false !== strpos( $b, 'OFF' ), 'protection switched off is reported in capitals' );
	ok( false !== strpos( $b, 'no failed login is being counted' ), 'with the consequence, again' );

	echo "\nLive counters\n";
	reset_all();
	$GLOBALS['state'][ ip_key( '203.0.113.45' ) ] = array( 'count' => 3, 'first' => 1757865000, 'until' => 0 );
	$b = lockout_block();
	ok( false !== strpos( $b, '3 of 5' ), 'a partial count is reported against its threshold' );
	ok( false !== strpos( $b, 'not locked' ), 'and is correctly described as not locked' );
	ok( false !== strpos( $b, 'window opened' ), 'the window start is given, so a rollover is visible' );

	reset_all();
	$GLOBALS['state'][ ip_key( '203.0.113.45' ) ] = array( 'count' => 5, 'first' => time() - 60, 'until' => time() + 600 );
	$b = lockout_block();
	ok( false !== strpos( $b, 'LOCKED until' ), 'a live lock is reported as locked' );
	ok( false !== strpos( $b, 'UTC' ), 'with an unambiguous expiry' );

	reset_all();
	$GLOBALS['state'][ ip_key( '203.0.113.45' ) ] = array( 'count' => 5, 'first' => time() - 3600, 'until' => time() - 600 );
	$b = lockout_block();
	ok( false === strpos( $b, 'LOCKED' ), 'an expired lock is not reported as still locking' );

	echo "\nThe per-account counter\n";
	reset_all();
	$GLOBALS['state'][ user_key( 'naveen_admin' ) ] = array( 'count' => 2, 'first' => time(), 'until' => 0 );
	$b = lockout_block();
	ok( false !== strpos( $b, '2 of 5' ), 'the signed-in account has its own counter' );
	ok( false === strpos( $b, 'naveen_admin' ), 'the account is NEVER named — the report promises no usernames' );

	reset_all();
	$GLOBALS['login'] = '';
	$b = lockout_block();
	ok( false !== strpos( $b, 'not signed in' ), 'no account, no counter, no crash' );

	echo "\nThe wrong-2FA-code counter is separate\n";
	reset_all();
	$GLOBALS['state'][ totp_key( '203.0.113.45' ) ] = array( 'count' => 7, 'first' => time(), 'until' => 0 );
	$b = lockout_block();
	ok( false !== strpos( $b, '7 of 10' ), 'wrong codes count against the 2FA budget, not the password one' );

	echo "\nWho answers the login\n";
	reset_all();
	$GLOBALS['wp_filter']['authenticate'] = new Fake_Hook(
		array(
			20 => array( 'wp_authenticate_username_password' => array( 'function' => 'strlen' ) ),
			5  => array( 'sl' => array( 'function' => array( new SecureLite\Enforcer(), 'pre_auth_gate' ) ) ),
		)
	);
	$b = lockout_block();
	ok( false !== strpos( $b, 'securelite-security' ), 'SecureLite is named in the chain' );
	ok( preg_match( '/Login handled by: 5 securelite-security/', $b ), 'the chain is sorted by priority, lowest first' );
	ok( false !== strpos( $b, '20 ' ), 'the later callback is listed too' );
	ok( strpos( $b, '5 securelite-security' ) < strpos( $b, '20 ' ), 'and in the order they actually run' );

	reset_all();
	$b = lockout_block();
	ok( false !== strpos( $b, 'Login handled by: unknown' ), 'no filter registered degrades to "unknown", not a fatal' );

	reset_all();
	$GLOBALS['wp_filter']['authenticate'] = new Fake_Hook(
		array( 10 => array( 'x' => array( 'function' => 'this_function_does_not_exist' ) ) )
	);
	$b = lockout_block();
	ok( false !== strpos( $b, 'unknown' ), 'a callable that cannot be reflected is reported, not thrown' );

	echo "\nNothing sensitive leaks into a pasteable report\n";
	reset_all();
	$GLOBALS['allow'] = array( '10.0.0.7', '198.51.100.0/24' );
	$GLOBALS['state'][ user_key( 'naveen_admin' ) ] = array( 'count' => 1, 'first' => time(), 'until' => 0 );
	$r = ( new SecureLite\Support() )->system_report();
	ok( false === strpos( $r, '10.0.0.7' ), 'trusted addresses stay out of the report' );
	ok( false === strpos( $r, '198.51.100.0/24' ), 'so do trusted ranges' );
	ok( false === strpos( $r, 'naveen_admin' ), 'and so does the username' );
	ok( false !== strpos( $r, '2 configured' ), 'the allowlist is reported as a count only' );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
