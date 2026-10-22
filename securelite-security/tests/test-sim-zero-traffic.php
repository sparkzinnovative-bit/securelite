<?php
/**
 * Attack Simulation on a live site: no attack traffic, no residue (0.2.17).
 *
 * The simulation used to fire its attacks at the site over loopback HTTP, so a
 * host firewall (Imunify360, ModSecurity, LiteSpeed) or another security plugin
 * could see them and react — ban the server's own address, email the owner,
 * flag the account. It now runs every attack against SecureLite's real code
 * inside WordPress. These tests hold the promises that make it safe to run on a
 * production site, which docs/attack-simulation-safety.md publishes:
 *
 *  1. A full run sends no attack and no login over the network. The only
 *     requests left are plain GETs for files, and every one of them is a
 *     request SecureLite's own firewall, in Block mode, would let through.
 *  2. Each attack check still gives an honest verdict from the real rules:
 *     passed when it would be refused, not enabled when off or monitoring,
 *     failed when it is on but not attached to the site's requests.
 *  3. The brute-force step leaves nothing behind — even when it dies halfway —
 *     and logs nothing. The leftover sweep can never lift a real lockout.
 *
 * Loads the real Verification, Firewall, Enforcer, Queue and helpers.
 * Plain PHP, no WordPress. Run: php tests/test-sim-zero-traffic.php
 */
namespace {
	$root = sys_get_temp_dir() . '/sl-sim-' . getmypid() . '/';
	@mkdir( $root, 0777, true );
	define( 'ABSPATH', $root );
	define( 'MINUTE_IN_SECONDS', 60 );
	define( 'HOUR_IN_SECONDS', 3600 );
	define( 'DAY_IN_SECONDS', 86400 );
	define( 'SECURELITE_DIR', __DIR__ . '/../' );

	$GLOBALS['opts']      = array();
	$GLOBALS['state']     = array();
	$GLOBALS['wp_filter'] = array();
	$GLOBALS['requests']  = array();
	$GLOBALS['transient'] = array();
	$GLOBALS['caps']      = array( 'manage_options' ); // the run happens inside an admin's request
	$_SERVER['REMOTE_ADDR'] = '203.0.113.7';            // the administrator running it

	function get_option( $k, $d = false ) { return 'securelite_settings' === $k ? $GLOBALS['opts'] : ( $GLOBALS['options'][ $k ] ?? $d ); }
	function wp_unslash( $v ) { return $v; }
	function sanitize_text_field( $s ) { return trim( (string) $s ); }
	function sanitize_key( $s ) { return strtolower( preg_replace( '/[^a-z0-9_\-]/i', '', (string) $s ) ); }
	function sanitize_user( $u ) { return (string) $u; }
	function __( $s, $d = null ) { return $s; }
	function _n( $s, $p, $n, $d = null ) { return 1 === (int) $n ? $s : $p; }
	function esc_html__( $s, $d = null ) { return $s; }
	function esc_url( $u ) { return (string) $u; }
	function esc_url_raw( $u ) { return (string) $u; }
	function is_wp_error( $t ) { return $t instanceof WP_Error; }
	function current_user_can( $c ) { return in_array( $c, $GLOBALS['caps'], true ); }
	function is_admin() { return true; }
	function wp_get_current_user() { return (object) array( 'ID' => 1, 'roles' => array( 'administrator' ) ); }
	function trailingslashit( $s ) { return rtrim( (string) $s, '/\\' ) . '/'; }
	function wp_parse_url( $u, $c = -1 ) { return parse_url( $u, $c ); }
	function home_url( $p = '' ) { return 'https://example.com' . ( '' === $p ? '' : '/' . ltrim( $p, '/' ) ); }
	function site_url( $p = '' ) { return home_url( $p ); }
	function admin_url( $p = '' ) { return 'https://example.com/wp-admin/' . $p; }
	function wp_login_url() { return 'https://example.com/wp-login.php'; }
	function rest_get_url_prefix() { return 'wp-json'; }
	function add_query_arg( $k, $v, $u ) { return $u . ( false === strpos( $u, '?' ) ? '?' : '&' ) . rawurlencode( $k ) . '=' . rawurlencode( $v ); }
	function wp_generate_password( $n = 12, $s = true ) { return substr( str_repeat( 'abc123XYZ9', 5 ), 0, $n ); }
	function wp_get_upload_dir() { return array( 'error' => false, 'basedir' => ABSPATH . 'wp-content/uploads', 'baseurl' => $GLOBALS['upload_baseurl'] ?? 'https://example.com/wp-content/uploads' ); }
	function get_transient( $k ) { return isset( $GLOBALS['transient'][ $k ] ) ? $GLOBALS['transient'][ $k ] : false; }
	function set_transient( $k, $v, $t = 0 ) { $GLOBALS['transient'][ $k ] = $v; return true; }
	function delete_transient( $k ) { unset( $GLOBALS['transient'][ $k ] ); return true; }
	function wp_parse_args( $a, $d = array() ) { return array_merge( $d, (array) $a ); }
	function __return_false() { return false; }
	function __return_true() { return true; }

	// Hooks, stored the way WordPress stores them, so Verification::find_callback()
	// reads the same shape it reads on a real site.
	function add_filter( $tag, $cb, $prio = 10, $args = 1 ) {
		foreach ( (array) ( $GLOBALS['wp_filter'][ $tag ][ $prio ] ?? array() ) as $e ) {
			if ( $e['function'] === $cb ) { return true; }
		}
		$GLOBALS['wp_filter'][ $tag ][ $prio ][] = array( 'function' => $cb, 'accepted_args' => $args );
		ksort( $GLOBALS['wp_filter'][ $tag ] );
		return true;
	}
	function add_action( $tag, $cb, $prio = 10, $args = 1 ) { return add_filter( $tag, $cb, $prio, $args ); }
	function has_filter( $tag, $cb ) {
		foreach ( (array) ( $GLOBALS['wp_filter'][ $tag ] ?? array() ) as $prio => $list ) {
			foreach ( $list as $e ) { if ( $e['function'] === $cb ) { return $prio; } }
		}
		return false;
	}
	function remove_filter( $tag, $cb, $prio = 10 ) {
		foreach ( (array) ( $GLOBALS['wp_filter'][ $tag ][ $prio ] ?? array() ) as $i => $e ) {
			if ( $e['function'] === $cb ) { unset( $GLOBALS['wp_filter'][ $tag ][ $prio ][ $i ] ); return true; }
		}
		return false;
	}
	function remove_action( $tag, $cb, $prio = 10 ) { return remove_filter( $tag, $cb, $prio ); }
	function apply_filters( $tag, $value ) {
		foreach ( (array) ( $GLOBALS['wp_filter'][ $tag ] ?? array() ) as $list ) {
			foreach ( $list as $e ) { $value = call_user_func( $e['function'], $value ); }
		}
		return $value;
	}
	function do_action() { $GLOBALS['actions'] = ( $GLOBALS['actions'] ?? 0 ) + 1; }

	// The network. Every request the run makes is recorded here.
	// How the site answers the reach check: 'firewall' (normal), 'wordpress'
	// (WordPress ran but the firewall did not), 'cache', 'refused', 'dropped'.
	$GLOBALS['reach_mode']    = 'firewall';
	$GLOBALS['reach_headers'] = array();
	function wp_remote_request( $url, $args = array() ) {
		$GLOBALS['requests'][] = array( 'url' => $url, 'args' => $args );
		if ( false !== strpos( $url, 'sl_reach=' ) ) {
			$m = $GLOBALS['reach_mode'];
			if ( 'dropped' === $m ) { return new WP_Error( 'http_request_failed', 'Connection reset' ); }
			$h = $GLOBALS['reach_headers'];
			if ( 'firewall' === $m || 'wordpress' === $m ) { $h['x-securelite-selftest-seen'] = '1'; }
			if ( 'firewall' === $m ) { $h['x-securelite-firewall-seen'] = '1'; }
			return array( 'response' => array( 'code' => 'refused' === $m ? 444 : 200 ), 'headers' => $h, 'body' => '' );
		}
		if ( ! empty( $GLOBALS['redirect_http'] ) && 0 === strpos( $url, 'http://' ) ) {
			$to = 'home' === $GLOBALS['redirect_http'] ? 'https://example.com/' : 'https://' . substr( $url, 7 );
			return array( 'response' => array( 'code' => 301 ), 'headers' => array( 'location' => $to ), 'body' => '' );
		}
		// A file that really exists in uploads: answer the way the configured
		// server would. 'blocked' refuses it, 'exec' runs it (a comment-only file
		// prints nothing), 'source' hands out its code.
		$path = (string) wp_parse_url( $url, PHP_URL_PATH );
		$disk = ABSPATH . ltrim( rawurldecode( $path ), '/' );
		if ( 0 === strpos( $path, '/wp-content/uploads/' ) && is_file( $disk ) ) {
			$GLOBALS['real_hits'][] = $disk;
			$m = $GLOBALS['uploads_mode'] ?? 'blocked';
			if ( 'exec' === $m ) { return array( 'response' => array( 'code' => 200 ), 'headers' => array(), 'body' => '' ); }
			if ( 'source' === $m ) { return array( 'response' => array( 'code' => 200 ), 'headers' => array(), 'body' => file_get_contents( $disk ) ); }
			if ( 'missing' === $m ) { return array( 'response' => array( 'code' => 404 ), 'headers' => array(), 'body' => '' ); }
			return array( 'response' => array( 'code' => 403 ), 'headers' => array(), 'body' => '' );
		}
		$php = (bool) preg_match( '/\.php$/', $path );
		// LiteSpeed and Apache with WordPress's rewrite rules hand a missing
		// file to WordPress, which answers 404.
		if ( $php && ! empty( $GLOBALS['missing_to_wp'] ) && 0 === strpos( $path, '/wp-content/uploads/' ) ) {
			return array( 'response' => array( 'code' => 404 ), 'headers' => array( 'x-securelite-selftest-seen' => '1' ), 'body' => '' );
		}
		return array(
			'response' => array( 'code' => $php ? 403 : 404 ),
			'headers'  => array(),
			'body'     => '',
		);
	}
	function untrailingslashit( $p ) { return rtrim( (string) $p, '/\\' ); }
	function wp_mkdir_p( $d ) { return is_dir( $d ) || @mkdir( $d, 0777, true ); }
	function wp_delete_file( $f ) { @unlink( $f ); }
	function wp_remote_retrieve_headers( $r ) { return $r['headers']; }
	function wp_remote_retrieve_response_code( $r ) { return $r['response']['code']; }
	function wp_remote_retrieve_header( $r, $h ) { return $r['headers'][ strtolower( $h ) ] ?? ''; }
	function wp_remote_retrieve_body( $r ) { return $r['body']; }

	// A database that records whether anything tried to write to the log.
	class Wpdb_Spy {
		public $prefix = 'wp_';
		public $calls  = 0;
		public function __call( $m, $a ) { $this->calls++; return null; }
	}
	$GLOBALS['wpdb'] = new Wpdb_Spy();

	class WP_Error {
		private $codes = array(); public $message = '';
		public function __construct( $c = '', $m = '' ) { if ( '' !== $c ) { $this->codes[] = $c; } $this->message = $m; }
		public function get_error_codes() { return $this->codes; }
		public function get_error_message() { return $this->message; }
	}
	class WP_User { public $ID; public function __construct( $id = 0 ) { $this->ID = $id; } }
}

namespace SecureLite {
	class State {
		public static function get( $k, $d = null ) { return isset( $GLOBALS['state'][ $k ] ) ? $GLOBALS['state'][ $k ] : $d; }
		public static function set( $k, $v ) { $GLOBALS['state'][ $k ] = $v; }
		public static function delete( $k ) { unset( $GLOBALS['state'][ $k ] ); }
	}
	class Paths {
		public static function wordpress() { return ABSPATH; }
		public static function home() { return ABSPATH; }
		public static function uploads() { return ABSPATH . 'wp-content/uploads/'; }
		public static function relative( $p ) { return 'wp-content/uploads/'; }
	}
	class Hardening { public function is_protected() { return ! empty( $GLOBALS['rule_present'] ); } }
	class Malware_Scanner {
		public function is_scannable_path( $p ) { return true; }
		public function scan_content( $b, $e ) { return array( 'severity' => 2 ); }
	}
	class Support { public function contact() { return null; } }
}

namespace {
	require __DIR__ . '/../includes/helpers.php';
	require __DIR__ . '/../includes/class-queue.php';
	require __DIR__ . '/../includes/class-firewall.php';
	require __DIR__ . '/../includes/class-enforcer.php';
	require __DIR__ . '/../includes/class-verification.php';
	require __DIR__ . '/../includes/class-comment-shield.php';
	require __DIR__ . '/../includes/class-smart.php';
	if ( ! defined( 'NONCE_SALT' ) ) { define( 'NONCE_SALT', 'sim-test-salt' ); }

	set_error_handler( function ( $no, $msg, $file, $line ) { global $fail; $fail++; echo "  FAIL  PHP warning: $msg ($file:$line)\n"; return true; } );
	$pass = 0; $fail = 0;
	function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }

	/** Boot the protections the way Plugin::boot() does for these settings. */
	function boot( $opts ) {
		$GLOBALS['opts']      = $opts;
		$GLOBALS['wp_filter'] = array();
		// Core's own password checks, which the lockout test stands in for.
		add_filter( 'authenticate', 'wp_authenticate_username_password', 20, 3 );
		add_filter( 'authenticate', 'wp_authenticate_email_password', 20, 3 );
		if ( ! empty( $opts['login_protection'] ) ) { ( new SecureLite\Enforcer() )->hooks(); }
		if ( ! empty( $opts['firewall'] ) ) { ( new SecureLite\Firewall() )->hooks(); }
		if ( $opts['comment_shield'] ?? 1 ) { ( new SecureLite\Comment_Shield() )->hooks(); }
		if ( $opts['smart_protection'] ?? 1 ) { ( new SecureLite\Smart() )->hooks(); }
	}
	$all_on = array(
		'enabled'           => 1,
		'firewall'          => 1,
		'firewall_mode'     => 'block',
		'login_protection'  => 1,
		'disable_user_enum' => 1,
		'block_xmlrpc'      => 1,
		'malware_scan'      => 1,
		'max_attempts'      => 5,
		'lockout_minutes'   => 15,
		'allowlist_ips'     => '',
	);

	$v     = new SecureLite\Verification();
	$check = new ReflectionMethod( $v, 'run_check' );
	$check->setAccessible( true );
	$run = function ( $key, $base = 'https://example.com/' ) use ( $v, $check ) {
		return $check->invoke( $v, $key, 'tok3n-for-this-run-0123456789abc', $base );
	};
	$attack_keys = array( 'sqli', 'xss', 'lfi', 'user_enum', 'bruteforce', 'upload_malicious', 'upload_executable', 'xmlrpc', 'comment_spam', 'smart', 'bot', 'scanner' );

	// ------------------------------------------------------------------ 1
	echo "\n1. A full run sends no attack and no login\n";
	boot( $all_on );
	$GLOBALS['requests'] = array();
	$results = array();
	foreach ( array_keys( $v->checks() ) as $key ) {
		$results[ $key ] = $run( $key );
	}
	$attack_requests = array();
	foreach ( $attack_keys as $key ) {
		$GLOBALS['requests'] = array();
		$run( $key );
		if ( $GLOBALS['requests'] ) { $attack_requests[] = $key; }
	}
	// A fresh run that is not handed a base URL must not go looking for one
	// until a server check needs it: a firewall/login re-test makes no request.
	$fresh = new SecureLite\Verification();
	$fcheck = new ReflectionMethod( $fresh, 'run_check' );
	$fcheck->setAccessible( true );
	$GLOBALS['requests'] = array();
	foreach ( $attack_keys as $key ) { $fcheck->invoke( $fresh, $key, 'tok3n-for-this-run-0123456789abc' ); }
	$base_prop = new ReflectionProperty( $fresh, 'base' );
	$base_prop->setAccessible( true );
	ok( ! $GLOBALS['requests'] && null === $base_prop->getValue( $fresh ), 'a run that only re-tests attack checks never asks the server anything, not even for the home page' );
	$fcheck->invoke( $fresh, 'uploads_exec', 'tok3n-for-this-run-0123456789abc' );
	ok( 'https://example.com/' === $base_prop->getValue( $fresh ) && 'https://example.com/' === $GLOBALS['requests'][0]['url'], 'the first server check finds the base URL then, and later steps reuse it' );
	ok( array() === $attack_requests, 'the eleven attack checks make no network request at all' . ( $attack_requests ? ' (sent: ' . implode( ', ', $attack_requests ) . ')' : '' ) );

	$GLOBALS['requests'] = array();
	foreach ( array_keys( $v->checks() ) as $key ) { $run( $key ); }
	$fw = new SecureLite\Firewall();
	$bad = array();
	foreach ( $GLOBALS['requests'] as $r ) {
		$method = strtoupper( $r['args']['method'] ?? 'GET' );
		$parts  = parse_url( $r['url'] );
		parse_str( $parts['query'] ?? '', $q );
		$verdict = $fw->evaluate( array( 'uri' => ( $parts['path'] ?? '/' ) . ( isset( $parts['query'] ) ? '?' . $parts['query'] : '' ), 'query' => $q, 'ua' => $r['args']['user-agent'] ?? '' ) );
		if ( 'GET' !== $method || ! empty( $r['args']['body'] ) || 'allow' !== $verdict['action']
			|| preg_match( '#/(wp-login\.php|xmlrpc\.php|admin-ajax\.php)#', $r['url'] ) ) {
			$bad[] = $method . ' ' . $r['url'];
		}
	}
	ok( count( $GLOBALS['requests'] ) <= 4, 'a whole run makes at most four requests (' . count( $GLOBALS['requests'] ) . ' here: finding the site, the reach check, the uploads check and its control)' );
	ok( array() === $bad, 'every request is a plain GET with no body, to no login/XML-RPC/AJAX endpoint, that SecureLite\'s own Block-mode firewall would let through' . ( $bad ? ': ' . implode( '; ', $bad ) : '' ) );
	$ok_all = true;
	foreach ( $results as $key => $r ) { if ( 'passed' !== $r['status'] && 'uploads_exec' !== $key ) { $ok_all = false; echo "        $key: {$r['status']} — {$r['detail']}\n"; } }
	ok( $ok_all, 'with everything on, every attack check passes on the real rules' );

	// ------------------------------------------------------------------ 2
	echo "\n2. Honest verdicts from the real rules\n";
	boot( array_merge( $all_on, array( 'firewall_mode' => 'monitor' ) ) );
	ok( 'not_enabled' === $run( 'sqli' )['status'], 'Monitor mode: SQL injection is "not enabled", not passed' );
	ok( 'passed' === $run( 'upload_executable' )['status'], 'Monitor mode: the upload virtual patch still blocks (it does in every mode)' );

	boot( array_merge( $all_on, array( 'firewall' => 0 ) ) );
	ok( 'not_enabled' === $run( 'xss' )['status'], 'firewall off: "not enabled"' );

	boot( $all_on );
	$GLOBALS['wp_filter']['init'] = array(); // another plugin unhooked the firewall
	$r = $run( 'lfi' );
	ok( 'failed' === $r['status'], 'firewall on but unhooked from requests: "failed", not passed' );

	boot( $all_on );
	foreach ( array( 'sqli' => 'SQL injection', 'xss' => 'cross-site scripting', 'lfi' => 'directory traversal', 'bot' => 'attack tool', 'upload_malicious' => 'PHP hidden in an upload', 'upload_executable' => 'executable upload' ) as $key => $rule ) {
		$r = $run( $key );
		ok( 'passed' === $r['status'] && false !== strpos( $r['detail'], $rule ), "$key is refused by the real $rule rule" );
	}

	boot( array_merge( $all_on, array( 'login_protection' => 0 ) ) );
	ok( 'not_enabled' === $run( 'user_enum' )['status'] && false !== strpos( $run( 'user_enum' )['detail'], 'Login protection' ), 'user enumeration without login protection: says it needs login protection' );
	ok( 'not_enabled' === $run( 'xmlrpc' )['status'], 'XML-RPC protection without login protection: "not enabled"' );
	ok( 'not_enabled' === $run( 'bruteforce' )['status'], 'login protection off: brute force "not enabled"' );

	boot( $all_on );
	foreach ( array( 'wp_authenticate_username_password', 'wp_authenticate_email_password', 'wp_authenticate_application_password' ) as $core_auth ) {
		add_filter( 'authenticate', $core_auth, 20, 3 ); // core's login chain, as default-filters.php sets it
	}
	$r = $run( 'xmlrpc' );
	ok( 'passed' === $r['status'] && false !== strpos( $r['detail'], 'application password' ), 'XML-RPC protection on: passed, and the result says application passwords and service keys still work' );
	$intact = true;
	foreach ( array( 'wp_authenticate_username_password', 'wp_authenticate_email_password', 'wp_authenticate_application_password' ) as $core_auth ) {
		if ( 20 !== has_filter( 'authenticate', $core_auth ) ) { $intact = false; }
	}
	ok( $intact && false === has_filter( 'xmlrpc_login_error', array( 'SecureLite\\Enforcer', 'xmlrpc_login_refused' ) ), 'the check puts this request\'s login chain back exactly and leaves nothing hooked (logins on the admin screen are untouched)' );
	add_filter( 'xmlrpc_enabled', '__return_true', 99 ); // Jetpack, a mobile-app connector
	ok( 'passed' === $run( 'xmlrpc' )['status'], 'a plugin that turns XML-RPC on (Jetpack, an app connector) is no longer a failure: services are meant to work' );
	add_filter( 'xmlrpc_methods', function ( $m ) { $m['pingback.ping'] = 1; return $m; }, 99 );
	ok( 'failed' === $run( 'xmlrpc' )['status'], 'another plugin adding pingbacks back: "failed"' );

	boot( $all_on );
	remove_filter( 'wp_login_failed', $GLOBALS['wp_filter']['wp_login_failed'][20][0]['function'], 20 );
	ok( 'failed' === $run( 'bruteforce' )['status'], 'lockout not attached to wp_login_failed: "failed" (real logins would never count)' );

	// ------------------------------------------------------------------ 3
	echo "\n3. The brute-force step leaves nothing behind and logs nothing\n";
	boot( $all_on );
	$GLOBALS['state'] = array( 'lockout_ip_' . md5( '198.51.100.9' ) => array( 'count' => 9, 'until' => time() + 900 ) ); // a real attacker, locked
	$GLOBALS['wpdb']->calls = 0;
	$r = $run( 'bruteforce' );
	ok( 'passed' === $r['status'], 'the lockout trips, holds for a fresh username and for a correct password' );
	ok( 0 === $GLOBALS['wpdb']->calls, 'nothing reached the event log (no database write from Queue::add)' );
	$left = array_diff( array_keys( $GLOBALS['state'] ), array( 'lockout_ip_' . md5( '198.51.100.9' ) ) );
	ok( array() === array_values( $left ), 'no counter, lock or pending marker is left after the step' . ( $left ? ': ' . implode( ', ', $left ) : '' ) );
	ok( isset( $GLOBALS['state'][ 'lockout_ip_' . md5( '198.51.100.9' ) ] ), 'a real attacker\'s lock is untouched' );
	ok( null === securelite_simulated_ip(), 'the request is no longer running as the test address' );
	ok( '203.0.113.7' === securelite_client_ip(), 'and the administrator is themselves again' );

	echo "\n   ...even when the step dies halfway\n";
	boot( $all_on );
	class Dies_Halfway extends SecureLite\Enforcer {
		public $n = 0;
		public function simulate_attempt( $u, $ok = false ) {
			if ( ++$this->n > 3 ) { throw new RuntimeException( 'host time limit' ); }
			return parent::simulate_attempt( $u, $ok );
		}
	}
	// Run the in-process body with a dying lockout, the way a fatal mid-step would.
	$body = function () {
		$ip = '192.0.2.44'; $user = 'sl_selftest_in_dead01'; $fresh = 'sl_selftest_fresh_dead02';
		SecureLite\State::set( SecureLite\Verification::PENDING_KEY, array( 'ip' => $ip, 'users' => array( $user, $fresh ) ) );
		$e = new Dies_Halfway();
		securelite_simulated_ip( $ip );
		try {
			for ( $i = 0; $i < 9; $i++ ) { $e->simulate_attempt( $user ); }
		} finally {
			securelite_simulated_ip( null );
		}
	};
	$GLOBALS['state'] = array();
	try { $body(); } catch ( RuntimeException $x ) {}
	ok( isset( $GLOBALS['state'][ 'lockout_ip_' . md5( '192.0.2.44' ) ] ), 'a crashed step strands its counters (the case being guarded)' );
	ok( isset( $GLOBALS['state'][ SecureLite\Verification::PENDING_KEY ] ), 'but it wrote down what it was about to create first' );
	SecureLite\Verification::sweep_leftovers(); // next run, or next visit to the Verification screen
	$left = array_filter( array_keys( $GLOBALS['state'] ), function ( $k ) { return 0 === strpos( $k, 'lockout_' ) || 'selftest_pending' === $k; } );
	ok( array() === array_values( $left ), "the sweep removes every one of them" . ( $left ? ": " . implode( ", ", $left ) : "" ) );

	echo "\n   ...and the sweep can never lift a real lock\n";
	$GLOBALS['state'] = array(
		SecureLite\Verification::PENDING_KEY      => array( 'ip' => '203.0.113.50', 'users' => array( 'admin' ) ), // forged or corrupt
		'lockout_ip_' . md5( '203.0.113.50' )     => array( 'count' => 9 ),
		'lockout_user_' . md5( 'admin' )          => array( 'count' => 9 ),
	);
	SecureLite\Verification::sweep_leftovers();
	ok( isset( $GLOBALS['state'][ 'lockout_ip_' . md5( '203.0.113.50' ) ], $GLOBALS['state'][ 'lockout_user_' . md5( 'admin' ) ] ), 'only the reserved test range and generated test usernames are ever deleted' );

	echo "\n4. Server-configuration checks read the disk before asking the server\n";
	boot( $all_on );
	$GLOBALS['requests'] = array();
	$r = $run( 'exposure_vcs' );
	ok( 'passed' === $r['status'] && ! $GLOBALS['requests'], 'no .git folder: passes with no request' );
	$r = $run( 'exposure_readme' );
	ok( 'passed' === $r['status'] && ! $GLOBALS['requests'], 'no readme.html: passes with no request' );
	file_put_contents( ABSPATH . 'readme.html', '<h1>WordPress</h1><p>Semantic Personal Publishing Platform</p>' );
	$r = $run( 'exposure_readme' );
	ok( 'passed' === $r['status'] && ! $GLOBALS['requests'], 'modern readme.html with no version: passes with no request' );
	file_put_contents( ABSPATH . 'readme.html', '<h1 id="logo"><br /> Version 4.9</h1>' );
	$run( 'exposure_readme' );
	ok( 1 === count( $GLOBALS['requests'] ), 'a readme.html that names a version: one plain request, to see if the server hands it out' );
	@mkdir( ABSPATH . '.git' );
	$GLOBALS['requests'] = array();
	$run( 'exposure_vcs' );
	ok( 1 === count( $GLOBALS['requests'] ) && false !== strpos( $GLOBALS['requests'][0]['url'], '.git/config' ), 'a .git folder present: one plain request for .git/config' );
	$GLOBALS['requests'] = array();
	ok( 'error' === $run( 'exposure_vcs', '' )['status'] && ! $GLOBALS['requests'], 'site cannot reach itself: "could not test", and no request is tried' );
	ok( 'error' === $run( 'uploads_exec', '' )['status'], 'the uploads check says it could not test instead of failing the run' );
	ok( 'passed' === $run( 'sqli', '' )['status'], 'and the attack checks still run without loopback' );

	echo "\n4b. The uploads check follows the host's https/www redirect, and nothing else\n";
	$F = function ( $a, $b ) { return SecureLite\Verification::same_file_redirect( $a, $b ); };
	$u = 'http://example.com/wp-content/uploads/x.php';
	ok( 'https://example.com/wp-content/uploads/x.php' === $F( $u, 'https://example.com/wp-content/uploads/x.php' ), 'http to https, same file: followed' );
	ok( 'https://www.example.com/wp-content/uploads/x.php' === $F( $u, 'https://www.example.com/wp-content/uploads/x.php' ), 'adding www: followed' );
	ok( 'http://example.com/wp-content/uploads/x.php' === $F( 'http://www.example.com/wp-content/uploads/x.php', '/wp-content/uploads/x.php' ) || 'http://www.example.com/wp-content/uploads/x.php' === $F( 'http://www.example.com/wp-content/uploads/x.php', '/wp-content/uploads/x.php' ), 'a relative Location is resolved against the request' );
	ok( '' === $F( $u, 'https://evil.test/wp-content/uploads/x.php' ), 'another host: not followed' );
	ok( '' === $F( $u, 'https://example.com/' ), 'redirect to the home page: not followed (it says nothing about the file)' );
	ok( '' === $F( $u, 'https://example.com/wp-login.php' ), 'redirect to a login screen: not followed' );
	ok( '' === $F( $u, 'ftp://example.com/wp-content/uploads/x.php' ) && '' === $F( $u, '' ), 'odd schemes and empty Location: not followed' );

	// End to end: uploads baseurl is http, the server forces https (Hostinger, Cloudflare "Always use HTTPS").
	boot( $all_on );
	$GLOBALS['upload_baseurl'] = 'http://example.com/wp-content/uploads';
	$GLOBALS['redirect_http']  = true;
	$GLOBALS['requests']       = array();
	$r = $run( 'uploads_exec' );
	$hit_https = array_filter( $GLOBALS['requests'], function ( $q ) { return 0 === strpos( $q['url'], 'https://example.com/wp-content/uploads/' ) && preg_match( '/\.php$/', $q['url'] ); } );
	ok( $hit_https && false === strpos( $r['detail'], 'Inconclusive' ) && false === strpos( $r['detail'], 'HTTP 301' ), 'an http uploads URL behind a forced-https 301 is followed and reaches the folder' . ( $hit_https ? '' : ' (no https request made: ' . $r['detail'] . ')' ) );
	$GLOBALS['redirect_http'] = 'home';
	$r = $run( 'uploads_exec' );
	ok( 'error' === $r['status'] && false !== strpos( $r['detail'], 'redirected' ) && false !== strpos( $r['detail'], 'test.php' ), 'a redirect elsewhere says it never reached the folder and gives the manual check' );
	unset( $GLOBALS['upload_baseurl'], $GLOBALS['redirect_http'] );

	echo "\n4c. The uploads check tests a REAL PHP file that does nothing\n";
	$I = function ( $src ) { return SecureLite\Verification::is_inert_php( $src ); };
	ok( $I( "<?php\n// Silence is golden.\n" ) && $I( "<?php /* nothing */ ?>\n" ) && $I( "\xEF\xBB\xBF<?php\n# hush\n" ), 'comment-only files (with a closing tag, a BOM, # comments) count as inert' );
	ok( ! $I( "<?php echo 'x';" ) && ! $I( "<?php\n// ok\neval(\$_GET['c']);" ), 'any statement makes a file not inert' );
	ok( ! $I( "<?php // hi ?> <b>out</b>" ) && ! $I( "<?php // a ?><?php system('id');" ), 'a closing tag hidden in a // comment is caught (PHP honours it there)' );
	ok( ! $I( "hello <?php // x" ) && ! $I( '' ) && ! $I( '<?php //' . str_repeat( 'x', 3000 ) ), 'output before the tag, empty files and large files are refused' );

	$upl = ABSPATH . 'wp-content/uploads';
	@mkdir( $upl, 0777, true );
	$snapshot = function () use ( $upl ) {
		$out = array();
		foreach ( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $upl, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::SELF_FIRST ) as $f ) { $out[] = $f->getPathname(); }
		sort( $out );
		return $out;
	};

	boot( $all_on );
	$GLOBALS['uploads_mode'] = 'blocked'; $GLOBALS['real_hits'] = array();
	$before = $snapshot();
	$r = $run( 'uploads_exec' );
	ok( array() === $GLOBALS['real_hits'] && false === strpos( $r['detail'], 'real PHP file' ), 'no PHP file already in uploads: falls back to the missing-file test' );
	ok( $before === $snapshot(), 'and NOTHING is written to uploads (WordPress.org refused a probe file there)' );

	@mkdir( $upl . '/wpforms', 0777, true );
	file_put_contents( $upl . '/wpforms/index.php', "<?php\n// Silence is golden.\n" );
	@mkdir( $upl . '/evil', 0777, true );
	file_put_contents( $upl . '/evil/index.php', "<?php system(\$_GET['c']);" );
	@mkdir( $upl . '/2025/08', 0777, true );
	file_put_contents( $upl . '/2025/08/index.php', "<?php\n// in a media folder\n" );
	$before = $snapshot();

	$GLOBALS['uploads_mode'] = 'blocked'; $GLOBALS['real_hits'] = array();
	$r = $run( 'uploads_exec' );
	ok( 'passed' === $r['status'] && false !== strpos( $r['detail'], 'real PHP file' ), 'an existing inert index.php, refused by the server: PASSES, no guessing' );
	ok( array( $upl . '/wpforms/index.php' ) === $GLOBALS['real_hits'], 'only that file was requested — never the one with code in it, and media year folders are skipped' );

	$GLOBALS['uploads_mode'] = 'exec';
	$r = $run( 'uploads_exec' );
	ok( 'failed' === $r['status'] && false !== strpos( $r['detail'], 'executed' ), 'the server ran it (empty page): FAILED' );

	$GLOBALS['uploads_mode'] = 'source';
	$r = $run( 'uploads_exec' );
	ok( 'passed' === $r['status'] && false !== strpos( $r['detail'], 'source code' ), 'the server showed its source instead of running it: passes with a note' );

	$GLOBALS['uploads_mode'] = 'missing';
	$r = $run( 'uploads_exec' );
	ok( false === strpos( $r['detail'], 'real PHP file' ), 'the file is not where the URL points (media served elsewhere): falls back to the missing-file test' );

	ok( $before === $snapshot() && "<?php\n// Silence is golden.\n" === file_get_contents( $upl . '/wpforms/index.php' ), 'across every case, nothing in uploads was created, changed or removed' );
	foreach ( array( 'wpforms/index.php', 'evil/index.php', '2025/08/index.php' ) as $f ) { unlink( $upl . '/' . $f ); }
	foreach ( array( 'wpforms', 'evil', '2025/08', '2025' ) as $d ) { rmdir( $upl . '/' . $d ); }
	unset( $GLOBALS['uploads_mode'] );

	echo "\n4e. No PHP file to test with (Hostinger / LiteSpeed): decided from the server's setup\n";
	boot( $all_on );
	$GLOBALS['missing_to_wp'] = true; $GLOBALS['rule_present'] = true;
	$_SERVER['SERVER_SOFTWARE'] = 'LiteSpeed';
	$r = $run( 'uploads_exec' );
	ok( 'passed' === $r['status'] && false !== strpos( $r['detail'], 'LiteSpeed' ) && false !== strpos( $r['detail'], 'Checked from your server' ), 'rule found + LiteSpeed: PASSED, saying it was checked from the setup (pinebox.epictest2.com\'s case)' );
	ok( false === strpos( $r['detail'], 'RAN' ) && strlen( $r['detail'] ) < 260, 'in plain, short words — no do-it-yourself test, no jargon wall' );
	$_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4.62 (Unix)';
	ok( 'passed' === $run( 'uploads_exec' )['status'], 'rule found + Apache: PASSED' );
	$_SERVER['SERVER_SOFTWARE'] = 'nginx/1.26.2';
	$r = $run( 'uploads_exec' );
	ok( 'failed' === $r['status'] && false !== strpos( $r['detail'], 'ignores' ), 'rule found + nginx: NOT protected — nginx ignores the rule, no false green tick' );
	$_SERVER['SERVER_SOFTWARE'] = '';
	$r = $run( 'uploads_exec' );
	ok( 'error' === $r['status'] && false !== strpos( $r['detail'], 'could not tell which web server' ), 'server unknown: says so in one plain sentence' );
	$_SERVER['SERVER_SOFTWARE'] = 'LiteSpeed'; $GLOBALS['rule_present'] = false;
	ok( 'failed' === $run( 'uploads_exec' )['status'], 'no rule at all: NOT protected, whatever the server' );
	unset( $GLOBALS['missing_to_wp'], $GLOBALS['rule_present'], $_SERVER['SERVER_SOFTWARE'] );

	echo "\n4d. Comment spam from bots (in memory: nothing posted, nothing written)\n";
	boot( $all_on );
	$GLOBALS['options'] = array();
	$r = $run( 'comment_spam' );
	ok( 'passed' === $r['status'] && false !== strpos( $r['detail'], 'has not been shown yet' ), 'no form shown yet: floods are refused, and it says the form check starts when a form is shown' );
	$GLOBALS['options'][ SecureLite\Comment_Shield::SEEN_OPTION ] = time() - 30 * DAY_IN_SECONDS;
	$r = $run( 'comment_spam' );
	ok( 'passed' === $r['status'] && false !== strpos( $r['detail'], 'A normal comment gets through' ), 'form shown a month ago: direct-post bots, hidden-box bots and floods all refused' );
	$GLOBALS['options'][ SecureLite\Comment_Shield::SEEN_OPTION ] = time() - DAY_IN_SECONDS;
	$r = $run( 'comment_spam' );
	ok( 'passed' === $r['status'] && false !== strpos( $r['detail'], 'wait for your approval' ), 'first week: says old-form comments are held for approval, not refused' );
	boot( array_merge( $all_on, array( 'comment_shield' => 0 ) ) );
	$r = $run( 'comment_spam' );
	ok( 'not_enabled' === $r['status'] && isset( SecureLite\Verification::FIXABLE['comment_spam'] ), 'shield off: "not enabled", with Enable & re-test' );
	boot( $all_on );
	$GLOBALS['wp_filter']['plugins_loaded'] = array();
	ok( 'failed' === $run( 'comment_spam' )['status'], 'shield on but unhooked from submissions: "failed"' );
	$GLOBALS['options'] = array();

	echo "\n5. Real requests reach SecureLite (one harmless request)\n";
	boot( $all_on );
	$GLOBALS['reach_mode'] = 'firewall'; $GLOBALS['reach_headers'] = array();
	$GLOBALS['requests']   = array();
	$r = $run( 'reach' );
	ok( 'passed' === $r['status'], 'firewall marked the request: passed' );
	$reach_req = array_values( array_filter( $GLOBALS['requests'], function ( $q ) { return false !== strpos( $q['url'], 'sl_reach=' ); } ) );
	ok( 1 === count( $reach_req ), 'exactly one reach request is sent' );
	$q = $reach_req[0];
	parse_str( (string) parse_url( $q['url'], PHP_URL_QUERY ), $qv );
	$verdict = ( new SecureLite\Firewall() )->evaluate( array( 'uri' => parse_url( $q['url'], PHP_URL_PATH ) . '?' . parse_url( $q['url'], PHP_URL_QUERY ), 'query' => $qv ) );
	ok( 'GET' === strtoupper( $q['args']['method'] ) && empty( $q['args']['body'] ) && 'allow' === $verdict['action'], 'it is a plain GET with no body that the firewall itself would allow (no attack in it)' );
	ok( ! empty( $q['args']['headers']['X-SecureLite-Selftest'] ), 'it carries the run token, so only this request is marked' );

	$GLOBALS['reach_mode'] = 'wordpress';
	ok( 'failed' === $run( 'reach' )['status'], 'WordPress answered but the firewall never inspected it: failed' );
	$GLOBALS['reach_mode'] = 'cache';
	$r = $run( 'reach' );
	ok( 'error' === $r['status'] && false !== strpos( $r['detail'], 'cache' ), 'a cache answered: could not confirm, says why, not a pass' );
	$GLOBALS['reach_mode'] = 'refused';
	ok( 'error' === $run( 'reach' )['status'], 'the host refused a normal request: could not confirm, not a pass' );
	$GLOBALS['reach_mode'] = 'dropped';
	ok( 'error' === $run( 'reach' )['status'], 'the connection dropped: could not confirm' );
	ok( 'error' === $run( 'reach', '' )['status'], 'site cannot reach itself: could not test' );

	$GLOBALS['reach_mode'] = 'firewall'; $GLOBALS['reach_headers'] = array( 'cf-ray' => '8a1b2c3d4e5f-SIN', 'server' => 'cloudflare' );
	$r = $run( 'reach' );
	ok( 'passed' === $r['status'] && false !== strpos( $r['detail'], 'Cloudflare' ) && false !== strpos( $r['detail'], 'not part of this test' ), 'Cloudflare in front is named, and said not to be tested' );
	$GLOBALS['reach_headers'] = array();

	boot( array_merge( $all_on, array( 'firewall' => 0 ) ) );
	ok( 'not_enabled' === $run( 'reach' )['status'], 'firewall off: not enabled (and fixable)' );
	ok( isset( SecureLite\Verification::FIXABLE['reach'] ), 'Enable & re-test can fix it' );

	echo "\n6. CDN and proxy detection is evidence-only\n";
	$E = function ( $h, $srv = array() ) { return SecureLite\Verification::edge_layers( $h, $srv ); };
	ok( array() === $E( array( 'server' => 'Apache' ) ), 'a plain Apache answer names nothing' );
	ok( array( 'Cloudflare' ) === $E( array(), array( 'REMOTE_ADDR' => '104.16.1.1' ) ), 'the admin arriving from a Cloudflare address names Cloudflare' );
	ok( array( 'Sucuri' ) === $E( array( 'x-sucuri-id' => '15012' ) ), 'Sucuri by its header' );
	ok( array( 'LiteSpeed' ) === $E( array( 'server' => 'LiteSpeed' ) ), 'LiteSpeed by the server header' );
	ok( array( 'Cloudflare', 'LiteSpeed' ) === $E( array( 'CF-RAY' => 'x', 'X-LiteSpeed-Cache' => 'miss' ) ), 'header names are case-insensitive, several can be found' );

	echo "\n7. Every report says what it covers\n";
	ok( false !== strpos( SecureLite\Verification::scope_text(), 'not part of this test' ), 'scope line says host/CDN firewalls are not tested' );

	@unlink( ABSPATH . 'readme.html' ); @rmdir( ABSPATH . '.git' ); @rmdir( ABSPATH . 'wp-content/uploads' ); @rmdir( ABSPATH . 'wp-content' ); @rmdir( ABSPATH );

	echo "\n8. Smart protection (in memory: no login sent)\n";
	boot( $all_on );
	$cookies_before = $_COOKIE;
	$r = $run( 'smart' );
	ok( 'passed' === $r['status'] && false !== strpos( $r['detail'], 'was stopped before your password was checked' ), 'a bot\'s login without a browser is stopped, a forged check too, a real browser gets through' );
	ok( $cookies_before === $_COOKIE && null === securelite_simulated_ip() && null === SecureLite\Smart::$on_check && ! SecureLite\Smart::$dry, 'the real request, cookies and address are put back' );
	boot( array_merge( $all_on, array( 'smart_protection' => 0 ) ) );
	$r = $run( 'smart' );
	ok( 'not_enabled' === $r['status'] && isset( SecureLite\Verification::FIXABLE['smart'] ), 'switched off: "not enabled", with Enable & re-test' );
	boot( $all_on );
	remove_action( 'login_init', array( 'SecureLite\\Smart', 'check_login' ), 0 );
	ok( 'failed' === $run( 'smart' )['status'], 'on but unhooked from the login: "failed"' );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
