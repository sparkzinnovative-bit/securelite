<?php
/**
 * Harness for the one-click "Add my IP to wp-config.php" button.
 * Writes a real wp-config.php in a temp directory. Run: php tests/test-trust-ip.php
 */
namespace {
	$root = sys_get_temp_dir() . '/sl-trustip-' . bin2hex( random_bytes( 4 ) );
	mkdir( $root . '/wp-content/uploads', 0777, true );
	define( 'ABSPATH', $root . '/' );
	define( 'WP_CONTENT_DIR', $root . '/wp-content' );

	$GLOBALS['state']   = array();
	$GLOBALS['options'] = array( 'securelite_settings' => array() );

	function trailingslashit( $p ) { return rtrim( (string) $p, '/\\' ) . '/'; }
	function wp_mkdir_p( $d ) { return is_dir( $d ) || mkdir( $d, 0777, true ); }
	function sanitize_file_name( $n ) { return preg_replace( '/[^A-Za-z0-9._-]/', '-', (string) $n ); }
	function wp_get_upload_dir() { return array( 'basedir' => WP_CONTENT_DIR . '/uploads', 'baseurl' => 'http://example.test/wp-content/uploads', 'error' => false ); }
	function wp_is_writable( $p ) { return is_writable( $p ); }
	function __( $s, $d = null ) { return $s; }
	function update_option( $k, $v, $a = null ) { $GLOBALS['options'][ $k ] = $v; return true; }
	function get_option( $k, $d = '' ) { return isset( $GLOBALS['options'][ $k ] ) ? $GLOBALS['options'][ $k ] : $d; }
	function is_wp_error( $t ) { return $t instanceof WP_Error; }
	function wp_unslash( $v ) { return $v; }
	function apply_filters( $t, $v ) { return $v; }
	function insert_with_markers( $f, $m, $l ) { return true; }

	class WP_Error {
		public $code; public $message; public $data;
		public function __construct( $c = '', $m = '', $d = '' ) { $this->code = $c; $this->message = $m; $this->data = $d; }
		public function get_error_message() { return $this->message; }
		public function get_error_code() { return $this->code; }
		public function get_error_data() { return $this->data; }
	}
}
namespace SecureLite {
	class State {
		public static function get( $k, $d = null ) { return isset( $GLOBALS['state'][ $k ] ) ? $GLOBALS['state'][ $k ] : $d; }
		public static function set( $k, $v ) { $GLOBALS['state'][ $k ] = $v; }
		public static function delete( $k ) { unset( $GLOBALS['state'][ $k ] ); }
	}
	class Queue { public static function add( $t, $d = array(), $s = 1 ) {} }
}
namespace {
	require __DIR__ . '/wp-paths-stub.php';
	require __DIR__ . '/../includes/helpers.php';
	require __DIR__ . '/../includes/class-hardening.php';
	require __DIR__ . '/../includes/class-reversal.php';

	set_error_handler( function ( $no, $msg ) { if ( ! ( error_reporting() & $no ) ) { return false; } global $fail; $fail++; echo "  FAIL  PHP warning: $msg\n"; return true; } );
	$pass = 0; $fail = 0;
	function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }
	function cfg() { return file_get_contents( ABSPATH . 'wp-config.php' ); }
	$base = "<?php\ndefine( 'DB_NAME', 'wp' );\n\n/* That's all, stop editing! */\nrequire_once ABSPATH . 'wp-settings.php';\n";
	function reset_cfg( $body ) { $GLOBALS['state'] = array(); @chmod( ABSPATH . 'wp-config.php', 0644 ); file_put_contents( ABSPATH . 'wp-config.php', $body ); }
	$h = new SecureLite\Hardening();
	function securelite_ip_in_config_constant_test( $ip ) { preg_match( "/SECURELITE_ALLOW_IP', '([^']*)'/", cfg(), $m ); return securelite_ip_in_list( $ip, preg_split( '/[\s,]+/', $m[1] ?? '', -1, PREG_SPLIT_NO_EMPTY ) ); }

	echo "Fresh wp-config.php\n";
	reset_cfg( $base );
	$r = $h->trust_ip_in_wp_config( '203.0.113.7' );
	ok( 'added' === $r, 'returns added' );
	ok( false !== strpos( cfg(), "define( 'SECURELITE_ALLOW_IP', '203.0.113.7' );\n/* That's all, stop editing!" ), 'line inserted above the stop-editing marker' );
	ok( 0 === count( glob( WP_CONTENT_DIR . '/uploads/securelite-security/backups/*' ) ?: array() ) && 0 === count( glob( ABSPATH . 'wp-config.php?*' ) ?: array() ), 'no copy of wp-config.php is written' );
	ok( 'already' === $h->trust_ip_in_wp_config( '203.0.113.7' ), 'second click: already' );
	ok( 1 === substr_count( cfg(), 'SECURELITE_ALLOW_IP' ), 'no duplicate define' );

	echo "\nAdding from a second address merges\n";
	ok( 'added' === $h->trust_ip_in_wp_config( '2001:db8::5' ), 'IPv6 added' );
	ok( false !== strpos( cfg(), "define( 'SECURELITE_ALLOW_IP', '203.0.113.7, 2001:db8::5' );" ), 'both addresses kept in one define' );
	ok( 1 === substr_count( cfg(), 'SECURELITE_ALLOW_IP' ), 'still one define' );

	echo "\nIPv6: the /64 block, which keeps matching when the address changes (0.2.23)\n";
	reset_cfg( $base );
	ok( 'added' === $h->trust_ip_in_wp_config( securelite_ip_bucket( '2406:7400:1c3:ae3:cd9a:2003:2688:9195' ) ), 'the block is written' );
	ok( false !== strpos( cfg(), "define( 'SECURELITE_ALLOW_IP', '2406:7400:1c3:ae3::/64' );" ), 'as 2406:7400:1c3:ae3::/64' );
	ok( 'already' === $h->trust_ip_in_wp_config( securelite_ip_bucket( '2406:7400:1c3:ae3:1111:2222:3333:4444' ) ), 'tomorrow\'s new address in the same block: already trusted' );
	ok( securelite_ip_in_config_constant_test( '2406:7400:1c3:ae3:aaaa::1' ), 'and the lockout check sees it as trusted' );
	reset_cfg( str_replace( "/* That's all", "define( 'SECURELITE_ALLOW_IP', '2406:7400:1c3:ae3:cd9a:2003:2688:9195' );\n/* That's all", $base ) );
	ok( 'added' === $h->trust_ip_in_wp_config( '2406:7400:1c3:ae3::/64' ) && false !== strpos( cfg(), "'2406:7400:1c3:ae3:cd9a:2003:2688:9195, 2406:7400:1c3:ae3::/64'" ), 'an old exact IPv6 entry is kept and the block added beside it' );
	ok( is_wp_error( $h->trust_ip_in_wp_config( '2406:7400:1c3:ae3::/0' ) ), 'a "/0" block that would trust everyone is refused' );

	echo "\nOwner already had a define\n";
	reset_cfg( "<?php\ndefine('SECURELITE_ALLOW_IP', \"198.51.100.0/24\");\n/* That's all, stop editing! */\n" );
	ok( 'already' === $h->trust_ip_in_wp_config( '198.51.100.9' ), 'IP inside an existing CIDR: already' );
	ok( 'added' === $h->trust_ip_in_wp_config( '203.0.113.7' ), 'new IP appended to owner\'s define' );
	ok( false !== strpos( cfg(), "'198.51.100.0/24, 203.0.113.7'" ), 'owner\'s range kept' );
	SecureLite\Reversal::revert_all( 'uninstall' );
	ok( false !== strpos( cfg(), "define('SECURELITE_ALLOW_IP', \"198.51.100.0/24\");" ), 'uninstall restores the owner\'s original line verbatim' );

	echo "\nSubstring must not count as already trusted\n";
	reset_cfg( "<?php\ndefine( 'SECURELITE_ALLOW_IP', '11.2.3.45' );\n" );
	ok( 'added' === $h->trust_ip_in_wp_config( '1.2.3.4' ), '1.2.3.4 is not "inside" 11.2.3.45' );

	echo "\nRefusals explain themselves\n";
	reset_cfg( "<?php\ndefine( 'SECURELITE_ALLOW_IP', getenv( 'SL_IPS' ) );\n" );
	$r = $h->trust_ip_in_wp_config( '203.0.113.7' );
	ok( is_wp_error( $r ) && 'complex' === $r->get_error_code(), 'non-literal define is not rewritten' );
	ok( false !== strpos( cfg(), "getenv( 'SL_IPS' )" ), 'owner\'s logic untouched' );

	reset_cfg( "<?php\ndefine( 'SECURELITE_ALLOW_IP', '1.1.1.1' );\ndefine( 'SECURELITE_ALLOW_IP', '2.2.2.2' );\n" );
	$r = $h->trust_ip_in_wp_config( '203.0.113.7' );
	ok( is_wp_error( $r ) && 'duplicate' === $r->get_error_code(), 'duplicate defines refused' );

	reset_cfg( $base );
	chmod( ABSPATH . 'wp-config.php', 0444 );
	$before = cfg();
	$r = $h->trust_ip_in_wp_config( '203.0.113.7' );
	$is_root = function_exists( 'posix_geteuid' ) && 0 === posix_geteuid();
	if ( $is_root ) {
		echo "  SKIP  read-only check (running as root, chmod is not enforced)\n";
	} else {
		ok( is_wp_error( $r ) && 'nowrite' === $r->get_error_code(), 'read-only file: nowrite' );
		ok( false !== strpos( $r->get_error_message(), '0444' ), 'message names the permissions' );
		$d = $r->get_error_data();
		ok( is_array( $d ) && "define( 'SECURELITE_ALLOW_IP', '203.0.113.7' );" === $d['line'], 'error carries the line to add by hand' );
		ok( $before === cfg(), 'file unchanged' );
	}
	chmod( ABSPATH . 'wp-config.php', 0644 );

	rename( ABSPATH . 'wp-config.php', ABSPATH . 'moved.php' );
	$r = $h->trust_ip_in_wp_config( '203.0.113.7' );
	ok( is_wp_error( $r ) && 'noconfig' === $r->get_error_code(), 'missing wp-config.php explained' );
	rename( ABSPATH . 'moved.php', ABSPATH . 'wp-config.php' );

	ok( is_wp_error( $h->trust_ip_in_wp_config( 'not-an-ip' ) ), 'invalid IP refused' );

	echo "\nDeactivate / reactivate\n";
	reset_cfg( $base );
	$h->trust_ip_in_wp_config( '203.0.113.7' );
	$res = SecureLite\Reversal::revert_all( 'deactivate' );
	ok( in_array( 'SECURELITE_ALLOW_IP', $res['reverted'], true ) && $base === cfg(), 'deactivation removes our line, file byte-identical' );
	$restored = SecureLite\Reversal::reapply_pending();
	ok( in_array( 'SECURELITE_ALLOW_IP', $restored, true ) && false !== strpos( cfg(), "'203.0.113.7'" ), 'reactivation puts it back' );

	echo "\nShared addresses are never trusted\n";
	$GLOBALS['options']['securelite_settings'] = array();
	$_SERVER['REMOTE_ADDR'] = '172.70.1.5';
	ok( '' !== securelite_shared_ip_reason(), 'Cloudflare edge with proxy mode off: refused with a reason' );
	$_SERVER['REMOTE_ADDR'] = '203.0.113.7';
	ok( '' === securelite_shared_ip_reason(), 'ordinary address: allowed' );
	$GLOBALS['options']['securelite_settings'] = array( 'behind_proxy' => 1 );
	$_SERVER['REMOTE_ADDR'] = '198.51.100.66'; $_SERVER['HTTP_X_FORWARDED_FOR'] = '1.2.3.4';
	ok( '' !== securelite_shared_ip_reason(), 'untrusted proxy in proxy mode: refused' );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
