<?php
/**
 * 0.2.31 — the watched-file alert says what changed inside wp-config.php
 * (setting names, include lines, risky calls), never the values.
 *
 * Shares its WordPress stubs with test-own-writes.php.
 * Was: 0.2.30 — SecureLite's own wp-config.php edits are not reported as changes.
 *
 * Until 0.2.30, pressing Fix on the file-editor finding (or the file-editor
 * switch, "Add my IP", the post-hack salt rotation) wrote wp-config.php and
 * the next sweep raised "wp-config.php modified" — SecureLite alerting about
 * itself (reported 30 Oct 2026). Now Hardening::write_config() records a
 * verified write, but only when the file was at its approved state just
 * before; anything else that changed it stays reported.
 *
 * Plain PHP, no WordPress. Run: php tests/test-own-writes.php
 */

namespace {
	$tmp = sys_get_temp_dir() . '/sl-shape-' . getmypid();
	@mkdir( $tmp, 0777, true );
	define( 'ABSPATH', $tmp . '/' );
	$GLOBALS['tmp']   = $tmp;
	$GLOBALS['state'] = array();
	$GLOBALS['queue'] = array();
	$GLOBALS['user']  = (object) array( 'user_login' => 'naveen' );
	function add_action() {}
	function add_filter() {}
	function get_option( $k, $d = false ) { return $GLOBALS['wpopts'][ $k ] ?? $d; }
	function delete_option( $k ) { unset( $GLOBALS['wpopts'][ $k ] ); return true; }
	function __( $s, $d = null ) { return $s; }
	function wp_normalize_path( $p ) { return str_replace( '\\', '/', $p ); }
	function wp_is_writable( $p ) { return is_writable( $p ); }
	function wp_get_current_user() { return $GLOBALS['user']; }
	function is_wp_error( $t ) { return $t instanceof WP_Error; }
	class WP_Error { public $code; public $msg; public function __construct( $c = '', $m = '' ) { $this->code = $c; $this->msg = $m; } public function get_error_message() { return $this->msg; } public function get_error_code() { return $this->code; } }
}

namespace SecureLite {
	class State {
		public static function get( $k, $d = null ) { return $GLOBALS['state'][ $k ] ?? $d; }
		public static function set( $k, $v ) { $GLOBALS['state'][ $k ] = $v; }
		public static function delete( $k ) { unset( $GLOBALS['state'][ $k ] ); }
	}
	class Queue { public static function add( $type, $data, $sev = 0 ) { $GLOBALS['queue'][] = $data; } }
	class Malware_Scanner { public function scan_file( $p, &$read = null ) { $read = true; return false; } }
	class Posture { public function run_scan() {} }
	class Paths {
		public static function relative( $p ) { return ltrim( str_replace( $GLOBALS['tmp'], '', $p ), '/' ); }
		public static function wp_config() { return $GLOBALS['tmp'] . '/wp-config.php'; }
		public static function wordpress() { return $GLOBALS['tmp'] . '/'; }
	}
}

namespace {
	require __DIR__ . '/../includes/class-config-shape.php';
	require __DIR__ . '/../includes/class-file-integrity.php';
	require __DIR__ . '/../includes/class-hardening.php';

	class Test_FI extends SecureLite\File_Integrity {
		public function watch_paths() { return array( $GLOBALS['tmp'] . '/wp-config.php' ); }
	}
	class Test_Hardening extends SecureLite\Hardening {
		public function wp_config_path() { return $GLOBALS['tmp'] . '/wp-config.php'; }
	}
	// note_own_write() is reached through `new File_Integrity()`; make that the test subclass's view.
	$pass = 0; $fail = 0;
	function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }
	function listed() { return array_map( function ( $c ) { return $c['path']; }, $GLOBALS['state']['integrity_last_changes'] ?? array() ); }
	function last_accept() { return $GLOBALS['state']['integrity_accepted'][0] ?? array(); }


	$cfg  = $tmp . '/wp-config.php';
	$base = "<?php\n/** Database */\ndefine( 'DB_NAME', 'wp' );\ndefine( 'DB_PASSWORD', 'S3cret-Pa55' );\ndefine( 'AUTH_KEY', 'k1' );\n\$table_prefix = 'wp_';\ndefine( 'WP_DEBUG', false );\n\n/* That's all, stop editing! Happy publishing. */\nif ( ! defined( 'ABSPATH' ) ) {\n\tdefine( 'ABSPATH', __DIR__ . '/' );\n}\nrequire_once ABSPATH . 'wp-settings.php';\n";
	function change() { $c = $GLOBALS['state']['integrity_last_changes'] ?? array(); return $c ? $c[0] : array(); }
	function details() { return change()['details'] ?? array(); }
	function has( $needle ) { foreach ( details() as $d ) { if ( false !== strpos( $d, $needle ) ) { return true; } } return false; }
	function reset_to( $code ) { global $cfg, $fi; file_put_contents( $cfg, $code ); $GLOBALS['state']['integrity_last_changes'] = array(); $GLOBALS['state']['integrity_baseline'] = array(); $fi->capture_baseline(); $fi->sweep(); }
	$fi = new Test_FI();
	$hd = new Test_Hardening();

	echo "\nShape of a normal wp-config.php\n";
	$s = SecureLite\Config_Shape::of( $base );
	ok( isset( $s['items']['define:DB_NAME'], $s['items']['define:DB_PASSWORD'], $s['items']['var:$table_prefix'] ), 'records the setting names and variables' );
	ok( isset( $s['items']["include:require_once ABSPATH . 'wp-settings.php'"] ), 'records the include line as written: ' . implode( ' | ', array_filter( array_keys( $s['items'] ), function ( $k ) { return 0 === strpos( $k, 'include:' ); } ) ) );
	ok( array() === $s['calls'], 'no risky calls in a normal file' );
	$dump = json_encode( $s ) . json_encode( $GLOBALS['state'] );
	ok( false === strpos( $dump, 'S3cret' ) && false === strpos( $dump, "'k1'" ), 'the password and keys are NOT kept, in any form readable back' );
	ok( 8 === strlen( $s['items']['define:DB_PASSWORD'] ), 'a value is only an 8-character keyed fingerprint' );
	$k1 = $GLOBALS['state']['config_shape_key'];
	ok( is_string( $k1 ) && 64 === strlen( $k1 ), 'the fingerprint key is random per site' );

	echo "\nThe baseline keeps the shape\n";
	reset_to( $base );
	ok( ! empty( $GLOBALS['state']['integrity_baseline'][ $cfg ]['shape']['items'] ), 'capture_baseline stores the shape with the hash' );
	ok( array() === listed(), 'nothing listed' );

	echo "\nThe 30 Oct case: an @include planted into wp-config.php\n";
	file_put_contents( $cfg, str_replace( "<?php\n", "<?php\n@include __DIR__ . '/wp-content/uploads/favicon.ico';\n", $base ) );
	$fi->sweep();
	ok( array( 'wp-config.php' ) === listed(), 'still listed (the summary never accepts anything)' );
	ok( has( "Added a line that loads another file: include __DIR__ . '/wp-content/uploads/favicon.ico'" ), 'says exactly which line was added: ' . implode( ' / ', details() ) );
	ok( true === ( change()['warn'] ?? false ), 'and marks it as worth looking at now' );

	echo "\nAdd my IP (a setting added by hand, not through SecureLite)\n";
	reset_to( $base );
	file_put_contents( $cfg, str_replace( "/* That's all", "define( 'SECURELITE_ALLOW_IP', '2406:7400:1c3:c3b2::/64' );\n/* That's all", $base ) );
	$fi->sweep();
	ok( array( 'Added: SECURELITE_ALLOW_IP' ) === details(), 'one line: Added: SECURELITE_ALLOW_IP' );
	ok( empty( change()['warn'] ), 'a plain setting is not marked as alarming' );

	echo "\nValue changes, removals, comments\n";
	reset_to( $base );
	file_put_contents( $cfg, str_replace( array( "'S3cret-Pa55'", "define( 'WP_DEBUG', false );\n" ), array( "'N3w-Pa55'", '' ), $base ) );
	$fi->sweep();
	ok( has( 'Value changed: DB_PASSWORD' ) && has( 'Removed: WP_DEBUG' ), 'names the changed and the removed setting: ' . implode( ' / ', details() ) );
	ok( ! has( 'N3w' ) && ! has( 'S3cret' ), 'without showing either value' );
	reset_to( $base );
	file_put_contents( $cfg, str_replace( '/** Database */', "/** Database settings - you can get this info from your host */\n\n", $base ) );
	$fi->sweep();
	ok( array( 'Only comments or spacing changed' ) === details() && empty( change()['warn'] ), 'a comment edit is said to be only that' );
	reset_to( $base );
	file_put_contents( $cfg, str_replace( "if ( ! defined( 'ABSPATH' ) ) {", "if ( ! defined( 'ABSPATH' ) && 1 ) {", $base ) );
	$fi->sweep();
	ok( has( 'Other code changed' ) && true === ( change()['warn'] ?? false ), 'other code is flagged, not explained away' );

	echo "\nCode a normal wp-config.php never runs\n";
	reset_to( $base );
	file_put_contents( $cfg, str_replace( "<?php\n", "<?php\n@eval( base64_decode( \$_POST['x'] ) );\n", $base ) );
	$fi->sweep();
	ok( has( 'never runs: eval, base64_decode' ) && true === ( change()['warn'] ?? false ), 'eval + base64_decode named: ' . implode( ' / ', details() ) );
	reset_to( $base );
	file_put_contents( $cfg, str_replace( "<?php\n", "<?php\n\$f = 'sys' . 'tem'; \$f( \$_GET['c'] );\n", $base ) );
	$fi->sweep();
	ok( has( 'Added code that sets: $f' ) && has( '$variable()' ), 'a variable function call is caught: ' . implode( ' / ', details() ) );
	reset_to( $base );
	file_put_contents( $cfg, $base . "?>\n<script src=\"https://evil.example/x.js\"></script>\n" );
	$fi->sweep();
	ok( has( 'outside the normal settings' ), 'HTML after the closing tag is caught' );

	echo "\nSecureLite's own write keeps the shape of exactly what it wrote\n";
	reset_to( $base );
	$r = $hd->define_in_wp_config( 'DISALLOW_FILE_EDIT', true );
	$fi->sweep();
	ok( true === $r && array() === listed(), 'its own write is still not reported (0.2.30)' );
	ok( isset( $GLOBALS['state']['integrity_baseline'][ $cfg ]['shape']['items']['define:DISALLOW_FILE_EDIT'] ), 'and the approved shape now includes DISALLOW_FILE_EDIT' );
	$written = file_get_contents( $cfg ) . "// written\n";
	$before  = md5_file( $cfg );
	file_put_contents( $cfg, $written . "@include '/tmp/y.ico';\n" ); // an include lands before the record
	ok( true === $fi->note_own_write( $cfg, $before, md5( $written ), 'test', $written ), 'SecureLite records what it wrote' );
	$fi->sweep();
	ok( has( "include '/tmp/y.ico'" ), 'the include that landed straight after is still named (shape of the written content, not a fresh read)' );

	echo "\nUpgrading from 0.2.30 (baseline without a shape)\n";
	reset_to( $base );
	unset( $GLOBALS['state']['integrity_baseline'][ $cfg ]['shape'] );
	$fi->sweep();
	ok( ! empty( $GLOBALS['state']['integrity_baseline'][ $cfg ]['shape'] ), 'an unchanged file gets its shape on the next sweep' );
	unset( $GLOBALS['state']['integrity_baseline'][ $cfg ]['shape'] );
	file_put_contents( $cfg, $base . "@include '/tmp/z.ico';\n" );
	$fi->sweep();
	ok( array( 'wp-config.php' ) === listed() && array() === details(), 'a file that already changed is listed without a summary (no shape to compare with), and NOT re-based' );
	ok( empty( $GLOBALS['state']['integrity_baseline'][ $cfg ]['shape'] ), 'the changed contents never become the approved shape' );

	echo "\nOther watched files get no summary\n";
	ok( array() === SecureLite\Config_Shape::diff( null, $s )['lines'], 'no old shape, no lines' );

	exec( 'rm -rf ' . escapeshellarg( $tmp ) );
	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
