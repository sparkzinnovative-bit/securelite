<?php
/**
 * 0.2.30 — SecureLite's own wp-config.php edits are not reported as changes.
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
	$tmp = sys_get_temp_dir() . '/sl-ownwrite-' . getmypid();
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
	$base = "<?php\ndefine( 'DB_NAME', 'wp' );\n\n/* That's all, stop editing! Happy publishing. */\nrequire_once ABSPATH . 'wp-settings.php';\n";
	file_put_contents( $cfg, $base );
	$fi = new Test_FI();
	$hd = new Test_Hardening();
	$fi->capture_baseline();
	$fi->sweep();
	ok( array() === listed(), 'starting state: nothing listed' );

	echo "\nThe owner presses Fix on the file editor (the reported case)\n";
	$r = $hd->define_in_wp_config( 'DISALLOW_FILE_EDIT', true );
	ok( true === $r && false !== strpos( file_get_contents( $cfg ), "define( 'DISALLOW_FILE_EDIT', true );" ), 'SecureLite wrote the define' );
	$fi->sweep();
	ok( array() === listed(), 'the next sweep does NOT report SecureLite\'s own edit (it did until 0.2.30)' );
	$a = last_accept();
	ok( 'wp-config.php' === ( $a['path'] ?? '' ) && 'securelite_write' === ( $a['trust'] ?? '' ), 'the edit is recorded, trust "securelite_write"' );
	ok( false !== strpos( $a['by'] ?? '', 'set DISALLOW_FILE_EDIT to true' ) && false !== strpos( $a['by'], 'requested by naveen' ), 'the record says what SecureLite changed and who asked: ' . ( $a['by'] ?? '' ) );
	ok( md5_file( $cfg ) === $a['hash'] && md5( $base ) === $a['start_hash'], 'with the exact hash written and the hash before' );

	echo "\nSomeone else changed wp-config.php first, then SecureLite writes\n";
	file_put_contents( $cfg, str_replace( "<?php\n", "<?php\n@include '/tmp/x.ico';\n", file_get_contents( $cfg ) ) );
	$GLOBALS['state']['integrity_accepted'] = array();
	$r = $hd->define_in_wp_config( 'DISALLOW_FILE_EDIT', false );
	ok( true === $r, 'SecureLite\'s write succeeded' );
	ok( array() === ( $GLOBALS['state']['integrity_accepted'] ?? array() ), 'but it is NOT recorded: the file was not at its approved state' );
	$fi->sweep();
	ok( array( 'wp-config.php' ) === listed(), 'so the other change stays reported' );

	echo "\nA file already waiting for review\n";
	$r = $hd->define_in_wp_config( 'DISALLOW_FILE_EDIT', true );
	ok( array() === ( $GLOBALS['state']['integrity_accepted'] ?? array() ) && array( 'wp-config.php' ) === listed(), 'SecureLite writing again records nothing; the file stays listed for the owner' );
	$fi->accept_changes( null, 'naveen' );
	$fi->sweep();
	ok( array() === listed(), 'the owner reviews and accepts it' );

	echo "\nRemoving and restoring (deactivate / reactivate)\n";
	$GLOBALS['state']['integrity_accepted'] = array();
	$r = $hd->rewrite_define( 'DISALLOW_FILE_EDIT' );
	$fi->sweep();
	ok( true === $r && array() === listed() && false !== strpos( last_accept()['by'] ?? '', 'removed DISALLOW_FILE_EDIT' ), 'removing SecureLite\'s line is recorded, not reported' );
	$r = $hd->define_in_wp_config( 'DISALLOW_FILE_EDIT', true );
	$fi->sweep();
	ok( true === $r && array() === listed(), 'putting it back is recorded too' );

	echo "\nSalt rotation (post-hack) goes through the same path\n";
	$before = file_get_contents( $cfg );
	$r = SecureLite\Hardening::write_config( $cfg, $before, $before . "// rotated\n", 'rotated the security keys (salts)' );
	$fi->sweep();
	ok( true === $r && array() === listed() && false !== strpos( last_accept()['by'] ?? '', 'rotated the security keys' ), 'a salt rotation is recorded, not reported' );

	echo "\nA change landing right after SecureLite's verified write\n";
	$written = file_get_contents( $cfg ) . "// SecureLite wrote this\n";
	$before  = md5_file( $cfg );
	file_put_contents( $cfg, $written );
	file_put_contents( $cfg, $written . "@include '/tmp/y.ico';\n" ); // someone writes in the same instant
	ok( true === $fi->note_own_write( $cfg, $before, md5( $written ), 'test write' ), 'SecureLite records its own write' );
	ok( md5( $written ) === last_accept()['hash'], 'with the hash of what IT wrote, not a fresh read of the file' );
	$fi->sweep();
	ok( array( 'wp-config.php' ) === listed(), 'so the change right after it is still reported' );
	$fi->accept_changes( null, 'naveen' );

	echo "\nA write that fails records nothing\n";
	$GLOBALS['state']['integrity_accepted'] = array();
	$h0 = md5_file( $cfg );
	$r = SecureLite\Hardening::write_config( $cfg, file_get_contents( $cfg ), "<?php if ( {\n", 'broken' );
	ok( $r instanceof WP_Error && $h0 === md5_file( $cfg ), 'an unparseable change is refused and the file untouched' );
	ok( array() === ( $GLOBALS['state']['integrity_accepted'] ?? array() ), 'and nothing is recorded' );

	echo "\nNo snapshot yet (before the first baseline)\n";
	$GLOBALS['state']['integrity_baseline'] = array();
	$r = $hd->define_in_wp_config( 'DISALLOW_FILE_EDIT', false );
	ok( true === $r && array() === ( $GLOBALS['state']['integrity_accepted'] ?? array() ), 'nothing to compare with: nothing recorded (the first baseline takes the file as it is)' );

	echo "\nNo user (cron, WP-CLI)\n";
	$fi->capture_baseline();
	$GLOBALS['user'] = (object) array( 'user_login' => '' );
	$r = $hd->define_in_wp_config( 'DISALLOW_FILE_EDIT', true );
	ok( true === $r && 'SecureLite: set DISALLOW_FILE_EDIT to true' === ( last_accept()['by'] ?? '' ), 'recorded without a user name' );

	exec( 'rm -rf ' . escapeshellarg( $tmp ) );
	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
