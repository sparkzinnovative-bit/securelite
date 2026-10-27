<?php
/**
 * File-change dates (0.2.24): each watched-file change records when it was
 * first noticed and when the file was modified, a change already reported is
 * not new again, and the list clears when the change is accepted or undone.
 *
 * Plain PHP, no WordPress. Run: php tests/test-integrity-dates.php
 */

namespace {
	$tmp = sys_get_temp_dir() . '/sl-integrity-' . getmypid();
	@mkdir( $tmp . '/mu-plugins', 0777, true );
	define( 'ABSPATH', $tmp . '/' );
	$GLOBALS['tmp']   = $tmp;
	$GLOBALS['state'] = array();
	$GLOBALS['queue'] = array();
	function add_action() {}
	function wp_normalize_path( $p ) { return str_replace( '\\', '/', $p ); }
}

namespace SecureLite {
	class State {
		public static function get( $k, $d = null ) { return $GLOBALS['state'][ $k ] ?? $d; }
		public static function set( $k, $v ) { $GLOBALS['state'][ $k ] = $v; }
		public static function delete( $k ) { unset( $GLOBALS['state'][ $k ] ); }
	}
	class Queue {
		public static function add( $type, $data, $sev ) { $GLOBALS['queue'][] = $data; }
	}
	class Malware_Scanner {
		public function scan_file( $p, &$read = null ) { $read = true; return in_array( $p, $GLOBALS['bad'] ?? array(), true ) ? array( 'severity' => 2 ) : false; }
	}
	class Paths {
		public static function relative( $p ) { return ltrim( str_replace( $GLOBALS['tmp'], '', $p ), '/' ); }
	}
}

namespace {
	require __DIR__ . '/../includes/class-file-integrity.php';

	class Test_Integrity extends SecureLite\File_Integrity {
		public function watch_paths() {
			return array( $GLOBALS['tmp'] . '/wp-config.php', $GLOBALS['tmp'] . '/mu-plugins/host.php' );
		}
	}

	$pass = 0; $fail = 0;
	function ok( $c, $l ) {
		global $pass, $fail;
		if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; }
	}

	$cfg  = $tmp . '/wp-config.php';
	$host = $tmp . '/mu-plugins/host.php';
	file_put_contents( $cfg, '<?php // config' );
	file_put_contents( $host, '<?php // host v1' );

	$fi = new Test_Integrity();
	$fi->capture_baseline();
	$fi->sweep();
	ok( array() === $GLOBALS['state']['integrity_last_changes'], 'nothing is listed while files match the baseline' );

	echo "\nA change is dated\n";
	file_put_contents( $host, '<?php // host v2' );
	touch( $host, time() - 2 * 86400 );
	$fi->sweep();
	$c = $GLOBALS['state']['integrity_last_changes'];
	ok( 1 === count( $c ) && 'mu-plugins/host.php' === $c[0]['path'] && 'modified' === $c[0]['change'], 'the changed file is listed' );
	ok( abs( $c[0]['first_seen'] - time() ) < 5, 'when SecureLite first noticed it is recorded' );
	ok( abs( $c[0]['mtime'] - ( time() - 2 * 86400 ) ) < 5, 'when the file was modified is recorded' );
	ok( 1 === count( $GLOBALS['queue'] ), 'the change is logged once' );

	echo "\nThe same change is not new again\n";
	$GLOBALS['state']['integrity_last_changes'][0]['first_seen'] = time() - 3 * 86400;
	$fi->sweep();
	ok( time() - 3 * 86400 === $GLOBALS['state']['integrity_last_changes'][0]['first_seen'], 'first noticed is carried over, not reset on every sweep' );
	ok( 1 === count( $GLOBALS['queue'] ), 'it is not logged again on later sweeps' );

	echo "\nUndated changes from before 0.2.24\n";
	$GLOBALS['state']['integrity_last_changes'] = array( array( 'path' => 'mu-plugins/host.php', 'change' => 'modified' ) );
	$fi->sweep();
	ok( 1 === $GLOBALS['state']['integrity_last_changes'][0]['first_seen'], 'an undated change is treated as already known, not as news' );
	ok( 1 === count( $GLOBALS['queue'] ), 'and is not logged again' );

	echo "\nThe list clears\n";
	$GLOBALS['state']['notified_integrity'] = 'x';
	$fi->accept_changes();
	ok( array() === $GLOBALS['state']['integrity_last_changes'] && ! isset( $GLOBALS['state']['notified_integrity'] ), '"These changes are expected" clears the list and the alert memo' );
	$fi->sweep();
	ok( array() === $GLOBALS['state']['integrity_last_changes'], 'and the accepted file is the new known-good state' );

	file_put_contents( $cfg, '<?php // edited' );
	$fi->sweep();
	ok( 1 === count( $GLOBALS['state']['integrity_last_changes'] ), 'a later change is caught again' );
	file_put_contents( $cfg, '<?php // config' );
	$fi->sweep();
	ok( array() === $GLOBALS['state']['integrity_last_changes'], 'a change that is undone leaves the list (it used to stay forever)' );

	echo "\nRoutine updates (version went up, scan clean)\n";
	$v = function ( $ver, $extra = '' ) { return "<?php\n/**\n * Plugin Name: Host tools\n * Version: $ver\n */\n// $extra\n"; };
	file_put_contents( $host, $v( '1.2' ) );
	$GLOBALS['state'] = array(); $GLOBALS['queue'] = array(); $GLOBALS['bad'] = array();
	$fi->capture_baseline();
	ok( '1.2' === $GLOBALS['state']['integrity_baseline'][ $host ]['version'], 'the baseline records the file\'s Version' );

	file_put_contents( $host, $v( '1.3', 'new code' ) );
	$fi->sweep();
	ok( array() === $GLOBALS['state']['integrity_last_changes'], 'a version bump that passes the scan is not an alert' );
	$r = $GLOBALS['state']['integrity_routine'][0] ?? array();
	ok( 'mu-plugins/host.php' === ( $r['path'] ?? '' ) && '1.2' === $r['from'] && '1.3' === $r['to'], 'it is logged as a routine update, 1.2 → 1.3' );
	ok( '1.3' === $GLOBALS['state']['integrity_baseline'][ $host ]['version'] && array() === $GLOBALS['queue'], 'and accepted as the new known-good file, with nothing queued' );
	$fi->sweep();
	ok( array() === $GLOBALS['state']['integrity_last_changes'] && 1 === count( $GLOBALS['state']['integrity_routine'] ), 'later sweeps leave it alone' );

	file_put_contents( $host, $v( '1.4', 'eval(base64_decode(...))' ) );
	$GLOBALS['bad'] = array( $host );
	$fi->sweep();
	ok( 1 === count( $GLOBALS['state']['integrity_last_changes'] ), 'a version bump that FAILS the malware scan is still an alert' );
	$GLOBALS['bad'] = array();
	$fi->accept_changes();

	file_put_contents( $host, $v( '1.4', 'edited, same version' ) );
	$fi->sweep();
	ok( 1 === count( $GLOBALS['state']['integrity_last_changes'] ), 'an edit with no version change is still an alert' );
	$fi->accept_changes();

	file_put_contents( $host, $v( '1.3', 'downgrade' ) );
	$fi->sweep();
	ok( 1 === count( $GLOBALS['state']['integrity_last_changes'] ), 'a version that went DOWN is still an alert' );
	$fi->accept_changes();

	file_put_contents( $cfg, "<?php // config, edited" );
	$fi->sweep();
	ok( 'wp-config.php' === $GLOBALS['state']['integrity_last_changes'][0]['path'], 'a file with no Version header (wp-config.php) is always an alert' );
	$fi->accept_changes();

	echo "\nBaselines from before 0.2.25\n";
	$base = $GLOBALS['state']['integrity_baseline'];
	unset( $base[ $host ]['version'] );
	$GLOBALS['state']['integrity_baseline'] = $base;
	$fi->sweep();
	ok( '1.3' === $GLOBALS['state']['integrity_baseline'][ $host ]['version'], 'an unchanged file gets its version filled in' );
	file_put_contents( $host, $v( '1.5' ) );
	$fi->sweep();
	ok( array() === $GLOBALS['state']['integrity_last_changes'], 'so its next update is recognised as routine' );

	echo "\nHeader reading\n";
	ok( '2.1.0' === SecureLite\File_Integrity::header_version( ( function () use ( $tmp ) { $f = $tmp . '/h.php'; file_put_contents( $f, "<?php\n/*\nPlugin Name: X\nVersion:  2.1.0\n*/" ); return $f; } )() ), 'reads an unstarred header too' );
	ok( '' === SecureLite\File_Integrity::header_version( $tmp . '/nope.txt' ), 'non-PHP files have no version' );
	ok( ! SecureLite\File_Integrity::is_version_bump( '', '1.0' ) && ! SecureLite\File_Integrity::is_version_bump( '1.0', '1.0' ) && SecureLite\File_Integrity::is_version_bump( '1.9', '1.10' ), 'a bump needs both versions, and compares them as versions' );
	@unlink( $tmp . '/h.php' );

	unlink( $cfg ); unlink( $host ); @rmdir( $tmp . '/mu-plugins' ); @rmdir( $tmp );
	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
