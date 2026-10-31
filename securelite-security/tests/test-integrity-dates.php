<?php
/**
 * File-change dates (0.2.24): each watched-file change records when it was
 * first noticed and when the file was modified, a change already reported is
 * not new again, and the list clears when the change is accepted or undone.
 *
 * 0.2.26: nothing is accepted without the owner. A version bump that passes
 * the malware scan is labelled "most likely an update" and stays listed;
 * acceptance is per exact hash and recorded; a WordPress update does not
 * absorb a change that is waiting for review; 0.2.25's automatic acceptances
 * come back for one review.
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
	function get_option( $k, $d = false ) { return $GLOBALS['wpopts'][ $k ] ?? $d; }
	function delete_option( $k ) { unset( $GLOBALS['wpopts'][ $k ] ); return true; }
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
	require __DIR__ . '/../includes/class-config-shape.php';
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

	echo "\nLikely updates are labelled, never accepted (0.2.26)\n";
	$v = function ( $ver, $extra = '' ) { return "<?php\n/**\n * Plugin Name: Host tools\n * Version: $ver\n */\n// $extra\n"; };
	file_put_contents( $host, $v( '1.2' ) );
	$GLOBALS['state'] = array(); $GLOBALS['queue'] = array(); $GLOBALS['bad'] = array();
	$fi->capture_baseline();
	ok( '1.2' === $GLOBALS['state']['integrity_baseline'][ $host ]['version'], 'the baseline records the file\'s Version' );
	$known = $GLOBALS['state']['integrity_baseline'][ $host ]['hash'];

	file_put_contents( $host, $v( '1.3', 'new code' ) );
	$fi->sweep();
	$c = $GLOBALS['state']['integrity_last_changes'];
	ok( 1 === count( $c ) && 'update' === ( $c[0]['kind'] ?? '' ) && '1.2' === $c[0]['from'] && '1.3' === $c[0]['to'], 'a version bump that passes the scan is LISTED, labelled as a likely update 1.2 → 1.3' );
	ok( $known === $GLOBALS['state']['integrity_baseline'][ $host ]['hash'], 'and the baseline is NOT moved: nothing is accepted on the version number' );
	ok( 1 === count( $GLOBALS['queue'] ), 'it is logged like any other change' );
	ok( md5_file( $host ) === $c[0]['hash'], 'the listed change carries the exact contents (hash) it describes' );
	ok( ! isset( $GLOBALS['state']['integrity_routine'] ), 'nothing is written to the old auto-accept log' );
	$fi->sweep();
	ok( 1 === count( $GLOBALS['state']['integrity_last_changes'] ) && 1 === count( $GLOBALS['queue'] ), 'later sweeps keep it listed without logging it again' );

	echo "\nA file that changes again is news again\n";
	$GLOBALS['state']['integrity_last_changes'][0]['first_seen'] = time() - 3 * 86400;
	file_put_contents( $host, $v( '1.3', 'changed again' ) );
	$fi->sweep();
	$c = $GLOBALS['state']['integrity_last_changes'][0];
	ok( abs( $c['first_seen'] - time() ) < 5, 'new contents reset "first noticed": it is reported again' );
	ok( 'update' === ( $c['kind'] ?? '' ) && md5_file( $host ) === $c['hash'], 'the listed hash follows the new contents (still 1.2 → 1.3 against the known-good file)' );
	ok( 2 === count( $GLOBALS['queue'] ), 'and logged again' );

	file_put_contents( $host, $v( '1.4', 'eval(base64_decode(...))' ) );
	$GLOBALS['bad'] = array( $host );
	$fi->sweep();
	ok( 'update' !== ( $GLOBALS['state']['integrity_last_changes'][0]['kind'] ?? '' ), 'a version bump that FAILS the malware scan is not called an update' );
	$GLOBALS['bad'] = array();
	$fi->accept_changes();

	file_put_contents( $host, $v( '1.3', 'downgrade' ) );
	$fi->sweep();
	ok( 'update' !== ( $GLOBALS['state']['integrity_last_changes'][0]['kind'] ?? '' ), 'a version that went DOWN is not called an update' );
	$fi->accept_changes();

	file_put_contents( $cfg, "<?php // config, edited" );
	$fi->sweep();
	ok( 'wp-config.php' === $GLOBALS['state']['integrity_last_changes'][0]['path'] && ! isset( $GLOBALS['state']['integrity_last_changes'][0]['kind'] ), 'a file with no Version header (wp-config.php) is a plain change' );
	$fi->accept_changes();

	echo "\nAcceptance is per exact contents, and recorded\n";
	$GLOBALS['state']['integrity_accepted'] = array();
	file_put_contents( $host, $v( '1.5', 'shown to owner' ) );
	file_put_contents( $cfg, '<?php // config, edited twice' );
	$fi->sweep();
	$shown = array();
	foreach ( $GLOBALS['state']['integrity_last_changes'] as $c ) { $shown[ $c['path'] ] = $c['hash']; }
	ok( 2 === count( $shown ), 'two changes are listed' );
	file_put_contents( $host, $v( '1.5', 'swapped after the page was opened' ) );
	$r = $fi->accept_changes( $shown, 'naveen' );
	ok( 1 === $r['accepted'] && 1 === $r['skipped'], 'the file that changed after the page was opened is NOT accepted' );
	$left = $GLOBALS['state']['integrity_last_changes'];
	ok( 1 === count( $left ) && 'mu-plugins/host.php' === $left[0]['path'], 'it stays on the list' );
	ok( md5_file( $host ) === $left[0]['hash'] && abs( $left[0]['first_seen'] - time() ) < 5, 'and is re-checked at once: listed with its NEW contents, as news' );
	$log = $GLOBALS['state']['integrity_accepted'];
	ok( 1 === count( $log ) && 'wp-config.php' === $log[0]['path'] && 'naveen' === $log[0]['by'] && md5_file( $cfg ) === $log[0]['hash'] && abs( $log[0]['at'] - time() ) < 5, 'the acceptance records the file, the exact hash, who and when' );
	$fi->sweep();
	ok( 1 === count( $GLOBALS['state']['integrity_last_changes'] ), 'the accepted file is the new known-good state; the other is still listed' );
	$r = $fi->accept_changes( array( 'wp-config.php' => 'whatever' ), 'naveen' );
	ok( 0 === $r['accepted'] && 1 === count( $GLOBALS['state']['integrity_last_changes'] ), 'a change the owner was not shown is not accepted' );
	$fi->accept_changes( array( 'mu-plugins/host.php' => md5_file( $host ) ), 'editor2' );
	$log = $GLOBALS['state']['integrity_accepted'];
	ok( 2 === count( $log ) && 'editor2' === $log[0]['by'] && 'naveen' === $log[1]['by'], 'later acceptances are added in front; earlier records are never rewritten' );

	echo "\nA WordPress update does not absorb a change waiting for review\n";
	file_put_contents( $host, $v( '1.6', 'pending review' ) );
	$fi->sweep();
	$fi->capture_baseline(); // what upgrader_process_complete runs
	$fi->sweep();
	ok( 1 === count( $GLOBALS['state']['integrity_last_changes'] ) && 'mu-plugins/host.php' === $GLOBALS['state']['integrity_last_changes'][0]['path'], 'the change is still listed after the update re-baselines everything else' );
	file_put_contents( $cfg, '<?php // edited, then an update ran' );
	$fi->capture_baseline();
	$fi->sweep();
	ok( 1 === count( $GLOBALS['state']['integrity_last_changes'] ), 'a file not yet on the list is still re-baselined by an update (unchanged behaviour)' );
	$fi->accept_changes();

	echo "\nChanges 0.2.25 accepted by itself come back once\n";
	$GLOBALS['state']['integrity_last_changes'] = array();
	$GLOBALS['state']['integrity_routine'] = array(
		array( 'path' => 'mu-plugins/host.php', 'from' => '1.6', 'to' => '1.7', 'mtime' => time() - 86400, 'at' => time() - 86400 ),
		array( 'path' => 'mu-plugins/host.php', 'from' => '1.5', 'to' => '1.6', 'mtime' => time() - 5 * 86400, 'at' => time() - 5 * 86400 ),
	);
	$GLOBALS['queue'] = array();
	ok( 1 === $fi->reopen_auto_accepted(), 'one file (two log entries) is reopened' );
	ok( ! isset( $GLOBALS['state']['integrity_routine'] ), 'the old log is removed' );
	$fi->sweep();
	$c = $GLOBALS['state']['integrity_last_changes'];
	ok( 1 === count( $c ) && 'auto_accepted' === ( $c[0]['note'] ?? '' ) && '1.5' === $c[0]['from'] && '1.7' === $c[0]['to'], 'it is listed for review, 1.5 → 1.7, marked as accepted automatically before' );
	ok( 1 === $c[0]['first_seen'] && array() === $GLOBALS['queue'], 'it is not news: nothing logged, nothing emailed' );
	$fi->accept_changes( array( 'mu-plugins/host.php' => md5_file( $host ) ), 'naveen' );
	$fi->sweep();
	ok( array() === $GLOBALS['state']['integrity_last_changes'], 'once the owner confirms it, it leaves the list' );
	ok( 0 === $fi->reopen_auto_accepted(), 'running the migration again does nothing' );

	echo "\nBaselines from before 0.2.25\n";
	$base = $GLOBALS['state']['integrity_baseline'];
	unset( $base[ $host ]['version'] );
	$GLOBALS['state']['integrity_baseline'] = $base;
	$fi->sweep();
	ok( '' !== $GLOBALS['state']['integrity_baseline'][ $host ]['version'], 'an unchanged file gets its version filled in' );
	file_put_contents( $host, $v( '9.0' ) );
	$fi->sweep();
	ok( 'update' === ( $GLOBALS['state']['integrity_last_changes'][0]['kind'] ?? '' ), 'so its next update is labelled as a likely update' );

	echo "\nHeader reading\n";
	ok( '2.1.0' === SecureLite\File_Integrity::header_version( ( function () use ( $tmp ) { $f = $tmp . '/h.php'; file_put_contents( $f, "<?php\n/*\nPlugin Name: X\nVersion:  2.1.0\n*/" ); return $f; } )() ), 'reads an unstarred header too' );
	ok( '' === SecureLite\File_Integrity::header_version( $tmp . '/nope.txt' ), 'non-PHP files have no version' );
	ok( ! SecureLite\File_Integrity::is_version_bump( '', '1.0' ) && ! SecureLite\File_Integrity::is_version_bump( '1.0', '1.0' ) && SecureLite\File_Integrity::is_version_bump( '1.9', '1.10' ), 'a bump needs both versions, and compares them as versions' );
	@unlink( $tmp . '/h.php' );

	unlink( $cfg ); unlink( $host ); @rmdir( $tmp . '/mu-plugins' ); @rmdir( $tmp );
	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
