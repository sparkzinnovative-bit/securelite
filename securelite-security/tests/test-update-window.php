<?php
/**
 * 0.2.27 — WordPress updates no longer absorb watched-file changes (FI-1),
 * and a child theme's functions.php is watched (FI-2).
 *
 * Before 0.2.27 every update re-took the snapshot of every watched file, so
 * an edit made since the last sweep was accepted by the next routine update.
 * Now: sweep before the update writes anything; afterwards accept only the
 * files the update owns (a theme update → that theme's functions.php), and
 * only if they changed during the update.
 *
 * Plain PHP, no WordPress. Run: php tests/test-update-window.php
 */

namespace {
	$tmp = sys_get_temp_dir() . '/sl-window-' . getmypid();
	@mkdir( $tmp . '/themes/parent', 0777, true );
	@mkdir( $tmp . '/themes/child', 0777, true );
	@mkdir( $tmp . '/themes/other', 0777, true );
	define( 'ABSPATH', $tmp . '/' );
	define( 'HOUR_IN_SECONDS', 3600 );
	$GLOBALS['tmp']        = $tmp;
	$GLOBALS['state']      = array();
	$GLOBALS['queue']      = array();
	$GLOBALS['template']   = 'parent';
	$GLOBALS['stylesheet'] = 'child';
	function add_action() {}
	function add_filter() {}
	function __( $s ) { return $s; }
	function wp_normalize_path( $p ) { return str_replace( '\\', '/', $p ); }
	function get_template() { return $GLOBALS['template']; }
	function get_stylesheet() { return $GLOBALS['stylesheet']; }
	function get_template_directory() { return $GLOBALS['tmp'] . '/themes/' . $GLOBALS['template']; }
	function get_stylesheet_directory() { return $GLOBALS['tmp'] . '/themes/' . $GLOBALS['stylesheet']; }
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
		public function scan_file( $p, &$read = null ) { $read = true; return false; }
	}
	class Paths {
		public static function relative( $p ) { return ltrim( str_replace( $GLOBALS['tmp'], '', $p ), '/' ); }
	}
}

namespace {
	require __DIR__ . '/../includes/class-file-integrity.php';

	class Test_Window extends SecureLite\File_Integrity {
		public function watch_paths() {
			return array_merge( array( $GLOBALS['tmp'] . '/wp-config.php' ), array_values( $this->theme_functions() ) );
		}
	}

	$pass = 0; $fail = 0;
	function ok( $c, $l ) {
		global $pass, $fail;
		if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; }
	}
	function listed() { return array_map( function ( $c ) { return $c['path']; }, $GLOBALS['state']['integrity_last_changes'] ?? array() ); }

	$cfg    = $tmp . '/wp-config.php';
	$parent = $tmp . '/themes/parent/functions.php';
	$child  = $tmp . '/themes/child/functions.php';
	$other  = $tmp . '/themes/other/functions.php';
	file_put_contents( $cfg, '<?php // config' );
	file_put_contents( $parent, '<?php // parent 1.0' );
	file_put_contents( $child, '<?php // child 1.0' );
	file_put_contents( $other, '<?php // other theme' );

	$fi = new Test_Window();

	echo "Child theme (FI-2)\n";
	$tf = $fi->theme_functions();
	ok( isset( $tf['parent'], $tf['child'] ) && 2 === count( $tf ), 'both the parent and the child theme\'s functions.php are watched' );
	$GLOBALS['stylesheet'] = 'parent';
	ok( 1 === count( $fi->theme_functions() ), 'a site without a child theme watches one file, not the same file twice' );
	$GLOBALS['stylesheet'] = 'child';
	$fi->capture_baseline();
	file_put_contents( $child, '<?php // child, backdoor added' );
	$fi->sweep();
	ok( array( 'themes/child/functions.php' ) === listed(), 'an edit to the CHILD theme\'s functions.php is reported' );
	$fi->accept_changes();

	echo "\nFI-1: an update does not absorb an edit made before it\n";
	$GLOBALS['queue'] = array();
	file_put_contents( $cfg, '<?php // config, edited by an attacker' );
	$fi->before_update( true, array( 'type' => 'plugin', 'plugin' => 'akismet/akismet.php' ) );
	ok( array( 'wp-config.php' ) === listed(), 'the sweep before the update lists the edit' );
	$fi->after_update( null, array( 'type' => 'plugin', 'action' => 'update', 'plugins' => array( 'akismet/akismet.php' ) ) );
	ok( array( 'wp-config.php' ) === listed(), 'and it is still listed after a plugin update' );
	ok( ! isset( $GLOBALS['state']['integrity_update_started'] ), 'the update window is closed' );
	$fi->accept_changes( null, 'naveen' );

	file_put_contents( $cfg, '<?php // edited again' );
	$fi->before_update( true, array( 'type' => 'core' ) );
	$fi->after_update( null, array( 'type' => 'core', 'action' => 'update' ) );
	ok( array( 'wp-config.php' ) === listed(), 'a WordPress core update does not absorb it either' );
	$fi->accept_changes( null, 'naveen' );

	echo "\nAn edit DURING a plugin update is still reported\n";
	$fi->before_update( true, array( 'type' => 'plugin' ) );
	file_put_contents( $parent, '<?php // parent, edited while a plugin updated' );
	$fi->after_update( null, array( 'type' => 'plugin', 'plugins' => array( 'x/x.php' ) ) );
	ok( array( 'themes/parent/functions.php' ) === listed(), 'a plugin update owns no theme file, so the theme edit is reported' );
	$fi->accept_changes( null, 'naveen' );

	echo "\nA theme update is accepted for its own file only\n";
	$GLOBALS['state']['integrity_accepted'] = array();
	$fi->before_update( true, array( 'type' => 'theme', 'theme' => 'parent' ) );
	file_put_contents( $parent, '<?php // parent 1.1 from the package' );
	file_put_contents( $cfg, '<?php // config, slipped in during the theme update' );
	$fi->after_update( null, array( 'type' => 'theme', 'action' => 'update', 'themes' => array( 'parent' ) ) );
	ok( array( 'wp-config.php' ) === listed(), 'the updated theme\'s functions.php is accepted; the wp-config edit during the update is NOT' );
	$a = $GLOBALS['state']['integrity_accepted'][0] ?? array();
	ok( 'themes/parent/functions.php' === ( $a['path'] ?? '' ) && false !== strpos( $a['by'] ?? '', 'WordPress update of the theme parent' ) && md5_file( $parent ) === $a['hash'], 'the acceptance is recorded: which file, by which update, which contents' );
	$fi->accept_changes( null, 'naveen' );

	echo "\nA theme update does not accept the OTHER theme's file\n";
	$fi->before_update( true, array( 'type' => 'theme' ) );
	file_put_contents( $child, '<?php // child, edited during the parent\'s update' );
	file_put_contents( $parent, '<?php // parent 1.2' );
	$fi->after_update( null, array( 'type' => 'theme', 'themes' => array( 'parent' ) ) );
	ok( array( 'themes/child/functions.php' ) === listed(), 'updating the parent accepts the parent\'s file only; the child edit is reported' );
	$fi->accept_changes( null, 'naveen' );

	echo "\nThe time window\n";
	$fi->before_update( true, array( 'type' => 'theme' ) );
	file_put_contents( $parent, '<?php // parent, changed long before' );
	touch( $parent, time() - 600 );
	$fi->after_update( null, array( 'type' => 'theme', 'themes' => array( 'parent' ) ) );
	ok( array( 'themes/parent/functions.php' ) === listed(), 'a theme file last modified BEFORE the update started is not credited to it' );
	$fi->accept_changes( null, 'naveen' );

	$GLOBALS['state']['integrity_update_started'] = time() - 2 * 3600;
	file_put_contents( $parent, '<?php // parent, stale window' );
	$fi->after_update( null, array( 'type' => 'theme', 'themes' => array( 'parent' ) ) );
	ok( array( 'themes/parent/functions.php' ) === listed(), 'a stale window (an update that started hours ago) accepts nothing' );
	$fi->accept_changes( null, 'naveen' );

	file_put_contents( $parent, '<?php // parent, no window at all' );
	$fi->after_update( null, array( 'type' => 'theme', 'themes' => array( 'parent' ) ) );
	ok( array( 'themes/parent/functions.php' ) === listed(), 'an update with no recorded start (pre_install never ran) accepts nothing' );
	$fi->accept_changes( null, 'naveen' );

	echo "\nA file already listed is left for the owner\n";
	file_put_contents( $parent, '<?php // parent, edited, listed' );
	$fi->sweep();
	$fi->before_update( true, array( 'type' => 'theme' ) );
	file_put_contents( $parent, '<?php // parent 2.0 from the package' );
	$fi->after_update( null, array( 'type' => 'theme', 'themes' => array( 'parent' ) ) );
	ok( array( 'themes/parent/functions.php' ) === listed(), 'a theme update does not accept a file the owner has not reviewed yet' );
	$fi->accept_changes( null, 'naveen' );

	echo "\nBulk updates\n";
	$GLOBALS['queue'] = array();
	file_put_contents( $cfg, '<?php // bulk test' );
	$fi->before_update( true, array( 'type' => 'plugin' ) );
	$q = count( $GLOBALS['queue'] );
	$fi->before_update( true, array( 'type' => 'plugin' ) );
	$fi->before_update( true, array( 'type' => 'plugin' ) );
	ok( 1 === $q && 1 === count( $GLOBALS['queue'] ), 'three items in one bulk update: one sweep, the change logged once' );
	$fi->after_update( null, array( 'type' => 'plugin', 'bulk' => true, 'plugins' => array( 'a', 'b', 'c' ) ) );
	ok( array( 'wp-config.php' ) === listed(), 'and the edit is still listed after the bulk update' );
	$fi->accept_changes( null, 'naveen' );

	echo "\nTheme switch\n";
	$GLOBALS['state']['integrity_accepted'] = array();
	$GLOBALS['template'] = 'other'; $GLOBALS['stylesheet'] = 'other';
	$fi->after_theme_switch();
	ok( array() === listed(), 'the newly active theme\'s functions.php is taken as it is, not reported as new' );
	ok( 'themes/other/functions.php' === ( $GLOBALS['state']['integrity_accepted'][0]['path'] ?? '' ) && 'theme switch' === $GLOBALS['state']['integrity_accepted'][0]['by'], 'and recorded as accepted by the theme switch' );
	file_put_contents( $other, '<?php // other theme, edited' );
	$fi->sweep();
	ok( array( 'themes/other/functions.php' ) === listed(), 'later edits to it are reported' );
	$fi->accept_changes( null, 'naveen' );
	$GLOBALS['template'] = 'parent'; $GLOBALS['stylesheet'] = 'child';

	echo "\nUpgrade to 0.2.27: the child theme is adopted, not reported\n";
	$base = $GLOBALS['state']['integrity_baseline'];
	unset( $base[ $child ] );
	$GLOBALS['state']['integrity_baseline'] = $base;
	$n = $fi->adopt_missing_theme_files( 'SecureLite 0.2.27 update (child theme now watched)' );
	$fi->sweep();
	ok( 1 === $n && ! in_array( 'themes/child/functions.php', listed(), true ), 'a child theme with no snapshot yet is taken as it is (same trust as on install)' );
	ok( 0 === $fi->adopt_missing_theme_files( 'again' ), 'running it again does nothing' );
	file_put_contents( $parent, '<?php // parent, edited before the upgrade' );
	$fi->sweep();
	ok( 0 === $fi->adopt_missing_theme_files( 'upgrade' ) && in_array( 'themes/parent/functions.php', listed(), true ), 'a file that already has a snapshot is never re-adopted' );

	foreach ( array( $cfg, $parent, $child, $other ) as $f ) { @unlink( $f ); }
	foreach ( array( 'parent', 'child', 'other' ) as $d ) { @rmdir( "$tmp/themes/$d" ); }
	@rmdir( "$tmp/themes" ); @rmdir( $tmp );
	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
