<?php
/**
 * Unused plugin/theme notices (0.2.23): they clear as soon as the plugin or
 * theme is removed, not on the next scheduled scan.
 *
 * Plain PHP, no WordPress. Run: php tests/test-unused-refresh.php
 */

namespace {
	$tmp = sys_get_temp_dir() . '/sl-unused-' . getmypid();
	@mkdir( $tmp . '/plugins/akismet', 0777, true );
	@mkdir( $tmp . '/themes/astra', 0777, true );
	@mkdir( $tmp . '/themes/twentytwenty', 0777, true );
	file_put_contents( $tmp . '/plugins/hello.php', '<?php' );

	define( 'ABSPATH', $tmp . '/' );
	$_GET['page'] = 'securelite';

	$GLOBALS['state']   = array();
	$GLOBALS['opts']    = array( 'active_plugins' => array( 'akismet/akismet.php' ), 'stylesheet' => 'astra', 'template' => 'astra' );
	$GLOBALS['actions'] = array();
	$GLOBALS['cleared'] = array();
	$GLOBALS['ajax']    = false;
	$GLOBALS['can']     = true;

	function add_action( $t, $cb, $p = 10, $a = 1 ) { $GLOBALS['actions'][ $t ][] = $cb; }
	function get_option( $k, $d = false ) { return $GLOBALS['opts'][ $k ] ?? $d; }
	function is_multisite() { return false; }
	function get_site_option( $k, $d = false ) { return $d; }
	function get_site_transient( $k ) { return false; } // Read by the update-check part of the fingerprint (0.2.36).
	function get_theme_root() { return $GLOBALS['tmp'] . '/themes'; }
	function wp_json_encode( $v ) { return json_encode( $v ); }
	function wp_doing_ajax() { return $GLOBALS['ajax']; }
	function current_user_can( $c ) { return $GLOBALS['can']; }
	function sanitize_key( $s ) { return strtolower( preg_replace( '/[^a-z0-9_\-]/i', '', (string) $s ) ); }
	function wp_unslash( $v ) { return $v; }
	function ls( $d ) { return array_values( array_diff( (array) scandir( $d ), array( '.', '..' ) ) ); }
	// Stand-ins for WordPress's cached lists: they only see the disk after the cache is dropped.
	$GLOBALS['plugin_cache'] = null; $GLOBALS['theme_cache'] = null;
	function get_plugins() { if ( null === $GLOBALS['plugin_cache'] ) { $GLOBALS['plugin_cache'] = array_flip( ls( $GLOBALS['tmp'] . '/plugins' ) ); } return $GLOBALS['plugin_cache']; }
	function wp_clean_plugins_cache( $u = true ) { $GLOBALS['cleared'][] = 'plugins'; $GLOBALS['plugin_cache'] = null; }
	function search_theme_directories( $force = false ) {
		if ( $force ) { $GLOBALS['cleared'][] = 'themes'; $GLOBALS['theme_cache'] = null; }
		if ( null === $GLOBALS['theme_cache'] ) { $GLOBALS['theme_cache'] = array_flip( ls( $GLOBALS['tmp'] . '/themes' ) ); }
		return $GLOBALS['theme_cache'];
	}
}

namespace SecureLite {
	class State {
		public static function get( $k, $d = null ) { return $GLOBALS['state'][ $k ] ?? $d; }
		public static function set( $k, $v ) { $GLOBALS['state'][ $k ] = $v; }
	}
}

namespace {
	require __DIR__ . '/../includes/class-posture.php';
	use SecureLite\Posture;

	/** Counts scans instead of running the real one (which needs WordPress). */
	class Counting_Posture extends Posture {
		public static $scans = 0;
		public function run_scan() {
			++self::$scans;
			SecureLite\State::set( 'posture_scanned_at', time() );
			SecureLite\State::set( 'posture_extensions', self::extensions_fingerprint() );
			return array();
		}
	}

	$pass = 0; $fail = 0;
	function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }

	echo "\nWordPress actions that change the list re-run the scan\n";
	( new Posture() )->hooks();
	foreach ( array( 'deleted_plugin', 'activated_plugin', 'deactivated_plugin', 'deleted_theme', 'switch_theme', 'upgrader_process_complete' ) as $hook ) {
		ok( isset( $GLOBALS['actions'][ $hook ] ), "$hook re-runs the scan" );
	}
	ok( isset( $GLOBALS['actions']['admin_init'] ) && in_array( 'rescan_if_extensions_changed', array_map( function ( $cb ) { return is_array( $cb ) ? $cb[1] : ''; }, $GLOBALS['actions']['admin_init'] ), true ), "SecureLite's pages check for changes made outside WordPress" );

	$GLOBALS['actions']['shutdown'] = array();
	Posture::rescan_later();
	Posture::rescan_later();
	ok( 1 === count( $GLOBALS['actions']['shutdown'] ), 'deleting several plugins at once scans once, at the end of the request' );

	echo "\nRemoved by FTP or the host's file manager (no WordPress action runs)\n";
	$p = new Counting_Posture();
	$p->run_scan();
	Counting_Posture::$scans = 0;
	$p->rescan_if_extensions_changed();
	ok( 0 === Counting_Posture::$scans, 'nothing changed: no extra scan' );

	unlink( $tmp . '/plugins/hello.php' );
	$p->rescan_if_extensions_changed();
	ok( 1 === Counting_Posture::$scans, "a plugin file removed: the next SecureLite page re-scans, even though WordPress's list was cached" );
	ok( in_array( 'plugins', $GLOBALS['cleared'], true ) && in_array( 'themes', $GLOBALS['cleared'], true ), "WordPress's cached plugin and theme lists are dropped first" );

	rmdir( $tmp . '/themes/twentytwenty' );
	$p->rescan_if_extensions_changed();
	ok( 2 === Counting_Posture::$scans, 'a theme folder removed: re-scans' );

	$GLOBALS['opts']['active_plugins'] = array();
	$p->rescan_if_extensions_changed();
	ok( 3 === Counting_Posture::$scans, 'a plugin deactivated: re-scans' );

	$p->rescan_if_extensions_changed();
	ok( 3 === Counting_Posture::$scans, 'and only once' );

	echo "\nWhen it stays quiet\n";
	@mkdir( $tmp . '/plugins/new-one' );
	$GLOBALS['ajax'] = true;
	$p->rescan_if_extensions_changed();
	ok( 3 === Counting_Posture::$scans, 'not on AJAX requests' );
	$GLOBALS['ajax'] = false; $GLOBALS['can'] = false;
	$p->rescan_if_extensions_changed();
	ok( 3 === Counting_Posture::$scans, 'not for users who cannot manage the site' );
	$GLOBALS['can'] = true;
	$_GET['page'] = '';
	$p->rescan_if_extensions_changed();
	ok( 3 === Counting_Posture::$scans, "not on other admin pages (only SecureLite's, where the notices are shown)" );
	$_GET['page'] = 'securelite';
	$GLOBALS['state'] = array();
	$p->rescan_if_extensions_changed();
	ok( 3 === Counting_Posture::$scans, 'not before the first scan has run' );

	echo "\nThe scan records what it saw\n";
	$src = file_get_contents( __DIR__ . '/../includes/class-posture.php' );
	ok( false !== strpos( $src, "State::set( 'posture_extensions', self::extensions_fingerprint() );" ), 'run_scan stores the fingerprint next to the findings' );

	exec( 'rm -rf ' . escapeshellarg( $tmp ) );
	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
