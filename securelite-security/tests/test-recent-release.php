<?php
/**
 * Recovery › Recently modified files: a WordPress update must read as an
 * update, not as an injection, and a file edited after install must still
 * stand out.
 *
 * Field case (1 Nov 2026): a Hostinger auto-update rewrote 46 of 1901 core
 * files plus wp-signup.php and readme.html in the root. By shape alone that is
 * "Targeted — what an injection looks like". With the official checksums the
 * malware scan has cached, those files are identical to the release.
 *
 * Builds a fake install in a temp folder; no WordPress, no network.
 *
 * Run: php tests/test-recent-release.php
 */
namespace {
	define( 'ABSPATH', str_replace( '\\', '/', sys_get_temp_dir() ) . '/sl-recent-' . bin2hex( random_bytes( 4 ) ) . '/' );
	define( 'WP_CONTENT_DIR', ABSPATH . 'wp-content' );
	define( 'WP_PLUGIN_DIR', ABSPATH . 'wp-content/plugins' );
	define( 'SECURELITE_DIR', ABSPATH . 'wp-content/plugins/securelite-security/' );
	define( 'DAY_IN_SECONDS', 86400 );
	$GLOBALS['wp_version'] = '7.1.1';
	$GLOBALS['fail']       = 0;
	$GLOBALS['pass']       = 0;

	set_error_handler(
		function ( $no, $str, $file, $line ) {
			echo "  PHP WARNING  $str ($file:$line)\n";
			$GLOBALS['fail']++;
			return true;
		}
	);

	$GLOBALS['transients'] = array();
	$GLOBALS['http_calls'] = 0;
	$GLOBALS['plugins']    = array();
	function __( $s, $d = null ) { return $s; }
	function _n( $a, $b, $n, $d = null ) { return 1 === $n ? $a : $b; }
	function apply_filters( $tag, $v ) { return $v; }
	function get_locale() { return 'en_US'; }
	function get_transient( $k ) { return isset( $GLOBALS['transients'][ $k ] ) ? $GLOBALS['transients'][ $k ] : false; }
	function set_transient( $k, $v, $t = 0 ) { $GLOBALS['transients'][ $k ] = $v; return true; }
	function wp_remote_get() { $GLOBALS['http_calls']++; return new WP_Error( 'offline' ); }
	function is_wp_error( $t ) { return $t instanceof WP_Error; }
	function add_query_arg( $a, $u ) { return $u . '?' . http_build_query( $a ); }
	function get_plugins() { return $GLOBALS['plugins']; }
	function get_theme_root() { return WP_CONTENT_DIR . '/themes'; }
	class WP_Error { public function __construct( $c = '' ) {} }
}
namespace SecureLite {
	class Queue { public static function add() {} }
	class State { public static function get( $k, $d = null ) { return $d; } public static function set() {} }
}
namespace {
	require __DIR__ . '/wp-paths-stub.php';
	require __DIR__ . '/../includes/class-core-integrity.php';
	require __DIR__ . '/../includes/class-post-hack.php';

	use SecureLite\Core_Integrity as CI;
	use SecureLite\Post_Hack;

	function check( $cond, $msg ) {
		if ( $cond ) {
			$GLOBALS['pass']++;
			echo "  ok   $msg\n";
		} else {
			$GLOBALS['fail']++;
			echo "  FAIL $msg\n";
		}
	}

	function put( $rel, $body, $mtime ) {
		$p = ABSPATH . $rel;
		if ( ! is_dir( dirname( $p ) ) ) {
			mkdir( dirname( $p ), 0777, true );
		}
		file_put_contents( $p, $body );
		touch( $p, $mtime );
		return $p;
	}

	function group( $res, $key ) {
		foreach ( $res['groups'] as $g ) {
			if ( $key === $g['key'] ) {
				return $g;
			}
		}
		return null;
	}

	$old  = time() - 40 * DAY_IN_SECONDS;
	$now  = time() - 2 * DAY_IN_SECONDS;
	$sums = array();

	// Core: 60 files, 6 rewritten by an update two days ago (identical to the
	// release), 1 edited after install (differs), 1 added (not in the release).
	put( 'wp-includes/version.php', "<?php\n\$wp_version = '7.1.1';\n", $old );
	$sums['wp-includes/version.php'] = md5_file( ABSPATH . 'wp-includes/version.php' );
	for ( $i = 0; $i < 60; $i++ ) {
		$rel          = 'wp-admin/includes/file-' . $i . '.php';
		$body         = "<?php // release file $i\n";
		$sums[ $rel ] = md5( $body );
		put( $rel, $body, $i < 6 ? $now : $old );
	}
	put( 'wp-admin/includes/file-10.php', "<?php // release file 10\neval(\$_POST['x']);\n", $now ); // edited after install
	put( 'wp-includes/js/shell.php', "<?php // added\n", $now );                                      // not in the release

	// Root: wp-signup.php and readme.html from the update, wp-config.php edited.
	foreach ( array( 'wp-signup.php' => "<?php // signup\n", 'readme.html' => "<html>readme</html>\n", 'index.php' => "<?php // index\n" ) as $rel => $body ) {
		$sums[ $rel ] = md5( $body );
		put( $rel, $body, 'index.php' === $rel ? $old : $now );
	}
	put( 'wp-config.php', "<?php define('DB_NAME','x');\n", $now );

	// A wordpress.org plugin whose one changed file matches its release, and a
	// premium plugin with no published checksums.
	put( 'wp-content/plugins/good-plugin/good-plugin.php', "<?php /* Plugin Name: Good */\n", $old );
	for ( $i = 0; $i < 20; $i++ ) {
		put( 'wp-content/plugins/good-plugin/inc/f' . $i . '.php', "<?php // f$i\n", 0 === $i ? $now : $old );
	}
	put( 'wp-content/plugins/premium/premium.php', "<?php /* Plugin Name: Premium */\n", $old );
	put( 'wp-content/plugins/premium/inc/x.php', "<?php // x\n", $now );
	$GLOBALS['plugins'] = array(
		'good-plugin/good-plugin.php' => array( 'Version' => '2.0' ),
		'premium/premium.php'         => array( 'Version' => '1.0' ),
	);

	echo "split_by_release (pure)\n";
	$split = Post_Hack::split_by_release(
		array(
			ABSPATH . 'wp-admin/includes/file-1.php'  => 1,
			ABSPATH . 'wp-admin/includes/file-10.php' => 1,
			ABSPATH . 'wp-includes/js/shell.php'      => 1,
		),
		ABSPATH,
		$sums
	);
	check( array( ABSPATH . 'wp-admin/includes/file-1.php' ) === $split['official'], 'a file identical to the release is official' );
	check( array( ABSPATH . 'wp-admin/includes/file-10.php' ) === $split['differs'], 'a release file with different contents differs' );
	check( array( ABSPATH . 'wp-includes/js/shell.php' ) === $split['unknown'], 'a file not in the release is unknown' );
	put( 'p/a.php', "<?php // a\n", $now );
	$plug = Post_Hack::split_by_release( array( ABSPATH . 'p/a.php' => 1 ), ABSPATH . 'p', array( 'a.php' => array( 'md5' => 'nope' ) ) );
	check( array( ABSPATH . 'p/a.php' ) === $plug['differs'], 'plugin checksum entries ({md5: …}) are read' );
	unlink( ABSPATH . 'p/a.php' );
	rmdir( ABSPATH . 'p' );

	echo "\nNothing cached: no request, shape-only result, and a hint to scan\n";
	$res  = ( new Post_Hack() )->recent_changes( 7 );
	$core = group( $res, 'core' );
	check( 0 === $GLOBALS['http_calls'], 'the Recovery page makes no request to WordPress.org' );
	check( $core && ! $core['official_all'] && 0 === $core['official'], 'without cached checksums nothing is called official' );
	check( $core && $core['no_sums'], 'core group asks for a malware scan to compare' );
	check( $core && 8 === $core['remaining'], 'all 8 changed core files are still listed' );

	echo "\nChecksums cached by a scan\n";
	set_transient( 'securelite_core_sums_' . md5( '7.1.1|en_US' ), $sums );
	set_transient( 'securelite_plug_sums_' . md5( 'good-plugin|2.0' ), array( 'inc/f0.php' => array( 'md5' => md5( "<?php // f0\n" ) ) ) );
	$res  = ( new Post_Hack() )->recent_changes( 7 );
	$core = group( $res, 'core' );
	$root = group( $res, 'root' );
	$good = group( $res, 'plugins:good-plugin' );
	$prem = group( $res, 'plugins:premium' );
	check( 0 === $GLOBALS['http_calls'], 'still no request to WordPress.org' );
	check( $core && 6 === $core['official'], 'the 6 update-rewritten core files are identical to the release' );
	check( $core && 1 === $core['differs'], 'the edited core file is counted as differing' );
	check( $core && 2 === $core['remaining'], 'only the edited and the added file stay listed' );
	check( $core && array( 'wp-admin/includes/file-10.php', 'wp-includes/js/shell.php' ) === array_values( array_intersect( array( 'wp-admin/includes/file-10.php', 'wp-includes/js/shell.php' ), array_keys( $core['samples'] ) ) ) && 2 === count( $core['samples'] ), 'samples show exactly those two files' );
	check( $core && 'WordPress 7.1.1' === $core['release'], 'the release is named' );
	check( $core && ! $core['no_sums'], 'no scan hint once checksums are cached' );
	check( $root && 2 === $root['official'] && 1 === $root['remaining'] && array( 'wp-config.php' ) === array_keys( $root['samples'] ), 'root: signup/readme are official, only wp-config.php stays' );
	check( $good && $good['official_all'], 'a wordpress.org plugin file identical to its release reads as an update' );
	check( $prem && ! $prem['official_all'] && '' === $prem['release'], 'a premium plugin with no checksums is left as it was' );

	echo "\nAn update with nothing edited\n";
	put( 'wp-admin/includes/file-10.php', "<?php // release file 10\n", $now );
	unlink( ABSPATH . 'wp-includes/js/shell.php' );
	$res   = ( new Post_Hack() )->recent_changes( 7 );
	$core  = group( $res, 'core' );
	$order = array_column( $res['groups'], 'key' );
	check( $core && $core['official_all'] && 0 === $core['remaining'], 'a core update with every file identical reads as an update' );
	check( $core && array() === $core['samples'], 'nothing is listed for it' );
	check( array_search( 'root', $order, true ) < array_search( 'core', $order, true ), 'groups that still need a look sort above the verified update' );

	echo "\ncore_checksums cache-only mode\n";
	$GLOBALS['transients'] = array();
	check( null === CI::core_checksums( '9.9', false ), 'not cached + no fetch returns null' );
	check( 0 === $GLOBALS['http_calls'], 'and makes no request' );
	check( false === CI::core_checksums( '9.9' ), 'the scan path still fetches (offline here: false)' );
	check( 1 <= $GLOBALS['http_calls'], 'and did try WordPress.org' );

	// Clean up.
	$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( ABSPATH, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::CHILD_FIRST );
	foreach ( $it as $f ) {
		$f->isDir() ? rmdir( $f->getPathname() ) : unlink( $f->getPathname() );
	}
	rmdir( ABSPATH );

	echo "\n{$GLOBALS['pass']} passed, {$GLOBALS['fail']} failed\n";
	exit( $GLOBALS['fail'] ? 1 : 0 );
}
