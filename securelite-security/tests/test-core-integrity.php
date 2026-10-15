<?php
/**
 * Core and plugin integrity: the checks that would have caught the db89
 * field-test site (claude/field-test-db89-hack.md), where nine web shells sat
 * in the site root and in wp-includes/js and the old scan never looked there.
 *
 * Builds a fake install in a temp folder, so it runs offline with no WordPress.
 * The "malware" samples are inert strings that only match the signatures.
 *
 * Run: php tests/test-core-integrity.php
 */
namespace {
	define( 'ABSPATH', str_replace( '\\', '/', sys_get_temp_dir() ) . '/sl-core-' . bin2hex( random_bytes( 4 ) ) . '/' );
	define( 'WP_CONTENT_DIR', ABSPATH . 'wp-content' );
	define( 'WP_PLUGIN_DIR', ABSPATH . 'wp-content/plugins' );
	define( 'SECURELITE_DIR', ABSPATH . 'wp-content/plugins/securelite-security/' );
	$GLOBALS['wp_version'] = '6.8.2';

	set_error_handler(
		function ( $no, $str, $file, $line ) {
			echo "  PHP WARNING  $str ($file:$line)\n";
			$GLOBALS['fail']++;
			return true;
		}
	);

	$GLOBALS['transients'] = array();
	$GLOBALS['http_calls'] = 0;
	function __( $s, $d = null ) { return $s; }
	function _n( $a, $b, $n, $d = null ) { return 1 === $n ? $a : $b; }
	function wp_normalize_path( $p ) { return str_replace( '\\', '/', $p ); }
	function apply_filters( $tag, $v ) { return $v; }
	function get_transient( $k ) { return isset( $GLOBALS['transients'][ $k ] ) ? $GLOBALS['transients'][ $k ] : false; }
	function set_transient( $k, $v, $t = 0 ) { $GLOBALS['transients'][ $k ] = $v; return true; }
	function wp_remote_get() { $GLOBALS['http_calls']++; return new WP_Error( 'offline' ); }
	function is_wp_error( $t ) { return $t instanceof WP_Error; }
	function add_query_arg( $a, $u ) { return $u . '?' . http_build_query( $a ); }
	function get_plugins() { return $GLOBALS['plugins']; }
	class WP_Error { public function __construct( $c = '' ) {} }
}
namespace SecureLite {
	class Queue { public static function add() {} }
	class State { public static function get( $k, $d = null ) { return $d; } public static function set() {} }
}
namespace {
	require __DIR__ . '/wp-paths-stub.php';
	require __DIR__ . '/../includes/class-core-integrity.php';
	require __DIR__ . '/../includes/class-malware-scanner.php';

	use SecureLite\Core_Integrity as CI;

	$pass = 0;
	$fail = 0;
	function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }
	function put( $rel, $body ) { $p = ABSPATH . $rel; if ( ! is_dir( dirname( $p ) ) ) { mkdir( dirname( $p ), 0777, true ); } file_put_contents( $p, $body ); }

	// Inert stand-in for the loader found on db89: the decoder wrapped in implode().
	$packed = "<?php\nfunction a(){return md5(strrev('x'));}\n\$q='AAAA';\neval(implode('', ['?' . '>', gzinflate(base64_decode(\$q))]));\n";

	// --- A fake WordPress 6.8.2 install --------------------------------------
	$core = array(
		'index.php'                          => "<?php\ndefine( 'WP_USE_THEMES', true );\nrequire __DIR__ . '/wp-blog-header.php';\n",
		'wp-login.php'                       => "<?php\n// login\n",
		'wp-config-sample.php'               => "<?php\n// sample\n",
		'wp-admin/tools.php'                 => "<?php\n// tools\n",
		'wp-includes/version.php'            => "<?php\n\$wp_version = '6.8.2';\n",
		'wp-includes/js/dist/x/index.min.js' => "console.log(1);\n",
		'wp-content/index.php'               => "<?php\n// Silence is golden.\n",
	);
	$sums = array();
	foreach ( $core as $rel => $body ) {
		$sums[ $rel ] = md5( $body );
		put( $rel, $body );
	}
	put( 'wp-config.php', "<?php\ndefine( 'DB_NAME', 'x' );\n" );
	put( '.htaccess', "# BEGIN WordPress\n" );
	put( 'robots.txt', "User-agent: *\n" );

	echo "\nClean install\n";
	$r = CI::compare_core( ABSPATH, $sums );
	ok( 6 === $r['checked'], 'every core file outside wp-content is hashed (wp-content skipped)' );
	ok( array() === $r['modified'] && array() === $r['added'] && array() === $r['added_root'] && array() === $r['config'], 'nothing reported on a clean install' );
	ok( ! in_array( 'wp-config.php', $r['added_root'], true ), 'wp-config.php is never reported' );

	echo "\nWhitespace-only differences are not modifications\n";
	put( 'index.php', str_replace( "\n", "\r\n", $core['index.php'] ) );
	ok( CI::file_matches( ABSPATH . 'index.php', $sums['index.php'] ), 'CRLF line endings match' );
	put( 'index.php', rtrim( str_replace( "\n", "\r\n", $core['index.php'] ) ) );
	ok( CI::file_matches( ABSPATH . 'index.php', $sums['index.php'] ), 'CRLF and no final newline match (the db89 index.php)' );
	put( 'index.php', "<?php @include '/tmp/x';\n" . $core['index.php'] );
	ok( ! CI::file_matches( ABSPATH . 'index.php', $sums['index.php'] ), 'a prepended line does not match' );
	put( 'index.php', $core['index.php'] . "\n\n" );
	ok( CI::file_matches( ABSPATH . 'index.php', $sums['index.php'] ), 'extra blank lines at the end match' );
	put( 'index.php', $core['index.php'] . "<?php eval(\$_POST['x']);\n" );
	ok( ! CI::file_matches( ABSPATH . 'index.php', $sums['index.php'] ), 'appended code does not match' );
	ok( CI::file_matches( ABSPATH . 'wp-login.php', array( 'nope', $sums['wp-login.php'] ) ), 'any of several hashes may match' );
	ok( ! CI::file_matches( ABSPATH . 'wp-login.php', array() ), 'no hash never matches' );

	echo "\nThe db89 layout: shells in the root and in wp-includes/js\n";
	put( 'index.php', $core['index.php'] );
	put( 'wp-admin/tools.php', "<?php /* injected */ \$a=1;\n// tools\n" );
	put( 'db.php', $packed );
	put( 'mass.php', $packed );
	put( 'wordfence-waf.php', "<?php\n// Wordfence firewall bootstrap\n" );
	$shell_dir = 'wp-includes/js/dist/x/';
	foreach ( array( 'about.php', 'about.php7', 'alfa-rex.PHP', 'alfa-rex.PhP7', 'alfa-rex.php56', 'alfa-rex.php8', 'index.php', 'wp-login.php' ) as $n ) {
		put( $shell_dir . $n, $packed );
	}
	put( $shell_dir . '.htaccess', "RewriteEngine On\n" );
	put( $shell_dir . 'readme.txt', "notes\n" );

	$r = CI::compare_core( ABSPATH, $sums );
	ok( 8 === count( $r['added'] ), 'all 8 PHP files added under wp-includes/js are found, whatever their extension' );
	ok( array( 'db.php', 'mass.php' ) === $r['added_root'], 'unknown root PHP files are found; wp-config.php and wordfence-waf.php are not' );
	ok( array( $shell_dir . '.htaccess' ) === $r['config'], 'a .htaccess inside a core folder is found' );
	ok( array( 'wp-admin/tools.php' ) === $r['modified'], 'the changed core file is found' );
	ok( ! in_array( $shell_dir . 'readme.txt', $r['added'], true ), 'non-executable extras in core folders are ignored' );

	echo "\nFindings\n";
	$scanner  = new SecureLite\Malware_Scanner();
	$findings = $scanner->core_findings( $r, ABSPATH, '6.8.2' );
	$by       = array();
	foreach ( $findings as $f ) {
		$by[ $f['path'] ] = $f;
	}
	ok( 12 === count( $findings ), '8 core-folder shells + 2 root files + 1 changed file + 1 config file = 12 findings' );
	$crit = 0;
	foreach ( $r['added'] as $rel ) {
		$crit += 2 === $by[ $rel ]['severity'] ? 1 : 0;
	}
	ok( 8 === $crit, 'every shell in wp-includes is Critical' );
	ok( 2 === $by['db.php']['severity'] && 2 === $by['mass.php']['severity'], 'root shells are Critical because they also match a malware pattern' );
	ok( false !== strpos( implode( '|', $by['db.php']['rules'] ), 'eval + encoder' ), 'root finding names the payload pattern' );
	ok( 2 === $by['wp-admin/tools.php']['severity'] && 0 === strpos( $by['wp-admin/tools.php']['rules'][0], 'Changed from the official WordPress 6.8.2' ), 'changed core file is Critical with the version named' );
	ok( 1 === $by[ $shell_dir . '.htaccess' ]['severity'], 'stray .htaccess is Suspicious' );
	ok( in_array( 'named like a WordPress core file', $by[ $shell_dir . 'wp-login.php' ]['rules'], true ), 'wp-login.php outside the root is called an impostor' );
	ok( ! in_array( 'named like a WordPress core file', $by[ $shell_dir . 'about.php' ]['rules'], true ), 'ordinary names are not called impostors' );
	ok( 'core' === $by['db.php']['location'], 'core findings are marked as such' );

	echo "\nAn unknown root file that looks harmless is only Suspicious\n";
	$r2 = CI::compare_core( ABSPATH, $sums );
	put( 'host-healthcheck.php', "<?php echo 'ok';\n" );
	$r2 = CI::compare_core( ABSPATH, $sums );
	$f2 = array();
	foreach ( $scanner->core_findings( $r2, ABSPATH, '6.8.2' ) as $f ) {
		$f2[ $f['path'] ] = $f;
	}
	ok( isset( $f2['host-healthcheck.php'] ) && 1 === $f2['host-healthcheck.php']['severity'], 'reported for review, not as Critical' );
	unlink( ABSPATH . 'host-healthcheck.php' );

	echo "\nDeadline\n";
	$r3 = CI::compare_core( ABSPATH, $sums, time() - 1 );
	ok( false === $r3['complete'], 'a passed deadline returns an incomplete result instead of running on' );

	echo "\nExtensions\n";
	foreach ( array( 'x.php', 'x.PHP', 'x.php5', 'x.php56', 'x.php8', 'x.PhP7', 'x.phtml', 'x.pht', 'x.phar', 'x.inc' ) as $n ) {
		ok( CI::is_php_name( $n ), "$n is executable" );
	}
	foreach ( array( 'x.js', 'x.txt', 'x.php.txt', 'x.phpx', 'php' ) as $n ) {
		ok( ! CI::is_php_name( $n ), "$n is not" );
	}
	ok( SecureLite\Malware_Scanner::is_scan_ext( 'php56' ) && SecureLite\Malware_Scanner::is_scan_ext( 'js' ) && ! SecureLite\Malware_Scanner::is_scan_ext( 'txt' ), 'the file pass scans php56 and js, not txt' );

	echo "\nSignatures\n";
	$res = $scanner->scan_content( $packed, 'php56' );
	ok( $res && 2 === $res['severity'], 'decoder wrapped in implode() inside eval() is Critical' );
	$res = $scanner->scan_content( "<?php\n\$code = base64_decode( \$x );\neval( \$code );\n", 'php' );
	ok( ! $res || 2 !== $res['severity'], 'eval and base64_decode in separate statements are not Critical on their own' );
	$res = $scanner->scan_content( "<?php\n\$data = json_decode( base64_decode( \$x ) );\n", 'php' );
	ok( ! $res, 'base64_decode without eval is not reported' );

	echo "\nPlugin verification\n";
	$pdir = 'wp-content/plugins/';
	put( $pdir . 'libplug/libplug.php', "<?php\n/* Plugin Name: Lib */\n" );
	put( $pdir . 'libplug/lib/elfinder.php', "<?php\n\$o = shell_exec( \$cmd );\n" );
	put( $pdir . 'libplug/lib/changed.php', "<?php\n\$o = shell_exec( \$cmd ); // tampered\n" );
	put( $pdir . 'libplug/lib/extra.php', $packed );
	put( $pdir . 'premium/premium.php', "<?php\n/* Plugin Name: Premium */\n" );
	put( $pdir . 'premium/x.php', "<?php\n\$o = shell_exec( \$cmd );\n" );
	$GLOBALS['plugins'] = array(
		'libplug/libplug.php' => array( 'Version' => '1.0' ),
		'premium/premium.php' => array( 'Version' => '2.0' ),
	);
	$GLOBALS['transients'][ 'securelite_plug_sums_' . md5( 'libplug|1.0' ) ] = array(
		'libplug.php'     => array( 'md5' => md5_file( ABSPATH . $pdir . 'libplug/libplug.php' ) ),
		'lib/elfinder.php' => array( 'md5' => array( 'old', md5_file( ABSPATH . $pdir . 'libplug/lib/elfinder.php' ) ) ),
		'lib/changed.php'  => array( 'md5' => md5( "<?php\n\$o = shell_exec( \$cmd );\n" ) ),
	);
	$GLOBALS['transients'][ 'securelite_plug_sums_' . md5( 'premium|2.0' ) ] = 'none';

	$mk = function ( $rel, $sev ) {
		return array( 'path' => $rel, 'location' => 'file', 'score' => 3, 'severity' => $sev, 'rules' => array( 'shell command execution' ), 'line' => 0 );
	};
	$in  = array(
		$mk( $pdir . 'libplug/lib/elfinder.php', 1 ),
		$mk( $pdir . 'libplug/lib/changed.php', 1 ),
		$mk( $pdir . 'libplug/lib/extra.php', 2 ),
		$mk( $pdir . 'premium/x.php', 1 ),
		array( 'path' => 'DB · wp_options → x', 'location' => 'db', 'score' => 5, 'severity' => 2, 'rules' => array( 'x' ), 'line' => 0 ),
		$mk( 'wp-content/themes/t/functions.php', 1 ),
	);
	$v   = $scanner->verify_plugin_findings( $in, time() + 60 );
	$out = array();
	foreach ( $v['findings'] as $f ) {
		$out[ $f['path'] ] = $f;
	}
	ok( ! isset( $out[ $pdir . 'libplug/lib/elfinder.php' ] ), 'a hit in a file identical to the official release is cleared' );
	ok( 1 === $v['summary']['cleared'] && array( 'libplug' ) === $v['summary']['verified_plugins'], 'summary counts the cleared file and the verified plugin' );
	ok( 2 === $out[ $pdir . 'libplug/lib/changed.php' ]['severity'] && 0 === strpos( $out[ $pdir . 'libplug/lib/changed.php' ]['rules'][0], 'Changed from the official libplug 1.0' ), 'a changed plugin file is raised to Critical' );
	ok( 0 === strpos( $out[ $pdir . 'libplug/lib/extra.php' ]['rules'][0], 'Not part of the official libplug 1.0' ), 'a file the release does not ship is labelled' );
	ok( 1 === $out[ $pdir . 'premium/x.php' ]['severity'] && false !== strpos( end( $out[ $pdir . 'premium/x.php' ]['rules'] ), 'not on WordPress.org' ), 'premium plugin keeps its verdict and says it cannot be verified' );
	ok( array( 'premium' ) === $v['summary']['unverifiable'], 'premium plugin listed as unverifiable' );
	ok( isset( $out['DB · wp_options → x'] ) && isset( $out['wp-content/themes/t/functions.php'] ), 'database and theme findings are untouched' );
	ok( 0 === $GLOBALS['http_calls'], 'cached checksums are used without a network request' );

	echo "\nOffline and out of time\n";
	unset( $GLOBALS['transients'][ 'securelite_plug_sums_' . md5( 'libplug|1.0' ) ] );
	$v = $scanner->verify_plugin_findings( $in, time() - 1 );
	ok( 0 === $GLOBALS['http_calls'], 'no download is attempted after the deadline' );
	ok( 6 === count( $v['findings'] ), 'unverified findings are kept, not dropped' );
	$v = $scanner->verify_plugin_findings( $in, time() + 60 );
	ok( 1 === $GLOBALS['http_calls'] && 6 === count( $v['findings'] ), 'a failed download keeps every finding' );
	ok( ! isset( $GLOBALS['transients'][ 'securelite_plug_sums_' . md5( 'libplug|1.0' ) ] ), 'a network failure is not cached as "no checksums"' );
	ok( false === CI::core_checksums() && 'none' === get_transient( 'securelite_core_sums_' . md5( '6.8.2|en_US' ) ), 'core checksums unavailable is reported and remembered for a day' );

	echo "\nVersion on disk vs the version PHP runs\n";
	put( 'wp-includes/version.php', "<?php\n\$wp_version = '7.1.3';\n\$wp_db_version = 1;\n" );
	ok( '7.1.3' === CI::disk_version( ABSPATH ), 'the version written in wp-includes/version.php is read from disk' );
	put( 'wp-includes/version.php', $core['wp-includes/version.php'] );
	ok( '6.8.2' === CI::disk_version( ABSPATH ), 'and follows the file' );
	ok( '' === CI::disk_version( ABSPATH . 'nowhere/' ), 'missing file gives an empty version' );

	echo "\nGenuine files of another release are not malware (the 271-file report)\n";
	// A newer release's files copied over this install: same paths, new content, plus new files.
	$newer = array(
		'wp-admin/tools.php'                    => "<?php\n// tools 7.1.3\n",
		'wp-admin/font-library.php'             => "<?php\n// font library\n",
		'wp-includes/php-ai-client/src/X.php'   => "<?php\nnamespace AI;\n",
	);
	$newsums = array();
	foreach ( $newer as $rel => $body ) {
		put( $rel, $body );
		$newsums[ $rel ] = md5( $body );
	}
	$cmp = CI::compare_core( ABSPATH, $sums );
	ok( in_array( 'wp-admin/font-library.php', $cmp['added'], true ) && in_array( 'wp-admin/tools.php', $cmp['modified'], true ), 'compared with 6.8.2 alone they look added / changed' );
	$cmp = CI::match_other_releases( $cmp, ABSPATH, array( '7.1.3' => $newsums ) );
	ok( 3 === count( $cmp['other_release']['7.1.3'] ), 'all three are recognised as genuine WordPress 7.1.3 files' );
	ok( ! in_array( 'wp-admin/tools.php', $cmp['modified'], true ) && ! in_array( 'wp-admin/font-library.php', $cmp['added'], true ), 'and leave the added / changed lists' );
	ok( 8 === count( $cmp['added'] ), 'the eight shells are still listed as added' );
	ok( in_array( 'db.php', $cmp['added_root'], true ), 'the root shell is still listed' );

	$tamper = 'wp-includes/php-ai-client/src/X.php';
	put( $tamper, "<?php\nnamespace AI;\n" . "@eval(\$_POST['x']);\n" );
	$cmp2 = CI::match_other_releases( CI::compare_core( ABSPATH, $sums ), ABSPATH, array( '7.1.3' => $newsums ) );
	ok( in_array( $tamper, $cmp2['added'], true ), 'a file at a genuine 7.1.3 path with altered content is NOT excused' );
	put( $tamper, $newer[ $tamper ] );

	echo "\nGrouped findings\n";
	$cmp['running'] = '6.8.2';
	$f   = $scanner->core_findings( $cmp, ABSPATH, '6.8.2' );
	$grp = array_values( array_filter( $f, function ( $x ) { return 0 === strpos( $x['path'], 'WordPress 7.1.3 files:' ); } ) );
	ok( 1 === count( $grp ) && 1 === $grp[0]['severity'], 'the 7.1.3 files become ONE Suspicious finding, not one Critical per file' );
	ok( false !== strpos( $grp[0]['rules'][0], 'update did not finish' ) && false !== strpos( $grp[0]['rules'][0], 'not malware' ), 'it says the update did not finish and that this is not malware' );
	$crit = count( array_filter( $f, function ( $x ) { return 2 === $x['severity']; } ) );
	ok( 10 === $crit, 'the 8 core shells and 2 root shells are still Critical' );

	$old           = $cmp;
	$old['other_release'] = array( '6.8.2' => array( 'wp-includes/SimplePie/src/Entities.php' ) );
	$f   = $scanner->core_findings( $old, ABSPATH, '7.1.3' );
	$grp = array_values( array_filter( $f, function ( $x ) { return 1 === $x['severity'] && false !== strpos( implode( '', $x['rules'] ), 'left over from WordPress 6.8.2' ); } ) );
	ok( 1 === count( $grp ) && 'wp-includes/SimplePie/src/Entities.php' === $grp[0]['path'], 'files of an OLDER release are described as left over, a single file by its own path' );

	$mism            = $cmp;
	$mism['running'] = '6.8.2';
	$f   = $scanner->core_findings( $mism, ABSPATH, '7.1.3' );
	$ver = array_values( array_filter( $f, function ( $x ) { return 'wp-includes/version.php' === $x['path']; } ) );
	ok( 1 === count( $ver ) && false !== strpos( $ver[0]['rules'][0], 'OPcache' ), 'disk 7.1.3 vs running 6.8.2 is reported once, naming OPcache' );
	$mism['running'] = '7.1.3';
	$f = $scanner->core_findings( $mism, ABSPATH, '7.1.3' );
	ok( 0 === count( array_filter( $f, function ( $x ) { return 'wp-includes/version.php' === $x['path']; } ) ), 'no version finding when they agree' );

	echo "\nWordPress's own list of removed files\n";
	put( 'wp-admin/includes/update-core.php', "<?php\nglobal \$_old_files;\n\$_old_files = array(\n\t// 2.0\n\t'wp-admin/import-b2.php',\n\t'wp-includes/js/tinymce/old.php',\n\t'wp-includes/SimplePie/src/Core.php',\n);\n\$_new_bundled_files = array( 'plugins/akismet/' => '2.0' );\n" );
	$o = CI::old_core_files( ABSPATH );
	ok( 3 === count( $o ) && isset( $o['wp-includes/SimplePie/src/Core.php'] ), 'the $_old_files list is read as text' );
	ok( ! isset( $o['plugins/akismet/'] ), 'nothing outside that list is picked up' );

	// Clean up the fake install.
	$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( ABSPATH, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::CHILD_FIRST );
	foreach ( $it as $f ) {
		$f->isDir() ? rmdir( $f->getPathname() ) : unlink( $f->getPathname() );
	}
	rmdir( ABSPATH );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
