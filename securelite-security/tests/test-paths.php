<?php
/**
 * Paths resolves every location from WordPress functions, so it must give the
 * right answer on installs that do not use the default layout:
 *   php tests/test-paths.php
 */

namespace {
	$tmp = str_replace( '\\', '/', sys_get_temp_dir() ) . '/sl-paths-' . bin2hex( random_bytes( 4 ) );
	define( 'ABSPATH', $tmp . '/site/' ); // Only for the stub's require guard; Paths never reads it.

	// Each scenario sets these; the stubs below answer from them.
	$GLOBALS['t'] = array();
	function t( $k ) { return $GLOBALS['t'][ $k ]; }
	function get_home_path() { return t( 'home_path' ); }
	function home_url( $p = '' ) { return t( 'home_url' ) . ltrim( $p, '/' ); }
	function site_url( $p = '' ) { return t( 'site_url' ) . ltrim( $p, '/' ); }
	function content_url( $p = '' ) { return t( 'content_url' ) . ( '' !== $p ? '/' . ltrim( $p, '/' ) : '' ); }
	function plugins_url() { return t( 'plugins_url' ); }
	function get_theme_root() { return t( 'theme_root' ); }
	function get_theme_root_uri() { return t( 'theme_root_uri' ); }
	function wp_get_mu_plugins() { $g = glob( t( 'mu' ) . '*.php' ); return is_array( $g ) ? $g : array(); }
	function wp_get_upload_dir() { return array( 'basedir' => t( 'uploads' ), 'baseurl' => '', 'error' => false ); }
	define( 'SECURELITE_FILE', $tmp . '/placeholder' );
	function plugin_dir_path( $f ) { return t( 'self' ); }

	require __DIR__ . '/wp-paths-stub.php';
	use SecureLite\Paths;

	$pass = 0; $fail = 0;
	function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }
	function touch_p( $p ) { if ( ! is_dir( dirname( $p ) ) ) { mkdir( dirname( $p ), 0777, true ); } file_put_contents( $p, "<?php\n" ); }

	/** A standard install rooted at $wp, content folder $content. */
	function install( $wp, $content ) {
		touch_p( $wp . 'wp-settings.php' );
		touch_p( $content . 'plugins/securelite-security/securelite-security.php' );
		@mkdir( $content . 'themes', 0777, true );
		@mkdir( $content . 'uploads', 0777, true );
		touch_p( $content . 'mu-plugins/loader.php' );
	}
	function scenario( array $t ) { $GLOBALS['t'] = $t; Paths::reset(); }

	/* ------------------------------------------------------------ standard */

	echo "\nDefault layout\n";
	$wp = $tmp . '/site/';
	install( $wp, $wp . 'wp-content/' );
	touch_p( $wp . 'wp-config.php' );
	scenario( array(
		'home_path' => $wp, 'home_url' => 'https://example.test/', 'site_url' => 'https://example.test/',
		'content_url' => 'https://example.test/wp-content', 'plugins_url' => 'https://example.test/wp-content/plugins',
		'theme_root' => $wp . 'wp-content/themes', 'theme_root_uri' => 'https://example.test/wp-content/themes',
		'mu' => $wp . 'wp-content/mu-plugins/', 'uploads' => $wp . 'wp-content/uploads',
		'self' => $wp . 'wp-content/plugins/securelite-security/',
	) );
	ok( $wp === Paths::wordpress(), 'WordPress folder is the home folder' );
	ok( $wp . 'wp-config.php' === Paths::wp_config(), 'wp-config.php found beside wp-settings.php' );
	ok( $wp . 'wp-content/' === Paths::content(), 'content folder found' );
	ok( $wp . 'wp-content/plugins/' === Paths::plugins(), 'plugins folder found' );
	ok( $wp . 'wp-content/mu-plugins/' === Paths::mu_plugins(), 'mu-plugins folder found from its files' );
	ok( $wp . 'wp-content/uploads/' === Paths::uploads(), 'uploads folder found' );
	ok( 'wp-content/plugins/x/y.php' === Paths::relative( $wp . 'wp-content/plugins/x/y.php' ), 'relative() strips the WordPress folder' );
	ok( $wp . 'wp-content/plugins/x/y.php' === Paths::absolute( 'wp-content/plugins/x/y.php' ), 'absolute() puts it back' );
	ok( '/elsewhere/a.php' === Paths::absolute( '/elsewhere/a.php' ), 'absolute() leaves an absolute path alone' );
	ok( 'C:/xampp/a.php' === Paths::absolute( 'C:\\xampp\\a.php' ), 'including a Windows drive path' );
	ok( Paths::is_inside( $wp . 'wp-content/plugins/a.php', $wp . 'wp-content/plugins' ), 'is_inside() matches a child' );
	ok( ! Paths::is_inside( $wp . 'wp-content/plugins-old/a.php', $wp . 'wp-content/plugins' ), 'but not a sibling sharing the prefix' );
	ok( ! Paths::is_inside( $wp . 'a.php', '' ), 'and nothing is inside an unknown folder' );
	ok( array( $wp . 'wp-content/' ) === Paths::content_roots(), 'the scan walks the content folder' );

	echo "\nwp-config.php one level above\n";
	unlink( $wp . 'wp-config.php' );
	touch_p( $tmp . '/wp-config.php' );
	scenario( $GLOBALS['t'] );
	ok( $tmp . '/wp-config.php' === Paths::wp_config(), 'found one level up' );
	touch_p( $tmp . '/wp-settings.php' );
	scenario( $GLOBALS['t'] );
	ok( '' === Paths::wp_config(), 'unless that folder is another WordPress install' );
	unlink( $tmp . '/wp-settings.php' );
	unlink( $tmp . '/wp-config.php' );

	/* ------------------------------------------------- own subdirectory */

	echo "\nWordPress in its own subdirectory\n";
	$home = $tmp . '/sub/';
	$wp   = $home . 'wp/';
	install( $wp, $wp . 'wp-content/' );
	touch_p( $home . 'index.php' );
	touch_p( $wp . 'wp-config.php' );
	scenario( array(
		'home_path' => $home, 'home_url' => 'https://example.test/', 'site_url' => 'https://example.test/wp/',
		'content_url' => 'https://example.test/wp/wp-content', 'plugins_url' => 'https://example.test/wp/wp-content/plugins',
		'theme_root' => $wp . 'wp-content/themes', 'theme_root_uri' => 'https://example.test/wp/wp-content/themes',
		'mu' => $wp . 'wp-content/mu-plugins/', 'uploads' => $wp . 'wp-content/uploads',
		'self' => $wp . 'wp-content/plugins/securelite-security/',
	) );
	ok( $home === Paths::home(), 'home folder is where index.php is' );
	ok( $wp === Paths::wordpress(), 'WordPress folder is the subdirectory' );
	ok( $wp . 'wp-config.php' === Paths::wp_config(), 'wp-config.php found in the subdirectory' );

	echo "\n... where get_home_path() is wrong (CLI) the WordPress folder still resolves\n";
	touch_p( $wp . 'wp-includes/class-wp.php' );
	file_put_contents( $wp . 'wp-includes/class-wp.php', "<?php\nclass WP {}\n" );
	require $wp . 'wp-includes/class-wp.php';
	$GLOBALS['t']['home_path'] = '/usr/local/bin/';
	scenario( $GLOBALS['t'] );
	ok( $wp === Paths::wordpress(), 'taken from where WordPress\'s own class-wp.php lives' );

	/* --------------------------------------------------- moved content */

	echo "\nContent folder moved out of the WordPress folder\n";
	$wp      = $tmp . '/moved/wp/';
	$content = $tmp . '/moved/app/';
	install( $wp, $content );
	scenario( array(
		'home_path' => $wp, 'home_url' => 'https://example.test/', 'site_url' => 'https://example.test/',
		'content_url' => 'https://example.test/app', 'plugins_url' => 'https://example.test/app/plugins',
		'theme_root' => $content . 'themes', 'theme_root_uri' => 'https://example.test/app/themes',
		'mu' => $content . 'mu-plugins/', 'uploads' => $content . 'uploads',
		'self' => $content . 'plugins/securelite-security/',
	) );
	ok( $content === Paths::content(), 'content folder found from the plugins folder' );
	ok( $content . 'plugins/' === Paths::plugins(), 'plugins folder found' );
	ok( $content . 'plugins/x.php' === Paths::relative( $content . 'plugins/x.php' ), 'a path outside the WordPress folder stays absolute' );

	echo "\nPlugins folder moved away from the content folder too\n";
	$plugins = $tmp . '/moved/ext/';
	install( $wp, $content );
	touch_p( $plugins . 'securelite-security/securelite-security.php' );
	$GLOBALS['t']['plugins_url'] = 'https://example.test/ext';
	$GLOBALS['t']['self']        = $plugins . 'securelite-security/';
	scenario( $GLOBALS['t'] );
	ok( $content === Paths::content(), 'content folder found from the themes folder instead' );
	ok( $plugins === Paths::plugins(), 'plugins folder found where it is' );

	echo "\nNothing to go on\n";
	$GLOBALS['t']['theme_root_uri'] = 'https://cdn.example.test/themes';
	$GLOBALS['t']['content_url']    = 'https://cdn.example.test/app';
	scenario( $GLOBALS['t'] );
	ok( '' === Paths::content(), 'content folder is reported unknown rather than guessed' );
	$roots = Paths::content_roots();
	ok( in_array( $plugins, $roots, true ) && in_array( $content . 'themes/', $roots, true ) && in_array( $content . 'uploads/', $roots, true ), 'the scan falls back to the plugins, themes and uploads folders' );

	exec( 'rm -rf ' . escapeshellarg( $tmp ) );
	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
