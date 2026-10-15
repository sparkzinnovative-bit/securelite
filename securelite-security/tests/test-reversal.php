<?php
/**
 * Standalone harness for Reversal — what deactivation and uninstall hand back.
 *
 * This one writes real files into a throwaway directory rather than stubbing
 * the filesystem, because the part worth testing IS the file editing: getting a
 * wp-config.php rewrite wrong is how a security plugin takes a site down.
 *
 *   php tests/test-reversal.php
 */

namespace {
	$root = sys_get_temp_dir() . '/sl-reversal-' . bin2hex( random_bytes( 4 ) );
	mkdir( $root . '/wp-content/uploads', 0777, true );

	define( 'ABSPATH', $root . '/' );
	define( 'WP_CONTENT_DIR', $root . '/wp-content' );
	define( 'MINUTE_IN_SECONDS', 60 );

	$GLOBALS['opts']  = array();
	$GLOBALS['state'] = array();

	function securelite_setting( $k, $d = null ) { return isset( $GLOBALS['opts'][ $k ] ) ? $GLOBALS['opts'][ $k ] : $d; }
	function trailingslashit( $p ) { return rtrim( (string) $p, '/\\' ) . '/'; }
	function wp_mkdir_p( $d ) { return is_dir( $d ) || mkdir( $d, 0777, true ); }
	function sanitize_file_name( $n ) { return preg_replace( '/[^A-Za-z0-9._-]/', '-', (string) $n ); }
	function wp_get_upload_dir() { return array( 'basedir' => WP_CONTENT_DIR . '/uploads', 'baseurl' => 'http://example.test/wp-content/uploads', 'error' => false ); }
	function wp_is_writable( $p ) { return is_writable( $p ); }
	function __( $s, $d = null ) { return $s; }
	function update_option( $k, $v, $a = null ) { $GLOBALS['options'][ $k ] = $v; return true; }
	function get_option( $k, $d = '' ) { return isset( $GLOBALS['options'][ $k ] ) ? $GLOBALS['options'][ $k ] : $d; }
	function is_wp_error( $t ) { return $t instanceof WP_Error; }

	class WP_Error {
		public $code; public $message;
		public function __construct( $c = '', $m = '' ) { $this->code = $c; $this->message = $m; }
		public function get_error_message() { return $this->message; }
		public function get_error_code() { return $this->code; }
	}

	/** Simplified stand-in for WordPress's own marker writer. */
	function insert_with_markers( $file, $marker, $lines ) {
		$existing = file_exists( $file ) ? file_get_contents( $file ) : '';
		$existing = preg_replace(
			'/# BEGIN ' . preg_quote( $marker, '/' ) . '.*?# END ' . preg_quote( $marker, '/' ) . '\r?\n?/s',
			'',
			$existing
		);
		// Like WordPress: an emptied block keeps its BEGIN/END lines and the
		// "dynamically generated" comment. An earlier stub dropped the block
		// entirely, which is how an empty shell passed for protection.
		$comment  = "# The directives (lines) between \"BEGIN $marker\" and \"END $marker\" are\n# dynamically generated, and should only be modified via WordPress filters.\n# Any changes to the directives between these markers will be overwritten.";
		$block    = "\n# BEGIN $marker\n" . $comment . ( empty( $lines ) ? '' : "\n" . implode( "\n", $lines ) ) . "\n# END $marker";
		$existing = $block . "\n" . $existing;
		return false !== file_put_contents( $file, $existing );
	}
}

namespace SecureLite {
	class State {
		public static function get( $k, $d = null ) { return isset( $GLOBALS['state'][ $k ] ) ? $GLOBALS['state'][ $k ] : $d; }
		public static function set( $k, $v ) { $GLOBALS['state'][ $k ] = $v; }
		public static function delete( $k ) { unset( $GLOBALS['state'][ $k ] ); }
	}
	class Queue {
		public static function add( $t, $d = array(), $s = 1 ) {}
	}
}

namespace {
	require __DIR__ . '/wp-paths-stub.php';
	require __DIR__ . '/../includes/class-hardening.php';
	require __DIR__ . '/../includes/class-reversal.php';

	$pass = 0; $fail = 0;
	function ok( $c, $l ) {
		global $pass, $fail;
		if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; }
	}

	function config_path() { return ABSPATH . 'wp-config.php'; }
	function config() { return file_get_contents( config_path() ); }
	function uploads_htaccess() { return WP_CONTENT_DIR . '/uploads/.htaccess'; }

	function reset_all( $config_body = null ) {
		$GLOBALS['state']   = array();
		$GLOBALS['options'] = array();
		$GLOBALS['opts']    = array( 'allow_file_edit' => 0, 'revert_on_deactivate' => 1 );

		if ( null === $config_body ) {
			$config_body = "<?php\ndefine( 'DB_NAME', 'wp' );\ndefine( 'DB_PASSWORD', 'hunter2' );\n\n/* That's all, stop editing! */\nrequire_once ABSPATH . 'wp-settings.php';\n";
		}
		file_put_contents( config_path(), $config_body );
		@unlink( uploads_htaccess() );

	}

	$h = new SecureLite\Hardening();

	/* ------------------------------------------------------- we added it */

	echo "\nA define SecureLite added itself\n";
	reset_all();
	$before = config();
	ok( true === $h->define_in_wp_config( 'DISALLOW_FILE_EDIT', true ), 'the define is written' );
	ok( false !== strpos( config(), "define( 'DISALLOW_FILE_EDIT', true );" ), 'and it is in the file' );
	ok( isset( $GLOBALS['state']['wpconfig_owned_disallow_file_edit'] ), 'ownership is recorded' );
	ok( ! isset( $GLOBALS['state']['wpconfig_prior_disallow_file_edit'] ), 'no prior value is recorded, because there was none' );

	$res = SecureLite\Reversal::revert_all( 'deactivate' );
	ok( in_array( 'DISALLOW_FILE_EDIT', $res['reverted'], true ), 'reversal reports the define' );
	ok( false === strpos( config(), 'DISALLOW_FILE_EDIT' ), 'the line is gone entirely' );
	ok( false !== strpos( config(), "define( 'DB_PASSWORD', 'hunter2' );" ), 'the rest of wp-config.php is untouched' );
	ok( false !== strpos( config(), "stop editing" ), 'including the marker we inserted before' );

	echo "\nAn install/remove cycle does not grow the file\n";
	reset_all();
	$clean = config();
	for ( $i = 0; $i < 5; $i++ ) {
		$h->define_in_wp_config( 'DISALLOW_FILE_EDIT', true );
		SecureLite\Reversal::revert_all( 'deactivate' );
	}
	ok( config() === $clean, 'five install/deactivate cycles leave the file byte-identical' );

	/* ---------------------------------------------------- it was already there */

	echo "\nA define that was already in the file\n";
	$theirs = "<?php\ndefine( 'DB_NAME', 'wp' );\ndefine(\"DISALLOW_FILE_EDIT\", FALSE);\n\n/* That's all, stop editing! */\n";
	reset_all( $theirs );
	ok( true === $h->define_in_wp_config( 'DISALLOW_FILE_EDIT', true ), 'SecureLite may change it' );
	ok( false !== strpos( config(), "define( 'DISALLOW_FILE_EDIT', true );" ), 'the value is now ours' );
	ok( 'define("DISALLOW_FILE_EDIT", FALSE);' === $GLOBALS['state']['wpconfig_prior_disallow_file_edit'], 'the original statement is recorded verbatim, quoting and all' );
	ok( ! isset( $GLOBALS['state']['wpconfig_owned_disallow_file_edit'] ), 'and we do not claim to own it' );

	SecureLite\Reversal::revert_all( 'deactivate' );
	ok( config() === $theirs, 'reversal restores the file exactly as the site owner had it' );

	echo "\nToggling repeatedly does not overwrite the original\n";
	reset_all( $theirs );
	$h->define_in_wp_config( 'DISALLOW_FILE_EDIT', true );
	$h->define_in_wp_config( 'DISALLOW_FILE_EDIT', false );
	$h->define_in_wp_config( 'DISALLOW_FILE_EDIT', true );
	ok( 'define("DISALLOW_FILE_EDIT", FALSE);' === $GLOBALS['state']['wpconfig_prior_disallow_file_edit'], 'the FIRST value seen is still the recorded one' );
	SecureLite\Reversal::revert_all( 'deactivate' );
	ok( config() === $theirs, 'and it is what comes back' );

	/* ----------------------------------------------------- not ours at all */

	echo "\nA define we never touched\n";
	reset_all( $theirs );
	$res = SecureLite\Reversal::revert_all( 'deactivate' );
	ok( config() === $theirs, 'is left exactly alone' );
	ok( ! in_array( 'DISALLOW_FILE_EDIT', $res['reverted'], true ), 'and is not claimed as reverted' );

	echo "\nA define inside another plugin's block\n";
	$foreign = "<?php\n// BEGIN Other Security Plugin\ndefine( 'DISALLOW_FILE_EDIT', true );\n// END Other Security Plugin\n";
	reset_all( $foreign );
	$r = $h->define_in_wp_config( 'DISALLOW_FILE_EDIT', false );
	ok( is_wp_error( $r ) && 'foreign' === $r->get_error_code(), 'is refused rather than fought over' );
	ok( config() === $foreign, 'and the file is not written at all' );
	SecureLite\Reversal::revert_all( 'deactivate' );
	ok( config() === $foreign, 'deactivation leaves it alone too' );

	/* ------------------------------------------------------------ uploads */

	echo "\nThe uploads .htaccess is read, never written\n";
	reset_all();
	$owner_rules = "# a rule the host put here\nSetEnv X 1\n" . implode( "\n", $h->rules() ) . "\n";
	file_put_contents( uploads_htaccess(), $owner_rules );
	ok( $h->is_protected(), 'a pasted SecureLite rule reads as protected' );
	SecureLite\Reversal::revert_all( 'deactivate' );
	ok( file_get_contents( uploads_htaccess() ) === $owner_rules, 'deactivation leaves the file byte for byte as it was' );
	SecureLite\Reversal::revert_all( 'uninstall' );
	ok( file_get_contents( uploads_htaccess() ) === $owner_rules, 'and so does uninstall' );
	ok( ! method_exists( $h, 'apply' ) && ! method_exists( $h, 'revert' ), 'Hardening has no way to write it' );

	echo "\nWhat counts as a rule refusing PHP\n";
	ok( ! SecureLite\Hardening::denies_php( "\n# BEGIN SecureLite Uploads Protection\n# Any changes to the directives between these markers will be overwritten.\n# END SecureLite Uploads Protection" ), 'markers with no rule inside are not protection' );
	ok( ! SecureLite\Hardening::denies_php( "# <FilesMatch \"\\.php$\">\n# Require all denied\n# </FilesMatch>\n" ), 'a commented-out rule is not protection' );
	ok( SecureLite\Hardening::denies_php( "<Files *.php>\ndeny from all\n</Files>\n" ), 'a host\'s <Files *.php> deny counts' );
	ok( SecureLite\Hardening::denies_php( "<FilesMatch \"\\.(php|phtml)$\">\n  Require all denied\n</FilesMatch>" ), 'a FilesMatch with Require all denied counts' );
	ok( SecureLite\Hardening::denies_php( "php_flag engine off\n" ), 'php_flag engine off counts' );
	ok( ! SecureLite\Hardening::denies_php( "<FilesMatch \"\\.(jpg|png)$\">\n  Require all denied\n</FilesMatch>" ), 'a deny for other file types does not' );

	/* ------------------------------------------------ deactivate/reactivate */

	echo "\nDeactivate, then activate again\n";
	reset_all();
	$h->define_in_wp_config( 'DISALLOW_FILE_EDIT', true );

	SecureLite\Reversal::revert_all( 'deactivate' );
	ok( false === strpos( config(), 'DISALLOW_FILE_EDIT' ), 'deactivation hands back the define' );
	ok( 1 === count( (array) $GLOBALS['state'][ SecureLite\Reversal::PENDING ] ), 'it is queued to come back' );
	ok( 1 === count( (array) get_option( SecureLite\Reversal::NOTICE_OPTION, array() ) ), 'and the notice knows what to say' );

	$restored = SecureLite\Reversal::reapply_pending();
	ok( array( 'DISALLOW_FILE_EDIT' ) === $restored, 'activation restores it' );
	ok( false !== strpos( config(), "define( 'DISALLOW_FILE_EDIT', true );" ), 'the define is back, matching the saved setting' );
	ok( ! isset( $GLOBALS['state'][ SecureLite\Reversal::PENDING ] ), 'and the queue is cleared, so it does not run again' );

	echo "\nA restore queued by 0.2.11 for the uploads rule is ignored\n";
	reset_all();
	$GLOBALS['state'][ SecureLite\Reversal::PENDING ] = array( 'uploads_htaccess' );
	ok( array() === SecureLite\Reversal::reapply_pending(), 'nothing is restored' );
	ok( ! file_exists( uploads_htaccess() ), 'and no .htaccess is written' );

	echo "\nThe restored define follows the setting, not a stale memory\n";
	reset_all();
	$h->define_in_wp_config( 'DISALLOW_FILE_EDIT', true );
	SecureLite\Reversal::revert_all( 'deactivate' );
	$GLOBALS['opts']['allow_file_edit'] = 1;   // admin changed their mind while it was off
	SecureLite\Reversal::reapply_pending();
	ok( false !== strpos( config(), "define( 'DISALLOW_FILE_EDIT', false );" ), 'the value comes from the setting' );

	echo "\nUninstall does not leave a restore queued\n";
	reset_all();
	$h->define_in_wp_config( 'DISALLOW_FILE_EDIT', true );
	SecureLite\Reversal::revert_all( 'uninstall' );
	ok( false === strpos( config(), 'DISALLOW_FILE_EDIT' ), 'uninstall reverts' );
	ok( ! isset( $GLOBALS['state'][ SecureLite\Reversal::PENDING ] ), 'and queues nothing, because nothing is coming back' );


	if ( ! function_exists( 'config_copies' ) ) {
		/** Files anywhere under the site, other than wp-config.php itself, holding wp-config contents. */
		function config_copies() {
			$n  = 0;
			$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( rtrim( ABSPATH, "/" ), FilesystemIterator::SKIP_DOTS ) );
			foreach ( $it as $f ) {
				if ( $f->isFile() && 'wp-config.php' !== $f->getFilename() ) {
					$c = (string) file_get_contents( $f->getPathname() );
					$d = @gzdecode( $c );
					if ( false !== strpos( $c, 'DB_PASSWORD' ) || ( false !== $d && false !== strpos( $d, 'DB_PASSWORD' ) ) ) {
						$n++;
					}
				}
			}
			return $n;
		}
	}
	echo "\nwp-config.php is never copied\n";
	reset_all();
	$h->define_in_wp_config( 'DISALLOW_FILE_EDIT', true );
	ok( 0 === config_copies(), 'writing the define leaves no copy of wp-config.php anywhere' );
	ok( false !== strpos( file_get_contents( config_path() ), 'DISALLOW_FILE_EDIT' ), 'and the define landed' );
	SecureLite\Reversal::revert_all( 'deactivate' );
	ok( 0 === config_copies(), 'neither does taking it away' );

	/* -------------------------------------------------------------- cleanup */

	foreach ( array_reverse( (array) glob( ABSPATH . '{,.}*', GLOB_BRACE | GLOB_MARK ) ) as $p ) {
		// Best-effort only; this is a temp directory.
	}
	exec( 'rm -rf ' . escapeshellarg( rtrim( ABSPATH, '/' ) ) );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
