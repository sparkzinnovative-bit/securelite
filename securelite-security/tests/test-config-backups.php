<?php
namespace {
	$root = sys_get_temp_dir() . '/slt-' . bin2hex( random_bytes( 4 ) );
	mkdir( $root . '/wp/wp-content', 0777, true );

	define( 'ABSPATH', $root . '/wp/' );
	define( 'WP_CONTENT_DIR', $root . '/wp/wp-content' );
	define( 'MINUTE_IN_SECONDS', 60 );

	function trailingslashit( $s ) { return rtrim( $s, '/\\' ) . '/'; }
	function wp_mkdir_p( $d ) { return is_dir( $d ) || mkdir( $d, 0777, true ); }
	function sanitize_file_name( $n ) { return preg_replace( '/[^A-Za-z0-9._-]/', '-', $n ); }
	function __( $s, $d = null ) { return $s; }
	function is_wp_error( $t ) { return $t instanceof WP_Error; }
	function esc_html__( $s, $d = null ) { return $s; }
	function add_action() {}
	function current_user_can() { return true; }
	function wp_get_upload_dir() { return array( 'basedir' => WP_CONTENT_DIR . '/uploads', 'baseurl' => 'http://example.test/wp-content/uploads', 'error' => false ); }
	function wp_is_writable( $p ) { return is_writable( $p ); }
	function set_transient() {}
	function wp_safe_redirect() {}
	function admin_url( $p = '' ) { return '/wp-admin/' . $p; }
	function add_query_arg() { return ''; }
	function check_admin_referer() {}
	function wp_die() {}
	function get_option( $k, $d = array() ) { return $d; }
	function update_option() {}
	function preg_quote_stub() {}

	class WP_Error {
		public $code;
		public function __construct( $c = '', $m = '' ) { $this->code = $c; $this->msg = $m; }
		public function get_error_message() { return $this->msg; }
	}
}

namespace SecureLite {
	class Queue { public static function add( $t, $p = array(), $s = 0 ) {} }
	class State { public static function set( $k, $v ) {} public static function delete( $k ) {} public static function get( $k, $d = null ) { return $d; } }
	class Posture { public function run_scan() {} }
}

namespace {
	require __DIR__ . '/../includes/class-hardening.php';

	$pass = 0; $fail = 0;
	function ok( $c, $l ) {
		global $pass, $fail;
		if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; }
	}

	$h   = new SecureLite\Hardening();
	$cfg = ABSPATH . 'wp-config.php';
	$base = "<?php\ndefine( 'DB_PASSWORD', 'hunter2' );\ndefine( 'AUTH_KEY', 'k' );\n\n/* That's all, stop editing! */\nrequire_once ABSPATH . 'wp-settings.php';\n";
	file_put_contents( $cfg, $base );

	function copies() {
		$n  = 0;
		$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( dirname( ABSPATH ), FilesystemIterator::SKIP_DOTS ) );
		foreach ( $it as $f ) {
			if ( $f->isFile() && 'wp-config.php' !== $f->getFilename() ) {
				$c = (string) file_get_contents( $f->getPathname() );
				$d = @gzdecode( $c );
				if ( false !== strpos( $c, 'hunter2' ) || ( false !== $d && false !== strpos( $d, 'hunter2' ) ) ) {
					$n++;
				}
			}
		}
		return $n;
	}

	echo "\nwp-config.php is edited in place and never copied\n";
	ok( true === $h->define_in_wp_config( 'DISALLOW_FILE_EDIT', true ), 'define written' );
	ok( false !== strpos( file_get_contents( $cfg ), "define( 'DISALLOW_FILE_EDIT', true );" ), 'define is in the file' );
	ok( 0 === copies(), 'no copy of wp-config.php exists anywhere under the site' );
	ok( ! is_dir( WP_CONTENT_DIR . '/uploads/securelite-security/backups' ), 'no backup folder is created' );
	ok( ! is_dir( WP_CONTENT_DIR . '/securelite-backups' ), 'nothing under wp-content either' );

	echo "\nwrite_config() safety\n";
	$before = file_get_contents( $cfg );
	$r = SecureLite\Hardening::write_config( $cfg, $before, '' );
	ok( is_wp_error( $r ) && 'unsafe' === $r->code, 'refuses an empty file' );
	$r = SecureLite\Hardening::write_config( $cfg, $before, "define( 'X', 1 );\n" . $before );
	ok( is_wp_error( $r ), 'refuses content that no longer starts with <?php' );
	$r = SecureLite\Hardening::write_config( $cfg, $before, str_replace( "require_once ABSPATH . 'wp-settings.php';", '', $before ) );
	ok( is_wp_error( $r ), 'refuses content that drops the wp-settings.php bootstrap' );
	ok( file_get_contents( $cfg ) === $before, 'and the file is untouched after every refusal' );
	ok( true === SecureLite\Hardening::write_config( $cfg, $before, $before . "// ok\n" ), 'a sane change is written' );
	file_put_contents( $cfg, $base );

	echo "\nCopies left by earlier versions are removed\n";
	$legacy = array(
		ABSPATH . 'wp-config.php.securelite-bak-20260907120000',
		ABSPATH . 'wp-config.php.securelite-bak-20260908130000',
	);
	foreach ( $legacy as $l ) { file_put_contents( $l, "<?php // hunter2\n" ); }
	$old = WP_CONTENT_DIR . '/securelite-backups';
	mkdir( $old );
	file_put_contents( $old . '/wp-config.php-20260929-120000-0123456789abcdef.bak', "<?php define( 'DB_PASSWORD', 'hunter2' );\n" );
	file_put_contents( $old . '/.htaccess', "Require all denied\n" );
	$up = WP_CONTENT_DIR . '/uploads/securelite-security/backups';
	mkdir( $up, 0777, true );
	file_put_contents( $up . '/wp-config-php-20261005-090556-33479be112739cc8.bak.gz', gzencode( "<?php define( 'DB_PASSWORD', 'hunter2' );\n" ) );
	file_put_contents( $up . '/index.php', "<?php\n" );
	ok( 4 === copies(), 'setup: four legacy copies exist (got ' . copies() . ')' );
	SecureLite\Hardening::cleanup_legacy_backups();
	ok( 0 === copies(), 'all legacy copies are gone' );
	ok( ! is_dir( $old ) && ! is_dir( $up ), 'both legacy backup folders are removed' );
	ok( file_get_contents( $cfg ) === $base, 'wp-config.php itself is untouched by the cleanup' );
	ok( 0 === SecureLite\Hardening::cleanup_legacy_backups(), 'cleanup is safe to run again' );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
