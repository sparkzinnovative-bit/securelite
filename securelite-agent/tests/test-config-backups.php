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
	function wp_get_upload_dir() { return array( 'basedir' => WP_CONTENT_DIR . '/uploads' ); }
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
	file_put_contents( $cfg, "<?php\ndefine( 'DB_PASSWORD', 'hunter2' );\n" );

	echo "\nSL-01 — wp-config backups must not be web-reachable\n";

	$dir = $h->backup_dir();
	ok( is_string( $dir ) && is_dir( $dir ), 'backup directory is created' );
	ok( 0 === strpos( $dir, WP_CONTENT_DIR ), 'backup directory lives under wp-content, not the web root' );
	ok( file_exists( $dir . '/index.php' ), 'index.php silence file written' );
	ok( file_exists( $dir . '/.htaccess' ), '.htaccess written' );
	$ht = file_get_contents( $dir . '/.htaccess' );
	ok( false !== strpos( $ht, 'Require all denied' ) && false !== strpos( $ht, 'Deny from all' ), '.htaccess denies on both Apache 2.2 and 2.4' );

	$made = $h->write_backup( $cfg );
	ok( is_string( $made ) && file_exists( $made ), 'backup is written' );
	ok( false === strpos( $made, ABSPATH . 'wp-config.php.' ), 'backup is NOT written beside wp-config.php' );
	ok( (bool) preg_match( '/wp-config\.php-\d{8}-\d{6}-[0-9a-f]{16}\.bak$/', $made ), 'filename carries 64 bits of randomness' );
	ok( false !== strpos( file_get_contents( $made ), 'hunter2' ), 'backup actually contains the file' );

	// Pruning.
	for ( $i = 0; $i < 6; $i++ ) {
		$h->write_backup( $cfg );
		usleep( 1100000 / 6 );
	}
	$kept = glob( $dir . '/*.bak' );
	ok( count( $kept ) <= 3, 'no more than 3 backups are retained (got ' . count( $kept ) . ')' );

	// Legacy cleanup.
	$legacy = array(
		ABSPATH . 'wp-config.php.securelite-bak-20260907120000',
		ABSPATH . 'wp-config.php.securelite-bak-20260908130000',
	);
	foreach ( $legacy as $l ) { file_put_contents( $l, "<?php // exposed\n" ); }
	$removed = SecureLite\Hardening::cleanup_legacy_backups();
	ok( 2 === $removed, 'legacy web-root backups are counted and removed' );
	ok( ! file_exists( $legacy[0] ) && ! file_exists( $legacy[1] ), 'legacy backups are gone from the web root' );
	ok( file_exists( $cfg ), 'wp-config.php itself is untouched by the cleanup' );
	ok( 0 === SecureLite\Hardening::cleanup_legacy_backups(), 'cleanup is safe to run again' );

	// Refusal path: no backup possible => no write.
	$ro = $root . '/wp2';
	mkdir( $ro, 0777, true );
	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
