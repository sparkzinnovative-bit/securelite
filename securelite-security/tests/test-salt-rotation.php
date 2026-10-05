<?php
/**
 * Regenerate keys and salts must never corrupt wp-config.php.
 *
 * Regression: the replacement used a preg_replace replacement STRING, where
 * "$1" in a generated key is a back-reference. A key containing "$" + digit
 * spliced a quote into wp-config.php — a parse error on every request.
 *
 * Run: php tests/test-salt-rotation.php
 */
namespace {
	define( 'ABSPATH', sys_get_temp_dir() . '/sl-salt-' . bin2hex( random_bytes( 4 ) ) . '/' );
	mkdir( ABSPATH, 0777, true );
	define( 'WP_CONTENT_DIR', ABSPATH . 'wp-content' );

	$GLOBALS['next_pw'] = array();
	function wp_generate_password( $len = 12, $special = true, $extra = false ) {
		if ( ! empty( $GLOBALS['next_pw'] ) ) {
			return array_shift( $GLOBALS['next_pw'] );
		}
		$chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()';
		$o = '';
		for ( $i = 0; $i < $len; $i++ ) { $o .= $chars[ random_int( 0, strlen( $chars ) - 1 ) ]; }
		return $o;
	}
	function __( $s, $d = null ) { return $s; }
	function is_wp_error( $t ) { return $t instanceof WP_Error; }
	function add_action() {}
	class WP_Error {
		public $code; public $msg;
		public function __construct( $c = '', $m = '' ) { $this->code = $c; $this->msg = $m; }
		public function get_error_message() { return $this->msg; }
	}
}
namespace SecureLite {
	class Queue { public static function add() {} }
	class State { public static function get( $k, $d = null ) { return $d; } public static function set() {} public static function delete() {} }
}
namespace {
	require __DIR__ . '/../includes/class-hardening.php';
	require __DIR__ . '/../includes/class-post-hack.php';

	$pass = 0; $fail = 0;
	function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }
	function parses( $c ) { try { token_get_all( $c, TOKEN_PARSE ); return true; } catch ( ParseError $e ) { return false; } }

	$keys = array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT' );
	$cfg  = "<?php\ndefine( 'DB_PASSWORD', 'hunter2' );\n";
	foreach ( $keys as $k ) { $cfg .= "define( '$k', 'put your unique phrase here' );\n"; }
	$cfg .= "\n/* That's all, stop editing! */\nrequire_once ABSPATH . 'wp-settings.php';\n";

	echo "\nKeys containing back-reference sequences\n";
	$GLOBALS['next_pw'] = array( 'ab$1cd', 'x$2y', '${1}z', '\\1q', 'a$0b', '$$$', '\\\\', 'p$9' );
	list( $out, $n ) = SecureLite\Post_Hack::rotate_salts( $cfg );
	ok( 8 === $n, 'all eight defines rotated' );
	ok( parses( $out ), 'result still parses as PHP' );
	ok( false !== strpos( $out, "define( 'AUTH_KEY', 'ab\$1cd' );" ), 'a "$1" in a key is written literally' );
	ok( false !== strpos( $out, "define( 'NONCE_SALT', 'p\$9' );" ), 'a "$9" in a key is written literally' );
	ok( false !== strpos( $out, "'hunter2'" ) && false !== strpos( $out, 'wp-settings.php' ), 'nothing else in the file changes' );

	echo "\nRandom keys, 2000 rotations\n";
	$bad = 0;
	for ( $i = 0; $i < 2000; $i++ ) {
		list( $o ) = SecureLite\Post_Hack::rotate_salts( $cfg );
		if ( ! parses( $o ) ) { $bad++; }
	}
	ok( 0 === $bad, "every rotation parses ($bad bad)" );

	echo "\nwrite_config() refuses a file that would not parse\n";
	$path = ABSPATH . 'wp-config.php';
	file_put_contents( $path, $cfg );
	$broken = str_replace( "'put your unique phrase here' );\ndefine( 'SECURE_AUTH_KEY'", "'ab'cd' );\ndefine( 'SECURE_AUTH_KEY'", $cfg );
	$r = SecureLite\Hardening::write_config( $path, $cfg, $broken );
	ok( is_wp_error( $r ) && 'unsafe' === $r->code, 'syntax error refused' );
	ok( file_get_contents( $path ) === $cfg, 'file untouched' );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
