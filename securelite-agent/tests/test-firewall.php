<?php
/**
 * SL-08 harness: the firewall must stop attacks from strangers without
 * refusing an editor's post that merely talks about attack syntax.
 *
 * Exercises the real Firewall::scan() through reflection with a minimal
 * WordPress surface stubbed in. Run: php tests/test-firewall.php
 */
namespace {
define( 'ABSPATH', __DIR__ . '/' );

$GLOBALS['caps']     = array();
$GLOBALS['is_admin'] = false;
$GLOBALS['user']     = null;

function add_action() {}
function wp_unslash( $v ) { return $v; }
function sanitize_text_field( $s ) { return trim( (string) $s ); }
function sanitize_key( $s ) { return strtolower( preg_replace( '/[^a-z0-9_\-]/i', '', (string) $s ) ); }
function securelite_setting( $k, $d = null ) { return $d; }
function securelite_user_agent() { return 'test'; }
function securelite_client_ip() { return '203.0.113.9'; }
function current_user_can( $cap ) { return in_array( $cap, $GLOBALS['caps'], true ); }
function is_admin() { return $GLOBALS['is_admin']; }
function wp_parse_url( $u, $c = -1 ) { return parse_url( $u, $c ); }
function rest_get_url_prefix() { return 'wp-json'; }
function home_url( $p = '' ) { return 'https://example.com' . $p; }
function wp_get_current_user() { return $GLOBALS['user'] ?: (object) array( 'ID' => 0, 'roles' => array() ); }
}

namespace SecureLite {
class State { public static function get( $k, $d = null ) { return $d; } public static function set( $k, $v ) {} }
class Queue { public static function add() {} }
class Verification { public static function is_selftest_request() { return false; } }
}

namespace {
require __DIR__ . '/../includes/class-firewall.php';

$pass = 0; $fail = 0;
function ok( $cond, $label ) {
	global $pass, $fail;
	if ( $cond ) { $pass++; echo "  PASS  $label\n"; } else { $fail++; echo "  FAIL  $label\n"; }
}
function req( $opts ) {
	$_GET    = $opts['get'] ?? array();
	$_POST   = $opts['post'] ?? array();
	$_COOKIE = $opts['cookie'] ?? array();
	$_SERVER['REQUEST_URI']     = $opts['uri'] ?? '/';
	$_SERVER['HTTP_USER_AGENT'] = $opts['ua'] ?? 'Mozilla/5.0';
	$GLOBALS['caps']     = $opts['caps'] ?? array();
	$GLOBALS['is_admin'] = $opts['admin'] ?? false;
	$GLOBALS['user']     = isset( $opts['role'] ) ? (object) array( 'ID' => 5, 'roles' => array( $opts['role'] ) ) : null;
}
// Any warning (e.g. a signature that fails to compile, so preg_match returns
// false and silently "passes" everything) is a test failure, not noise.
set_error_handler( function ( $no, $msg ) { global $fail; $fail++; echo "  FAIL  PHP warning: $msg\n"; return true; } );

$fw   = new SecureLite\Firewall();
$scan = new ReflectionMethod( $fw, 'scan' );
$scan->setAccessible( true );
$hit  = function () use ( $fw, $scan ) { return $scan->invoke( $fw ); };

$editor = array( 'caps' => array( 'edit_posts' ), 'role' => 'editor' );
$tutorial = 'To stop XSS, never let users put javascript: into an href or add onclick= handlers. Also document.cookie is readable by scripts.';

echo "Control: the same content from a stranger IS caught\n";
req( array( 'uri' => '/wp-admin/post.php', 'post' => array( 'content' => $tutorial ) ) );
ok( false !== $hit(), 'without edit_posts, the tutorial text matches the XSS set' );

echo "\nEditors saving content\n";
req( $editor + array( 'admin' => true, 'uri' => '/wp-admin/post.php', 'post' => array( 'content' => $tutorial ) ) );
ok( false === $hit(), 'editor saving a security tutorial in wp-admin is not blocked' );

req( $editor + array( 'admin' => true, 'uri' => '/wp-admin/admin-ajax.php', 'post' => array( 'data' => array( 'content' => '<script>alert(1)</script>' ) ) ) );
ok( false === $hit(), 'editor autosave through admin-ajax is not blocked' );

req( $editor + array( 'uri' => '/wp-json/wp/v2/posts/12', 'post' => array( 'content' => $tutorial ) ) );
ok( false === $hit(), 'editor form-encoded REST save is not blocked' );

req( $editor + array( 'uri' => '/?rest_route=/wp/v2/posts/12', 'get' => array( 'rest_route' => '/wp/v2/posts/12' ), 'post' => array( 'content' => $tutorial ) ) );
ok( false === $hit(), 'editor REST save via ?rest_route= is not blocked' );

echo "\nWhat an editor exemption must NOT cover\n";
req( $editor + array( 'admin' => true, 'uri' => '/wp-admin/post.php?x=1+union+select+1,2', 'post' => array( 'content' => 'hi' ) ) );
ok( false !== $hit(), 'SQLi in an editor\'s URL is still caught' );

req( $editor + array( 'admin' => true, 'uri' => '/wp-admin/', 'cookie' => array( 'c' => "' or '1'='1" ) ) );
ok( false !== $hit(), 'SQLi in an editor\'s cookie is still caught' );

req( $editor + array( 'uri' => '/contact/', 'post' => array( 'msg' => '<script>alert(1)</script>' ) ) );
ok( false !== $hit(), 'editor posting a front-end form is still inspected' );

req( array( 'caps' => array( 'read' ), 'role' => 'subscriber', 'admin' => true, 'uri' => '/wp-admin/profile.php', 'post' => array( 'description' => '<script>alert(1)</script>' ) ) );
$h = $hit();
ok( false !== $h, 'subscriber (no edit_posts) in wp-admin is still inspected' );
ok( is_array( $h ) && 'subscriber' === $h['role'], 'hit records the role that tripped it' );

req( array( 'uri' => '/wp-json/wp/v2/comments', 'post' => array( 'content' => '<script>alert(1)</script>' ) ) );
$h = $hit();
ok( false !== $h && 'xss' === $h['category'], 'guest REST body is inspected' );
ok( is_array( $h ) && 'guest' === $h['role'], 'guest hit is recorded as guest' );

echo "\nwp-config.php signature narrowed\n";
req( array( 'uri' => '/', 'post' => array( 'comment' => 'Add this line to your wp-config.php file and save it.' ) ) );
ok( false === $hit(), 'a sentence mentioning wp-config.php is not an attack' );

req( array( 'uri' => '/?s=wp-config.php+tutorial', 'get' => array( 's' => 'wp-config.php tutorial' ) ) );
ok( false === $hit(), 'a search for "wp-config.php tutorial" is not an attack' );

foreach ( array( 'wp-config.php', '../../wp-config.php', '/var/www/html/wp-config.php', 'C:\\inetpub\\wp-config.php', "wp-config.php\x00.jpg", './wp-config.php' ) as $v ) {
	req( array( 'uri' => '/', 'get' => array( 'file' => $v ) ) );
	$h = $hit();
	ok( false !== $h && 'traversal' === $h['category'], 'file=' . addcslashes( $v, "\0" ) . ' is caught' );
}
req( array( 'uri' => '/download.php?file=wp-config.php%2500.jpg', 'get' => array( 'file' => 'wp-config.php%00.jpg' ) ) );
ok( false !== $hit(), 'double-encoded null-byte path is caught' );

echo "\nExisting behaviour unchanged\n";
req( array( 'uri' => '/', 'post' => array( 'q' => "1' union select user_pass from wp_users--" ) ) );
ok( false !== $hit(), 'guest SQLi in a POST body still caught' );
req( array( 'uri' => '/', 'ua' => 'sqlmap/1.7' ) );
ok( false !== $hit(), 'scanner user-agent still caught' );
req( array( 'uri' => '/?p=../../etc/passwd', 'get' => array( 'p' => '../../etc/passwd' ) ) );
ok( false !== $hit(), 'classic traversal still caught' );

echo "\n$pass passed, $fail failed\n";
exit( $fail ? 1 : 0 );
}
