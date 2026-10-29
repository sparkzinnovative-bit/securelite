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

echo "Control: a real payload from a stranger IS caught; the tutorial prose is not (0.2.29)\n";
req( array( 'uri' => '/wp-admin/post.php', 'post' => array( 'content' => '<a href="javascript:alert(1)">x</a> <img src=x onerror=alert(1)>' ) ) );
ok( false !== $hit(), 'without edit_posts, a real XSS payload matches the XSS set' );
req( array( 'uri' => '/wp-admin/post.php', 'post' => array( 'content' => $tutorial ) ) );
ok( false === $hit(), 'without edit_posts, a tutorial that only MENTIONS javascript:, onclick= and document.cookie passes' );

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

echo "\nCommunity prose is not an attack (PeepSo test, 29 Oct 2026)\n";
$member = array( 'caps' => array( 'read' ), 'role' => 'subscriber', 'uri' => '/peepsoajax/postbox.post' );
$prose = array(
	'Fixed my site: wp-config.php had the wrong DB_HOST, and ../uploads permissions were 777, changed to 755.',
	"If you see javascript:alert in a link, don't click it! Report it to the admins.",
	'My wp-config.php also had ../ issues once',
	'Watch out for javascript: links in spam',
	'I backed up first; delete the old plugin folder after.',
	'Done; update me later when the theme is live.',
	'Use the onclick= attribute in your button markup, explained in the docs.',
	'Scripts can read document.cookie, so never store secrets there.',
	"Meetup at 6:30pm! We'll SELECT the best ideas FROM everyone's list",
	'Go to ../settings and enable it.',
);
foreach ( $prose as $t ) {
	req( $member + array( 'post' => array( 'content' => $t ) ) );
	ok( false === $hit(), 'member post passes: "' . substr( $t, 0, 55 ) . '"' );
}
// PeepSo's activity.set_human_friendly posts a URL-encoded copy of the post (raw value logged 29 Oct).
foreach ( array( 'Fixed%20my%20site%3A%20wp-config.php%20had%20the%20wrong%20DB_HOST%2C%20and%20..%2Fuploads%20permissions%20were%20777%2C%20changed%20to%20755.', 'Check%20..%2Fuploads%20permissions%2C%20then%20reload.', "If%20you%20see%20javascript%3Aalert%20in%20a%20link%2C%20don't%20click%20it!", 'I+backed+up+first%3B+delete+the+old+folder' ) as $enc ) {
	req( $member + array( 'uri' => '/peepsoajax/activity.set_human_friendly', 'post' => array( 'human_friendly' => $enc ) ) );
	ok( false === $hit(), 'URL-encoded prose passes: ' . substr( $enc, 0, 45 ) );
}
req( array( 'uri' => '/wp-comments-post.php', 'post' => array( 'comment' => $prose[0], 'author' => 'Guest' ) ) );
ok( false === $hit(), 'the same prose in a guest WordPress comment passes too' );

echo "\nReal payloads in submitted text are still blocked\n";
$payloads = array(
	'traversal' => array( '..%2fwp-config.php', '..%2Fuploads%2Fshell.php', '..%252f..%252fetc%252fpasswd', '..%5c..%5cwindows', '../../wp-config.php', '../../../../etc/passwd', '..%2f..%2fetc%2fpasswd', '..\\..\\windows\\win.ini', '../wp-config.php', 'see ../.env for keys', '../uploads/shell.php' ),
	'xss'       => array( '<script>alert(1)</script>', '<a href="javascript:alert(1)">click</a>', "<a href='javascript:alert(1)'>", 'javascript:alert(document.cookie)', '  JavaScript:alert(1)', '<img src=x onerror=alert(1)>', '<svg onload=alert(1)>', '<div onmouseover="alert(1)">hi</div>', '<body onload=alert(1)>', '<iframe src="https://evil.example">', '<form action="javascript:alert(1)"><button>go</button></form>', '%3Cscript%3Ealert(1)%3C/script%3E' ),
	'sqli'      => array( "1' union select user_pass from wp_users--", "1; drop table wp_users", "x'; delete from wp_users where 1=1--", "1; update wp_users set user_pass='x'", "1; insert into wp_users values (1)", "' or '1'='1", "1 or 1=1", "1; create user evil" ),
);
foreach ( $payloads as $cat => $list ) {
	foreach ( $list as $v ) {
		req( $member + array( 'post' => array( 'content' => $v ) ) );
		$h = $hit();
		ok( false !== $h && $cat === $h['category'], $cat . ' payload still blocked: ' . substr( $v, 0, 45 ) );
	}
}

echo "\nURL, query string and cookies keep the strict rules\n";
req( array( 'uri' => '/?q=go+to+../settings', 'get' => array( 'q' => 'go to ../settings' ) ) );
ok( false !== $hit(), 'a single ../ in the query string is still caught (query is not prose)' );
req( array( 'uri' => '/', 'cookie' => array( 'c' => 'javascript:x' ) ) );
ok( false !== $hit(), 'javascript: in a cookie is still caught' );
req( array( 'uri' => '/x?a=1;delete%20me', 'get' => array( 'a' => '1;delete me' ) ) );
ok( false !== $hit(), 'a ;delete fragment in the query string is still caught' );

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
