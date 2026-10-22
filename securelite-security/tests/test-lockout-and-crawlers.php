<?php
/**
 * Standalone harness for the SL-02 / SL-03 logic. Reimplements only the small
 * amount of WordPress the two methods touch, then exercises the real code paths
 * by including the classes with stubs in place.
 */
namespace {
define( 'ABSPATH', __DIR__ . '/' );
define( 'MINUTE_IN_SECONDS', 60 );
define( 'HOUR_IN_SECONDS', 3600 );
define( 'DAY_IN_SECONDS', 86400 );

// ---- minimal WP surface -----------------------------------------------------
$GLOBALS['opts']       = array();
$GLOBALS['state']      = array();
$GLOBALS['transients'] = array();
$GLOBALS['queue']      = array();
$GLOBALS['server_ip']  = '203.0.113.9';

function get_option( $k, $d = array() ) { return $GLOBALS['opts'][ $k ] ?? $d; }
function securelite_setting( $k, $d = null ) { return $GLOBALS['opts']['securelite_settings'][ $k ] ?? $d; }
function securelite_client_ip() { return $GLOBALS['server_ip']; }
function securelite_ip_allowed( $ip = null ) { return in_array( $ip ?? $GLOBALS['server_ip'], $GLOBALS['allowed'] ?? array(), true ); }
function sanitize_user( $u ) { return $u; }
function __( $s, $d = null ) { return $s; }
function _n( $s, $p, $n, $d = null ) { return 1 === (int) $n ? $s : $p; }
function esc_url( $u ) { return (string) $u; }
function esc_html__( $s, $d = null ) { return $s; }
function apply_filters( $t, $v ) { return $v; }
function is_wp_error( $t ) { return $t instanceof WP_Error; }
function wp_unslash( $v ) { return $v; }
function sanitize_text_field( $s ) { return trim( (string) $s ); }
function wp_parse_url( $u, $c = -1 ) { return parse_url( $u, $c ); }
function get_transient( $k ) { return $GLOBALS['transients'][ $k ] ?? false; }
function set_transient( $k, $v, $t ) { $GLOBALS['transients'][ $k ] = $v; return true; }
function status_header( $c ) { $GLOBALS['status'] = $c; }
if ( ! function_exists( "header" ) ) {} // header() is a PHP builtin; not stubbed
function nocache_headers() {}
// headers_sent() is a PHP builtin; not stubbed
function add_filter() {}
function remove_filter() { return true; }
function add_action() {}

class WP_Error {
	private $codes;
	public function __construct( $code = '', $msg = '' ) { $this->codes = $code ? array( $code ) : array(); }
	public function get_error_codes() { return $this->codes; }
}

}

namespace SecureLite {

class State {
	public static function get( $k, $d = null ) { return $GLOBALS['state'][ $k ] ?? $d; }
	public static function set( $k, $v ) { $GLOBALS['state'][ $k ] = $v; }
	public static function delete( $k ) { unset( $GLOBALS['state'][ $k ] ); }
}
class Queue {
	public static function add( $t, $p = array(), $s = 0 ) { $GLOBALS['queue'][] = $t; }
}
class Verification {
	public static function is_selftest_request() { return false; }
}

}

namespace {

require_once __DIR__ . '/_ip-bucket.php';

require __DIR__ . '/../includes/class-enforcer.php';
require __DIR__ . '/../includes/class-rate-limiter.php';

// ---- harness ----------------------------------------------------------------
$pass = 0; $fail = 0;
function ok( $cond, $label ) {
	global $pass, $fail;
	if ( $cond ) { $pass++; echo "  PASS  $label\n"; }
	else { $fail++; echo "  FAIL  $label\n"; }
}
function reset_state( $settings = array() ) {
	$GLOBALS['state'] = array();
	$GLOBALS['queue'] = array();
	$GLOBALS['transients'] = array();
	$GLOBALS['allowed'] = array();
	$GLOBALS['opts']['securelite_settings'] = array_merge(
		array( 'max_attempts' => 5, 'totp_max_attempts' => 10, 'lockout_minutes' => 15 ),
		$settings
	);
}
/**
 * Is this attempt refused? Since 0.2.7 the answer comes from two gates: the
 * address lock at priority 5, and the username lock at 25 — the latter only
 * ever sees an attempt whose password was already wrong, which is what the
 * second argument below stands in for.
 */
function locked( $e, $user = 'naveen' ) {
	if ( is_wp_error( $e->pre_auth_gate( null, $user, 'pw' ) ) ) {
		return true;
	}
	$late = $e->post_auth_gate( new WP_Error( 'incorrect_password' ), $user, 'pw' );
	return is_wp_error( $late ) && in_array( 'securelite_locked', $late->get_error_codes(), true );
}

echo "\nSL-02 — two-factor must not consume brute-force strikes\n";

$e = new SecureLite\Enforcer();

reset_state();
for ( $i = 0; $i < 20; $i++ ) {
	$e->register_failure( 'naveen', new WP_Error( 'securelite_totp_required' ) );
}
ok( ! locked( $e ), '20 two-factor prompts do not lock the account' );

reset_state();
for ( $i = 0; $i < 4; $i++ ) {
	$e->register_failure( 'naveen', new WP_Error( 'securelite_totp_required' ) );
	$e->register_failure( 'naveen', new WP_Error( 'securelite_totp_bad' ) );
}
ok( ! locked( $e ), '4 login rounds with a mistyped code each do not lock (was the reported bug)' );

reset_state();
for ( $i = 0; $i < 10; $i++ ) {
	$e->register_failure( 'naveen', new WP_Error( 'securelite_totp_bad' ) );
}
ok( locked( $e ), '10 wrong codes DO lock — code brute-force is still stopped' );

reset_state();
for ( $i = 0; $i < 5; $i++ ) {
	$e->register_failure( 'naveen', new WP_Error( 'incorrect_password' ) );
}
ok( locked( $e ), '5 wrong passwords still lock (no regression)' );

reset_state();
for ( $i = 0; $i < 3; $i++ ) {
	$e->register_failure( 'admin', new WP_Error( 'invalid_username' ) );
}
ok( locked( $e, 'admin' ), '"admin" still counts double — 3 tries is enough' );

// Lockout must not extend itself when the locked user keeps retrying.
reset_state();
for ( $i = 0; $i < 5; $i++ ) {
	$e->register_failure( 'naveen', new WP_Error( 'incorrect_password' ) );
}
$until_before = $GLOBALS['state'][ array_keys( $GLOBALS['state'] )[0] ]['until'];
sleep( 1 );
for ( $i = 0; $i < 10; $i++ ) {
	$e->register_failure( 'naveen', new WP_Error( 'securelite_locked' ) );
}
$until_after = $GLOBALS['state'][ array_keys( $GLOBALS['state'] )[0] ]['until'];
ok( $until_before === $until_after, 'retrying while locked does not extend the lockout' );

reset_state();
$GLOBALS['allowed'] = array( '203.0.113.9' );
for ( $i = 0; $i < 30; $i++ ) {
	$e->register_failure( 'naveen', new WP_Error( 'incorrect_password' ) );
}
ok( ! locked( $e ), 'a trusted IP is never counted' );

reset_state();
for ( $i = 0; $i < 9; $i++ ) {
	$e->register_failure( 'naveen', new WP_Error( 'securelite_totp_bad' ) );
}
$e->clear_failures( 'naveen', null );
for ( $i = 0; $i < 9; $i++ ) {
	$e->register_failure( 'naveen', new WP_Error( 'securelite_totp_bad' ) );
}
ok( ! locked( $e ), 'a successful login clears the two-factor counter too' );

echo "\nSL-03 — crawler detection\n";

$rl = new SecureLite\Rate_Limiter();
$ref = new ReflectionClass( $rl );
$domains = $ref->getMethod( 'crawler_domains' ); $domains->setAccessible( true );
$infra   = $ref->getMethod( 'is_crawl_infrastructure' ); $infra->setAccessible( true );
$rfm     = $ref->getMethod( 'reverse_forward_match' ); $rfm->setAccessible( true );

$uas = array(
	'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)' => '.googlebot.com',
	'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)' => '.search.msn.com',
	'Mozilla/5.0 (compatible; YandexBot/3.0)' => '.yandex.ru',
	'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120' => null,
	'' => null,
	'sqlmap/1.7' => null,
);
foreach ( $uas as $ua => $expect ) {
	$_SERVER['HTTP_USER_AGENT'] = $ua;
	$got = $domains->invoke( $rl );
	$label = '' === $ua ? '(empty UA)' : substr( $ua, 0, 44 );
	if ( null === $expect ) {
		ok( array() === $got, "not treated as a crawler: $label" );
	} else {
		ok( in_array( $expect, $got, true ), "recognised as a crawler: $label" );
	}
}

$_SERVER['HTTP_USER_AGENT'] = 'Googlebot/2.1';
ok( array() !== $domains->invoke( $rl ), 'a spoofed Googlebot UA is still only a candidate, not trusted' );
ok( false === $rfm->invoke( $rl, '198.51.100.77', array( '.googlebot.com' ) ), 'an IP that does not reverse-resolve to Google fails verification' );
ok( false === $rfm->invoke( $rl, 'not-an-ip', array( '.googlebot.com' ) ), 'a malformed IP fails verification' );

// Suffix matching must not accept a lookalike domain.
ok( false === $rfm->invoke( $rl, '198.51.100.77', array( '.evilgooglebot.com' ) ), 'lookalike suffix is not accepted' );

$paths = array(
	'/robots.txt' => true,
	'/wp-sitemap.xml' => true,
	'/wp-sitemap-posts-post-1.xml' => true,
	'/sitemap_index.xml' => true,
	'/' => false,
	'/wp-login.php' => false,
	'/wp-json/wp/v2/posts' => false,
	'/shop/robots.txt.php' => false,
);
foreach ( $paths as $p => $expect ) {
	$_SERVER['REQUEST_URI'] = $p;
	ok( $expect === $infra->invoke( $rl ), sprintf( '%s %s exempt', $p, $expect ? 'is' : 'is not' ) );
}

echo "\n$pass passed, $fail failed\n";
exit( $fail ? 1 : 0 );
}
