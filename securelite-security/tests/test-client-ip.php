<?php
/**
 * SL-09 harness: forwarded IP headers are believed only from trusted proxies.
 * Loads the real includes/helpers.php. Run: php tests/test-client-ip.php
 */
define( 'ABSPATH', __DIR__ . '/' );
$GLOBALS['settings'] = array();
function get_option( $k, $d = array() ) { return 'securelite_settings' === $k ? $GLOBALS['settings'] : $d; }
function wp_unslash( $v ) { return $v; }
function sanitize_text_field( $s ) { return trim( (string) $s ); }
function apply_filters( $tag, $v ) { return $v; }
require __DIR__ . '/../includes/helpers.php';

set_error_handler( function ( $no, $msg ) { global $fail; $fail++; echo "  FAIL  PHP warning: $msg\n"; return true; } );
$pass = 0; $fail = 0;
function ok( $cond, $label ) { global $pass, $fail; if ( $cond ) { $pass++; echo "  PASS  $label\n"; } else { $fail++; echo "  FAIL  $label\n"; } }
function reqip( $settings, $server ) {
	$GLOBALS['settings'] = $settings;
	foreach ( array( 'REMOTE_ADDR', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP' ) as $k ) { unset( $_SERVER[ $k ] ); }
	foreach ( $server as $k => $v ) { $_SERVER[ $k ] = $v; }
	return securelite_client_ip();
}
$attacker = '198.51.100.66';
$cf_edge  = '172.70.1.5';     // inside 172.64.0.0/13
$cf_v6    = '2606:4700::1';

echo "Proxy mode off\n";
ok( $attacker === reqip( array(), array( 'REMOTE_ADDR' => $attacker, 'HTTP_X_FORWARDED_FOR' => '1.2.3.4' ) ), 'headers ignored entirely' );

echo "\nThe SL-09 hole: proxy mode on, attacker connects directly with a forged header\n";
$on = array( 'behind_proxy' => 1 );
ok( $attacker === reqip( $on, array( 'REMOTE_ADDR' => $attacker, 'HTTP_X_FORWARDED_FOR' => '10.0.0.1' ) ), 'forged X-Forwarded-For ignored' );
ok( $attacker === reqip( $on, array( 'REMOTE_ADDR' => $attacker, 'HTTP_CF_CONNECTING_IP' => '203.0.113.5' ) ), 'forged CF-Connecting-IP ignored' );
ok( $attacker === reqip( $on + array( 'proxy_cloudflare' => 1 ), array( 'REMOTE_ADDR' => $attacker, 'HTTP_CF_CONNECTING_IP' => '203.0.113.5' ) ), 'forged CF-Connecting-IP ignored even with the Cloudflare preset' );
ok( $attacker === reqip( $on, array( 'REMOTE_ADDR' => $attacker, 'HTTP_X_REAL_IP' => '127.0.0.1' ) ), 'forged X-Real-IP ignored' );
$allow = array( 'behind_proxy' => 1, 'allowlist_ips' => '203.0.113.5' );
reqip( $allow, array( 'REMOTE_ADDR' => $attacker, 'HTTP_X_FORWARDED_FOR' => '203.0.113.5' ) );
ok( ! securelite_ip_allowed(), 'forging an allowlisted IP no longer bypasses the lockout' );

echo "\nGenuine Cloudflare\n";
$cf = array( 'behind_proxy' => 1, 'proxy_cloudflare' => 1 );
ok( '203.0.113.5' === reqip( $cf, array( 'REMOTE_ADDR' => $cf_edge, 'HTTP_CF_CONNECTING_IP' => '203.0.113.5', 'HTTP_X_FORWARDED_FOR' => '203.0.113.5' ) ), 'CF edge → CF-Connecting-IP used' );
ok( '2001:db8::7' === reqip( $cf, array( 'REMOTE_ADDR' => $cf_v6, 'HTTP_CF_CONNECTING_IP' => '2001:db8::7' ) ), 'IPv6 CF edge works' );
ok( '203.0.113.5' === reqip( $on, array( 'REMOTE_ADDR' => $cf_edge, 'HTTP_CF_CONNECTING_IP' => '203.0.113.5' ) ), 'without the preset, a real CF edge is still recognised (0.2.22: automatic)' );
ok( '203.0.113.5' === reqip( array(), array( 'REMOTE_ADDR' => $cf_edge, 'HTTP_CF_CONNECTING_IP' => '203.0.113.5' ) ), 'and with proxy mode off entirely, so every Cloudflare visitor is not one address' );
ok( $attacker === reqip( array(), array( 'REMOTE_ADDR' => $attacker, 'HTTP_CF_CONNECTING_IP' => '203.0.113.5' ) ), 'a forged CF-Connecting-IP from outside Cloudflare is still ignored' );
ok( $cf_edge === reqip( array(), array( 'REMOTE_ADDR' => $cf_edge, 'HTTP_CF_CONNECTING_IP' => 'garbage' ) ), 'a malformed CF-Connecting-IP is ignored' );
ok( '203.0.113.5' === reqip( $cf, array( 'REMOTE_ADDR' => $cf_edge, 'HTTP_X_FORWARDED_FOR' => '6.6.6.6, 203.0.113.5' ) ), 'CF edge, no CF header: rightmost untrusted XFF hop, not the client-supplied leftmost' );

echo "\nLocal reverse proxy / load balancer\n";
ok( '203.0.113.5' === reqip( $on, array( 'REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_FOR' => '203.0.113.5' ) ), 'nginx on localhost' );
ok( '203.0.113.5' === reqip( $on, array( 'REMOTE_ADDR' => '10.0.3.7', 'HTTP_X_FORWARDED_FOR' => '6.6.6.6, 203.0.113.5, 10.0.1.2' ) ), 'spoofed leftmost hop skipped; internal hops skipped' );
ok( '203.0.113.5' === reqip( $on, array( 'REMOTE_ADDR' => '192.168.1.2', 'HTTP_X_REAL_IP' => '203.0.113.5' ) ), 'X-Real-IP from a private proxy' );
ok( '203.0.113.5' === reqip( $on, array( 'REMOTE_ADDR' => '10.0.0.2', 'HTTP_X_FORWARDED_FOR' => '203.0.113.5:51234' ) ), 'IPv4 with port' );
ok( '2001:db8::5' === reqip( $on, array( 'REMOTE_ADDR' => '::1', 'HTTP_X_FORWARDED_FOR' => '[2001:db8::5]:443' ) ), 'bracketed IPv6 with port' );
ok( '10.0.0.2' === reqip( $on, array( 'REMOTE_ADDR' => '10.0.0.2', 'HTTP_X_FORWARDED_FOR' => 'garbage, 203.0.113.5' ) ), 'malformed chain falls back to REMOTE_ADDR' );
ok( '10.0.0.9' === reqip( $on, array( 'REMOTE_ADDR' => '10.0.0.2', 'HTTP_X_FORWARDED_FOR' => '10.0.0.9, 10.0.0.8' ) ), 'all-internal chain: earliest hop' );

echo "\nA host's proxy SecureLite cannot see past (proxy mode off)\n";
reqip( array(), array( 'REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_FOR' => '203.0.113.5' ) );
ok( securelite_ip_is_shared(), 'local proxy with a forwarded header: visitors share one address, so per-address limits pause' );
reqip( array(), array( 'REMOTE_ADDR' => '10.0.3.7', 'HTTP_X_REAL_IP' => '203.0.113.5' ) );
ok( securelite_ip_is_shared(), 'private load balancer: the same' );
reqip( array(), array( 'REMOTE_ADDR' => $attacker, 'HTTP_X_FORWARDED_FOR' => '203.0.113.5' ) );
ok( ! securelite_ip_is_shared(), 'a visitor adding a forwarded header to a direct connection cannot switch limits off' );
reqip( array(), array( 'REMOTE_ADDR' => '127.0.0.1' ) );
ok( ! securelite_ip_is_shared(), 'a local request with no forwarded header is not a proxy' );
reqip( $on, array( 'REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_FOR' => '203.0.113.5' ) );
ok( ! securelite_ip_is_shared(), 'with proxy mode on, the real address is used and limits apply' );
reqip( array(), array( 'REMOTE_ADDR' => $cf_edge, 'HTTP_CF_CONNECTING_IP' => '203.0.113.5' ) );
ok( ! securelite_ip_is_shared(), 'Cloudflare is not "shared": the real address is known' );

echo "\nOwner-listed public proxy\n";
$lb = array( 'behind_proxy' => 1, 'trusted_proxies' => "203.0.113.200\n198.18.0.0/15" );
ok( '192.0.2.44' === reqip( $lb, array( 'REMOTE_ADDR' => '203.0.113.200', 'HTTP_X_FORWARDED_FOR' => '192.0.2.44' ) ), 'listed exact address trusted' );
ok( '192.0.2.44' === reqip( $lb, array( 'REMOTE_ADDR' => '198.19.4.4', 'HTTP_X_FORWARDED_FOR' => '192.0.2.44' ) ), 'listed CIDR trusted' );
ok( '203.0.113.201' === reqip( $lb, array( 'REMOTE_ADDR' => '203.0.113.201', 'HTTP_X_FORWARDED_FOR' => '192.0.2.44' ) ), 'neighbouring address not trusted' );
ok( $attacker === reqip( array( 'behind_proxy' => 1, 'trusted_proxies' => "not-an-ip\n0.0.0.0/0" ), array( 'REMOTE_ADDR' => $attacker, 'HTTP_X_FORWARDED_FOR' => '1.1.1.1' ) ), 'invalid entries and /0 never trust anything' );

echo "\nDiagnostic\n";
reqip( $on, array( 'REMOTE_ADDR' => $attacker, 'HTTP_X_FORWARDED_FOR' => '1.1.1.1' ) );
$d = securelite_ip_diagnostic();
ok( $d['forwarded'] && ! $d['remote_trusted'] && 'REMOTE_ADDR' === $d['source'], 'reports an ignored forwarded header' );
reqip( $cf, array( 'REMOTE_ADDR' => $cf_edge, 'HTTP_CF_CONNECTING_IP' => '203.0.113.5' ) );
$d = securelite_ip_diagnostic();
ok( $d['remote_trusted'] && 'CF-Connecting-IP' === $d['source'], 'reports the header it used' );
ok( '0.0.0.0' === reqip( array(), array() ), 'no REMOTE_ADDR → 0.0.0.0' );

echo "\n$pass passed, $fail failed\n";
exit( $fail ? 1 : 0 );
