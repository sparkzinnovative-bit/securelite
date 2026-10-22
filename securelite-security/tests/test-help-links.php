<?php
/**
 * PixelGravitas help links (0.2.23): they open the short request form.
 *
 * Plain PHP, no WordPress. Run: php tests/test-help-links.php
 */
namespace {
	define( 'ABSPATH', __DIR__ . '/' );
	$GLOBALS['settings'] = array();
	function __( $s, $d = null ) { return $s; }
	function esc_html__( $s, $d = null ) { return $s; }
	function esc_html( $s ) { return htmlspecialchars( (string) $s, ENT_QUOTES ); }
	function esc_url( $u ) { return htmlspecialchars( (string) $u, ENT_QUOTES ); }
	function sanitize_key( $s ) { return strtolower( preg_replace( '/[^a-z0-9_\-]/i', '', (string) $s ) ); }
	function securelite_setting( $k, $d = null ) { return $GLOBALS['settings'][ $k ] ?? $d; }
	function get_option( $k, $d = false ) { return 'securelite_settings' === $k ? $GLOBALS['settings'] : $d; }
	function add_query_arg( $args, $url ) { return $url . ( false === strpos( $url, '?' ) ? '?' : '&' ) . http_build_query( $args ); }
	function is_email( $e ) { return (bool) filter_var( $e, FILTER_VALIDATE_EMAIL ); }
	function esc_url_raw( $u ) { return (string) $u; }
	function sanitize_email( $e ) { return (string) $e; }
	function sanitize_text_field( $s ) { return trim( (string) $s ); }
	function esc_attr( $s ) { return htmlspecialchars( (string) $s, ENT_QUOTES ); }
	function esc_attr_e( $s, $d = null ) { echo esc_attr( $s ); }
	function esc_html_e( $s, $d = null ) { echo esc_html( $s ); }
	function _n( $a, $b, $n, $d = null ) { return 1 === $n ? $a : $b; }
	function get_bloginfo( $k ) { return '7.1.3'; }
	function home_url( $p = '' ) { return 'https://client.example' . $p; }
	function wp_json_encode( $v ) { return json_encode( $v ); }
	function current_user_can( $c ) { return true; }
	function get_current_screen() { return $GLOBALS['screen']; }
	function wp_get_current_user() { return (object) array( 'user_email' => 'owner@client.example' ); }
	define( 'SECURELITE_VERSION', '0.2.23' );
	$GLOBALS['screen'] = (object) array( 'id' => 'toplevel_page_securelite' );
	$GLOBALS['state'] = array();
}
namespace SecureLite {
	class State { public static function get( $k, $d = null ) { return $GLOBALS['state'][ $k ] ?? $d; } }
	class Verification { public static function display_detail( $r ) { return $r['detail']; } }
}
namespace {
	require __DIR__ . '/../includes/class-support.php';
	use SecureLite\Support;
	$pass = 0; $fail = 0;
	function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }
	$href = function ( $html ) { preg_match_all( '/href="([^"]+)"/', html_entity_decode( $html ), $m ); return $m[1]; };

	$h = $href( Support::help_line( 'malware' ) );
	ok( 1 === count( $h ) && 0 === strpos( $h[0], 'https://pixelgravitas.com/website-maintenance/malware-removal/?' ) && '#final' === substr( $h[0], -6 ), 'malware findings: the malware removal page, opened at its request form (#final)' );
	ok( false !== strpos( $h[0], 'need=security' ) && false !== strpos( $h[0], 'utm_campaign=malware' ), 'the neutral "Security concern or a hack" is pre-selected (a finding is not proof of a hack); the link says which screen it came from' );
	ok( false !== strpos( Support::help_line( 'malware' ), 'data-sl-help="malware:malware"' ), 'with JavaScript, the link opens the request form inside wp-admin instead' );
	$h = $href( Support::help_line( 'server' ) );
	ok( 1 === count( $h ) && false !== strpos( $h[0], '/website-security/?' ) && false !== strpos( $h[0], 'need=security' ) && '#final' === substr( $h[0], -6 ), 'a check the plugin cannot fix: the security page, at its form, with the security issue pre-selected' );
	$h = $href( Support::help_line( 'support' ) );
	ok( 2 === count( $h ) && '#final' === substr( $h[0], -6 ) && '#final' === substr( $h[1], -6 ), 'the Support screen: both links open the form' );
	foreach ( $h as $u ) { ok( 0 === preg_match( '/[?&](site|url|email|host|domain|ip)=/', $u ), 'nothing about the site is put in the link: ' . parse_url( $u, PHP_URL_QUERY ) ); }


	echo "\nThe request form\n";
	$form = function () { ob_start(); ( new Support() )->help_dialog(); return ob_get_clean(); };
	$html = $form();
	ok( false !== strpos( $html, 'action="https://pixelgravitas.com/assessment-submit.php"' ) && false !== strpos( $html, 'target="_blank"' ) && false !== strpos( $html, 'method="post"' ), 'posts from the browser to the PixelGravitas form, in a new tab (the plugin itself connects to nothing)' );
	ok( false !== strpos( $html, 'value="https://client.example/"' ) && false !== strpos( $html, 'value="owner@client.example"' ), 'filled in with the site address and the signed-in user\'s email' );
	ok( false !== strpos( $html, 'name="message"' ) && false !== strpos( $html, 'you can edit this' ), 'what SecureLite showed goes in a visible, editable box' );
	ok( false !== strpos( $html, 'Nothing is sent before you press it' ), 'says plainly that nothing is sent until Send' );
	ok( false !== strpos( $html, 'name="need" value="Security concern or a hack"' ), 'the issue is the neutral one' );
	ok( false !== strpos( $html, 'name="company_website"' ) && false === strpos( $html, 'name="ts"' ), 'carries the honeypot; no timestamp (two servers\' clocks would disagree)' );
	$GLOBALS['screen'] = (object) array( 'id' => 'dashboard' );
	ok( '' === $form(), 'only on SecureLite\'s own screens' );
	$GLOBALS['screen'] = (object) array( 'id' => 'toplevel_page_securelite' );

	echo "\nWhat it is filled with\n";
	$GLOBALS['state']['malware_findings'] = array(
		array( 'severity' => 2, 'path' => 'wp-content/uploads/x.php', 'line' => 3, 'rules' => array( 'eval(base64)' ) ),
		array( 'severity' => 1, 'path' => 'wp-content/themes/t/f.php', 'line' => 0, 'rules' => array( 'obfuscation' ) ),
	);
	$m = Support::help_details( 'malware' );
	ok( false !== strpos( $m, 'flagged 2 items' ) && false !== strpos( $m, '- Critical: wp-content/uploads/x.php:3 (eval(base64))' ) && false !== strpos( $m, '- Suspicious: wp-content/themes/t/f.php (obfuscation)' ), 'malware: each flagged file with its severity and why' );
	$GLOBALS['state']['malware_findings'] = array_fill( 0, 20, array( 'severity' => 1, 'path' => 'a.php', 'rules' => array( 'r' ) ) );
	ok( false !== strpos( Support::help_details( 'malware' ), '…and 5 more.' ), 'a long list is cut at 15' );
	$GLOBALS['state']['verification_results'] = array(
		array( 'key' => 'uploads_exec', 'label' => 'PHP execution blocked in uploads', 'status' => 'failed', 'detail' => 'nginx ignores this kind of rule.' ),
		array( 'key' => 'xmlrpc', 'label' => 'XML-RPC', 'status' => 'passed', 'detail' => 'ok' ),
	);
	$m = Support::help_details( 'server' );
	ok( false !== strpos( $m, '- PHP execution blocked in uploads: nginx ignores this kind of rule.' ) && false === strpos( $m, 'XML-RPC' ), 'failed check: the failed checks only, with what they said' );
	ok( "Sent from SecureLite 0.2.23 on WordPress 7.1.3." === Support::help_details( 'support' ), 'Support screen: just the versions, the person writes the rest' );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
