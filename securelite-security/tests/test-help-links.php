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
	$h = $href( Support::help_line( 'server' ) );
	ok( 1 === count( $h ) && false !== strpos( $h[0], '/website-security/?' ) && false !== strpos( $h[0], 'need=security' ) && '#final' === substr( $h[0], -6 ), 'a check the plugin cannot fix: the security page, at its form, with the security issue pre-selected' );
	$h = $href( Support::help_line( 'support' ) );
	ok( 2 === count( $h ) && '#final' === substr( $h[0], -6 ) && '#final' === substr( $h[1], -6 ), 'the Support screen: both links open the form' );
	foreach ( $h as $u ) { ok( 0 === preg_match( '/[?&](site|url|email|host|domain|ip)=/', $u ), 'nothing about the site is put in the link: ' . parse_url( $u, PHP_URL_QUERY ) ); }

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
