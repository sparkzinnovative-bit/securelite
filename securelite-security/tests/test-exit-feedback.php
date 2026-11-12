<?php
/**
 * Exit feedback on deactivate must keep "nothing about your site is sent
 * anywhere" true: the plugin makes no request, and the address the browser
 * opens carries only a reason code, the plugin version and campaign tags.
 *
 * Run: php tests/test-exit-feedback.php
 */
namespace {
	define( 'ABSPATH', __DIR__ . '/' );
	function __( $s, $d = null ) { return $s; }
}
namespace {
	require __DIR__ . '/../includes/class-exit-feedback.php';

	use SecureLite\Exit_Feedback;

	$pass = 0;
	$fail = 0;
	function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  ok    $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }

	$reasons = Exit_Feedback::reasons();
	ok( isset( $reasons['locked_out'], $reasons['broke_site'], $reasons['temporary'], $reasons['other'] ), 'reasons include lockout, broke site, temporary and other' );
	foreach ( array_keys( $reasons ) as $k ) {
		if ( ! preg_match( '/^[a-z_]+$/', $k ) ) {
			ok( false, "reason key is a plain code: $k" );
		}
	}

	$url = Exit_Feedback::feedback_url( 'locked_out', '0.2.35' );
	ok( 0 === strpos( $url, 'https://securelite.app/feedback/?' ), 'opens securelite.app/feedback over https' );
	parse_str( (string) parse_url( $url, PHP_URL_QUERY ), $q );
	ok( array( 'reason', 'v', 'utm_source', 'utm_medium', 'utm_campaign' ) === array_keys( $q ), 'address carries only reason, version and campaign tags' );
	ok( 'locked_out' === $q['reason'] && '0.2.35' === $q['v'], 'reason and version as given' );
	ok( 'plugin' === $q['utm_source'] && 'deactivate' === $q['utm_medium'] && 'exit_feedback' === $q['utm_campaign'], 'campaign tags match the tracker' );

	parse_str( (string) parse_url( Exit_Feedback::feedback_url( '<script>', '0.2.35' ), PHP_URL_QUERY ), $q2 );
	ok( 'other' === $q2['reason'], 'unknown reason becomes "other"' );
	parse_str( (string) parse_url( Exit_Feedback::feedback_url( 'slow', '0.2.35"><x' ), PHP_URL_QUERY ), $q3 );
	ok( '0.2.35x' === $q3['v'], 'version is reduced to safe characters' );

	// Nothing leaves the site from the plugin side.
	$php = (string) file_get_contents( __DIR__ . '/../includes/class-exit-feedback.php' );
	$js  = (string) file_get_contents( __DIR__ . '/../admin/js/exit-feedback.js' );
	$code_php = '';
	foreach ( token_get_all( $php ) as $t ) {
		if ( ! is_array( $t ) || ! in_array( $t[0], array( T_COMMENT, T_DOC_COMMENT ), true ) ) {
			$code_php .= is_array( $t ) ? $t[1] : $t;
		}
	}
	ok( ! preg_match( '/wp_(safe_)?remote_|wp_mail|curl_|fsockopen|update_option|set_transient/i', $code_php ), 'PHP makes no request, sends no mail and stores nothing' );
	$code_js = preg_replace( '#/\*.*?\*/|//[^\n]*#s', '', $js );
	ok( ! preg_match( '/fetch\s*\(|XMLHttpRequest|sendBeacon|\.ajax|new\s+Image/', $code_js ), 'script makes no request of its own' );
	ok( false !== strpos( $code_js, "'noopener'" ), 'new tab opened with noopener' );
	ok( false !== strpos( $code_js, 'showModal' ) && false !== strpos( $code_js, "'function' !== typeof dialog.showModal" ), 'falls back to a normal deactivate without <dialog>' );
	ok( false !== strpos( $code_js, 'DOMContentLoaded' ), 'waits for the page: the dialog is printed after footer scripts' );
	ok( false === stripos( $code_php, 'home_url' ) && false === stripos( $code_php, 'site_url' ) && false === stripos( $code_php, 'get_bloginfo' ), 'site address is never put in the feedback address' );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
