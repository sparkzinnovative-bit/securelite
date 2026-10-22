<?php
/**
 * Test helper: the real securelite_ip_bucket() for harnesses that do not load
 * includes/helpers.php. Extracted from helpers.php at run time, so a change to
 * the real function is what the tests run.
 */
if ( ! function_exists( 'securelite_ip_bucket' ) ) {
	$src = file_get_contents( __DIR__ . '/../includes/helpers.php' );
	if ( preg_match( '/function securelite_ip_bucket\( \$ip \) \{.*?\n\}\n/s', $src, $m ) ) {
		eval( $m[0] ); // phpcs:ignore -- tests only.
	}
}
