<?php
/**
 * Test-only stand-ins for the WordPress functions SecureLite\Paths uses, built
 * from the folder constants each harness defines for its fake install. Every
 * function is defined only if the harness has not already defined it, so a
 * harness includes this file AFTER its own stubs and BEFORE the plugin classes.
 *
 * Repository only — never in the build (tests/ is in .distignore).
 */

namespace {
	$GLOBALS['sl_test_content'] = defined( 'WP_CONTENT_DIR' ) ? rtrim( str_replace( '\\', '/', WP_CONTENT_DIR ), '/' ) : rtrim( str_replace( '\\', '/', ABSPATH ), '/' ) . '/wp-content';
	$GLOBALS['sl_test_plugins'] = defined( 'WP_PLUGIN_DIR' ) ? rtrim( str_replace( '\\', '/', WP_PLUGIN_DIR ), '/' ) : $GLOBALS['sl_test_content'] . '/plugins';

	if ( ! defined( 'SECURELITE_FILE' ) ) {
		define( 'SECURELITE_FILE', $GLOBALS['sl_test_plugins'] . '/securelite-security/securelite-security.php' );
	}

	if ( ! function_exists( 'wp_normalize_path' ) ) {
		function wp_normalize_path( $p ) { return str_replace( '\\', '/', (string) $p ); }
	}
	if ( ! function_exists( 'trailingslashit' ) ) {
		function trailingslashit( $p ) { return rtrim( (string) $p, '/\\' ) . '/'; }
	}
	if ( ! function_exists( 'untrailingslashit' ) ) {
		function untrailingslashit( $p ) { return rtrim( (string) $p, '/\\' ); }
	}
	if ( ! function_exists( 'wp_parse_url' ) ) {
		function wp_parse_url( $u, $c = -1 ) { return parse_url( $u, $c ); }
	}
	if ( ! function_exists( 'get_home_path' ) ) {
		function get_home_path() { return rtrim( str_replace( '\\', '/', ABSPATH ), '/' ) . '/'; }
	}
	if ( ! function_exists( 'home_url' ) ) {
		function home_url( $p = '' ) { return 'http://example.test/' . ltrim( (string) $p, '/' ); }
	}
	if ( ! function_exists( 'site_url' ) ) {
		function site_url( $p = '' ) { return 'http://example.test/' . ltrim( (string) $p, '/' ); }
	}
	if ( ! function_exists( 'content_url' ) ) {
		function content_url( $p = '' ) { return 'http://example.test/wp-content' . ( '' !== $p ? '/' . ltrim( $p, '/' ) : '' ); }
	}
	if ( ! function_exists( 'plugins_url' ) ) {
		function plugins_url() { return 'http://example.test/wp-content/plugins'; }
	}
	if ( ! function_exists( 'plugin_dir_path' ) ) {
		function plugin_dir_path( $f ) { return rtrim( dirname( $f ), '/\\' ) . '/'; }
	}
	if ( ! function_exists( 'get_theme_root' ) ) {
		function get_theme_root() { return $GLOBALS['sl_test_content'] . '/themes'; }
	}
	if ( ! function_exists( 'get_theme_root_uri' ) ) {
		function get_theme_root_uri() { return 'http://example.test/wp-content/themes'; }
	}
	if ( ! function_exists( 'wp_get_mu_plugins' ) ) {
		function wp_get_mu_plugins() { $g = glob( $GLOBALS['sl_test_content'] . '/mu-plugins/*.php' ); return is_array( $g ) ? $g : array(); }
	}
	if ( ! function_exists( 'wp_get_upload_dir' ) ) {
		function wp_get_upload_dir() { return array( 'basedir' => $GLOBALS['sl_test_content'] . '/uploads', 'baseurl' => 'http://example.test/wp-content/uploads', 'error' => false ); }
	}
	if ( ! function_exists( 'wp_delete_file' ) ) {
		function wp_delete_file( $f ) { @unlink( $f ); }
	}

	require_once __DIR__ . '/../includes/class-paths.php';
}
