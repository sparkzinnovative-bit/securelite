<?php
/**
 * Standalone harness for Admin::quiet_foreign_notices().
 *
 *   php tests/test-foreign-notices.php
 *
 * Builds a fake WordPress root with a core notice and a third-party plugin's
 * notices, then checks that on a SecureLite screen only the third-party ones
 * are removed, and that on any other screen nothing is touched.
 */

namespace {
	$root = sys_get_temp_dir() . '/sl-notices-' . getmypid();
	@mkdir( $root . '/wp-admin/includes', 0777, true );
	@mkdir( $root . '/wp-includes', 0777, true );
	@mkdir( $root . '/wp-content/plugins/promo', 0777, true );
	file_put_contents( $root . '/wp-admin/includes/update.php', '<?php function update_nag() { echo "core"; }' );
	// Admin::kept_notice_roots() finds core's folders from where core's own
	// functions are defined, so the fake core defines them in fake core files.
	file_put_contents( $root . '/wp-admin/includes/screen.php', '<?php function get_current_screen() { return (object) array( "id" => $GLOBALS["screen_id"] ); }' );
	file_put_contents( $root . '/wp-includes/functions.php', '<?php function wp_normalize_path( $p ) { return str_replace( "\\\\", "/", $p ); } function trailingslashit( $s ) { return rtrim( (string) $s, "/\\\\" ) . "/"; }' );
	file_put_contents(
		$root . '/wp-content/plugins/promo/promo.php',
		'<?php
		function promo_coffee_notice() { echo "buy us a coffee"; }
		class Promo_Plugin { public function upsell() {} public static function review_ask() {} }
		$GLOBALS["promo_closure"] = function () { echo "50% off"; };'
	);

	define( 'ABSPATH', $root . '/' );
	define( 'WPINC', 'wp-includes' );
	define( 'SECURELITE_DIR', realpath( __DIR__ . '/..' ) . '/' );

	class WP_Hook { public $callbacks = array(); }
	$GLOBALS['wp_filter'] = array();
	$GLOBALS['screen_id'] = 'toplevel_page_securelite';

	function add_action( $tag, $fn, $prio = 10 ) {
		if ( ! isset( $GLOBALS['wp_filter'][ $tag ] ) ) {
			$GLOBALS['wp_filter'][ $tag ] = new WP_Hook();
		}
		$GLOBALS['wp_filter'][ $tag ]->callbacks[ $prio ][] = array( 'function' => $fn, 'accepted_args' => 1 );
	}
	function remove_action( $tag, $fn, $prio = 10 ) {
		$h = $GLOBALS['wp_filter'][ $tag ];
		foreach ( $h->callbacks[ $prio ] as $i => $cb ) {
			$same = is_object( $fn ) ? $cb['function'] === $fn : $cb['function'] == $fn;
			if ( $same ) {
				unset( $h->callbacks[ $prio ][ $i ] );
				return true;
			}
		}
		return false;
	}
	function add_filter() {}
	function __( $s ) { return $s; }

	require $root . '/wp-admin/includes/update.php';
	require $root . '/wp-admin/includes/screen.php';
	require $root . '/wp-includes/functions.php';
	require $root . '/wp-content/plugins/promo/promo.php';
	require SECURELITE_DIR . 'includes/class-admin.php';

	$pass = 0; $fail = 0;
	function ok( $c, $l ) {
		global $pass, $fail;
		if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; }
	}
	function names( $tag ) {
		$out = array();
		if ( empty( $GLOBALS['wp_filter'][ $tag ] ) ) { return $out; }
		foreach ( $GLOBALS['wp_filter'][ $tag ]->callbacks as $cbs ) {
			foreach ( $cbs as $cb ) {
				$f = $cb['function'];
				if ( $f instanceof Closure ) { $out[] = $f === ( $GLOBALS['promo_closure'] ?? null ) ? 'promo_closure' : 'closure'; }
				elseif ( is_array( $f ) ) { $out[] = ( is_object( $f[0] ) ? get_class( $f[0] ) : $f[0] ) . '::' . $f[1]; }
				else { $out[] = $f; }
			}
		}
		sort( $out );
		return $out;
	}
	function seed() {
		$GLOBALS['wp_filter'] = array();
		$admin = new SecureLite\Admin();
		add_action( 'admin_notices', 'update_nag', 3 );
		add_action( 'admin_notices', 'promo_coffee_notice' );
		add_action( 'admin_notices', array( new Promo_Plugin(), 'upsell' ), 20 );
		add_action( 'admin_notices', array( 'Promo_Plugin', 'review_ask' ) );
		add_action( 'admin_notices', 'Promo_Plugin::review_ask', 11 );
		add_action( 'all_admin_notices', $GLOBALS['promo_closure'] );
		add_action( 'network_admin_notices', 'promo_coffee_notice' );
		add_action( 'admin_notices', array( $admin, 'restored_notice' ) );
		add_action( 'admin_notices', array( 'SecureLite\\Login_Url', 'save_notice' ) );
		add_action( 'admin_notices', 'strlen', 99 ); // internal PHP function
		return $admin;
	}

	// Login_Url is referenced as a static callback; give it a body in the plugin dir check.
	require_once SECURELITE_DIR . 'includes/class-login-url.php';

	echo "SecureLite screen\n";
	$admin = seed();
	$admin->quiet_foreign_notices();
	$left = names( 'admin_notices' );
	ok( in_array( 'update_nag', $left, true ), 'core update nag kept' );
	ok( in_array( 'SecureLite\\Admin::restored_notice', $left, true ), 'SecureLite object-method notice kept' );
	ok( in_array( 'SecureLite\\Login_Url::save_notice', $left, true ), 'SecureLite static notice kept' );
	ok( ! in_array( 'promo_coffee_notice', $left, true ), 'third-party function notice removed' );
	ok( ! in_array( 'Promo_Plugin::upsell', $left, true ), 'third-party object-method notice removed' );
	ok( ! in_array( 'Promo_Plugin::review_ask', $left, true ), 'third-party static notice removed (array and string forms)' );
	ok( ! in_array( 'strlen', $left, true ), 'internal function callback removed' );
	ok( array() === names( 'all_admin_notices' ), 'third-party closure on all_admin_notices removed' );
	ok( array() === names( 'network_admin_notices' ), 'network_admin_notices cleaned too' );
	ok( 3 === count( $left ), 'exactly three notices remain' );

	foreach ( array( 'securelite_page_securelite-settings', 'securelite_page_securelite-recovery' ) as $id ) {
		$GLOBALS['screen_id'] = $id;
		$admin = seed();
		$admin->quiet_foreign_notices();
		ok( 3 === count( names( 'admin_notices' ) ), "submenu screen $id cleaned" );
	}

	echo "Other screens\n";
	foreach ( array( 'plugins', 'dashboard', 'edit-post' ) as $id ) {
		$GLOBALS['screen_id'] = $id;
		$admin = seed();
		$before = names( 'admin_notices' );
		$admin->quiet_foreign_notices();
		ok( $before === names( 'admin_notices' ) && 1 === count( names( 'all_admin_notices' ) ), "screen $id untouched" );
	}

	echo "Header\n";
	$sl_page = 'Settings';
	ob_start();
	function esc_html( $s ) { return htmlspecialchars( $s ); }
	if ( ! defined( 'SECURELITE_VERSION' ) ) { define( 'SECURELITE_VERSION', '0.0.0' ); }
	require SECURELITE_DIR . 'admin/views/_header.php';
	$html = ob_get_clean();
	ok( false !== strpos( $html, '<h1 class="screen-reader-text">' ), 'header has a screen-reader h1' );
	$hr = strpos( $html, 'wp-header-end' );
	ok( false !== $hr && $hr > strpos( $html, 'sl-topbar' ), 'wp-header-end follows the topbar' );

	array_map( 'unlink', array( $root . '/wp-admin/includes/update.php', $root . '/wp-admin/includes/screen.php', $root . '/wp-includes/functions.php', $root . '/wp-content/plugins/promo/promo.php' ) );
	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
