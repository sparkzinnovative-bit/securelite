<?php
/**
 * Plugin Name:       SecureLite Agent
 * Plugin URI:        https://securelite.app/
 * Description:       Firewall, malware scanning, login hardening and 2FA — with a one-click simulation that proves each protection actually blocks a real attack. Runs entirely on your site; makes no outbound connections.
 * Version:           0.2.2
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Author:            SecureLite
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       securelite-agent
 *
 * @package SecureLite
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit; // No direct access.
}

define( 'SECURELITE_VERSION', '0.2.2' );
define( 'SECURELITE_FILE', __FILE__ );
define( 'SECURELITE_DIR', plugin_dir_path( __FILE__ ) );
define( 'SECURELITE_URL', plugin_dir_url( __FILE__ ) );
define( 'SECURELITE_BASENAME', plugin_basename( __FILE__ ) );

/**
 * PSR-4-ish autoloader for the SecureLite\ namespace.
 * Maps SecureLite\Foo_Bar  ->  includes/class-foo-bar.php
 */
spl_autoload_register(
	function ( $class ) {
		if ( 0 !== strpos( $class, 'SecureLite\\' ) ) {
			return;
		}
		$relative = strtolower( str_replace( array( 'SecureLite\\', '_' ), array( '', '-' ), $class ) );
		$path     = SECURELITE_DIR . 'includes/class-' . $relative . '.php';
		if ( is_readable( $path ) ) {
			require_once $path;
		}
	}
);

require_once SECURELITE_DIR . 'includes/helpers.php';

/**
 * Register the custom 5-minute cron interval at load time so it is available
 * during activation (when plugins_loaded has already fired).
 */
add_filter(
	'cron_schedules', // phpcs:ignore WordPress.WP.CronInterval
	function ( $schedules ) {
		$schedules['securelite_5min'] = array(
			'interval' => 5 * MINUTE_IN_SECONDS,
			'display'  => __( 'Every 5 minutes (SecureLite)', 'securelite-agent' ),
		);
		return $schedules;
	}
);

// Activation / deactivation.
register_activation_hook( __FILE__, array( 'SecureLite\\Activator', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'SecureLite\\Deactivator', 'deactivate' ) );

/**
 * Updating a plugin in place does not fire the activation hook, so version-gated
 * work runs here instead. One option read per admin request when up to date.
 */
add_action( 'admin_init', array( 'SecureLite\\Activator', 'maybe_upgrade' ), 1 );

/**
 * Boot the plugin once all plugins are loaded.
 *
 * @return \SecureLite\Plugin
 */
function securelite() {
	return \SecureLite\Plugin::instance();
}
add_action( 'plugins_loaded', 'securelite', 5 );
