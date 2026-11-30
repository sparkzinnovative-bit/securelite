<?php
/**
 * Plugin Name:       SecureLite Security – Firewall, Malware Scanner & Attack Simulation
 * Description:       Free firewall, malware scanner, limit login attempts, 2FA and hide login, plus an attack simulation that proves each protection works. Runs on your own site; nothing about your site is sent anywhere.
 * Version:           0.2.36
 * Requires at least: 6.2
 * Requires PHP:      7.4
 * Author:            SecureLite
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       securelite-security
 *
 * @package SecureLite
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit; // No direct access.
}

/*
 * Runtime requirements guard.
 *
 * WordPress refuses to ACTIVATE a plugin on an unsupported PHP version, but it
 * does nothing when the host downgrades PHP later, or when a site is restored
 * onto an older stack. Without this, that site gets a fatal error on every
 * request — including the admin screens needed to fix it. This block is kept
 * to syntax old PHP can parse, and it stops loading before anything else runs.
 */
if ( version_compare( PHP_VERSION, '7.4', '<' ) || version_compare( isset( $GLOBALS['wp_version'] ) ? $GLOBALS['wp_version'] : '0', '6.2', '<' ) ) {
	add_action( 'admin_notices', 'securelite_requirements_notice' );
	return;
}

/**
 * Explain, in the admin, why protection is not running.
 */
function securelite_requirements_notice() {
	if ( ! current_user_can( 'activate_plugins' ) ) {
		return;
	}
	echo '<div class="notice notice-error"><p>';
	printf(
		/* translators: 1: required PHP version, 2: required WordPress version, 3: current PHP version, 4: current WordPress version */
		esc_html__( 'SecureLite needs PHP %1$s and WordPress %2$s or newer. This site runs PHP %3$s and WordPress %4$s, so SecureLite is not running and your site is not protected by it. Ask your host to update PHP, or update WordPress.', 'securelite-security' ),
		'7.4',
		'6.2',
		esc_html( PHP_VERSION ),
		esc_html( isset( $GLOBALS['wp_version'] ) ? $GLOBALS['wp_version'] : '?' )
	);
	echo '</p></div>';
}

define( 'SECURELITE_VERSION', '0.2.36' );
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
// Loaded up front, not on demand: hooks that run while WordPress is replacing
// this plugin's files (upgrader_process_complete) must not depend on a file
// that may be mid-copy.
require_once SECURELITE_DIR . 'includes/class-paths.php';

/**
 * Register the custom 5-minute cron interval at load time so it is available
 * during activation (when plugins_loaded has already fired).
 */
add_filter(
	'cron_schedules', // phpcs:ignore WordPress.WP.CronInterval
	function ( $schedules ) {
		$schedules['securelite_5min'] = array(
			'interval' => 5 * MINUTE_IN_SECONDS,
			'display'  => __( 'Every 5 minutes (SecureLite)', 'securelite-security' ),
		);
		return $schedules;
	}
);

// Activation / deactivation.
register_activation_hook( __FILE__, array( 'SecureLite\\Activator', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'SecureLite\\Deactivator', 'deactivate' ) );

/**
 * Updating a plugin in place does not fire the activation hook, so version-gated
 * work runs here instead. One option read per request when up to date.
 *
 * On init, not admin_init: background updates (WordPress's own, or a host's
 * such as Hostinger's Smart Auto Updates) are followed by cron requests, and
 * until 0.2.32 the integrity sweep ran on them with the new code before anyone
 * opened wp-admin. A child theme's functions.php, watched from 0.2.27, was
 * then reported as changed although nothing had touched it. init fires on
 * every request, cron and WP-CLI included, before any scheduled event runs.
 */
add_action( 'init', array( 'SecureLite\\Activator', 'maybe_upgrade' ), 1 );

/**
 * Scheduled tasks that went missing are put back on the next admin visit, so the
 * daily summary and the scans cannot stop silently.
 */
add_action( 'admin_init', array( 'SecureLite\\Activator', 'ensure_schedules' ), 2 );

/**
 * Boot the plugin once all plugins are loaded.
 *
 * @return \SecureLite\Plugin
 */
function securelite() {
	return \SecureLite\Plugin::instance();
}
add_action( 'plugins_loaded', 'securelite', 5 );
