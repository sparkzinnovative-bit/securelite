<?php
/**
 * Uninstall — remove tables, options, transients, user meta, and scheduled events.
 *
 * @package SecureLite
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

global $wpdb;

// Drop agent tables.
foreach ( array( 'securelite_queue', 'securelite_rules_cache', 'securelite_state' ) as $t ) {
	$table = $wpdb->prefix . $t;
	$wpdb->query( "DROP TABLE IF EXISTS {$table}" ); // phpcs:ignore WordPress.DB
}

// Remove options.
foreach ( array( 'securelite_settings', 'securelite_secret', 'securelite_install_id', 'securelite_needs_baseline' ) as $opt ) {
	delete_option( $opt );
}

// Remove user meta (2FA secrets).
delete_metadata( 'user', 0, 'securelite_totp_secret', '', true );
delete_metadata( 'user', 0, 'securelite_totp_enabled', '', true );

// Clear scheduled events.
foreach ( array( 'securelite_heartbeat', 'securelite_flush_queue', 'securelite_integrity_sweep', 'securelite_malware_scan' ) as $hook ) {
	wp_clear_scheduled_hook( $hook );
}

// Clear lockout transients.
$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '_transient_securelite_lf_%' OR option_name LIKE '_transient_timeout_securelite_lf_%'" ); // phpcs:ignore WordPress.DB
