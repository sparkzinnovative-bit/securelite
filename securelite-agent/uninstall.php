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
foreach ( array( 'securelite_settings', 'securelite_secret', 'securelite_install_id', 'securelite_needs_baseline', 'securelite_version' ) as $opt ) {
	delete_option( $opt );
}

// Remove user meta (2FA secrets, recovery codes, last-login stamp).
foreach ( array( 'securelite_totp_secret', 'securelite_totp_enabled', 'securelite_totp_pending', 'securelite_totp_recovery', 'securelite_last_login' ) as $meta ) {
	delete_metadata( 'user', 0, $meta, '', true );
}

// Remove the wp-config backup directory and anything in it.
$securelite_backup_dir = WP_CONTENT_DIR . '/securelite-backups';
if ( is_dir( $securelite_backup_dir ) ) {
	$securelite_files = glob( $securelite_backup_dir . '/{,.}*', GLOB_BRACE );
	if ( is_array( $securelite_files ) ) {
		foreach ( $securelite_files as $securelite_file ) {
			if ( is_file( $securelite_file ) ) {
				@unlink( $securelite_file ); // phpcs:ignore
			}
		}
	}
	@rmdir( $securelite_backup_dir ); // phpcs:ignore
}

// Remove any pre-0.2.2 backups that were written into the web root.
foreach ( array( ABSPATH, dirname( ABSPATH ) . '/' ) as $securelite_root ) {
	$securelite_legacy = glob( $securelite_root . 'wp-config.php.securelite-bak-*' );
	if ( is_array( $securelite_legacy ) ) {
		foreach ( $securelite_legacy as $securelite_file ) {
			@unlink( $securelite_file ); // phpcs:ignore
		}
	}
}

// Clear scheduled events.
foreach ( array( 'securelite_heartbeat', 'securelite_flush_queue', 'securelite_integrity_sweep', 'securelite_malware_scan' ) as $hook ) {
	wp_clear_scheduled_hook( $hook );
}

// Clear lockout transients.
$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '_transient_securelite_lf_%' OR option_name LIKE '_transient_timeout_securelite_lf_%'" ); // phpcs:ignore WordPress.DB
