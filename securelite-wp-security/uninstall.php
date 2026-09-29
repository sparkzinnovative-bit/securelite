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

/*
 * Hand back the server-level changes FIRST, while the state table still exists —
 * it is what records whether SecureLite added the DISALLOW_FILE_EDIT define
 * itself (remove it) or edited one that was already there (put the original
 * back). Dropping the tables first would lose that distinction and leave us
 * guessing at someone else's wp-config.php.
 *
 * Only the four classes this needs are loaded; the plugin is not booted and no
 * hooks are registered.
 */
if ( ! defined( 'SECURELITE_DIR' ) ) {
	define( 'SECURELITE_DIR', plugin_dir_path( __FILE__ ) );
}
foreach ( array( 'helpers.php', 'class-state.php', 'class-queue.php', 'class-hardening.php', 'class-reversal.php' ) as $securelite_dep ) {
	$securelite_path = SECURELITE_DIR . 'includes/' . $securelite_dep;
	if ( is_readable( $securelite_path ) ) {
		require_once $securelite_path;
	}
}
if ( class_exists( 'SecureLite\\Reversal' ) ) {
	SecureLite\Reversal::revert_all( 'uninstall' );
}

// Drop agent tables.
foreach ( array( 'securelite_queue', 'securelite_rules_cache', 'securelite_state' ) as $securelite_t ) {
	$securelite_table = $wpdb->prefix . $securelite_t;
	$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $securelite_table ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.DirectDatabaseQuery.SchemaChange -- removing the plugin's own tables on uninstall.
}

// Remove options.
foreach ( array( 'securelite_settings', 'securelite_secret', 'securelite_install_id', 'securelite_needs_baseline', 'securelite_version', 'securelite_restored_notice' ) as $securelite_opt ) {
	delete_option( $securelite_opt );
}

// Remove user meta (2FA secrets, recovery codes, last-login stamp).
foreach ( array( 'securelite_totp_secret', 'securelite_totp_enabled', 'securelite_totp_pending', 'securelite_totp_recovery', 'securelite_last_login' ) as $securelite_meta ) {
	delete_metadata( 'user', 0, $securelite_meta, '', true );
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
foreach ( array( 'securelite_heartbeat', 'securelite_flush_queue', 'securelite_integrity_sweep', 'securelite_malware_scan', 'securelite_daily_digest' ) as $securelite_hook ) {
	wp_clear_scheduled_hook( $securelite_hook );
}

// Clear every SecureLite transient: lockout counters, crawler DNS cache, the
// self-test token, and the proxy observations used by the posture scan.
$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- bulk transient cleanup on uninstall; no core API deletes by prefix.
	$wpdb->prepare(
		"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
		$wpdb->esc_like( '_transient_securelite_' ) . '%',
		$wpdb->esc_like( '_transient_timeout_securelite_' ) . '%'
	)
);
