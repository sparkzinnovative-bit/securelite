<?php
/**
 * Activation: create tables, defaults, scheduled events, secret key.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Activator {

	/**
	 * Run on activation.
	 */
	public static function activate() {
		self::create_tables();
		self::seed_options();
		self::schedule_events();

		// Capture an initial file-integrity baseline on the next request.
		update_option( 'securelite_needs_baseline', 1, false );

		flush_rewrite_rules();
	}

	/**
	 * Create the two agent tables: the local security event log, and key/value
	 * state. Both live in this site's own database and go no further.
	 */
	private static function create_tables() {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		$charset = $wpdb->get_charset_collate();
		$prefix  = $wpdb->prefix . 'securelite_';

		$queue = "CREATE TABLE {$prefix}queue (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			type VARCHAR(64) NOT NULL,
			severity TINYINT NOT NULL DEFAULT 0,
			payload LONGTEXT NOT NULL,
			ip VARCHAR(45) NOT NULL DEFAULT '',
			attempts SMALLINT NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL,
			PRIMARY KEY (id),
			KEY type (type),
			KEY created_at (created_at)
		) {$charset};";

		$state = "CREATE TABLE {$prefix}state (
			skey VARCHAR(191) NOT NULL,
			sval LONGTEXT NOT NULL,
			updated_at DATETIME NOT NULL,
			PRIMARY KEY (skey)
		) {$charset};";

		dbDelta( $queue );
		dbDelta( $state );
	}

	/**
	 * Seed default settings.
	 */
	private static function seed_options() {
		$defaults = array(
			'enabled'           => 1,
			'behind_proxy'      => 0,
			'login_protection'  => 1,
			'max_attempts'      => 5,
			'lockout_minutes'   => 15,
			'allowlist_ips'     => '',
			'support_name'      => '',
			'support_link'      => '',
			'support_note'      => '',
			'block_xmlrpc'      => 1,
			'disable_user_enum' => 1,
			'two_factor'        => 0,
			'file_integrity'    => 1,
			'firewall'          => 1,
			'firewall_mode'     => 'monitor',
			'malware_scan'      => 1,
			'rate_limit'        => 1,
			'rate_mode'         => 'block',
			'rate_max'          => 120,
			'rate_window'       => 60,
			'tame_heartbeat'    => 1,
			'hide_login'        => 0,
			'login_slug'        => '',
			'allow_file_edit'   => 0,
		);

		$existing = get_option( 'securelite_settings', array() );
		update_option( 'securelite_settings', wp_parse_args( $existing, $defaults ) );
	}

	/**
	 * Schedule the recurring local jobs.
	 *
	 * Note: the 'securelite_heartbeat' hook name is historical — it now drives
	 * only the local posture rescan. Kept as-is so existing schedules are not
	 * orphaned on upgrade.
	 */
	private static function schedule_events() {
		if ( ! wp_next_scheduled( 'securelite_heartbeat' ) ) {
			wp_schedule_event( time() + 60, 'securelite_5min', 'securelite_heartbeat' );
		}
		if ( ! wp_next_scheduled( 'securelite_integrity_sweep' ) ) {
			wp_schedule_event( time() + 120, 'securelite_5min', 'securelite_integrity_sweep' );
		}
		if ( ! wp_next_scheduled( 'securelite_malware_scan' ) ) {
			wp_schedule_event( time() + 150, 'daily', 'securelite_malware_scan' );
		}
	}
}
