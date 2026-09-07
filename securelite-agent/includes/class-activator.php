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
	 * Create the three agent tables. Heavy data lives in the cloud; the agent
	 * keeps only an outbound queue, a rules cache, and key/value state.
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

		$rules = "CREATE TABLE {$prefix}rules_cache (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			rule_type VARCHAR(64) NOT NULL,
			spec LONGTEXT NOT NULL,
			expires_at DATETIME NULL,
			PRIMARY KEY (id),
			KEY rule_type (rule_type)
		) {$charset};";

		$state = "CREATE TABLE {$prefix}state (
			skey VARCHAR(191) NOT NULL,
			sval LONGTEXT NOT NULL,
			updated_at DATETIME NOT NULL,
			PRIMARY KEY (skey)
		) {$charset};";

		dbDelta( $queue );
		dbDelta( $rules );
		dbDelta( $state );
	}

	/**
	 * Seed default settings and a per-site signing secret.
	 */
	private static function seed_options() {
		$defaults = array(
			'enabled'           => 1,
			'cloud_endpoint'    => '',
			'site_key'          => '',
			'behind_proxy'      => 0,
			'login_protection'  => 1,
			'max_attempts'      => 5,
			'lockout_minutes'   => 15,
			'allowlist_ips'     => '',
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

		// HMAC signing secret for cloud payloads (never leaves the site).
		if ( ! get_option( 'securelite_secret' ) ) {
			update_option( 'securelite_secret', wp_generate_password( 64, true, true ), false );
		}
		if ( ! get_option( 'securelite_install_id' ) ) {
			update_option( 'securelite_install_id', wp_generate_uuid4(), false );
		}
	}

	/**
	 * Schedule the heartbeat, queue flush, and integrity sweep.
	 */
	private static function schedule_events() {
		if ( ! wp_next_scheduled( 'securelite_heartbeat' ) ) {
			wp_schedule_event( time() + 60, 'securelite_5min', 'securelite_heartbeat' );
		}
		if ( ! wp_next_scheduled( 'securelite_flush_queue' ) ) {
			wp_schedule_event( time() + 90, 'securelite_5min', 'securelite_flush_queue' );
		}
		if ( ! wp_next_scheduled( 'securelite_integrity_sweep' ) ) {
			wp_schedule_event( time() + 120, 'securelite_5min', 'securelite_integrity_sweep' );
		}
		if ( ! wp_next_scheduled( 'securelite_malware_scan' ) ) {
			wp_schedule_event( time() + 150, 'daily', 'securelite_malware_scan' );
		}
	}
}
