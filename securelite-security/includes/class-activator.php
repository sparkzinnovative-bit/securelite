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
		self::run_migrations( '' );

		// Put back anything the last deactivation handed over. Deactivating to
		// troubleshoot for ten minutes should not silently cost you the hardening
		// you applied six months ago.
		Reversal::reapply_pending();

		// Capture an initial file-integrity baseline on the next request.
		update_option( 'securelite_needs_baseline', 1, false );

		flush_rewrite_rules();
	}

	/**
	 * Run once per version change, on an admin request.
	 *
	 * Activation hooks do not fire when a plugin is updated in place, so anything
	 * that must reach existing installs — a security cleanup above all — needs a
	 * version check like this one rather than a line in activate().
	 */
	public static function maybe_upgrade() {
		$stored = (string) get_option( 'securelite_version', '' );
		if ( SECURELITE_VERSION === $stored ) {
			return;
		}
		// This runs on every request (init), so right after an update several
		// may arrive at once. One runs the migrations; the rest leave it, and
		// the integrity sweep waits for it (upgrade_pending()).
		if ( ! self::take_upgrade_lock() ) {
			return;
		}
		try {
			self::create_tables();
			self::seed_options();
			self::run_migrations( $stored );
			update_option( 'securelite_version', SECURELITE_VERSION, true );
		} catch ( \Throwable $e ) {
			// This runs on visitors' requests too: a failed step must never
			// break the site. The lock is left in place, so it is tried again
			// once the lock goes stale (UPGRADE_LOCK_MAX), not on every request.
			// Until it succeeds the file check waits, and the owner is told.
			update_option(
				self::UPGRADE_ERROR,
				array(
					'at'    => time(),
					'from'  => $stored,
					'to'    => SECURELITE_VERSION,
					'error' => substr( $e->getMessage(), 0, 300 ),
				),
				false
			);
			return;
		}
		delete_option( self::UPGRADE_LOCK );
		delete_option( self::UPGRADE_ERROR );
	}

	/** Option holding why the last upgrade attempt failed, until one succeeds. */
	const UPGRADE_ERROR = 'securelite_upgrade_error';

	/** Option holding the time an upgrade started, while it runs. */
	const UPGRADE_LOCK = 'securelite_upgrade_lock';

	/** A lock older than this belongs to a request that died; take it over. */
	const UPGRADE_LOCK_MAX = 600;

	/**
	 * Has the plugin's code been updated without its migrations having run
	 * yet? Then stored state may not match what the new code expects, and the
	 * integrity sweep must not compare against it.
	 *
	 * @return bool
	 */
	public static function upgrade_pending() {
		return SECURELITE_VERSION !== (string) get_option( 'securelite_version', '' );
	}

	/**
	 * Take the upgrade lock. INSERT IGNORE is atomic: add_option() is not
	 * (it checks, then upserts), so two requests could both win with it.
	 *
	 * @return bool True when this request holds the lock.
	 */
	private static function take_upgrade_lock() {
		global $wpdb;
		$sql = "INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')";
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- atomic lock on the plugin's own option; the table name is WordPress's.
		if ( 1 === (int) $wpdb->query( $wpdb->prepare( $sql, self::UPGRADE_LOCK, (string) time() ) ) ) {
			wp_cache_delete( 'notoptions', 'options' );
			return true;
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- read past the options cache, which another request's lock never reaches.
		$since = (int) $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", self::UPGRADE_LOCK ) );
		if ( $since && time() - $since > self::UPGRADE_LOCK_MAX ) {
			// Stale: remove it so the next request can take it.
			delete_option( self::UPGRADE_LOCK );
		}
		return false;
	}

	/**
	 * Version-gated one-time tasks.
	 *
	 * @param string $from Previously stored version ('' on first run).
	 */
	private static function run_migrations( $from ) {
		// Up to 0.2.11 SecureLite kept a folder in uploads (Attack Simulation
		// samples, and 0.2.9's wp-config backups). It writes no files there any
		// more, so the folder is removed. An uploads .htaccess rule written by an
		// earlier version is left as it is: it protects the site, and it belongs
		// to the site owner now. Safe to run repeatedly.
		if ( '' === $from || version_compare( $from, '0.2.12', '<' ) ) {
			Hardening::remove_legacy_storage();
			State::delete( 'uploads_hardened_at' );
			State::delete( 'uploads_rules_rev' );
			// File paths are now resolved through Paths and normalized, so the
			// integrity baseline is re-captured under the new spelling rather than
			// reporting every watched file as new.
			update_option( 'securelite_needs_baseline', 1, false );
		}

		// 0.2.22: protection starts blocking. The firewall and rate limiting used
		// to ship in watch-only mode, so a site with SecureLite installed still
		// let attacks and floods through until someone changed a setting. The
		// free plugin stops attacks; watching from outside is what Cloud adds.
		// Existing sites are switched too, and the changelog and upgrade notice
		// say so. On/off switches are left exactly as the owner set them.
		if ( '' !== $from && version_compare( $from, '0.2.22', '<' ) ) {
			$opts = get_option( 'securelite_settings', array() );
			if ( is_array( $opts ) ) {
				$opts['firewall_mode'] = 'block';
				$opts['rate_mode']     = 'block';
				update_option( 'securelite_settings', $opts );
				State::set( 'switched_to_block_at', time() );
			}
		}

		// 0.2.26: 0.2.25 accepted some watched-file changes by itself (version
		// went up, malware scan clean). That proves neither who made the change
		// nor that it is safe, so each one goes back on the dashboard list for
		// the owner to confirm once. No email: they are not new.
		if ( '' !== $from && version_compare( $from, '0.2.26', '<' ) && class_exists( __NAMESPACE__ . '\\File_Integrity' ) ) {
			( new File_Integrity() )->reopen_auto_accepted();
		}

		// 0.2.27 also watches a child theme's functions.php. Take its snapshot as
		// it is now (the same trust as on install) instead of reporting every
		// child-theme site's file as new after the update.
		if ( '' !== $from && version_compare( $from, '0.2.27', '<' ) && class_exists( __NAMESPACE__ . '\\File_Integrity' ) ) {
			( new File_Integrity() )->adopt_missing_theme_files( __( 'SecureLite 0.2.27 update (child theme now watched)', 'securelite-security' ) );
		}

		// 0.2.28 keeps the update run under one key; drop 0.2.27's.
		if ( '' !== $from && version_compare( $from, '0.2.28', '<' ) ) {
			State::delete( 'integrity_update_started' );
		}

		// 0.2.8 stopped trusting forwarded IP headers from any connection. An
		// existing site with proxy mode on is overwhelmingly a Cloudflare site;
		// without the preset its visitors would suddenly share Cloudflare's
		// addresses for lockouts. Turning the preset on trusts only genuine
		// Cloudflare edges, so it cannot re-open the spoofing hole.
		if ( '' !== $from && version_compare( $from, '0.2.8', '<' ) ) {
			$opts = get_option( 'securelite_settings', array() );
			if ( ! empty( $opts['behind_proxy'] ) && empty( $opts['trusted_proxies'] ) && empty( $opts['proxy_cloudflare'] ) ) {
				$opts['proxy_cloudflare'] = 1;
				update_option( 'securelite_settings', $opts );
			}
		}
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

		// The tables exist now; drop any "missing" answer cached earlier in this request.
		securelite_table_ready( '', true );
	}

	/**
	 * Seed default settings.
	 */
	private static function seed_options() {
		$defaults = array(
			'enabled'           => 1,
			'behind_proxy'      => 0,
			'proxy_cloudflare'  => 0,
			'trusted_proxies'   => '',
			'login_protection'  => 1,
			'smart_protection'  => 1,
			'comment_shield'    => 1,
			'comment_limit'     => 5,
			'max_attempts'      => 5,
			'totp_max_attempts' => 10,
			'lockout_minutes'   => 15,
			'allowlist_ips'     => '',
			'notify_email'      => '',
			'notify_mode'       => 'digest',
			'password_policy'   => 0,
			'support_name'      => '',
			'support_link'      => '',
			'support_note'      => '',
			'block_xmlrpc'      => 1,
			'disable_user_enum' => 1,
			'two_factor'        => 0,
			'file_integrity'    => 1,
			'firewall'          => 1,
			'firewall_mode'     => 'block',
			'malware_scan'      => 1,
			'rate_limit'        => 1,
			'rate_mode'         => 'block',
			'rate_max'          => 240,
			'rate_window'       => 60,
			'tame_heartbeat'    => 1,
			'hide_login'        => 0,
			'login_slug'        => '',
			'allow_file_edit'   => 0,
			'revert_on_deactivate' => 1,
		);

		$existing = get_option( 'securelite_settings', array() );
		update_option( 'securelite_settings', wp_parse_args( $existing, $defaults ) );
	}

	/**
	 * Put back any of SecureLite's scheduled tasks that have gone missing.
	 *
	 * Only activation creates them, and deactivating removes them, so a task
	 * lost any other way (a deactivate/reactivate that did not run the hooks,
	 * another plugin clearing schedules, a damaged cron option) used to stay
	 * lost: the daily summary and the scans simply stopped, with nothing to say
	 * so. Runs on admin requests; when nothing is missing it costs four lookups
	 * in an option WordPress has already loaded.
	 *
	 * @return string[] The hooks that were missing and have been recreated.
	 */
	public static function ensure_schedules() {
		$missing = array();
		foreach ( array( 'securelite_heartbeat', 'securelite_integrity_sweep', 'securelite_malware_scan', Notifier::CRON_DIGEST ) as $hook ) {
			if ( ! wp_next_scheduled( $hook ) ) {
				$missing[] = $hook;
			}
		}
		if ( ! $missing ) {
			return array();
		}
		self::schedule_events();
		State::set(
			'schedule_repaired',
			array(
				'at'    => time(),
				'hooks' => $missing,
			)
		);
		return $missing;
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
		// The digest goes out well after the daily scan, so a finding from this
		// morning is already reflected in tonight's summary.
		if ( ! wp_next_scheduled( Notifier::CRON_DIGEST ) ) {
			wp_schedule_event( time() + ( 6 * HOUR_IN_SECONDS ), 'daily', Notifier::CRON_DIGEST );
		}
	}
}
