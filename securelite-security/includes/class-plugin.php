<?php
/**
 * Main plugin orchestrator (singleton).
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Plugin {

	/** @var Plugin */
	private static $instance;

	/** @var array */
	public $settings;

	public static function instance() {
		if ( ! self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {
		$this->settings = get_option( 'securelite_settings', array() );
		$this->boot();
	}

	/**
	 * Wire up modules.
	 */
	private function boot() {
		// Before anything can refuse the request: tag WordPress's answers to
		// Attack Simulation probes, so the simulation can tell them apart from
		// answers sent by the host's firewall or a page cache.
		Verification::mark_selftest_response();

		if ( empty( $this->settings['enabled'] ) ) {
			return;
		}

		// Where the server time goes: one request in 20 measured at shutdown,
		// totals kept on this site only. Hooked before the rate limiter so the
		// requests it turns away are counted too.
		( new Server_Time() )->hooks();

		// Rate limiting runs first so abusive requests are dropped before any
		// of the heavier work below.
		if ( securelite_setting( 'rate_limit', 1 ) ) {
			( new Rate_Limiter() )->hooks();
		}

		// Local security event log. Everything stays in this site's own
		// database — nothing is sent anywhere.
		( new Signal_Collector() )->hooks();

		// Smart protection: check the browser, not the person, when unsure.
		if ( Smart::enabled() ) {
			( new Smart() )->hooks();
		}

		// Comment spam from bots, refused from install.
		if ( securelite_setting( 'comment_shield', 1 ) ) {
			( new Comment_Shield() )->hooks();
		}
		// Clear page caches once when it starts, so old copies of the form go.
		add_action( 'admin_init', array( 'SecureLite\\Comment_Shield', 'maybe_clear_caches' ), 3 );
		// Count refused pingbacks and trackbacks so the owner can see them.
		if ( securelite_setting( 'comment_shield', 1 ) || securelite_setting( 'block_xmlrpc' ) ) {
			add_action( 'init', array( 'SecureLite\\Comment_Shield', 'count_pings' ), 0 );
			add_action( 'template_redirect', array( 'SecureLite\\Comment_Shield', 'count_routed_trackback' ), 0 );
		}

		// Hardening modules (toggleable).
		if ( ! empty( $this->settings['login_protection'] ) ) {
			( new Enforcer() )->hooks();
		}
		if ( ! empty( $this->settings['hide_login'] ) ) {
			( new Login_Url() )->hooks();
		}
		if ( ! empty( $this->settings['two_factor'] ) ) {
			( new Two_Factor() )->hooks();
		}
		if ( ! empty( $this->settings['file_integrity'] ) ) {
			( new File_Integrity() )->hooks();
		}
		if ( ! empty( $this->settings['firewall'] ) ) {
			( new Firewall() )->hooks();
		}
		$policy = new Password_Policy();
		if ( securelite_setting( 'password_policy' ) ) {
			$policy->hooks();
		}
		// The "require a new password" flag is enforced whether or not the policy
		// itself is switched on — see Password_Policy::force_hooks().
		$policy->force_hooks();
		if ( securelite_setting( 'malware_scan', 1 ) ) {
			( new Malware_Scanner() )->hooks();
		}

		( new Posture() )->hooks();

		// Email. Registered on every request, not just admin ones, because both
		// the digest and the critical check run from cron.
		( new Notifier() )->hooks();

		// Admin UI + admin-approved hardening actions.
		if ( is_admin() ) {
			( new Admin() )->hooks();
			( new Hardening() )->hooks();
			( new Post_Hack() )->hooks();
			( new Verification() )->hooks();
			( new Support() )->hooks();
			( new Exit_Feedback() )->hooks(); // Optional "why are you leaving?"; sends nothing.
		}

		// Capture baseline once after activation, on first admin load.
		if ( get_option( 'securelite_needs_baseline' ) ) {
			add_action(
				'admin_init',
				function () {
					( new File_Integrity() )->capture_baseline();
					( new Posture() )->run_scan();
					delete_option( 'securelite_needs_baseline' );
				}
			);
		}
	}
}
