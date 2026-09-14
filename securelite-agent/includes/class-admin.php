<?php
/**
 * Admin — settings registration, menu, dashboard, and settings views.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Admin {

	public function hooks() {
		add_action( 'admin_menu', array( $this, 'menu' ) );
		add_action( 'admin_init', array( $this, 'register_settings' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'assets' ) );
		add_filter( 'plugin_action_links_' . SECURELITE_BASENAME, array( $this, 'action_links' ) );
	}

	public function menu() {
		add_menu_page(
			__( 'SecureLite', 'securelite-agent' ),
			__( 'SecureLite', 'securelite-agent' ),
			'manage_options',
			'securelite',
			array( $this, 'render_dashboard' ),
			'dashicons-shield-alt',
			81
		);
		add_submenu_page( 'securelite', __( 'Dashboard', 'securelite-agent' ), __( 'Dashboard', 'securelite-agent' ), 'manage_options', 'securelite', array( $this, 'render_dashboard' ) );
		add_submenu_page( 'securelite', __( 'Settings', 'securelite-agent' ), __( 'Settings', 'securelite-agent' ), 'manage_options', 'securelite-settings', array( $this, 'render_settings' ) );
	}

	public function assets( $hook ) {
		if ( false === strpos( $hook, 'securelite' ) ) {
			return;
		}
		$css = SECURELITE_DIR . 'admin/css/admin.css';
		$ver = file_exists( $css ) ? (string) filemtime( $css ) : SECURELITE_VERSION;
		wp_enqueue_style( 'securelite-admin', SECURELITE_URL . 'admin/css/admin.css', array(), $ver );

		$js = SECURELITE_DIR . 'admin/js/admin.js';
		if ( file_exists( $js ) ) {
			wp_enqueue_script(
				'securelite-admin',
				SECURELITE_URL . 'admin/js/admin.js',
				array(),
				(string) filemtime( $js ),
				true
			);
		}
	}

	public function action_links( $links ) {
		$settings = '<a href="' . esc_url( admin_url( 'admin.php?page=securelite-settings' ) ) . '">' . esc_html__( 'Settings', 'securelite-agent' ) . '</a>';
		array_unshift( $links, $settings );
		return $links;
	}

	/**
	 * Register the single settings option with a sanitizing callback.
	 */
	public function register_settings() {
		register_setting(
			'securelite_settings_group',
			'securelite_settings',
			array(
				'type'              => 'array',
				'sanitize_callback' => array( $this, 'sanitize' ),
				'default'           => array(),
			)
		);
	}

	/**
	 * Sanitize all settings.
	 *
	 * @param array $input Raw input.
	 * @return array
	 */
	public function sanitize( $input ) {
		$out = get_option( 'securelite_settings', array() );

		$checkboxes = array( 'enabled', 'behind_proxy', 'login_protection', 'block_xmlrpc', 'disable_user_enum', 'two_factor', 'file_integrity', 'firewall', 'malware_scan', 'rate_limit', 'tame_heartbeat', 'hide_login', 'allow_file_edit', 'password_policy' );
		foreach ( $checkboxes as $key ) {
			$out[ $key ] = empty( $input[ $key ] ) ? 0 : 1;
		}

		// Custom login slug — reject reserved/empty values, and never enable
		// hiding without a valid slug (that would be a lockout risk).
		$slug     = isset( $input['login_slug'] ) ? sanitize_title( $input['login_slug'] ) : '';
		$reserved = array( 'wp-admin', 'wp-login', 'admin', 'login', 'dashboard', 'wp-content', 'wp-includes', 'wp-json', 'index.php' );
		if ( in_array( $slug, $reserved, true ) ) {
			$slug = '';
			add_settings_error( 'securelite_settings', 'bad_login_slug', __( 'That login slug is reserved — pick a different word.', 'securelite-agent' ) );
		}
		$out['login_slug'] = $slug;
		if ( '' === $slug ) {
			$out['hide_login'] = 0;
		}

		$out['firewall_mode'] = ( isset( $input['firewall_mode'] ) && 'block' === $input['firewall_mode'] ) ? 'block' : 'monitor';
		$out['rate_mode']     = ( isset( $input['rate_mode'] ) && 'block' === $input['rate_mode'] ) ? 'block' : 'monitor';
		$out['rate_max']      = isset( $input['rate_max'] ) ? max( 10, min( 5000, (int) $input['rate_max'] ) ) : 240;
		$out['rate_window']   = isset( $input['rate_window'] ) ? max( 5, min( 3600, (int) $input['rate_window'] ) ) : 60;

		$out['max_attempts']      = isset( $input['max_attempts'] ) ? max( 1, min( 50, (int) $input['max_attempts'] ) ) : 5;
		$out['totp_max_attempts'] = isset( $input['totp_max_attempts'] ) ? max( 3, min( 50, (int) $input['totp_max_attempts'] ) ) : 10;
		$out['lockout_minutes']   = isset( $input['lockout_minutes'] ) ? max( 1, min( 1440, (int) $input['lockout_minutes'] ) ) : 15;

		// Support contact — free text shown on the Support screen. The link may
		// be a URL or an email address, so it is validated as whichever it looks
		// like rather than forced through esc_url_raw (which would mangle an
		// address into a relative URL and quietly break the button).
		$out['support_name'] = isset( $input['support_name'] ) ? sanitize_text_field( wp_unslash( $input['support_name'] ) ) : '';
		$out['support_note'] = isset( $input['support_note'] ) ? substr( sanitize_text_field( wp_unslash( $input['support_note'] ) ), 0, 200 ) : '';

		$support_link = isset( $input['support_link'] ) ? trim( (string) wp_unslash( $input['support_link'] ) ) : '';
		if ( '' === $support_link ) {
			$out['support_link'] = '';
		} elseif ( is_email( $support_link ) ) {
			$out['support_link'] = sanitize_email( $support_link );
		} else {
			// People type "example.com". Assume https rather than rejecting it —
			// but only when no scheme was given at all, so javascript: and other
			// unwanted schemes still fall through to esc_url_raw and are refused.
			if ( ! preg_match( '#^[a-z][a-z0-9+.\-]*:#i', $support_link ) ) {
				$support_link = 'https://' . ltrim( $support_link, '/' );
			}

			$clean = esc_url_raw( $support_link, array( 'http', 'https' ) );
			$out['support_link'] = $clean ? $clean : '';
			if ( ! $clean ) {
				add_settings_error(
					'securelite_settings',
					'bad_support_link',
					__( 'The support link was not saved — it is neither a valid http(s) address nor an email address.', 'securelite-agent' )
				);
			}
		}

		// Trusted IPs — one per line, exact address or CIDR. Bad entries are
		// dropped and reported rather than stored, so a typo can never sit in
		// the list looking like protection that isn't there.
		$allow_raw = isset( $input['allowlist_ips'] ) ? (string) wp_unslash( $input['allowlist_ips'] ) : '';
		$good      = array();
		$bad       = array();
		foreach ( preg_split( '/[\s,]+/', $allow_raw ) as $entry ) {
			$entry = trim( (string) $entry );
			if ( '' === $entry ) {
				continue;
			}
			if ( securelite_valid_ip_entry( $entry ) ) {
				$good[] = $entry;
			} else {
				$bad[] = $entry;
			}
		}
		$out['allowlist_ips'] = implode( "\n", array_slice( array_values( array_unique( $good ) ), 0, 100 ) );

		if ( ! empty( $bad ) ) {
			add_settings_error(
				'securelite_settings',
				'bad_allowlist_ip',
				sprintf(
					/* translators: %s: comma-separated list of rejected entries */
					__( 'These trusted-IP entries were not saved because they are not a valid IP address or CIDR range: %s', 'securelite-agent' ),
					esc_html( implode( ', ', array_slice( $bad, 0, 10 ) ) )
				)
			);
		}

		return $out;
	}

	public function render_dashboard() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		require SECURELITE_DIR . 'admin/views/dashboard.php';
	}

	public function render_settings() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		require SECURELITE_DIR . 'admin/views/settings.php';
	}
}
