<?php
/**
 * Signal Collector — hooks WordPress events and records structured entries in
 * the local security log that the dashboard renders. Nothing is transmitted.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Signal_Collector {

	/**
	 * Register hooks.
	 */
	public function hooks() {
		// Auth.
		add_action( 'wp_login', array( $this, 'on_login' ), 10, 2 );
		add_action( 'wp_login_failed', array( $this, 'on_login_failed' ), 10, 1 );

		// Account / privilege changes (post-exploitation signals).
		add_action( 'user_register', array( $this, 'on_user_register' ), 10, 1 );
		add_action( 'set_user_role', array( $this, 'on_role_change' ), 10, 3 );
		add_action( 'profile_update', array( $this, 'on_profile_update' ), 10, 2 );

		// Plugin/theme lifecycle (supply-chain signals).
		add_action( 'activated_plugin', array( $this, 'on_plugin_activated' ), 10, 1 );
		add_action( 'switch_theme', array( $this, 'on_theme_switch' ), 10, 1 );
		add_action( 'upgrader_process_complete', array( $this, 'on_upgrade' ), 10, 2 );

		// Outbound HTTP baseline.
		add_filter( 'pre_http_request', array( $this, 'on_outbound_http' ), 10, 3 );
	}

	public function on_login( $user_login, $user ) {
		// Stamp the account so posture can spot dormant administrators later.
		// WordPress does not record a last-login date, so this only ever knows
		// about logins since SecureLite was installed — reported honestly as
		// "unknown" rather than counted as dormant.
		if ( isset( $user->ID ) && $user->ID ) {
			update_user_meta( (int) $user->ID, 'securelite_last_login', time() );
		}

		Queue::add(
			'login_success',
			array(
				'user'    => sanitize_user( $user_login ),
				'user_id' => isset( $user->ID ) ? (int) $user->ID : 0,
				'roles'   => isset( $user->roles ) ? array_map( 'sanitize_key', (array) $user->roles ) : array(),
				'ua'      => securelite_user_agent(),
			),
			0
		);
	}

	public function on_login_failed( $username ) {
		Queue::add(
			'login_failed',
			array(
				'user' => sanitize_user( $username ),
				'ua'   => securelite_user_agent(),
			),
			1
		);
	}

	public function on_user_register( $user_id ) {
		$user = get_userdata( $user_id );
		Queue::add(
			'user_register',
			array(
				'user_id' => (int) $user_id,
				'login'   => $user ? sanitize_user( $user->user_login ) : '',
				'roles'   => $user ? array_map( 'sanitize_key', (array) $user->roles ) : array(),
			),
			1
		);
	}

	public function on_role_change( $user_id, $role, $old_roles ) {
		$privileged = in_array( $role, array( 'administrator', 'editor' ), true );
		Queue::add(
			'role_change',
			array(
				'user_id'   => (int) $user_id,
				'new_role'  => sanitize_key( $role ),
				'old_roles' => array_map( 'sanitize_key', (array) $old_roles ),
			),
			$privileged ? 2 : 1
		);
	}

	public function on_profile_update( $user_id, $old_user_data ) {
		$new = get_userdata( $user_id );
		if ( $new && isset( $old_user_data->user_email ) && $new->user_email !== $old_user_data->user_email ) {
			Queue::add(
				'admin_email_change',
				array(
					'user_id' => (int) $user_id,
					'changed' => 'user_email',
				),
				2
			);
		}
	}

	public function on_plugin_activated( $plugin ) {
		Queue::add( 'plugin_activated', array( 'plugin' => sanitize_text_field( $plugin ) ), 1 );
	}

	public function on_theme_switch( $new_name ) {
		Queue::add( 'theme_switch', array( 'theme' => sanitize_text_field( $new_name ) ), 1 );
	}

	/**
	 * Capture plugin/theme update events for supply-chain inspection.
	 */
	public function on_upgrade( $upgrader, $data ) {
		if ( ! is_array( $data ) ) {
			return;
		}
		Queue::add(
			'package_upgrade',
			array(
				'type'   => isset( $data['type'] ) ? sanitize_key( $data['type'] ) : '',
				'action' => isset( $data['action'] ) ? sanitize_key( $data['action'] ) : '',
				'items'  => isset( $data['plugins'] ) ? array_map( 'sanitize_text_field', (array) $data['plugins'] )
					: ( isset( $data['themes'] ) ? array_map( 'sanitize_text_field', (array) $data['themes'] ) : array() ),
			),
			1
		);
	}

	/**
	 * Learn the set of outbound hosts the site contacts; flag first-seen ones.
	 * Returns false to NOT short-circuit the request (we only observe).
	 *
	 * @param false  $pre  Short-circuit value.
	 * @param array  $args Request args.
	 * @param string $url  Target URL.
	 * @return false
	 */
	public function on_outbound_http( $pre, $args, $url ) {
		$host = wp_parse_url( $url, PHP_URL_HOST );
		if ( ! $host ) {
			return $pre;
		}

		$known = State::get( 'outbound_hosts', array() );
		if ( ! is_array( $known ) ) {
			$known = array();
		}
		if ( ! in_array( $host, $known, true ) ) {
			// Cap the baseline list to avoid unbounded growth.
			if ( count( $known ) < 200 ) {
				$known[] = $host;
				State::set( 'outbound_hosts', $known );
			}
			Queue::add( 'outbound_host_new', array( 'host' => sanitize_text_field( $host ) ), 0 );
		}

		return $pre; // Always false — observe, never block here.
	}
}
