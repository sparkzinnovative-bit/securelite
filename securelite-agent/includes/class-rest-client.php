<?php
/**
 * Rest_Client — transports queued events to SecureLite Cloud and runs the
 * tamper-evident heartbeat (the "dead-man's switch").
 *
 * Security:
 *  - Every payload is HMAC-SHA256 signed with a per-site secret.
 *  - A timestamp + nonce are included for replay protection.
 *  - Cloud-pushed rules are signature-verified before caching (TODO Phase 2).
 *
 * Standalone mode: if no cloud_endpoint is configured, the agent runs fully
 * locally — it still collects, hardens, and scores posture; it simply prunes
 * the queue instead of transmitting.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Rest_Client {

	public function hooks() {
		add_action( 'securelite_flush_queue', array( $this, 'flush' ) );
		add_action( 'securelite_heartbeat', array( $this, 'heartbeat' ) );
	}

	/**
	 * Is the cloud configured?
	 *
	 * @return bool
	 */
	private function connected() {
		$endpoint = securelite_setting( 'cloud_endpoint' );
		$key      = securelite_setting( 'site_key' );
		return ! empty( $endpoint ) && ! empty( $key );
	}

	/**
	 * Flush pending events to the cloud (or prune locally when standalone).
	 */
	public function flush() {
		if ( ! $this->connected() ) {
			// Standalone: keep only the most recent 1000 events for the dashboard.
			$this->prune_local();
			return;
		}

		$batch = Queue::batch( 100 );
		if ( empty( $batch ) ) {
			return;
		}

		$ids    = wp_list_pluck( $batch, 'id' );
		$events = array_map(
			function ( $row ) {
				return array(
					'type'       => $row['type'],
					'severity'   => (int) $row['severity'],
					'payload'    => json_decode( $row['payload'], true ),
					'ip'         => $row['ip'],
					'created_at' => $row['created_at'],
				);
			},
			$batch
		);

		$res = $this->post(
			'/ingest/events',
			array( 'events' => $events )
		);

		if ( is_wp_error( $res ) || (int) wp_remote_retrieve_response_code( $res ) >= 300 ) {
			Queue::bump_attempts( $ids );
			return;
		}

		Queue::remove( $ids );
		$this->cache_rules( $res );
	}

	/**
	 * Heartbeat: proves the agent is alive. The cloud tracks cadence; a missed
	 * heartbeat raises a tamper alarm there. Locally we just record the time.
	 */
	public function heartbeat() {
		$state = array(
			'agent_version' => SECURELITE_VERSION,
			'php'           => PHP_VERSION,
			'wp'            => get_bloginfo( 'version' ),
			'queue_pending' => Queue::pending(),
			'posture_score' => State::get( 'posture_score', null ),
			'site_url'      => home_url(),
		);

		State::set( 'last_heartbeat', time() );

		if ( ! $this->connected() ) {
			return;
		}

		$res = $this->post( '/ingest/heartbeat', $state );
		if ( ! is_wp_error( $res ) && (int) wp_remote_retrieve_response_code( $res ) < 300 ) {
			State::set( 'last_heartbeat_ack', time() );
			$this->cache_rules( $res );
		}
	}

	/**
	 * Signed POST to the cloud.
	 *
	 * @param string $path Endpoint path.
	 * @param array  $body Body data.
	 * @return array|\WP_Error
	 */
	private function post( $path, array $body ) {
		$endpoint = untrailingslashit( securelite_setting( 'cloud_endpoint' ) );
		$site_key = securelite_setting( 'site_key' );
		$secret   = get_option( 'securelite_secret' );

		$envelope = array(
			'site_key'  => $site_key,
			'install'   => get_option( 'securelite_install_id' ),
			'timestamp' => time(),
			'nonce'     => wp_generate_password( 16, false ),
			'data'      => $body,
		);

		$json      = wp_json_encode( $envelope );
		$signature = hash_hmac( 'sha256', $json, $secret );

		return wp_remote_post(
			$endpoint . $path,
			array(
				'timeout'     => 8,
				'redirection' => 0,
				'blocking'    => true,
				'headers'     => array(
					'Content-Type'        => 'application/json',
					'X-SecureLite-Sig'    => $signature,
					'X-SecureLite-Site'   => $site_key,
				),
				'body'        => $json,
			)
		);
	}

	/**
	 * Verify + cache rules returned by the cloud.
	 *
	 * @param array $res HTTP response.
	 */
	private function cache_rules( $res ) {
		$body = json_decode( wp_remote_retrieve_body( $res ), true );
		if ( empty( $body['rules'] ) || ! is_array( $body['rules'] ) ) {
			return;
		}
		// Phase 2: verify body['signature'] over rules before trusting them.
		State::set( 'cloud_rules', $body['rules'] );
		State::set( 'cloud_rules_at', time() );
	}

	/**
	 * Standalone pruning: cap the local queue so it stays a rolling buffer.
	 */
	private function prune_local() {
		global $wpdb;
		$table = $wpdb->prefix . 'securelite_queue';
		$count = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table}" );
		if ( $count > 1000 ) {
			$wpdb->query( "DELETE FROM {$table} ORDER BY id ASC LIMIT " . ( $count - 1000 ) );
		}
	}
}
