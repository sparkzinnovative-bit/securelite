<?php
/**
 * Outbound event queue. Events are buffered locally and flushed to the cloud
 * asynchronously, so collection never blocks a page load and survives outages.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Queue {

	const MAX_ROWS = 5000; // Safety cap so a local-only site can't fill the DB.

	private static function table() {
		global $wpdb;
		return $wpdb->prefix . 'securelite_queue';
	}

	/**
	 * Enqueue a structured event.
	 *
	 * @param string $type     Event type, e.g. 'login_failed'.
	 * @param array  $payload  Arbitrary structured data.
	 * @param int    $severity 0..3.
	 */
	public static function add( $type, array $payload = array(), $severity = 0 ) {
		global $wpdb;

		// Trim the oldest rows if we're over the cap (cheap backpressure).
		$count = (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . self::table() );
		if ( $count >= self::MAX_ROWS ) {
			$wpdb->query(
				'DELETE FROM ' . self::table() . ' ORDER BY id ASC LIMIT 500'
			);
		}

		$wpdb->insert(
			self::table(),
			array(
				'type'       => substr( sanitize_key( $type ), 0, 64 ),
				'severity'   => max( 0, min( 3, (int) $severity ) ),
				'payload'    => wp_json_encode( $payload ),
				'ip'         => securelite_client_ip(),
				'attempts'   => 0,
				'created_at' => current_time( 'mysql', true ),
			),
			array( '%s', '%d', '%s', '%s', '%d', '%s' )
		);
	}

	/**
	 * Pull a batch of pending events.
	 *
	 * @param int $limit Batch size.
	 * @return array
	 */
	public static function batch( $limit = 100 ) {
		global $wpdb;
		return $wpdb->get_results(
			$wpdb->prepare( 'SELECT * FROM ' . self::table() . ' ORDER BY id ASC LIMIT %d', $limit ),
			ARRAY_A
		);
	}

	/**
	 * Delete events by id after a successful flush.
	 *
	 * @param int[] $ids IDs.
	 */
	public static function remove( array $ids ) {
		global $wpdb;
		$ids = array_map( 'absint', $ids );
		if ( empty( $ids ) ) {
			return;
		}
		$in = implode( ',', $ids );
		$wpdb->query( 'DELETE FROM ' . self::table() . " WHERE id IN ($in)" );
	}

	/**
	 * Mark a batch as having failed (increment attempt counter).
	 *
	 * @param int[] $ids IDs.
	 */
	public static function bump_attempts( array $ids ) {
		global $wpdb;
		$ids = array_map( 'absint', $ids );
		if ( empty( $ids ) ) {
			return;
		}
		$in = implode( ',', $ids );
		$wpdb->query( 'UPDATE ' . self::table() . " SET attempts = attempts + 1 WHERE id IN ($in)" );
	}

	/**
	 * How many events are pending.
	 *
	 * @return int
	 */
	public static function pending() {
		global $wpdb;
		return (int) $wpdb->get_var( 'SELECT COUNT(*) FROM ' . self::table() );
	}
}
