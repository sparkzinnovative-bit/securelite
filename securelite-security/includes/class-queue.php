<?php
/**
 * Local security event log. Writes are cheap and never block a page load; the
 * table is a rolling buffer capped at MAX_ROWS. Nothing here is transmitted.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// This class is the only reader and writer of the plugin's own event table.
// There is no core API for a custom table, and the rows are an append-only
// log read in aggregate, so neither the direct queries nor the lack of an
// object cache is an oversight.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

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

		// Attack Simulation runs SecureLite's lockout inside WordPress as a
		// reserved test address. What it trips is the test, not an attack, so
		// none of it reaches the log, the dashboard or the daily digest.
		if ( function_exists( 'securelite_simulated_ip' ) && null !== securelite_simulated_ip() ) {
			return;
		}

		// The table only exists for this site's prefix once the plugin has set it
		// up. Events can fire before that — e.g. a user created by wp_install()
		// under another prefix (Plugin Check's test environment, a new multisite
		// site) — and logging must never produce a database error.
		if ( ! securelite_table_ready( self::table() ) ) {
			return;
		}

		// Daily totals for "What SecureLite stopped". Kept apart from the log,
		// which is capped and trims its oldest rows.
		if ( in_array( $type, Stats::FROM_LOG, true ) ) {
			Stats::bump( $type );
		}
		// Smart protection: an address just blocked by the firewall or login
		// protection gets less room until it proves it is a browser.
		if ( in_array( $type, array( 'firewall_blocked', 'login_blocked', 'ip_locked', 'xmlrpc_blocked', 'user_enum_blocked' ), true ) && class_exists( __NAMESPACE__ . '\\Smart' ) ) {
			Smart::mark_blocked( securelite_client_ip() );
		}

		// Trim the oldest rows if we're over the cap (cheap backpressure).
		$count = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', self::table() ) );
		if ( $count >= self::MAX_ROWS ) {
			$wpdb->query( $wpdb->prepare( 'DELETE FROM %i ORDER BY id ASC LIMIT 500', self::table() ) );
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
			$wpdb->prepare( 'SELECT * FROM %i ORDER BY id ASC LIMIT %d', self::table(), $limit ),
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
		$in = implode( ',', array_fill( 0, count( $ids ), '%d' ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $in is a list of %d placeholders built above.
		$wpdb->query( $wpdb->prepare( "DELETE FROM %i WHERE id IN ($in)", array_merge( array( self::table() ), $ids ) ) );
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
		$in = implode( ',', array_fill( 0, count( $ids ), '%d' ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $in is a list of %d placeholders built above.
		$wpdb->query( $wpdb->prepare( "UPDATE %i SET attempts = attempts + 1 WHERE id IN ($in)", array_merge( array( self::table() ), $ids ) ) );
	}

	/**
	 * Event counts by type over a recent window, for the daily digest.
	 *
	 * Counts, never rows. A digest that enumerated every blocked IP would be
	 * the thing it exists to prevent: the plugin that mails you 183 times in
	 * twelve hours and teaches you to filter it to trash.
	 *
	 * @param int $hours Look-back window.
	 * @return array<string,int> type => count, highest first.
	 */
	public static function counts_since( $hours = 24 ) {
		global $wpdb;
		$since = gmdate( 'Y-m-d H:i:s', time() - ( max( 1, (int) $hours ) * HOUR_IN_SECONDS ) );

		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT type, COUNT(*) AS n FROM %i WHERE created_at >= %s GROUP BY type',
				self::table(),
				$since
			),
			ARRAY_A
		);

		$out = array();
		foreach ( (array) $rows as $row ) {
			$out[ $row['type'] ] = (int) $row['n'];
		}
		arsort( $out );
		return $out;
	}

	/**
	 * How many distinct IPs were involved in an event type recently. A single
	 * number is useful ("47 addresses"); the list of addresses is not.
	 *
	 * @param string $type  Event type.
	 * @param int    $hours Look-back window.
	 * @return int
	 */
	public static function distinct_ips( $type, $hours = 24 ) {
		global $wpdb;
		$since = gmdate( 'Y-m-d H:i:s', time() - ( max( 1, (int) $hours ) * HOUR_IN_SECONDS ) );
		return (int) $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COUNT(DISTINCT ip) FROM %i WHERE type = %s AND created_at >= %s',
				self::table(),
				sanitize_key( $type ),
				$since
			)
		);
	}

	/**
	 * Distinct addresses across several event types — the "from 47 sources" in
	 * the daily summary. One number, never the addresses themselves; adding up
	 * distinct_ips() per type would count an address once for every type it hit.
	 *
	 * @param string[] $types Event types.
	 * @param int      $hours Window.
	 * @return int
	 */
	public static function distinct_ips_in( array $types, $hours = 24 ) {
		global $wpdb;
		$types = array_values( array_unique( array_filter( array_map( 'sanitize_key', $types ) ) ) );
		if ( ! $types ) {
			return 0;
		}
		$since = gmdate( 'Y-m-d H:i:s', time() - ( max( 1, (int) $hours ) * HOUR_IN_SECONDS ) );
		$in    = implode( ', ', array_fill( 0, count( $types ), '%s' ) );
		// phpcs:disable WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $in is only %s placeholders, one per value; the values arrive as one array.
		return (int) $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(DISTINCT ip) FROM %i WHERE type IN ($in) AND created_at >= %s",
				array_merge( array( self::table() ), $types, array( $since ) )
			)
		);
		// phpcs:enable
	}

	/**
	 * How many events are pending.
	 *
	 * @return int
	 */
	public static function pending() {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- the plugin's own table; the count must be live, so it is not cached.
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', self::table() ) );
	}
}
