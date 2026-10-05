<?php
/**
 * Tiny key/value store backed by the securelite_state table.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// Key/value store on the plugin's own table; no core API exists for it.
// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

class State {

	private static function table() {
		global $wpdb;
		return $wpdb->prefix . 'securelite_state';
	}

	/**
	 * Get a stored value (JSON-decoded).
	 *
	 * @param string $key     Key.
	 * @param mixed  $default Default.
	 * @return mixed
	 */
	public static function get( $key, $default = null ) {
		global $wpdb;
		if ( ! securelite_table_ready( self::table() ) ) {
			return $default;
		}
		$raw = $wpdb->get_var(
			$wpdb->prepare( 'SELECT sval FROM %i WHERE skey = %s', self::table(), $key )
		);
		if ( null === $raw ) {
			return $default;
		}
		$decoded = json_decode( $raw, true );
		return ( null === $decoded && 'null' !== $raw ) ? $raw : $decoded;
	}

	/**
	 * Set a value (JSON-encoded).
	 *
	 * @param string $key   Key.
	 * @param mixed  $value Value.
	 */
	public static function set( $key, $value ) {
		global $wpdb;
		if ( ! securelite_table_ready( self::table() ) ) {
			return;
		}
		$wpdb->replace(
			self::table(),
			array(
				'skey'       => $key,
				'sval'       => wp_json_encode( $value ),
				'updated_at' => current_time( 'mysql', true ),
			),
			array( '%s', '%s', '%s' )
		);
	}

	/**
	 * Delete a key.
	 *
	 * @param string $key Key.
	 */
	public static function delete( $key ) {
		global $wpdb;
		if ( ! securelite_table_ready( self::table() ) ) {
			return;
		}
		$wpdb->delete( self::table(), array( 'skey' => $key ), array( '%s' ) );
	}
}
