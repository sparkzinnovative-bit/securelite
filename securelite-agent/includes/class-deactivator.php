<?php
/**
 * Deactivation: clear scheduled events. Tables/options are kept (removed on uninstall).
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Deactivator {

	public static function deactivate() {
		foreach ( array( 'securelite_heartbeat', 'securelite_flush_queue', 'securelite_integrity_sweep', 'securelite_malware_scan' ) as $hook ) {
			$ts = wp_next_scheduled( $hook );
			while ( $ts ) {
				wp_unschedule_event( $ts, $hook );
				$ts = wp_next_scheduled( $hook );
			}
		}
		flush_rewrite_rules();
	}
}
