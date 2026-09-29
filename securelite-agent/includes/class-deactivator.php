<?php
/**
 * Deactivation: clear scheduled events, and hand back the two changes SecureLite
 * makes outside its own tables — the uploads .htaccess block and the
 * DISALLOW_FILE_EDIT define. See Reversal for why, and for how reactivating
 * puts them back.
 *
 * Tables, settings and the local security log are kept; those go on uninstall.
 * Deactivating a plugin is how people troubleshoot, and it should not throw away
 * their configuration.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Deactivator {

	public static function deactivate() {
		foreach ( array( 'securelite_heartbeat', 'securelite_flush_queue', 'securelite_integrity_sweep', 'securelite_malware_scan', 'securelite_daily_digest' ) as $hook ) {
			$ts = wp_next_scheduled( $hook );
			while ( $ts ) {
				wp_unschedule_event( $ts, $hook );
				$ts = wp_next_scheduled( $hook );
			}
		}
		// Opt-out, not opt-in. A server-level change that outlives the plugin that
		// made it is the complaint this exists to prevent, so leaving it behind has
		// to be the deliberate choice.
		if ( securelite_setting( 'revert_on_deactivate', 1 ) ) {
			Reversal::revert_all( 'deactivate' );
		}

		flush_rewrite_rules();
	}
}
