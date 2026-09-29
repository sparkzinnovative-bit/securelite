<?php
/**
 * Reversal — undo everything SecureLite changed outside its own database rows.
 *
 * Two things this plugin does survive its own removal unless something takes
 * them back: the managed block in the uploads .htaccess, and the
 * DISALLOW_FILE_EDIT define in wp-config.php. Both are invisible from the
 * Plugins screen, and neither is obviously SecureLite's doing six months later.
 * A site owner who removes a security plugin and finds their file editor still
 * missing has no way to connect the two, and the review data is full of exactly
 * that complaint aimed at other plugins.
 *
 * So both paths — deactivate and uninstall — go through here.
 *
 * Two rules keep this safe:
 *
 *  - We only undo what we did. A DISALLOW_FILE_EDIT that was in wp-config.php
 *    before SecureLite ever ran is restored to its original text, not deleted;
 *    one that another plugin manages inside its own BEGIN/END block was never
 *    written by us and is not touched at all.
 *  - Deactivation is reversible. What was taken away is recorded, and
 *    reactivating puts it back — so deactivating the plugin for ten minutes to
 *    test something does not quietly cost you your hardening.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Reversal {

	/** What deactivation removed, so activation can put it back. */
	const PENDING = 'reapply_on_activate';

	/** Option holding the same list for the notice shown after reactivation. */
	const NOTICE_OPTION = 'securelite_restored_notice';

	/** Constants this plugin may write to wp-config.php. */
	const MANAGED_DEFINES = array( 'DISALLOW_FILE_EDIT', 'SECURELITE_ALLOW_IP' );

	/**
	 * Undo the server-level changes.
	 *
	 * @param string $context 'deactivate' or 'uninstall'.
	 * @return array{reverted:string[],failed:array<string,string>}
	 */
	public static function revert_all( $context = 'deactivate' ) {
		$hardening = new Hardening();
		$reverted  = array();
		$failed    = array();

		/* ------------------------------------------------ uploads .htaccess */

		if ( null !== State::get( 'uploads_hardened_at', null ) || $hardening->is_protected() ) {
			$res = $hardening->revert();
			if ( is_wp_error( $res ) ) {
				$failed['uploads_htaccess'] = $res->get_error_message();
			} else {
				$reverted[] = 'uploads_htaccess';
			}
		}

		/* -------------------------------------------- wp-config.php defines */

		foreach ( self::MANAGED_DEFINES as $name ) {
			$owned = State::get( Hardening::own_key( $name ), null );
			$prior = State::get( Hardening::prior_key( $name ), null );

			// Neither key set means we never wrote this constant. Leave it alone —
			// it belongs to the site owner or to another plugin.
			if ( null === $owned && null === $prior ) {
				continue;
			}

			// A recorded prior value wins: the line existed before us, so it is put
			// back verbatim rather than deleted.
			$res = $hardening->rewrite_define( $name, ( null !== $prior ) ? (string) $prior : '' );

			if ( is_wp_error( $res ) ) {
				$failed[ $name ] = $res->get_error_message();
				continue;
			}

			$reverted[] = $name;
			State::delete( Hardening::own_key( $name ) );
			State::delete( Hardening::prior_key( $name ) );
		}

		/* ------------------------------------------------------- bookkeeping */

		if ( 'deactivate' === $context && ! empty( $reverted ) ) {
			// The state table outlives deactivation, so this is where the list of
			// what to restore lives. An option carries the same list to the notice,
			// because by the time anyone sees it the plugin has been booted again
			// and reading one option is cheaper than a state query.
			State::set( self::PENDING, $reverted );
			update_option( self::NOTICE_OPTION, $reverted, false );
		}

		if ( ! empty( $reverted ) || ! empty( $failed ) ) {
			Queue::add(
				'reversal',
				array(
					'context'  => $context,
					'reverted' => $reverted,
					'failed'   => array_keys( $failed ),
				),
				1
			);
		}

		return array(
			'reverted' => $reverted,
			'failed'   => $failed,
		);
	}

	/**
	 * Put back whatever the last deactivation took away.
	 *
	 * Called from activation. Anything that cannot be restored — wp-config.php
	 * has since been made read-only, say — is left alone rather than retried on
	 * every load; the setting still reads as the admin left it, and the posture
	 * score will report the gap.
	 *
	 * @return string[] What was restored.
	 */
	public static function reapply_pending() {
		$pending = State::get( self::PENDING, array() );
		if ( ! is_array( $pending ) || empty( $pending ) ) {
			return array();
		}

		$hardening = new Hardening();
		$restored  = array();

		foreach ( $pending as $item ) {
			if ( 'uploads_htaccess' === $item ) {
				if ( ! is_wp_error( $hardening->apply() ) ) {
					$restored[] = $item;
				}
				continue;
			}

			if ( 'SECURELITE_ALLOW_IP' === $item ) {
				$value = (string) State::get( 'wpconfig_allow_ip_value', '' );
				if ( '' !== $value && ! is_wp_error( $hardening->define_in_wp_config( 'SECURELITE_ALLOW_IP', $value ) ) ) {
					$restored[] = $item;
				}
				continue;
			}

			if ( 'DISALLOW_FILE_EDIT' === $item ) {
				// Re-derive the value from the setting rather than remembering it:
				// the setting is the admin's intent, and it is what the settings
				// screen will show on the next page load.
				$allow = (bool) securelite_setting( 'allow_file_edit', 0 );
				if ( ! is_wp_error( $hardening->define_in_wp_config( 'DISALLOW_FILE_EDIT', ! $allow ) ) ) {
					$restored[] = $item;
				}
			}
		}

		State::delete( self::PENDING );

		return $restored;
	}

	/**
	 * Human labels for the notice.
	 *
	 * @return array<string,string>
	 */
	public static function labels() {
		return array(
			'uploads_htaccess'   => __( 'the rule that stops PHP running in your uploads folder', 'securelite-wp-security' ),
			'DISALLOW_FILE_EDIT' => __( 'the theme and plugin file editor setting', 'securelite-wp-security' ),
			'SECURELITE_ALLOW_IP' => __( 'your trusted IP line in wp-config.php', 'securelite-wp-security' ),
		);
	}
}
