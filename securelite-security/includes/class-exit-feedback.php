<?php
/**
 * Exit_Feedback — an optional "why are you leaving?" box when SecureLite is
 * deactivated from the Plugins screen.
 *
 * The plugin sends nothing. Choosing a reason and "Send feedback" opens
 * securelite.app/feedback in a new browser tab with only the reason code and
 * the SecureLite version in the address; the person adds details and sends
 * them there, or closes the tab. Nothing about the site (its address, users,
 * WordPress version, settings) is included, and SecureLite stores nothing.
 * "Skip & deactivate" deactivates straight away, and Escape or Cancel keeps
 * the plugin active.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Exit_Feedback {

	/** Where the browser is sent. Nothing is posted there by the plugin. */
	const URL = 'https://securelite.app/feedback/';

	public function hooks() {
		add_action( 'admin_enqueue_scripts', array( $this, 'assets' ) );
		add_action( 'admin_footer-plugins.php', array( $this, 'render' ) );
	}

	/**
	 * Reasons, most useful first. Keys go in the address; labels are shown.
	 *
	 * @return array<string,string>
	 */
	public static function reasons() {
		return array(
			'locked_out' => __( 'It locked me or another user out', 'securelite-security' ),
			'broke_site' => __( 'It broke something on my site', 'securelite-security' ),
			'conflict'   => __( 'It conflicts with another plugin, my theme or my host', 'securelite-security' ),
			'slow'       => __( 'It slowed my site down', 'securelite-security' ),
			'too_noisy'  => __( 'Too many emails or warnings', 'securelite-security' ),
			'confusing'  => __( 'Hard to understand or set up', 'securelite-security' ),
			'missing'    => __( 'It is missing something I need', 'securelite-security' ),
			'switching'  => __( 'I am switching to another security plugin', 'securelite-security' ),
			'temporary'  => __( 'Only for a moment (testing or fixing something)', 'securelite-security' ),
			'other'      => __( 'Something else', 'securelite-security' ),
		);
	}

	/**
	 * The feedback address for a reason: reason code, plugin version and
	 * campaign tags only. Unknown reasons become "other". Pure.
	 *
	 * @param string $reason  Reason key.
	 * @param string $version Plugin version.
	 * @return string
	 */
	public static function feedback_url( $reason, $version ) {
		$reason = array_key_exists( (string) $reason, self::reasons() ) ? (string) $reason : 'other';
		return self::URL . '?' . http_build_query(
			array(
				'reason'       => $reason,
				'v'            => preg_replace( '/[^0-9A-Za-z.\-]/', '', (string) $version ),
				'utm_source'   => 'plugin',
				'utm_medium'   => 'deactivate',
				'utm_campaign' => 'exit_feedback',
			),
			'',
			'&'
		);
	}

	/**
	 * Load the script and styles on the Plugins screen only.
	 *
	 * @param string $hook Admin page hook.
	 */
	public function assets( $hook ) {
		if ( 'plugins.php' !== $hook || ! current_user_can( 'activate_plugins' ) ) {
			return;
		}
		wp_enqueue_style( 'securelite-exit', SECURELITE_URL . 'admin/css/exit-feedback.css', array(), SECURELITE_VERSION );
		wp_enqueue_script( 'securelite-exit', SECURELITE_URL . 'admin/js/exit-feedback.js', array(), SECURELITE_VERSION, true );

		$urls = array();
		foreach ( array_keys( self::reasons() ) as $key ) {
			$urls[ $key ] = self::feedback_url( $key, SECURELITE_VERSION );
		}
		wp_localize_script(
			'securelite-exit',
			'secureliteExit',
			array(
				'plugin' => SECURELITE_BASENAME,
				'urls'   => $urls,
			)
		);
	}

	/**
	 * The dialog, printed once at the foot of the Plugins screen.
	 */
	public function render() {
		if ( ! current_user_can( 'activate_plugins' ) ) {
			return;
		}
		?>
		<dialog id="securelite-exit" class="securelite-exit" aria-labelledby="securelite-exit-title">
			<form method="dialog">
				<h2 id="securelite-exit-title"><?php esc_html_e( 'Before SecureLite is deactivated', 'securelite-security' ); ?></h2>
				<p><?php esc_html_e( 'If something went wrong, we want to fix it. What is the main reason? (Optional.)', 'securelite-security' ); ?></p>
				<fieldset>
					<legend class="screen-reader-text"><?php esc_html_e( 'Reason', 'securelite-security' ); ?></legend>
					<?php foreach ( self::reasons() as $key => $label ) : ?>
						<label><input type="radio" name="securelite_exit_reason" value="<?php echo esc_attr( $key ); ?>"> <?php echo esc_html( $label ); ?></label>
					<?php endforeach; ?>
				</fieldset>
				<p class="securelite-exit-note">
					<?php esc_html_e( '"Send feedback" opens securelite.app in a new tab with only your reason and the SecureLite version, so you can add details there if you want. SecureLite itself sends nothing.', 'securelite-security' ); ?>
				</p>
				<p class="securelite-exit-temporary" hidden>
					<?php esc_html_e( 'Your settings are kept while SecureLite is deactivated, and your wp-config.php lines go back when you activate it again.', 'securelite-security' ); ?>
				</p>
				<div class="securelite-exit-actions">
					<button type="button" class="button button-primary" data-exit="send" disabled><?php esc_html_e( 'Send feedback & deactivate', 'securelite-security' ); ?></button>
					<button type="button" class="button" data-exit="skip"><?php esc_html_e( 'Skip & deactivate', 'securelite-security' ); ?></button>
					<button type="button" class="button-link" data-exit="cancel"><?php esc_html_e( 'Cancel', 'securelite-security' ); ?></button>
				</div>
			</form>
		</dialog>
		<?php
	}
}
