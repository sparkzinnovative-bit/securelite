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

		// The hidden login URL cannot be tested before it is saved — the plugin
		// only serves the slug once the setting is live. So it is saved, proved
		// over loopback, and rolled back if it does not answer. Registered here
		// rather than in Login_Url::hooks(), which does not run on the request
		// that switches the feature on.
		add_action( 'update_option_securelite_settings', array( 'SecureLite\\Login_Url', 'verify_after_save' ), 20, 2 );
		add_action( 'admin_notices', array( 'SecureLite\\Login_Url', 'save_notice' ) );

		// Deactivation hands back the wp-config.php defines, and reactivation puts
		// them back. Neither moment can show a notice at the time
		// it happens — the plugin is not running — so it is said here, once.
		add_action( 'admin_notices', array( $this, 'restored_notice' ) );
		add_action( 'admin_notices', array( $this, 'upgrade_error_notice' ) );

		// One click to put the lockout escape hatch into wp-config.php.
		add_action( 'admin_post_securelite_trust_ip_config', array( $this, 'handle_trust_ip_config' ) );
		add_action( 'admin_notices', array( $this, 'trust_ip_notice' ) );

		// Prove email delivery now rather than waiting for the first summary.
		add_action( 'admin_post_securelite_test_email', array( $this, 'handle_test_email' ) );

		// "I made these file changes" — take the files as they are now.
		add_action( 'admin_post_securelite_accept_changes', array( $this, 'handle_accept_changes' ) );

		// Other plugins' promos, review asks and upsells hook admin_notices and
		// landed inside SecureLite's cards. On SecureLite screens only, drop the
		// third-party callbacks before admin-header.php fires those hooks. Core
		// notices (update nag, paused plugins, recovery mode) and SecureLite's
		// own notices stay. Every other wp-admin screen is untouched.
		add_action( 'in_admin_header', array( $this, 'quiet_foreign_notices' ), PHP_INT_MAX );
	}

	/**
	 * Remove third-party admin-notice callbacks on SecureLite screens.
	 */
	public function quiet_foreign_notices() {
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( ! $screen || false === strpos( (string) $screen->id, 'securelite' ) ) {
			return;
		}

		global $wp_filter;
		$tags = array( 'admin_notices', 'all_admin_notices', 'network_admin_notices', 'user_admin_notices' );
		foreach ( $tags as $tag ) {
			if ( empty( $wp_filter[ $tag ] ) || ! ( $wp_filter[ $tag ] instanceof \WP_Hook ) ) {
				continue;
			}
			// callbacks is copied by foreach, so removing while looping is safe.
			foreach ( $wp_filter[ $tag ]->callbacks as $priority => $callbacks ) {
				foreach ( $callbacks as $cb ) {
					if ( ! self::is_kept_notice( $cb['function'] ) ) {
						remove_action( $tag, $cb['function'], $priority );
					}
				}
			}
		}
	}

	/**
	 * A notice callback is kept when its code lives in SecureLite or in core.
	 * Decided by the file the callback is defined in, so closures, static
	 * methods and namespaced functions are all handled the same way.
	 *
	 * @param mixed $fn Callback as stored in WP_Hook.
	 * @return bool
	 */
	private static function is_kept_notice( $fn ) {
		try {
			if ( is_string( $fn ) && false !== strpos( $fn, '::' ) ) {
				$fn = explode( '::', $fn, 2 );
			}
			if ( is_array( $fn ) && 2 === count( $fn ) ) {
				$ref = new \ReflectionMethod( $fn[0], $fn[1] );
			} elseif ( is_object( $fn ) && ! ( $fn instanceof \Closure ) ) {
				$ref = new \ReflectionMethod( $fn, '__invoke' );
			} else {
				$ref = new \ReflectionFunction( $fn );
			}
			$file = $ref->getFileName();
		} catch ( \ReflectionException $e ) {
			return false;
		}
		if ( ! $file ) {
			return false; // Internal PHP function: not a notice anyone meant to show.
		}

		$file = wp_normalize_path( $file );
		foreach ( self::kept_notice_roots() as $root ) {
			if ( 0 === strpos( $file, $root ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Folders whose notices are kept: SecureLite's own, wp-admin and
	 * wp-includes. Core's folders are read from where core's own functions are
	 * defined rather than built from path constants, so a relocated or
	 * renamed core still resolves correctly.
	 *
	 * @return string[]
	 */
	private static function kept_notice_roots() {
		static $roots = null;
		if ( null !== $roots ) {
			return $roots;
		}
		$roots = array( trailingslashit( wp_normalize_path( SECURELITE_DIR ) ) );
		try {
			// wp-admin/includes/screen.php -> wp-admin/
			$admin   = ( new \ReflectionFunction( 'get_current_screen' ) )->getFileName();
			$roots[] = trailingslashit( wp_normalize_path( dirname( dirname( $admin ) ) ) );
			// wp-includes/functions.php -> wp-includes/
			$inc     = ( new \ReflectionFunction( 'wp_normalize_path' ) )->getFileName();
			$roots[] = trailingslashit( wp_normalize_path( dirname( $inc ) ) );
		} catch ( \ReflectionException $e ) {
			// Core notices are then removed too, which is harmless on our screens.
		}
		return $roots;
	}

	/**
	 * Nonce-protected URL for the "Send test email" button.
	 *
	 * @return string
	 */
	public static function test_email_url() {
		return wp_nonce_url( admin_url( 'admin-post.php?action=securelite_test_email' ), 'securelite_test_email' );
	}

	/**
	 * Send the test email and come back with the result.
	 */
	public function handle_test_email() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'securelite-security' ) );
		}
		check_admin_referer( 'securelite_test_email' );

		$res = ( new Notifier() )->send_test();
		if ( is_wp_error( $res ) ) {
			$notice = array(
				'type'    => 'error',
				'message' => $res->get_error_message() . ' ' . __( 'Many hosts block or limit the basic PHP mailer WordPress uses. An SMTP plugin that sends through a real mailbox or email service usually fixes this.', 'securelite-security' ),
			);
		} else {
			$notice = array(
				'type'    => 'success',
				'message' => sprintf(
					/* translators: %s: email address */
					__( 'Test email handed to your site\'s mailer for %s. If it has not arrived within a few minutes, check the spam folder. If it is not there either, your host is not delivering WordPress email — an SMTP plugin that sends through a real mailbox or email service usually fixes this.', 'securelite-security' ),
					$res
				),
			);
		}

		// Shown by trust_ip_notice(), which renders any one-time notice for this user.
		set_transient( 'securelite_trust_ip_notice_' . get_current_user_id(), $notice, 5 * MINUTE_IN_SECONDS );

		$back = wp_get_referer();
		wp_safe_redirect( $back ? $back : admin_url( 'admin.php?page=securelite-settings' ) );
		exit;
	}

	/**
	 * The owner confirms the listed file changes are expected (an update, a
	 * host's own file, an edit they made). The files as they are now become
	 * the known-good state.
	 */
	public function handle_accept_changes() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'securelite-security' ) );
		}
		check_admin_referer( 'securelite_accept_changes' );

		// The exact contents the owner was shown: path => hash. Each tick box
		// is keyed by md5( path ), not the path itself: a file name with %,
		// brackets or similar would not survive the form and text cleaning,
		// and could then never be accepted.
		$listed = array();
		foreach ( (array) State::get( 'integrity_last_changes', array() ) as $c ) {
			if ( is_array( $c ) && isset( $c['path'] ) ) {
				$listed[ md5( (string) $c['path'] ) ] = (string) $c['path'];
			}
		}
		$approved = array();
		$posted   = isset( $_POST['approve'] ) && is_array( $_POST['approve'] ) ? wp_unslash( $_POST['approve'] ) : array(); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- each key and value is sanitized below.
		foreach ( $posted as $key => $hash ) {
			$key  = preg_replace( '/[^a-f0-9]/', '', strtolower( (string) $key ) );
			$hash = preg_replace( '/[^a-f0-9]/', '', strtolower( (string) $hash ) );
			if ( isset( $listed[ $key ] ) ) {
				$approved[ $listed[ $key ] ] = (string) $hash;
			}
		}

		$user   = wp_get_current_user();
		$result = $approved
			? ( new File_Integrity() )->accept_changes( $approved, $user ? (string) $user->user_login : '' )
			: array(
				'accepted' => 0,
				'skipped'  => 0,
			);

		$message = '';
		if ( ! $approved ) {
			$message = __( 'No file was selected, so nothing was marked as expected. Tick the files you recognise, then try again.', 'securelite-security' );
		}
		if ( $result['accepted'] > 0 ) {
			$message = __( 'Marked as expected. SecureLite now treats these files as they are today, and will tell you if they change again. Who accepted them, and when, is recorded on the dashboard.', 'securelite-security' );
		}
		if ( $result['skipped'] > 0 ) {
			$message .= ( '' !== $message ? ' ' : '' ) . sprintf(
				/* translators: %d: number of files */
				_n(
					'%d file changed again after you opened the page, so it was NOT accepted. It is listed again with its new contents: look at it before accepting.',
					'%d files changed again after you opened the page, so they were NOT accepted. They are listed again with their new contents: look at them before accepting.',
					$result['skipped'],
					'securelite-security'
				),
				$result['skipped']
			);
		}
		if ( '' === $message ) {
			$message = __( 'Nothing to accept: the list had already changed. Look at it again.', 'securelite-security' );
		}

		set_transient(
			'securelite_trust_ip_notice_' . get_current_user_id(),
			array(
				'type'    => ( $result['skipped'] > 0 || ! $approved ) ? 'warning' : 'success',
				'message' => $message,
			),
			5 * MINUTE_IN_SECONDS
		);

		$back = wp_get_referer();
		wp_safe_redirect( $back ? $back : admin_url( 'admin.php?page=securelite' ) );
		exit;
	}

	/**
	 * Link that adds the current IP to SECURELITE_ALLOW_IP. A link rather than
	 * a form because it sits inside the settings form, and nested forms (and a
	 * second _wpnonce field) are not allowed there.
	 *
	 * @return string
	 */
	public static function trust_ip_config_url() {
		return wp_nonce_url( admin_url( 'admin-post.php?action=securelite_trust_ip_config' ), 'securelite_trust_ip_config' );
	}

	/**
	 * Write the current IP into wp-config.php, then return with a message.
	 */
	public function handle_trust_ip_config() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'securelite-security' ) );
		}
		check_admin_referer( 'securelite_trust_ip_config' );

		// IPv6: trust the /64 block, because the address changes by itself.
		$ip     = securelite_ip_bucket( securelite_client_ip() );
		$notice = array();
		$shared = securelite_shared_ip_reason();

		if ( '' !== $shared ) {
			$notice = array( 'type' => 'error', 'message' => $shared );
		} else {
			$res = ( new Hardening() )->trust_ip_in_wp_config( $ip );
			if ( is_wp_error( $res ) ) {
				$data   = $res->get_error_data();
				$notice = array(
					'type'    => 'error',
					'message' => __( 'Your IP was not added to wp-config.php.', 'securelite-security' ) . ' ' . $res->get_error_message(),
					'line'    => is_array( $data ) && isset( $data['line'] ) ? (string) $data['line'] : '',
				);
			} elseif ( 'already' === $res ) {
				$notice = array(
					'type'    => 'info',
					/* translators: %s: IP address */
					'message' => sprintf( __( 'Your IP (%s) is already trusted in wp-config.php. Nothing needed changing.', 'securelite-security' ), $ip ),
				);
			} else {
				Queue::add( 'wpconfig_allow_ip', array( 'ip' => $ip ), 1 );
				$notice = array(
					'type'    => 'success',
					/* translators: %s: IP address */
					'message' => sprintf( __( 'Done. %s is now trusted in wp-config.php, so a lockout can never block this address, even if you cannot reach this screen. If your IP changes, click the button again from the new address.', 'securelite-security' ), $ip ),
				);
			}
		}

		set_transient( 'securelite_trust_ip_notice_' . get_current_user_id(), $notice, 5 * MINUTE_IN_SECONDS );

		$back = wp_get_referer();
		wp_safe_redirect( $back ? $back : admin_url( 'admin.php?page=securelite-settings' ) );
		exit;
	}

	/**
	 * Show the result of the wp-config.php write, once.
	 */
	public function trust_ip_notice() {
		$key    = 'securelite_trust_ip_notice_' . get_current_user_id();
		$notice = get_transient( $key );
		if ( ! is_array( $notice ) || empty( $notice['message'] ) ) {
			return;
		}
		delete_transient( $key );

		$class = in_array( $notice['type'], array( 'success', 'error', 'info', 'warning' ), true ) ? $notice['type'] : 'info';
		echo '<div class="notice notice-' . esc_attr( $class ) . ' is-dismissible"><p>' . esc_html( $notice['message'] ) . '</p>';
		if ( ! empty( $notice['line'] ) ) {
			echo '<p><input type="text" id="sl_trust_ip_line" class="code large-text" readonly style="max-width:520px;" value="' . esc_attr( $notice['line'] ) . '" /> ';
			echo '<button type="button" class="button sl-copy" data-sl-copy="sl_trust_ip_line" data-sl-done="' . esc_attr__( 'Copied', 'securelite-security' ) . '">' . esc_html__( 'Copy line', 'securelite-security' ) . '</button></p>';
		}
		echo '</div>';
	}

	/**
	 * Report what reactivating restored. Shown once, then forgotten.
	 */
	/**
	 * The update's setup step failed (Activator::maybe_upgrade()). File
	 * monitoring waits until it succeeds, so say so rather than go quiet.
	 */
	public function upgrade_error_notice() {
		$err = get_option( Activator::UPGRADE_ERROR );
		if ( ! is_array( $err ) || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		printf(
			'<div class="notice notice-error"><p><strong>%1$s</strong> %2$s</p><p><code>%3$s</code></p></div>',
			esc_html__( 'SecureLite could not finish updating.', 'securelite-security' ),
			esc_html(
				sprintf(
					/* translators: %s: version number */
					__( 'File monitoring is paused until the update to %s completes. It is tried again every 10 minutes. If this notice stays, send the error below to SecureLite support.', 'securelite-security' ),
					isset( $err['to'] ) ? (string) $err['to'] : ''
				)
			),
			esc_html( isset( $err['error'] ) ? (string) $err['error'] : '' )
		);
	}

	public function restored_notice() {
		$restored = get_option( Reversal::NOTICE_OPTION, array() );
		if ( empty( $restored ) || ! is_array( $restored ) ) {
			return;
		}
		delete_option( Reversal::NOTICE_OPTION );

		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$labels = Reversal::labels();
		$names  = array();
		foreach ( $restored as $key ) {
			$names[] = isset( $labels[ $key ] ) ? $labels[ $key ] : $key;
		}

		echo '<div class="notice notice-info is-dismissible"><p>';
		echo esc_html(
			sprintf(
				/* translators: %s: list of restored protections */
				__( 'SecureLite handed these back when it was deactivated and has now restored them: %s.', 'securelite-security' ),
				implode( ', ', $names )
			)
		);
		echo '</p></div>';
	}

	public function menu() {
		add_menu_page(
			__( 'SecureLite', 'securelite-security' ),
			__( 'SecureLite', 'securelite-security' ),
			'manage_options',
			'securelite',
			array( $this, 'render_dashboard' ),
			'data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyMCAyMCI+PHBhdGggZmlsbD0iYmxhY2siIGZpbGwtcnVsZT0iZXZlbm9kZCIgZD0iTTEwIDEuNSAyLjggNC4xdjUuMmMwIDQuNiAzIDcuOSA3LjIgOS4yIDQuMi0xLjMgNy4yLTQuNiA3LjItOS4yVjQuMUwxMCAxLjVaTTUuOSAxMC4yIDcuMSA5bDIgMiA0LjMtNC40IDEuMiAxLjItNS41IDUuNi0zLjItMy4yWiIvPjwvc3ZnPg==', // Shield-and-check mark, same as SecureLite Cloud.
			81
		);
		add_submenu_page( 'securelite', __( 'Dashboard', 'securelite-security' ), __( 'Dashboard', 'securelite-security' ), 'manage_options', 'securelite', array( $this, 'render_dashboard' ) );
		add_submenu_page( 'securelite', __( 'Settings', 'securelite-security' ), __( 'Settings', 'securelite-security' ), 'manage_options', 'securelite-settings', array( $this, 'render_settings' ) );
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
		$settings = '<a href="' . esc_url( admin_url( 'admin.php?page=securelite-settings' ) ) . '">' . esc_html__( 'Settings', 'securelite-security' ) . '</a>';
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
	/**
	 * Settings that give less protection than recommended, in plain words,
	 * keyed by the anchor of their row on the Settings page. Only weaker
	 * choices count: turning on something extra (two-factor, hide login) is
	 * never flagged.
	 *
	 * "visible" are on the short page; "advanced" are under "Show all
	 * settings", which opens by itself when any of these is set, so nothing
	 * changed on purpose is ever hidden.
	 *
	 * @param array $o Saved settings.
	 * @return array{visible:array<string,string>,advanced:array<string,string>}
	 */
	public static function weaker_than_recommended( $o ) {
		$o   = is_array( $o ) ? $o : array();
		$on  = function ( $k, $d = 1 ) use ( $o ) {
			return ! empty( isset( $o[ $k ] ) ? $o[ $k ] : $d );
		};
		$is  = function ( $k, $d ) use ( $o ) {
			return isset( $o[ $k ] ) ? (string) $o[ $k ] : $d;
		};
		$out = array(
			'visible'  => array(),
			'advanced' => array(),
		);
		if ( ! $on( 'smart_protection' ) ) {
			$out['visible']['sl-row-smart_protection'] = __( 'Smart protection is off', 'securelite-security' );
		}
		$adv = array(
			'sl-row-enabled'           => array( ! $on( 'enabled' ), __( 'SecureLite is switched off', 'securelite-security' ) ),
			'sl-row-firewall'          => array( ! $on( 'firewall' ), __( 'The firewall is off', 'securelite-security' ) ),
			'sl-row-firewall_mode'     => array( $on( 'firewall' ) && 'block' !== $is( 'firewall_mode', 'block' ), __( 'The firewall only watches (it does not block)', 'securelite-security' ) ),
			'sl-row-login_protection'  => array( ! $on( 'login_protection' ), __( 'Locking out password guessers is off', 'securelite-security' ) ),
			'sl-row-block_xmlrpc'      => array( ! $on( 'block_xmlrpc' ), __( 'XML-RPC protection is off', 'securelite-security' ) ),
			'sl-row-disable_user_enum' => array( ! $on( 'disable_user_enum' ), __( 'Hiding your usernames from bots is off', 'securelite-security' ) ),
			'sl-row-comment_shield'    => array( ! $on( 'comment_shield' ), __( 'Comment spam protection is off', 'securelite-security' ) ),
			'sl-row-rate_limit'        => array( ! $on( 'rate_limit' ), __( 'Rate limiting is off', 'securelite-security' ) ),
			'sl-row-rate_mode'         => array( $on( 'rate_limit' ) && 'block' !== $is( 'rate_mode', 'block' ), __( 'Rate limiting only watches (it does not limit)', 'securelite-security' ) ),
			'sl-row-malware_scan'      => array( ! $on( 'malware_scan' ), __( 'The malware scanner is off', 'securelite-security' ) ),
			'sl-row-file_integrity'    => array( ! $on( 'file_integrity' ), __( 'Watching important files for changes is off', 'securelite-security' ) ),
			'sl-row-allow_file_edit'   => array( $on( 'allow_file_edit', 0 ), __( 'Editing theme and plugin code from wp-admin is allowed', 'securelite-security' ) ),
		);
		foreach ( $adv as $anchor => $row ) {
			if ( $row[0] ) {
				$out['advanced'][ $anchor ] = $row[1];
			}
		}
		return $out;
	}

	/**
	 * Is this slug already the address of a post, page or term?
	 *
	 * @param string $slug Sanitized slug.
	 * @return bool
	 */
	private function slug_taken( $slug ) {
		if ( get_page_by_path( $slug, OBJECT, array( 'page', 'post' ) ) ) {
			return true;
		}

		$post = get_posts(
			array(
				'name'                   => $slug,
				'post_type'              => 'any',
				'post_status'            => array( 'publish', 'draft', 'pending', 'private', 'future' ),
				'numberposts'            => 1,
				'fields'                 => 'ids',
				'no_found_rows'          => true,
				'update_post_meta_cache' => false,
				'update_post_term_cache' => false,
			)
		);
		if ( ! empty( $post ) ) {
			return true;
		}

		foreach ( get_taxonomies( array( 'public' => true ) ) as $taxonomy ) {
			if ( get_term_by( 'slug', $slug, $taxonomy ) ) {
				return true;
			}
		}

		return false;
	}

	public function sanitize( $input ) {
		$out = get_option( 'securelite_settings', array() );

		$checkboxes = array( 'enabled', 'behind_proxy', 'proxy_cloudflare', 'login_protection', 'block_xmlrpc', 'comment_shield', 'smart_protection', 'disable_user_enum', 'two_factor', 'file_integrity', 'firewall', 'malware_scan', 'rate_limit', 'tame_heartbeat', 'hide_login', 'allow_file_edit', 'password_policy', 'revert_on_deactivate' );
		foreach ( $checkboxes as $key ) {
			$out[ $key ] = empty( $input[ $key ] ) ? 0 : 1;
		}

		// Custom login slug — reject reserved/empty values, and never enable
		// hiding without a valid slug (that would be a lockout risk).
		$slug     = isset( $input['login_slug'] ) ? sanitize_title( $input['login_slug'] ) : '';
		$reserved = array( 'wp-admin', 'wp-login', 'admin', 'login', 'dashboard', 'wp-content', 'wp-includes', 'wp-json', 'index.php', 'feed', 'rss', 'sitemap', 'robots', 'wp-cron', 'xmlrpc' );

		if ( '' !== $slug && in_array( $slug, $reserved, true ) ) {
			$slug = '';
			add_settings_error( 'securelite_settings', 'bad_login_slug', __( 'That login slug is reserved — pick a different word.', 'securelite-security' ) );
		}

		if ( '' !== $slug && strlen( $slug ) < 3 ) {
			$slug = '';
			add_settings_error( 'securelite_settings', 'short_login_slug', __( 'A login slug needs at least three characters — short ones are guessed quickly.', 'securelite-security' ) );
		}

		// A slug that collides with a page, post or category takes that content
		// off the site: the login form is served at its address instead, and the
		// owner has no reason to connect the two.
		if ( '' !== $slug && $this->slug_taken( $slug ) ) {
			$slug = '';
			add_settings_error(
				'securelite_settings',
				'taken_login_slug',
				sprintf(
					/* translators: %s: the slug that was rejected */
					__( 'Something on this site already lives at /%s — pick a different word, or the login form would take its place.', 'securelite-security' ),
					esc_html( isset( $input['login_slug'] ) ? sanitize_title( $input['login_slug'] ) : '' )
				)
			);
		}

		$out['login_slug'] = $slug;
		if ( '' === $slug ) {
			$out['hide_login'] = 0;
		}

		$out['firewall_mode'] = ( isset( $input['firewall_mode'] ) && 'monitor' === $input['firewall_mode'] ) ? 'monitor' : 'block';
		$out['rate_mode']     = ( isset( $input['rate_mode'] ) && 'monitor' === $input['rate_mode'] ) ? 'monitor' : 'block';
		$out['rate_max']      = isset( $input['rate_max'] ) ? max( 10, min( 5000, (int) $input['rate_max'] ) ) : 240;
		$out['rate_window']   = isset( $input['rate_window'] ) ? max( 5, min( 3600, (int) $input['rate_window'] ) ) : 60;
		$out['comment_limit'] = isset( $input['comment_limit'] ) ? max( 1, min( 100, (int) $input['comment_limit'] ) ) : 5;

		// Notifications. A blank address is valid and means "use the site
		// administrator" — it must not be coerced into something else.
		$notify_email = isset( $input['notify_email'] ) ? trim( (string) wp_unslash( $input['notify_email'] ) ) : '';
		// Several addresses may be given, separated by commas; at most
		// SECURELITE_EMAIL_MAX. More is refused outright rather than cut to the
		// first ones, so the owner sees at once who would not get alerts.
		$sl_emails = securelite_email_list( $notify_email );
		$sl_prev   = get_option( 'securelite_settings', array() );
		$sl_prev   = is_array( $sl_prev ) && isset( $sl_prev['notify_email'] ) ? (string) $sl_prev['notify_email'] : '';
		$sl_same   = strtolower( implode( ',', securelite_email_list( $notify_email, SECURELITE_EMAIL_MAX_SAVED )['valid'] ) ) === strtolower( implode( ',', securelite_email_list( $sl_prev, SECURELITE_EMAIL_MAX_SAVED )['valid'] ) );
		if ( $sl_emails['dropped'] && $sl_same ) {
			// A list saved under 0.2.31 (up to 5), left as it was: keep it and
			// save the rest of the page without complaint. The settings screen
			// asks for it to be cut to SECURELITE_EMAIL_MAX.
			$out['notify_email'] = $sl_prev;
		} elseif ( $sl_emails['dropped'] ) {
			// The page blocks this before saving; this is the fallback (no
			// JavaScript, or a request made another way).
			$out['notify_email'] = $sl_prev;
			add_settings_error(
				'securelite_settings',
				'many_notify_email',
				sprintf(
					/* translators: 1: maximum number of addresses, 2: number entered */
					__( 'Alerts can go to at most %1$d email addresses. You entered %2$d, so the Send to addresses were NOT changed. Your other settings were saved. Remove the extra addresses and save again.', 'securelite-security' ),
					SECURELITE_EMAIL_MAX,
					$sl_emails['count']
				),
				'warning'
			);
		} else {
			$out['notify_email'] = implode( ', ', $sl_emails['valid'] );
			if ( $sl_emails['invalid'] ) {
				add_settings_error(
					'securelite_settings',
					'bad_notify_email',
					$sl_emails['valid']
						/* translators: %s: the addresses that were removed */
						? sprintf( __( 'These do not look like email addresses, so they were removed: %s', 'securelite-security' ), esc_html( implode( ', ', $sl_emails['invalid'] ) ) )
						: __( 'That notification address does not look like an email address, so it was cleared. Alerts will go to the site administrator instead.', 'securelite-security' )
				);
			}
		}

		$notify_mode        = isset( $input['notify_mode'] ) ? sanitize_key( $input['notify_mode'] ) : 'digest';
		$out['notify_mode'] = in_array( $notify_mode, array( 'digest', 'critical', 'off' ), true ) ? $notify_mode : 'digest';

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
					__( 'The support link was not saved — it is neither a valid http(s) address nor an email address.', 'securelite-security' )
				);
			}
		}

		// Trusted proxies — the addresses allowed to tell us who the visitor is.
		// Same validation as the allowlist, for the same reason.
		$proxy_raw  = isset( $input['trusted_proxies'] ) ? (string) wp_unslash( $input['trusted_proxies'] ) : '';
		$proxy_good = array();
		$proxy_bad  = array();
		foreach ( preg_split( '/[\s,]+/', $proxy_raw ) as $entry ) {
			$entry = trim( (string) $entry );
			if ( '' === $entry ) {
				continue;
			}
			if ( securelite_valid_ip_entry( $entry ) ) {
				$proxy_good[] = $entry;
			} else {
				$proxy_bad[] = $entry;
			}
		}
		$out['trusted_proxies'] = implode( "\n", array_slice( array_values( array_unique( $proxy_good ) ), 0, 50 ) );
		if ( ! empty( $proxy_bad ) ) {
			add_settings_error(
				'securelite_settings',
				'bad_trusted_proxy',
				sprintf(
					/* translators: %s: comma-separated list of rejected entries */
					__( 'These trusted-proxy entries were not saved because they are not a valid IP address or CIDR range: %s', 'securelite-security' ),
					esc_html( implode( ', ', array_slice( $proxy_bad, 0, 10 ) ) )
				)
			);
		}

		// Trusted IPs — one per line, exact address or CIDR. Bad entries are
		// dropped and reported rather than stored, so a typo can never sit in
		// the list looking like protection that isn't there.
		$allow_raw = isset( $input['allowlist_ips'] ) ? (string) wp_unslash( $input['allowlist_ips'] ) : '';
		$good      = array();
		$bad       = array();
		$shared    = array();
		foreach ( preg_split( '/[\s,]+/', $allow_raw ) as $entry ) {
			$entry = trim( (string) $entry );
			if ( '' === $entry ) {
				continue;
			}
			if ( ! securelite_valid_ip_entry( $entry ) ) {
				$bad[] = $entry;
			} elseif ( securelite_ip_in_list( strtok( $entry, '/' ), securelite_cloudflare_ranges() ) ) {
				// A Cloudflare edge is shared by millions of visitors. Trusting one
				// exempts all of them from the lockout — the opposite of the intent.
				$shared[] = $entry;
			} else {
				$good[] = $entry;
			}
		}
		if ( ! empty( $shared ) ) {
			add_settings_error(
				'securelite_settings',
				'shared_allowlist_ip',
				sprintf(
					/* translators: %s: comma-separated list of rejected entries */
					__( 'These trusted IPs were not saved because they belong to Cloudflare and are shared by huge numbers of visitors: %s. Turn on "Behind a proxy/CDN" and the Cloudflare preset so SecureLite sees real visitor addresses instead.', 'securelite-security' ),
					esc_html( implode( ', ', array_slice( $shared, 0, 10 ) ) )
				)
			);
		}
		$out['allowlist_ips'] = implode( "\n", array_slice( array_values( array_unique( $good ) ), 0, 100 ) );

		if ( ! empty( $bad ) ) {
			add_settings_error(
				'securelite_settings',
				'bad_allowlist_ip',
				sprintf(
					/* translators: %s: comma-separated list of rejected entries */
					__( 'These trusted-IP entries were not saved because they are not a valid IP address or CIDR range: %s', 'securelite-security' ),
					esc_html( implode( ', ', array_slice( $bad, 0, 10 ) ) )
				)
			);
		}

		$this->maybe_mail_recovery( $out );

		return $out;
	}

	/**
	 * Email the recovery instructions once, the first time settings are saved
	 * with any feature on that can keep the owner out.
	 *
	 * A recovery method that only exists on a screen you cannot reach is not a
	 * recovery method. Sent once per site, ever; respects "notifications off".
	 *
	 * @param array $out Sanitized settings about to be saved.
	 */
	private function maybe_mail_recovery( $out ) {
		if ( empty( $out['login_protection'] ) && empty( $out['two_factor'] ) && empty( $out['hide_login'] ) ) {
			return;
		}
		if ( isset( $out['notify_mode'] ) && 'off' === $out['notify_mode'] ) {
			return;
		}
		// register_setting() can run the sanitize callback twice on one save;
		// the flag is set before sending so that can never mean two emails.
		if ( State::get( 'recovery_mailed' ) ) {
			return;
		}
		State::set( 'recovery_mailed', time() );

		$to = implode( ', ', securelite_email_list( ! empty( $out['notify_email'] ) ? $out['notify_email'] : (string) get_option( 'admin_email' ), SECURELITE_EMAIL_MAX_SAVED )['valid'] );
		if ( '' === $to ) {
			return;
		}
		// Name what was actually turned on: the email is also sent when only
		// two-factor or the hidden login page can keep the owner out.
		$features = array();
		if ( ! empty( $out['login_protection'] ) ) {
			$features[] = 'login_protection';
		}
		if ( ! empty( $out['two_factor'] ) ) {
			$features[] = 'two_factor';
		}
		if ( ! empty( $out['hide_login'] ) ) {
			$features[] = 'hide_login';
		}
		// Through the Notifier, so it carries the same branded HTML frame as
		// every other SecureLite email, with a plain-text twin.
		$sent = ( new Notifier() )->send_recovery_guide( $to, securelite_recovery_instructions( securelite_client_ip() ), $features );

		if ( $sent ) {
			add_settings_error(
				'securelite_settings',
				'recovery_mailed',
				sprintf(
					/* translators: %s: email address */
					__( 'Settings saved. We also emailed %s three ways back in, in case you are ever locked out. Keep that email.', 'securelite-security' ),
					esc_html( $to )
				),
				'success'
			);
		}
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
