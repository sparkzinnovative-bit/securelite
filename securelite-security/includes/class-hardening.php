<?php
/**
 * Hardening — server-level protections the plugin applies on the admin's
 * explicit approval. Writing to .htaccess can affect how the site is served,
 * so it is NEVER done automatically: the admin reviews the exact rules on the
 * dashboard and clicks "Apply". Every write is capability- and nonce-gated.
 *
 * Current protection: the uploads directory .htaccess —
 *   - Options -Indexes           (no directory listing)
 *   - deny execution of PHP      (neutralizes malicious file drops)
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Hardening {

	/** Marker used for the managed # BEGIN / # END block. */
	const MARKER = 'SecureLite Uploads Protection';

	/**
	 * Revision of rules(). Bump whenever the rule text changes, so sites that
	 * already have the block get the new text on their next admin page load.
	 * 2: dropped "Options -Indexes" (500s on hosts without AllowOverride
	 * Options) and added Apache 2.2 syntax.
	 */
	const RULES_REV = 2;

	/**
	 * The plugin's own folder inside the uploads directory, used only for the
	 * short-lived, non-executable Attack Simulation samples.
	 */
	const STORAGE_DIR_NAME = 'securelite-security';

	/** Where 0.2.2–0.2.8 kept wp-config backups (directly under wp-content). */
	const LEGACY_BACKUP_DIR_NAME = 'securelite-backups';

	/** Where 0.2.9 kept wp-config backups (inside STORAGE_DIR_NAME). */
	const LEGACY_UPLOADS_BACKUP_DIR = 'backups';

	public function hooks() {
		add_action( 'admin_post_securelite_apply_htaccess', array( $this, 'handle_apply' ) );
		add_action( 'admin_post_securelite_revert_htaccess', array( $this, 'handle_revert' ) );
		add_action( 'admin_post_securelite_posture_fix', array( $this, 'handle_posture_fix' ) );
		add_action( 'update_option_securelite_settings', array( $this, 'on_settings_update' ), 10, 2 );
		add_action( 'admin_init', array( $this, 'refresh_outdated_rules' ) );
	}

	/**
	 * Rewrite an existing uploads block written by an older rules() revision.
	 * Only touches a site that already chose the protection; never adds it.
	 */
	public function refresh_outdated_rules() {
		if ( null === State::get( 'uploads_hardened_at', null ) || self::RULES_REV === (int) State::get( 'uploads_rules_rev', 0 ) ) {
			return;
		}
		if ( $this->is_protected() && ! is_wp_error( $this->apply() ) ) {
			return; // apply() records the revision.
		}
		State::set( 'uploads_rules_rev', self::RULES_REV );
	}

	/**
	 * Runs after any settings save.
	 *
	 * Two jobs. The file-editor toggle is backed by a define in wp-config.php, so
	 * that is written only when the toggle actually moved. The posture rescan, by
	 * contrast, happens on EVERY save — several switches on that screen are
	 * scored findings (the password policy, XML-RPC blocking, the file editor),
	 * and without this the score stayed at whatever the last five-minute cron
	 * tick recorded. Turning a protection off and seeing the score stay high is
	 * worse than showing no score at all: it is the plugin reporting a state of
	 * safety that has stopped being true.
	 *
	 * @param mixed $old Old settings.
	 * @param mixed $new New settings.
	 */
	public function on_settings_update( $old, $new ) {
		$old_allow = is_array( $old ) && ! empty( $old['allow_file_edit'] );
		$new_allow = is_array( $new ) && ! empty( $new['allow_file_edit'] );

		if ( $old_allow !== $new_allow ) {
			// allow == true  -> DISALLOW_FILE_EDIT false (editor on)
			// allow == false -> DISALLOW_FILE_EDIT true  (editor off, hardened)
			$this->define_in_wp_config( 'DISALLOW_FILE_EDIT', $new_allow ? false : true );
		}

		self::rescan();
	}

	/**
	 * Re-run the posture scan, at most once per request.
	 *
	 * More than one path can change a scored finding in a single request — a
	 * one-click fix that saves settings fires the settings hook as well — and the
	 * scan walks every installed plugin, theme and administrator account, so
	 * running it twice is pure waste.
	 */
	public static function rescan() {
		static $done = false;
		if ( $done ) {
			return;
		}
		$done = true;
		( new Posture() )->run_scan();
	}

	/**
	 * One-click fix for a posture finding, then re-scan.
	 */
	public function handle_posture_fix() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'securelite-security' ) );
		}
		check_admin_referer( 'securelite_posture_fix' );
		$fix    = isset( $_POST['fix'] ) ? sanitize_key( wp_unslash( $_POST['fix'] ) ) : '';
		$status = 'error';
		$msg    = '';

		if ( 'file_edit' === $fix ) {
			$res = $this->define_in_wp_config( 'DISALLOW_FILE_EDIT', true );
			if ( is_wp_error( $res ) ) {
				$msg = $res->get_error_message();
			} else {
				$status = 'fixed';
				// wp-config.php now says true, but this request already booted
				// without the constant, so the rescan below would still report the
				// editor as enabled and the fix would look like it did nothing.
				// Define it here to match what the next request will load.
				if ( ! defined( 'DISALLOW_FILE_EDIT' ) ) {
					define( 'DISALLOW_FILE_EDIT', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- WordPress core constant.
				}
			}
		} elseif ( 'xmlrpc' === $fix ) {
			$o                     = get_option( 'securelite_settings', array() );
			$o['block_xmlrpc']     = 1;
			$o['login_protection'] = 1;
			update_option( 'securelite_settings', $o );
			$status = 'fixed';
		}

		// Re-run posture so the score updates immediately. (A no-op if saving the
		// settings above already triggered it.)
		self::rescan();

		if ( '' !== $msg ) {
			set_transient( 'securelite_htaccess_msg', $msg, 60 );
		}
		wp_safe_redirect( add_query_arg( array( 'page' => 'securelite', 'sl_htaccess' => $status ), admin_url( 'admin.php' ) ) );
		exit;
	}

	/**
	 * Add or update a define() in wp-config.php (backs up first).
	 *
	 * @param string      $name  Constant name.
	 * @param bool|string $value Boolean, or a plain string written as a single-quoted literal.
	 * @return true|\WP_Error
	 */
	public function define_in_wp_config( $name, $value ) {
		$path = '';
		if ( file_exists( ABSPATH . 'wp-config.php' ) ) {
			$path = ABSPATH . 'wp-config.php';
		} elseif ( file_exists( dirname( ABSPATH ) . '/wp-config.php' ) && ! file_exists( dirname( ABSPATH ) . '/wp-settings.php' ) ) {
			$path = dirname( ABSPATH ) . '/wp-config.php';
		}
		if ( '' === $path || ! wp_is_writable( $path ) ) {
			return new \WP_Error( 'nowrite', __( 'wp-config.php was not found or is not writable — add the define manually.', 'securelite-security' ) );
		}
		$content = file_get_contents( $path );
		if ( false === $content ) {
			return new \WP_Error( 'noread', __( 'Could not read wp-config.php.', 'securelite-security' ) );
		}
		$original = $content;

		if ( is_bool( $value ) ) {
			$literal = $value ? 'true' : 'false';
		} else {
			$literal = "'" . str_replace( array( '\\', "'" ), array( '\\\\', "\\'" ), (string) $value ) . "'";
		}
		$line = "define( '" . $name . "', " . $literal . " );";
		$pattern = '/define\(\s*([\'"])' . preg_quote( $name, '/' ) . '\1\s*,\s*[^)]*\)\s*;/';

		$found = preg_match_all( $pattern, $content, $matches, PREG_OFFSET_CAPTURE );

		// Already there twice. PHP warns on every page load and keeps only the
		// first value, so writing a third would make it worse, not better.
		if ( $found > 1 ) {
			return new \WP_Error(
				'duplicate',
				sprintf(
					/* translators: %s: PHP constant name */
					__( '%s is defined more than once in wp-config.php. PHP warns on every page load and ignores all but the first definition. Remove the extra line by hand, then try again.', 'securelite-security' ),
					$name
				)
			);
		}

		if ( 1 === $found ) {
			// Remember the line exactly as we found it, once. Deactivation has to
			// know the difference between a define SecureLite added — which should
			// be taken away again — and one that was already there, which should be
			// put back the way the site owner had it. Recorded only the first time,
			// so toggling the switch twice does not make our own line look like the
			// original.
			if ( null === State::get( self::own_key( $name ), null ) && null === State::get( self::prior_key( $name ), null ) ) {
				State::set( self::prior_key( $name ), (string) $matches[0][0][0] );
			}

			// If the existing define belongs to another plugin's managed block,
			// leave it alone. Editing inside someone else's BEGIN/END markers
			// means both plugins rewrite the same line forever, and the user
			// ends up with a setting that flips depending on who saved last.
			$owner = $this->foreign_block_owner( $content, (int) $matches[0][0][1] );
			if ( '' !== $owner ) {
				return new \WP_Error(
					'foreign',
					sprintf(
						/* translators: 1: PHP constant name, 2: the other plugin's block name */
						__( '%1$s is already managed by another plugin (%2$s) in wp-config.php. Change it there instead — SecureLite will not edit another plugin\'s block, because the two would overwrite each other.', 'securelite-security' ),
						$name,
						$owner
					)
				);
			}
			$content = preg_replace( $pattern, str_replace( array( '\\', '$' ), array( '\\\\', '\\$' ), $line ), $content, 1 );
		} else {
			// Nothing was there before, so this line is ours and deactivation may
			// remove it outright.
			if ( null === State::get( self::prior_key( $name ), null ) ) {
				State::set( self::own_key( $name ), time() );
			}

			// Insert before the "stop editing" marker, else after the opening tag.
			// Exactly one line, no decorative blank around it: removal has to put
			// the file back byte for byte, and an install/deactivate cycle that
			// leaves a blank line behind every time eventually shows.
			$marker = "/* That's all, stop editing!";
			if ( false !== strpos( $content, $marker ) ) {
				$content = str_replace( $marker, $line . "\n" . $marker, $content );
			} else {
				$content = preg_replace( '/^<\?php\s*/', "<?php\n" . $line . "\n", $content, 1 );
			}
		}

		return self::write_config( $path, $original, $content );
	}

	/**
	 * Add an IP to SECURELITE_ALLOW_IP in wp-config.php — the lockout escape
	 * hatch — so it is already in place before the owner ever needs it.
	 *
	 * Every refusal says what is wrong and what to do instead, because the person
	 * clicking this is setting up their way back in, and "it didn't work" with no
	 * reason leaves them with nothing.
	 *
	 * @param string $ip Address to trust.
	 * @return string|\WP_Error 'added' or 'already'.
	 */
	public function trust_ip_in_wp_config( $ip ) {
		$name = 'SECURELITE_ALLOW_IP';
		$line = "define( '" . $name . "', '" . $ip . "' );";

		if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return new \WP_Error( 'badip', __( 'SecureLite could not work out your IP address, so there is nothing safe to add.', 'securelite-security' ) );
		}

		$path = $this->wp_config_path();
		if ( '' === $path ) {
			return new \WP_Error(
				'noconfig',
				sprintf(
					/* translators: %s: WordPress root folder */
					__( 'SecureLite could not find wp-config.php in %s or the folder above it. Add the line below to your wp-config.php by hand.', 'securelite-security' ),
					ABSPATH
				),
				array( 'line' => $line )
			);
		}

		if ( ! is_readable( $path ) || ! wp_is_writable( $path ) ) {
			$perms = @fileperms( $path ); // phpcs:ignore
			return new \WP_Error(
				'nowrite',
				sprintf(
					/* translators: %s: file permissions such as 0444 */
					__( 'wp-config.php is locked against changes by the web server (permissions %s). Many hosts do this on purpose, and it is a good protection to keep. Add the line below by hand, just above the line that says "That\'s all, stop editing!", or ask your host to make the file writable for a moment and click the button again.', 'securelite-security' ),
					false === $perms ? '?' : substr( sprintf( '%o', $perms ), -4 )
				),
				array( 'line' => $line )
			);
		}

		$content = file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file.
		if ( false === $content ) {
			return new \WP_Error( 'noread', __( 'Could not read wp-config.php.', 'securelite-security' ), array( 'line' => $line ) );
		}

		$pattern  = '/define\(\s*([\'"])' . $name . '\1\s*,\s*[^)]*\)\s*;/';
		$found    = preg_match_all( $pattern, $content, $matches );
		$mentions = preg_match_all( '/define\(\s*([\'"])' . $name . '\1/', $content );
		$existing = array();

		// Named in a define() the simple pattern cannot read — getenv(), a nested
		// call. It is the owner's own logic; writing a second define beside it
		// would only produce a PHP warning.
		if ( $mentions > $found ) {
			return new \WP_Error(
				'complex',
				sprintf(
					/* translators: %s: IP address */
					__( 'SECURELITE_ALLOW_IP is already in wp-config.php, but not as a simple list of addresses, so SecureLite will not edit it. Add %s to it by hand.', 'securelite-security' ),
					$ip
				)
			);
		}

		if ( $found > 1 ) {
			return new \WP_Error( 'duplicate', __( 'SECURELITE_ALLOW_IP appears more than once in wp-config.php. PHP only uses the first one. Remove the extra line by hand, then try again.', 'securelite-security' ), array( 'line' => $line ) );
		}

		if ( 1 === $found ) {
			// Only a plain quoted list is edited. Anything cleverer — getenv(), a
			// variable, a concatenation — is the owner's own logic, and rewriting it
			// would silently change what they built.
			if ( ! preg_match( '/define\(\s*([\'"])' . $name . '\1\s*,\s*([\'"])([0-9a-fA-F:.,\/\s]*)\2\s*\)\s*;/', $matches[0][0], $m ) ) {
				return new \WP_Error(
					'complex',
					sprintf(
						/* translators: %s: IP address */
						__( 'SECURELITE_ALLOW_IP is already in wp-config.php, but not as a simple list of addresses, so SecureLite will not edit it. Add %s to it by hand.', 'securelite-security' ),
						$ip
					)
				);
			}
			$existing = preg_split( '/[\s,]+/', $m[3], -1, PREG_SPLIT_NO_EMPTY );
		} elseif ( defined( $name ) ) {
			return new \WP_Error(
				'elsewhere',
				sprintf(
					/* translators: %s: IP address */
					__( 'SECURELITE_ALLOW_IP is already defined in a file other than wp-config.php. Adding it a second time would cause a PHP warning on every page. Add %s to the existing definition instead.', 'securelite-security' ),
					$ip
				)
			);
		}

		foreach ( $existing as $entry ) {
			if ( securelite_ip_in_range( $ip, $entry ) ) {
				return 'already';
			}
		}

		$existing[] = $ip;
		$value      = implode( ', ', $existing );

		$res = $this->define_in_wp_config( $name, $value );
		if ( is_wp_error( $res ) ) {
			return new \WP_Error( $res->get_error_code(), $res->get_error_message(), array( 'line' => $line ) );
		}

		// Read it back. A write that "succeeded" but is not in the file — a cache
		// layer, a sync tool reverting it — must not be reported as done.
		clearstatcache( true, $path );
		$after = (string) file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file.
		if ( ! preg_match( '/define\(\s*([\'"])' . $name . '\1\s*,\s*([\'"])[^\'"]*(?<![0-9a-fA-F:.])' . preg_quote( $ip, '/' ) . '(?![0-9a-fA-F:.\/])[^\'"]*\2\s*\)\s*;/', $after ) ) {
			return new \WP_Error(
				'verify',
				__( 'SecureLite wrote to wp-config.php, but the line was not there when it checked afterwards — something on the server may be restoring the file. Add the line below by hand.', 'securelite-security' ),
				array( 'line' => $line )
			);
		}

		// Remembered so that reactivating the plugin can put the line back.
		State::set( 'wpconfig_allow_ip_value', $value );
		return 'added';
	}

	/* ---------------------------------------------------- define ownership */

	/**
	 * State key recording that SecureLite added this define itself.
	 *
	 * @param string $name Constant name.
	 * @return string
	 */
	public static function own_key( $name ) {
		return 'wpconfig_owned_' . strtolower( (string) $name );
	}

	/**
	 * State key holding the define statement exactly as it was before SecureLite
	 * first touched it.
	 *
	 * @param string $name Constant name.
	 * @return string
	 */
	public static function prior_key( $name ) {
		return 'wpconfig_prior_' . strtolower( (string) $name );
	}

	/**
	 * Locate wp-config.php, the same way define_in_wp_config() does.
	 *
	 * @return string Path, or '' when it cannot be found or written.
	 */
	public function wp_config_path() {
		if ( file_exists( ABSPATH . 'wp-config.php' ) ) {
			return ABSPATH . 'wp-config.php';
		}
		if ( file_exists( dirname( ABSPATH ) . '/wp-config.php' ) && ! file_exists( dirname( ABSPATH ) . '/wp-settings.php' ) ) {
			return dirname( ABSPATH ) . '/wp-config.php';
		}
		return '';
	}

	/**
	 * Put a define back the way it was, or take it out entirely.
	 *
	 * Called on deactivation and uninstall. `$replacement` is the statement text
	 * to write in place of ours; passing '' deletes the line and the blank space
	 * around it. Either way the file is backed up first, and a file we cannot
	 * back up is a file we do not touch.
	 *
	 * @param string $name        Constant name.
	 * @param string $replacement Statement to restore, or '' to remove.
	 * @return true|\WP_Error
	 */
	public function rewrite_define( $name, $replacement = '' ) {
		$path = $this->wp_config_path();
		if ( '' === $path || ! wp_is_writable( $path ) ) {
			return new \WP_Error( 'nowrite', __( 'wp-config.php was not found or is not writable — remove the define by hand.', 'securelite-security' ) );
		}

		$content = file_get_contents( $path );
		if ( false === $content ) {
			return new \WP_Error( 'noread', __( 'Could not read wp-config.php.', 'securelite-security' ) );
		}

		$pattern = '/define\(\s*([\'"])' . preg_quote( $name, '/' ) . '\1\s*,\s*[^)]*\)\s*;/';
		if ( ! preg_match( $pattern, $content ) ) {
			return true; // Already gone. Nothing to undo.
		}

		if ( '' === $replacement ) {
			// Take the trailing newline with it so removing a line we inserted does
			// not leave a widening gap behind on every install/uninstall cycle.
			$updated = preg_replace( '/[ \t]*' . substr( $pattern, 1, -1 ) . '[ \t]*\r?\n?/', '', $content, 1 );
			if ( null === $updated ) {
				$updated = preg_replace( $pattern, '', $content, 1 );
			}
		} else {
			$updated = preg_replace( $pattern, str_replace( '$', '\$', $replacement ), $content, 1 );
		}

		if ( null === $updated || $updated === $content ) {
			return new \WP_Error( 'noop', __( 'wp-config.php was left unchanged.', 'securelite-security' ) );
		}

		return self::write_config( $path, $content, $updated );
	}

	/* ------------------------------------------------ wp-config writing */

	/**
	 * Write wp-config.php and prove the result, without ever copying the file.
	 *
	 * wp-config.php holds the database password and every authentication key
	 * and salt, so SecureLite never writes a copy of it anywhere — not beside it,
	 * not in uploads, not in the database. The safety net is transactional
	 * instead: the original is held in memory only for the duration of this call,
	 * the new contents are sanity-checked before writing, read back after
	 * writing, and the original is put back if anything does not match.
	 *
	 * @param string $path     Absolute path to wp-config.php.
	 * @param string $original Contents read before the change.
	 * @param string $updated  Contents to write.
	 * @return true|\WP_Error
	 */
	public static function write_config( $path, $original, $updated ) {
		// Refuse anything that is no longer recognisably a wp-config.php.
		$keeps_bootstrap = false === strpos( $original, 'wp-settings.php' ) || false !== strpos( $updated, 'wp-settings.php' );
		if ( 0 !== strpos( ltrim( $updated ), '<?php' ) || ! $keeps_bootstrap || strlen( $updated ) < strlen( $original ) / 2 ) {
			return new \WP_Error( 'unsafe', __( 'The change to wp-config.php did not pass a safety check, so nothing was written.', 'securelite-security' ) );
		}

		// Refuse anything PHP cannot parse. A syntax error in wp-config.php is a
		// white screen on every request, including the admin needed to fix it.
		if ( ! self::parses( $updated ) ) {
			return new \WP_Error( 'unsafe', __( 'The change would have left wp-config.php with a PHP syntax error, so nothing was written.', 'securelite-security' ) );
		}

		$written = file_put_contents( $path, $updated, LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- wp-config.php sits outside WP_Filesystem's reach on many hosts; written in place, never copied.
		clearstatcache( true, $path );
		$after = @file_get_contents( $path ); // phpcs:ignore

		if ( strlen( $updated ) === $written && $after === $updated ) {
			return true;
		}

		// Put the original back from memory.
		file_put_contents( $path, $original, LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- restoring the original after a failed write.
		clearstatcache( true, $path );
		if ( @file_get_contents( $path ) === $original ) { // phpcs:ignore
			return new \WP_Error( 'putfail', __( 'Writing wp-config.php did not complete, so the original was restored. Nothing changed.', 'securelite-security' ) );
		}
		return new \WP_Error( 'putfail', __( 'Writing wp-config.php failed and the original could not be restored automatically. Check the file over FTP or your host\'s file manager now.', 'securelite-security' ) );
	}

	/**
	 * Does this PHP source parse? Uses the tokenizer's full parse mode, which
	 * throws on a syntax error without executing anything.
	 *
	 * @param string $code PHP source.
	 * @return bool
	 */
	public static function parses( $code ) {
		if ( ! function_exists( 'token_get_all' ) || ! defined( 'TOKEN_PARSE' ) ) {
			return true; // No tokenizer: fall back to the structural checks above.
		}
		try {
			token_get_all( $code, TOKEN_PARSE );
			return true;
		} catch ( \ParseError $e ) {
			return false;
		}
	}

	/* ----------------------------------------------------------- storage */

	/**
	 * The plugin's folder in uploads, resolved at runtime (never hard-coded), and
	 * created with an empty index.html so the folder itself never lists.
	 *
	 * @param bool $create Create it if missing.
	 * @return string|\WP_Error Absolute path with no trailing slash.
	 */
	public static function storage_dir( $create = true ) {
		$up = wp_get_upload_dir();
		if ( ! empty( $up['error'] ) || empty( $up['basedir'] ) ) {
			return new \WP_Error( 'nouploads', __( 'Could not locate the uploads directory.', 'securelite-security' ) );
		}
		$dir = trailingslashit( $up['basedir'] ) . self::STORAGE_DIR_NAME;
		if ( ! $create ) {
			return $dir;
		}
		if ( ! is_dir( $dir ) && ! wp_mkdir_p( $dir ) ) {
			return new \WP_Error(
				'nostoragedir',
				sprintf(
					/* translators: %s: directory path */
					__( 'Could not create %s. Make the uploads directory writable.', 'securelite-security' ),
					$dir
				)
			);
		}
		// An empty index.html (never a .php file) so the folder does not list.
		if ( ! file_exists( $dir . '/index.html' ) ) {
			@file_put_contents( $dir . '/index.html', '' ); // phpcs:ignore
		}
		return $dir;
	}

	/**
	 * Public URL of the plugin's uploads folder (used by Attack Simulation).
	 *
	 * @return string
	 */
	public static function storage_url() {
		$up = wp_get_upload_dir();
		return trailingslashit( (string) $up['baseurl'] ) . self::STORAGE_DIR_NAME;
	}

	/**
	 * Delete wp-config backups that earlier versions wrote in unsafe places: the
	 * web root as `wp-config.php.securelite-bak-<timestamp>` (up to 0.2.1),
	 * plain copies under wp-content/securelite-backups (up to 0.2.8), and gzip
	 * copies under uploads/securelite-security/backups (0.2.9). SecureLite no
	 * longer copies wp-config.php at all. Those can be readable over HTTP
	 * on a default server configuration, so removing them is a security fix and
	 * runs on upgrade, not just on a fresh install.
	 *
	 * @return int Number of files removed.
	 */
	public static function cleanup_legacy_backups() {
		$removed = 0;
		$roots   = array( ABSPATH, dirname( ABSPATH ) . '/' );

		foreach ( array_unique( $roots ) as $root ) {
			$matches = glob( $root . 'wp-config.php.securelite-bak-*' );
			if ( ! is_array( $matches ) ) {
				continue;
			}
			foreach ( $matches as $file ) {
				if ( is_file( $file ) && @unlink( $file ) ) { // phpcs:ignore
					$removed++;
				}
			}
		}

		// 0.2.2–0.2.8: plain copies under wp-content. 0.2.9: gzip copies in uploads.
		$legacy_dirs = array( trailingslashit( WP_CONTENT_DIR ) . self::LEGACY_BACKUP_DIR_NAME );
		$storage     = self::storage_dir( false );
		if ( ! is_wp_error( $storage ) ) {
			$legacy_dirs[] = $storage . '/' . self::LEGACY_UPLOADS_BACKUP_DIR;
			// 0.2.9 also put an index.php in the plugin's uploads folder; it is
			// now an empty index.html so no PHP file of ours sits in uploads.
			if ( is_file( $storage . '/index.php' ) ) {
				@unlink( $storage . '/index.php' ); // phpcs:ignore
			}
		}
		foreach ( $legacy_dirs as $legacy_dir ) {
			if ( ! is_dir( $legacy_dir ) ) {
				continue;
			}
			foreach ( (array) glob( $legacy_dir . '/{,.}*', GLOB_BRACE ) as $file ) {
				if ( is_file( $file ) && @unlink( $file ) ) { // phpcs:ignore
					$removed++;
				}
			}
			@rmdir( $legacy_dir ); // phpcs:ignore
		}

		if ( $removed > 0 ) {
			Queue::add( 'legacy_backup_removed', array( 'count' => $removed ), 2 );
		}
		return $removed;
	}

	/**
	 * If the byte at $offset sits inside another plugin's BEGIN/END block, return
	 * that block's name. Returns '' when the position is outside any block, or
	 * inside one of our own.
	 *
	 * Both `# BEGIN Name` and `// BEGIN Name` are recognised — WordPress core
	 * uses the first for .htaccess, and plugins editing wp-config commonly use
	 * the second.
	 *
	 * @param string $content wp-config.php contents.
	 * @param int    $offset  Byte offset of the match.
	 * @return string Block name, or ''.
	 */
	private function foreign_block_owner( $content, $offset ) {
		$before = substr( $content, 0, $offset );

		if ( ! preg_match_all( '/^[ \t]*(?:#|\/\/)[ \t]*BEGIN[ \t]+(.+)$/mi', $before, $begins, PREG_OFFSET_CAPTURE ) ) {
			return '';
		}

		$last  = end( $begins[1] );
		$label = trim( (string) $last[0] );
		$start = (int) $last[1];

		// Closed before our position? Then the match is not inside it.
		$between = substr( $content, $start, $offset - $start );
		if ( preg_match( '/^[ \t]*(?:#|\/\/)[ \t]*END[ \t]+/mi', $between ) ) {
			return '';
		}

		// Our own block is not foreign.
		if ( false !== stripos( $label, self::MARKER ) || false !== stripos( $label, 'SecureLite' ) ) {
			return '';
		}

		// Trim the "- Do not modify or remove this line" tails these markers carry.
		$label = preg_split( '/\s+[-–—]\s+/u', $label );
		$label = trim( (string) $label[0] );

		return '' === $label ? __( 'another plugin', 'securelite-security' ) : $label;
	}

	/* ------------------------------------------------------------------ paths */

	private function uploads_basedir() {
		$u = wp_get_upload_dir();
		return ( ! empty( $u['basedir'] ) ) ? $u['basedir'] : '';
	}

	/**
	 * Full path to the uploads .htaccess.
	 *
	 * @return string Empty string if uploads dir can't be resolved.
	 */
	public function htaccess_path() {
		$base = $this->uploads_basedir();
		return $base ? trailingslashit( $base ) . '.htaccess' : '';
	}

	/**
	 * The exact lines we manage. Shown to the admin before they approve.
	 *
	 * @return string[]
	 */
	public function rules() {
		// Both Apache 2.4 (Require) and 2.2 (Order/Deny) syntaxes, each only where
		// its module exists — an unknown directive in .htaccess is a 500 error for
		// every upload on the site.
		// No "Options -Indexes": it needs AllowOverride Options, and where a host
		// does not grant that, the directive turns every image in uploads into a
		// 500 error. Blocking PHP is the protection; hiding a listing is not
		// worth risking the site's media for.
		return array(
			'<FilesMatch "\.(?i:php|phtml|php[0-9]|pht|phar)$">',
			'    <IfModule mod_authz_core.c>',
			'        Require all denied',
			'    </IfModule>',
			'    <IfModule !mod_authz_core.c>',
			'        Order allow,deny',
			'        Deny from all',
			'    </IfModule>',
			'</FilesMatch>',
		);
	}

	/* --------------------------------------------------------------- status */

	/**
	 * Is our rule actually in the uploads .htaccess?
	 *
	 * The markers alone prove nothing. WordPress's insert_with_markers() leaves
	 * the BEGIN/END lines and its comment behind when a block is emptied, so a
	 * reverted site used to read as "protected" with no rule in the file — the
	 * dashboard said safe while PHP ran in uploads. Only the deny rule counts.
	 *
	 * @return bool
	 */
	public function is_protected() {
		$path = $this->htaccess_path();
		if ( ! $path || ! file_exists( $path ) ) {
			return false;
		}
		$content = (string) @file_get_contents( $path ); // phpcs:ignore
		$pattern = '/# BEGIN ' . preg_quote( self::MARKER, '/' ) . '(.*?)# END ' . preg_quote( self::MARKER, '/' ) . '/s';
		if ( ! preg_match( $pattern, $content, $m ) ) {
			return false;
		}
		return false !== stripos( $m[1], '<FilesMatch' )
			&& ( false !== stripos( $m[1], 'Require all denied' ) || false !== stripos( $m[1], 'Deny from all' ) );
	}

	/**
	 * Can we write to the uploads directory at all?
	 *
	 * @return bool
	 */
	public function is_writable() {
		$base = $this->uploads_basedir();
		return $base && wp_is_writable( $base );
	}

	/* ---------------------------------------------------------------- apply */

	/**
	 * Insert/refresh the managed block. Idempotent.
	 *
	 * @return true|\WP_Error
	 */
	public function apply() {
		$path = $this->htaccess_path();
		if ( ! $path ) {
			return new \WP_Error( 'no_uploads', __( 'Could not locate the uploads directory.', 'securelite-security' ) );
		}
		if ( ! $this->is_writable() ) {
			return new \WP_Error( 'not_writable', __( 'The uploads directory is not writable by the web server. Apply the rules manually, or fix directory permissions.', 'securelite-security' ) );
		}
		if ( ! function_exists( 'insert_with_markers' ) ) {
			require_once ABSPATH . 'wp-admin/includes/misc.php';
		}
		$ok = insert_with_markers( $path, self::MARKER, $this->rules() );
		if ( ! $ok ) {
			return new \WP_Error( 'write_failed', __( 'Failed to write the uploads .htaccess file.', 'securelite-security' ) );
		}
		State::set( 'uploads_hardened_at', time() );
		State::set( 'uploads_rules_rev', self::RULES_REV );
		Queue::add( 'hardening_applied', array( 'target' => 'uploads_htaccess' ), 0 );
		return true;
	}

	/**
	 * Remove only our managed block (leaves any other rules untouched).
	 *
	 * @return true|\WP_Error
	 */
	public function revert() {
		$path = $this->htaccess_path();
		if ( $path && file_exists( $path ) ) {
			if ( ! $this->is_writable() ) {
				return new \WP_Error( 'not_writable', __( 'The uploads directory is not writable — cannot remove the rules.', 'securelite-security' ) );
			}
			if ( ! function_exists( 'insert_with_markers' ) ) {
				require_once ABSPATH . 'wp-admin/includes/misc.php';
			}
			insert_with_markers( $path, self::MARKER, array() );
			$this->strip_empty_block( $path );
		}
		State::delete( 'uploads_hardened_at' );
		Queue::add( 'hardening_reverted', array( 'target' => 'uploads_htaccess' ), 0 );
		return true;
	}

	/**
	 * Remove the empty BEGIN/END shell insert_with_markers() leaves behind, so a
	 * reverted site has nothing of ours in the file — and delete the file if we
	 * were the only thing in it.
	 *
	 * @param string $path .htaccess path.
	 */
	private function strip_empty_block( $path ) {
		$content = @file_get_contents( $path ); // phpcs:ignore
		if ( false === $content ) {
			return;
		}
		$pattern = '/\r?\n?# BEGIN ' . preg_quote( self::MARKER, '/' ) . '(?:\r?\n#[^\r\n]*)*\r?\n# END ' . preg_quote( self::MARKER, '/' ) . '\r?\n?/';
		$updated = preg_replace( $pattern, "\n", $content, 1 );
		if ( null === $updated || $updated === $content ) {
			return;
		}
		if ( '' === trim( $updated ) ) {
			@unlink( $path ); // phpcs:ignore
			return;
		}
		@file_put_contents( $path, ltrim( $updated, "\r\n" ) ); // phpcs:ignore
	}

	/* ------------------------------------------------------------- handlers */

	public function handle_apply() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'securelite-security' ) );
		}
		check_admin_referer( 'securelite_htaccess_apply' );
		$res = $this->apply();
		$this->redirect_back(
			is_wp_error( $res ) ? 'error' : 'applied',
			is_wp_error( $res ) ? $res->get_error_message() : ''
		);
	}

	public function handle_revert() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'securelite-security' ) );
		}
		check_admin_referer( 'securelite_htaccess_revert' );
		$res = $this->revert();
		$this->redirect_back(
			is_wp_error( $res ) ? 'error' : 'reverted',
			is_wp_error( $res ) ? $res->get_error_message() : ''
		);
	}

	/**
	 * Redirect back to the dashboard with a status flag (+ optional message).
	 *
	 * @param string $status applied|reverted|error.
	 * @param string $msg    Optional error message.
	 */
	private function redirect_back( $status, $msg = '' ) {
		if ( '' !== $msg ) {
			set_transient( 'securelite_htaccess_msg', $msg, 60 );
		}
		wp_safe_redirect(
			add_query_arg(
				array(
					'page'         => 'securelite',
					'sl_htaccess'  => $status,
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}
}
