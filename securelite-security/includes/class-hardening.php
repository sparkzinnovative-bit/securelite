<?php
/**
 * Hardening — wp-config.php switches the admin turns on or off (the file
 * editor, the trusted-IP escape hatch, salt rotation), and the read-only check
 * for PHP being refused in the uploads folder.
 *
 * wp-config.php is the only file SecureLite writes outside the database, and
 * only on an explicit admin action. It never writes .htaccess or any other
 * server configuration: for uploads it shows the rules for the owner or host
 * to add, and checks whether they are in place.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Hardening {

	/** Marker used in the suggested uploads .htaccess block. */
	const MARKER = 'SecureLite Uploads Protection';

	/**
	 * The folder versions up to 0.2.11 kept in uploads. Nothing is written
	 * there any more; it is only removed (see remove_legacy_storage()).
	 */
	const STORAGE_DIR_NAME = 'securelite-security';

	public function hooks() {
		add_action( 'admin_post_securelite_posture_fix', array( $this, 'handle_posture_fix' ) );
		add_action( 'update_option_securelite_settings', array( $this, 'on_settings_update' ), 10, 2 );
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
			set_transient( 'securelite_hardening_msg', $msg, 60 );
		}
		wp_safe_redirect( add_query_arg( array( 'page' => 'securelite', 'sl_hardening' => $status ), admin_url( 'admin.php' ) ) );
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
		$path = $this->wp_config_path();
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

		/* translators: 1: PHP constant name, 2: its new value */
		return self::write_config( $path, $original, $content, sprintf( __( 'set %1$s to %2$s', 'securelite-security' ), $name, is_bool( $value ) ? $literal : __( 'a new value', 'securelite-security' ) ) );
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

		// An address, or (for IPv6) the visitor's /64 block — see securelite_ip_bucket().
		if ( ! securelite_valid_ip_entry( $ip ) ) {
			return new \WP_Error( 'badip', __( 'SecureLite could not work out your IP address, so there is nothing safe to add.', 'securelite-security' ) );
		}

		$path = $this->wp_config_path();
		if ( '' === $path ) {
			return new \WP_Error(
				'noconfig',
				sprintf(
					/* translators: %s: WordPress root folder */
					__( 'SecureLite could not find wp-config.php in %s or the folder above it. Add the line below to your wp-config.php by hand.', 'securelite-security' ),
					Paths::wordpress()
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

		$probe = strtok( $ip, '/' );
		foreach ( $existing as $entry ) {
			if ( $entry === $ip || ( false === strpos( $ip, '/' ) && securelite_ip_in_range( $probe, $entry ) ) || ( false !== strpos( $ip, '/' ) && false !== strpos( $entry, '/' ) && securelite_ip_in_range( $probe, $entry ) && (int) substr( strrchr( $entry, '/' ), 1 ) <= (int) substr( strrchr( $ip, '/' ), 1 ) ) ) {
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
	 * Locate wp-config.php (see Paths::wp_config()).
	 *
	 * @return string Path, or '' when it cannot be found.
	 */
	public function wp_config_path() {
		return Paths::wp_config();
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

		return self::write_config(
			$path,
			$content,
			$updated,
			'' === $replacement
				/* translators: %s: PHP constant name */
				? sprintf( __( 'removed %s', 'securelite-security' ), $name )
				/* translators: %s: PHP constant name */
				: sprintf( __( 'put back the original %s line', 'securelite-security' ), $name )
		);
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
	 * @param string $reason   What SecureLite changed, for the file-change record.
	 * @return true|\WP_Error
	 */
	public static function write_config( $path, $original, $updated, $reason = '' ) {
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
			// SecureLite's own, verified edit: record it so the file-change check
			// doesn't report it as someone else's (until 0.2.30 it did: pressing
			// Fix on the file editor raised "wp-config.php modified"). Recorded
			// only if the file was at its approved state before this write —
			// File_Integrity::note_own_write() checks — so it can never absorb
			// a change somebody else made first.
			if ( class_exists( __NAMESPACE__ . '\\File_Integrity' ) ) {
				( new File_Integrity() )->note_own_write( $path, md5( $original ), md5( $updated ), '' !== $reason ? $reason : __( 'changed wp-config.php', 'securelite-security' ), $updated );
			}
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
	 * Remove the folder that versions up to 0.2.11 kept in uploads
	 * (uploads/securelite-security: Attack Simulation samples, and in 0.2.9 a
	 * backups/ subfolder). SecureLite no longer writes any files outside the
	 * database except wp-config.php, so the folder has no further use. Runs on
	 * upgrade and on uninstall. Only that folder and the files directly inside
	 * it and its immediate subfolders are touched.
	 *
	 * @return int Number of files removed.
	 */
	public static function remove_legacy_storage() {
		$uploads = Paths::uploads();
		if ( '' === $uploads ) {
			return 0;
		}
		$dir = $uploads . self::STORAGE_DIR_NAME;
		if ( ! is_dir( $dir ) ) {
			return 0;
		}

		$removed = 0;
		$subdirs = glob( $dir . '/*', GLOB_ONLYDIR );
		foreach ( array_merge( is_array( $subdirs ) ? $subdirs : array(), array( $dir ) ) as $d ) {
			$files = glob( $d . '/{,.}*', GLOB_BRACE );
			foreach ( is_array( $files ) ? $files : array() as $file ) {
				if ( is_file( $file ) ) {
					wp_delete_file( $file );
					if ( ! file_exists( $file ) ) {
						$removed++;
					}
				}
			}
			@rmdir( $d ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- the plugin's own, now empty, uploads folder.
		}

		if ( $removed > 0 && class_exists( __NAMESPACE__ . '\\Queue' ) ) {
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
		if ( false !== stripos( $label, 'SecureLite' ) ) {
			return '';
		}

		// Trim the "- Do not modify or remove this line" tails these markers carry.
		$label = preg_split( '/\s+[-–—]\s+/u', $label );
		$label = trim( (string) $label[0] );

		return '' === $label ? __( 'another plugin', 'securelite-security' ) : $label;
	}

	/* ------------------------------------------------- uploads protection */

	/**
	 * The uploads folder's .htaccess path. Read only: SecureLite never writes
	 * server configuration files.
	 *
	 * @return string '' when the uploads folder cannot be resolved.
	 */
	public function htaccess_path() {
		$base = Paths::uploads();
		return '' === $base ? '' : $base . '.htaccess';
	}

	/**
	 * Rules for Apache and LiteSpeed that refuse PHP in the uploads folder, for
	 * the site owner (or host) to add to the uploads .htaccess.
	 *
	 * Both Apache 2.4 (Require) and 2.2 (Order/Deny) syntaxes, each only where
	 * its module exists. No "Options -Indexes": it needs AllowOverride Options,
	 * and where a host does not grant that, every image in uploads returns 500.
	 *
	 * @return string[]
	 */
	public function rules() {
		return array(
			'# BEGIN ' . self::MARKER,
			'<FilesMatch "\.(?i:php|phtml|php[0-9]|pht|phar)$">',
			'    <IfModule mod_authz_core.c>',
			'        Require all denied',
			'    </IfModule>',
			'    <IfModule !mod_authz_core.c>',
			'        Order allow,deny',
			'        Deny from all',
			'    </IfModule>',
			'</FilesMatch>',
			'# END ' . self::MARKER,
		);
	}

	/**
	 * The same protection for nginx, for the site's server block.
	 *
	 * @return string[]
	 */
	public function nginx_rules() {
		$path = (string) wp_parse_url( (string) wp_get_upload_dir()['baseurl'], PHP_URL_PATH );
		$path = '' === $path ? '/' : trailingslashit( $path );
		return array(
			'location ~* ^' . str_replace( '\\-', '-', preg_quote( $path, '' ) ) . '.*\.(?:php|phtml|php[0-9]|pht|phar)$ {',
			'    deny all;',
			'}',
		);
	}

	/* --------------------------------------------------------------- status */

	/**
	 * Does the uploads .htaccess contain a rule refusing PHP files? Read only.
	 * Recognises SecureLite's suggested rule and the common equivalents a host
	 * or another tool may have added. Whether the server obeys it is what the
	 * Attack Simulation check measures.
	 *
	 * @return bool
	 */
	public function is_protected() {
		$path = $this->htaccess_path();
		if ( '' === $path || ! is_readable( $path ) ) {
			return false;
		}
		return self::denies_php( (string) file_get_contents( $path ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file, read only.
	}

	/**
	 * What the dashboard should say about PHP in the uploads folder. Pure.
	 *
	 * The .htaccess rule is only one place the block can live: a host can
	 * refuse PHP there in the server's own configuration (LiteSpeed, nginx,
	 * Imunify, a parent .htaccess), which SecureLite cannot read. The Attack
	 * Simulation measures the server itself, so its last answer wins over the
	 * file check — unless the rule was added or removed after that run, in which
	 * case the measurement describes a setup that no longer exists.
	 *
	 * @param bool       $rule_present Whether the uploads .htaccess has the rule now.
	 * @param array|null $results      Saved Attack Simulation results.
	 * @return string 'enforced' (server refused PHP there), 'runs' (PHP ran
	 *                there), 'rule' (rule found, not measured) or 'none'.
	 */
	public static function uploads_state( $rule_present, $results ) {
		$rule_present = (bool) $rule_present;
		foreach ( (array) $results as $r ) {
			if ( ! is_array( $r ) || ! isset( $r['key'], $r['status'] ) || 'uploads_exec' !== $r['key'] ) {
				continue;
			}
			if ( array_key_exists( 'rule_present', $r ) && (bool) $r['rule_present'] !== $rule_present ) {
				break; // The rule changed since this run: the result is out of date.
			}
			if ( 'passed' === $r['status'] ) {
				return 'enforced';
			}
			if ( 'failed' === $r['status'] ) {
				return 'runs';
			}
			break; // Could not run: fall back to the file.
		}
		return $rule_present ? 'rule' : 'none';
	}

	/**
	 * Does this .htaccess text refuse PHP files?
	 *
	 * @param string $content .htaccess contents.
	 * @return bool
	 */
	public static function denies_php( $content ) {
		$content = preg_replace( '/^\s*#.*$/m', '', (string) $content );
		if ( preg_match_all( '/<Files(?:Match)?\b([^>]*)>(.*?)<\/Files(?:Match)?>/is', $content, $blocks, PREG_SET_ORDER ) ) {
			foreach ( $blocks as $b ) {
				if ( false !== stripos( $b[1], 'php' ) && preg_match( '/Require\s+all\s+denied|Deny\s+from\s+all/i', $b[2] ) ) {
					return true;
				}
			}
		}
		return (bool) preg_match( '/^\s*php_flag\s+engine\s+off\b/mi', $content );
	}
}
