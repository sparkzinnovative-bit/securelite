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

	/** Directory (under wp-content) where wp-config backups are kept. */
	const BACKUP_DIR_NAME = 'securelite-backups';

	/** How many wp-config backups to retain. */
	const BACKUP_KEEP = 3;

	public function hooks() {
		add_action( 'admin_post_securelite_apply_htaccess', array( $this, 'handle_apply' ) );
		add_action( 'admin_post_securelite_revert_htaccess', array( $this, 'handle_revert' ) );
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
			wp_die( esc_html__( 'You do not have permission to do this.', 'securelite-agent' ) );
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
					define( 'DISALLOW_FILE_EDIT', true );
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
	 * @param string $name  Constant name.
	 * @param bool   $value Boolean value.
	 * @return true|\WP_Error
	 */
	public function define_in_wp_config( $name, $value ) {
		$path = '';
		if ( file_exists( ABSPATH . 'wp-config.php' ) ) {
			$path = ABSPATH . 'wp-config.php';
		} elseif ( file_exists( dirname( ABSPATH ) . '/wp-config.php' ) && ! file_exists( dirname( ABSPATH ) . '/wp-settings.php' ) ) {
			$path = dirname( ABSPATH ) . '/wp-config.php';
		}
		if ( '' === $path || ! is_writable( $path ) ) {
			return new \WP_Error( 'nowrite', __( 'wp-config.php was not found or is not writable — add the define manually.', 'securelite-agent' ) );
		}
		$content = file_get_contents( $path );
		if ( false === $content ) {
			return new \WP_Error( 'noread', __( 'Could not read wp-config.php.', 'securelite-agent' ) );
		}

		$literal = $value ? 'true' : 'false';
		$line    = "define( '" . $name . "', " . $literal . " );";
		$pattern = '/define\(\s*([\'"])' . preg_quote( $name, '/' ) . '\1\s*,\s*[^)]*\)\s*;/';

		$found = preg_match_all( $pattern, $content, $matches, PREG_OFFSET_CAPTURE );

		// Already there twice. PHP warns on every page load and keeps only the
		// first value, so writing a third would make it worse, not better.
		if ( $found > 1 ) {
			return new \WP_Error(
				'duplicate',
				sprintf(
					/* translators: %s: PHP constant name */
					__( '%s is defined more than once in wp-config.php. PHP warns on every page load and ignores all but the first definition. Remove the extra line by hand, then try again.', 'securelite-agent' ),
					$name
				)
			);
		}

		if ( 1 === $found ) {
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
						__( '%1$s is already managed by another plugin (%2$s) in wp-config.php. Change it there instead — SecureLite will not edit another plugin\'s block, because the two would overwrite each other.', 'securelite-agent' ),
						$name,
						$owner
					)
				);
			}
			$content = preg_replace( $pattern, $line, $content, 1 );
		} else {
			// Insert before the "stop editing" marker, else after the opening tag.
			$marker = "/* That's all, stop editing!";
			if ( false !== strpos( $content, $marker ) ) {
				$content = str_replace( $marker, $line . "\n\n" . $marker, $content );
			} else {
				$content = preg_replace( '/^<\?php\s*/', "<?php\n" . $line . "\n", $content, 1 );
			}
		}

		// Back up only once we know we are actually going to write — and refuse to
		// write at all if the backup fails. Editing wp-config.php with no way back
		// is how other security plugins have emptied people's config files.
		$backup = $this->write_backup( $path );
		if ( is_wp_error( $backup ) ) {
			return $backup;
		}

		if ( false === file_put_contents( $path, $content ) ) { // phpcs:ignore
			return new \WP_Error( 'putfail', __( 'Failed to write wp-config.php.', 'securelite-agent' ) );
		}
		return true;
	}

	/* --------------------------------------------------------------- backups */

	/**
	 * Absolute path to the backup directory, created and sealed on first use.
	 *
	 * Backups live under wp-content — NOT next to wp-config.php in the web root.
	 * A file named `wp-config.php.bak` in the root is served as plain text by
	 * every common server configuration, which publishes the database password
	 * and every auth salt to anyone who guesses the name.
	 *
	 * Three things protect this directory, because no single one is portable:
	 * an .htaccess deny (Apache only), an index.php so a directory listing shows
	 * nothing (all servers), and an unguessable random component in every
	 * filename (the only protection that also works on nginx, where .htaccess is
	 * ignored entirely).
	 *
	 * @return string|\WP_Error Directory path with no trailing slash.
	 */
	public function backup_dir() {
		$dir = trailingslashit( WP_CONTENT_DIR ) . self::BACKUP_DIR_NAME;

		if ( ! is_dir( $dir ) && ! wp_mkdir_p( $dir ) ) {
			return new \WP_Error(
				'nobackupdir',
				sprintf(
					/* translators: %s: directory path */
					__( 'Could not create the backup directory (%s). SecureLite will not edit wp-config.php without a backup — make wp-content writable, or add the define by hand.', 'securelite-agent' ),
					$dir
				)
			);
		}

		$index = $dir . '/index.php';
		if ( ! file_exists( $index ) ) {
			@file_put_contents( $index, "<?php\n// Silence is golden.\n" ); // phpcs:ignore
		}

		$htaccess = $dir . '/.htaccess';
		if ( ! file_exists( $htaccess ) ) {
			$deny = "<IfModule mod_authz_core.c>\n"
				. "    Require all denied\n"
				. "</IfModule>\n"
				. "<IfModule !mod_authz_core.c>\n"
				. "    Order allow,deny\n"
				. "    Deny from all\n"
				. "</IfModule>\n";
			@file_put_contents( $htaccess, $deny ); // phpcs:ignore
		}

		return $dir;
	}

	/**
	 * Copy a file into the backup directory under an unguessable name.
	 *
	 * @param string $source Absolute path to back up.
	 * @return string|\WP_Error Path written.
	 */
	public function write_backup( $source ) {
		$dir = $this->backup_dir();
		if ( is_wp_error( $dir ) ) {
			return $dir;
		}

		$name = sprintf(
			'%s-%s-%s.bak',
			sanitize_file_name( basename( $source ) ),
			gmdate( 'Ymd-His' ),
			bin2hex( random_bytes( 8 ) )
		);
		$dest = $dir . '/' . $name;

		if ( ! @copy( $source, $dest ) ) { // phpcs:ignore
			return new \WP_Error(
				'backupfail',
				__( 'Could not write a backup of wp-config.php. Nothing was changed.', 'securelite-agent' )
			);
		}
		@chmod( $dest, 0600 ); // phpcs:ignore

		$this->prune_backups();
		return $dest;
	}

	/**
	 * Keep only the newest BACKUP_KEEP backups. Unbounded backups are how other
	 * plugins have filled their users' disks.
	 */
	public function prune_backups() {
		$dir = trailingslashit( WP_CONTENT_DIR ) . self::BACKUP_DIR_NAME;
		if ( ! is_dir( $dir ) ) {
			return;
		}
		$files = glob( $dir . '/*.bak' );
		if ( ! is_array( $files ) || count( $files ) <= self::BACKUP_KEEP ) {
			return;
		}
		// Newest first, then drop everything past the keep count.
		usort(
			$files,
			function ( $a, $b ) {
				return filemtime( $b ) <=> filemtime( $a );
			}
		);
		foreach ( array_slice( $files, self::BACKUP_KEEP ) as $old ) {
			@unlink( $old ); // phpcs:ignore
		}
	}

	/**
	 * Delete wp-config backups that versions up to 0.2.1 wrote into the web root
	 * as `wp-config.php.securelite-bak-<timestamp>`. Those are readable over HTTP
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

		return '' === $label ? __( 'another plugin', 'securelite-agent' ) : $label;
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
		return array(
			'Options -Indexes',
			'<FilesMatch "\.(?i:php|phtml|php[0-9]|pht|phar)$">',
			'    Require all denied',
			'</FilesMatch>',
		);
	}

	/* --------------------------------------------------------------- status */

	/**
	 * Is our managed block currently present in the uploads .htaccess?
	 *
	 * @return bool
	 */
	public function is_protected() {
		$path = $this->htaccess_path();
		if ( ! $path || ! file_exists( $path ) ) {
			return false;
		}
		$content = @file_get_contents( $path );
		return $content && false !== strpos( $content, '# BEGIN ' . self::MARKER );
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
			return new \WP_Error( 'no_uploads', __( 'Could not locate the uploads directory.', 'securelite-agent' ) );
		}
		if ( ! $this->is_writable() ) {
			return new \WP_Error( 'not_writable', __( 'The uploads directory is not writable by the web server. Apply the rules manually, or fix directory permissions.', 'securelite-agent' ) );
		}
		if ( ! function_exists( 'insert_with_markers' ) ) {
			require_once ABSPATH . 'wp-admin/includes/misc.php';
		}
		$ok = insert_with_markers( $path, self::MARKER, $this->rules() );
		if ( ! $ok ) {
			return new \WP_Error( 'write_failed', __( 'Failed to write the uploads .htaccess file.', 'securelite-agent' ) );
		}
		State::set( 'uploads_hardened_at', time() );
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
				return new \WP_Error( 'not_writable', __( 'The uploads directory is not writable — cannot remove the rules.', 'securelite-agent' ) );
			}
			if ( ! function_exists( 'insert_with_markers' ) ) {
				require_once ABSPATH . 'wp-admin/includes/misc.php';
			}
			insert_with_markers( $path, self::MARKER, array() );
		}
		State::delete( 'uploads_hardened_at' );
		Queue::add( 'hardening_reverted', array( 'target' => 'uploads_htaccess' ), 0 );
		return true;
	}

	/* ------------------------------------------------------------- handlers */

	public function handle_apply() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'securelite-agent' ) );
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
			wp_die( esc_html__( 'You do not have permission to do this.', 'securelite-agent' ) );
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
