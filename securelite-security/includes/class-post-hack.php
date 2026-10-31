<?php
/**
 * Post_Hack — recovery toolkit for after (or during) a compromise.
 *
 * Adds a "Recovery" admin page with the actions you want in an incident:
 *  - Force-log-out every other session (evict an attacker's stolen cookies).
 *  - Regenerate the wp-config.php keys/salts (invalidates ALL auth cookies).
 *  - Reset user passwords (administrators, or everyone but you).
 *  - Read-only intel: the admin accounts on the site + recently-modified files
 *    (to spot a rogue admin or an injection's entry point).
 *
 * Every action is capability- and nonce-gated, and the destructive ones back
 * up / exclude the current admin so you don't lock yourself out.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Post_Hack {

	public function hooks() {
		add_action( 'admin_menu', array( $this, 'menu' ), 20 );
		add_action( 'admin_post_securelite_logout_all', array( $this, 'do_logout_all' ) );
		add_action( 'admin_post_securelite_regen_salts', array( $this, 'do_regen_salts' ) );
		add_action( 'admin_post_securelite_reset_pw', array( $this, 'do_reset_pw' ) );
		add_action( 'admin_post_securelite_rename_user', array( $this, 'do_rename_user' ) );
	}

	public function menu() {
		add_submenu_page(
			'securelite',
			__( 'Recovery', 'securelite-security' ),
			__( 'Recovery', 'securelite-security' ),
			'manage_options',
			'securelite-recovery',
			array( $this, 'render' )
		);
	}

	public function render() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		require SECURELITE_DIR . 'admin/views/recovery.php';
	}

	/* ------------------------------------------------------- read-only intel */

	/**
	 * All administrator accounts (to spot a rogue admin).
	 *
	 * @return array
	 */
	public function admin_users() {
		$users = get_users( array( 'role' => 'administrator' ) );
		$out   = array();
		foreach ( $users as $u ) {
			$out[] = array(
				'id'         => (int) $u->ID,
				'login'      => $u->user_login,
				'email'      => $u->user_email,
				'registered' => $u->user_registered,
			);
		}
		return $out;
	}

	/**
	 * All users, for the rename dropdown.
	 *
	 * @return array
	 */
	public function all_users() {
		$out = array();
		foreach ( get_users( array( 'number' => 200, 'orderby' => 'ID' ) ) as $u ) {
			$out[] = array(
				'id'    => (int) $u->ID,
				'login' => $u->user_login,
				'role'  => ! empty( $u->roles ) ? implode( ', ', (array) $u->roles ) : '',
			);
		}
		return $out;
	}

	/**
	 * Rename a user's login (what WordPress won't let you do in the UI). Updates
	 * user_login + user_nicename directly. Renaming the current user logs them
	 * out (the auth cookie is derived from the login), so they sign back in
	 * under the new name.
	 */
	public function do_rename_user() {
		$this->guard( 'securelite_rename_user' );

		$uid = isset( $_POST['user_id'] ) ? absint( wp_unslash( $_POST['user_id'] ) ) : 0; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified in guard() above.
		$new = isset( $_POST['new_login'] ) ? sanitize_user( wp_unslash( $_POST['new_login'] ), true ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified in guard() above.

		if ( ! $uid || ! get_userdata( $uid ) ) {
			$this->back( 'error', __( 'That user does not exist.', 'securelite-security' ) );
		}
		if ( '' === $new || strlen( $new ) > 60 ) {
			$this->back( 'error', __( 'Enter a valid new username (letters, numbers, and @ . _ - only).', 'securelite-security' ) );
		}
		if ( username_exists( $new ) ) {
			$this->back( 'error', __( 'That username is already taken.', 'securelite-security' ) );
		}

		global $wpdb;
		// Core offers no API to rename a login; clean_user_cache() below clears the cache.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$wpdb->update(
			$wpdb->users,
			array( 'user_login' => $new, 'user_nicename' => sanitize_title( $new ) ),
			array( 'ID' => $uid ),
			array( '%s', '%s' ),
			array( '%d' )
		);
		clean_user_cache( $uid );

		Queue::add( 'recovery_rename_user', array( 'user_id' => $uid ), 1 );
		// Refresh the posture score (clears the "admin" finding if that's what changed).
		( new Posture() )->run_scan();
		$this->back( 'renamed', $new );
	}

	/**
	 * Files modified within the last N days, grouped by what owns them.
	 *
	 * A flat list is useless here: installing one plugin rewrites every file it
	 * ships, so a few hundred vendor files bury the one file that matters. What
	 * an investigator actually needs is the SHAPE of the change.
	 *
	 * So each plugin, theme or core directory is summarised, and two numbers
	 * decide how it reads:
	 *
	 *   BULK      nearly every file in the directory changed, within seconds of
	 *             each other. That is a copy — an install or an update. Expected.
	 *   TARGETED  a handful of files changed while the rest of the directory did
	 *             not. That is what an injection into existing code looks like.
	 *
	 * Targeted groups sort first, because they are the ones worth opening.
	 *
	 * @param int $days Look-back window.
	 * @return array{groups:array,total_changed:int}
	 */
	public function recent_changes( $days = 7 ) {
		$cutoff  = time() - ( $days * DAY_IN_SECONDS );
		$exts    = array( 'php', 'phtml', 'js', 'html', 'htm', 'phar', 'inc' );
		$self    = wp_normalize_path( rtrim( SECURELITE_DIR, '/\\' ) );
		$groups  = array();
		$changed = 0;
		$count   = 0;

		// The WordPress folder, the home folder when WordPress has its own
		// subdirectory, and any content folder kept outside both. A folder inside
		// one already listed is not walked twice.
		$roots = array();
		foreach ( array_merge( array( Paths::wordpress(), Paths::home() ), Paths::content_roots() ) as $candidate ) {
			$covered = false;
			foreach ( $roots as $r ) {
				if ( Paths::is_inside( $candidate, $r ) || $candidate === $r ) {
					$covered = true;
					break;
				}
			}
			if ( ! $covered ) {
				$roots[] = $candidate;
			}
		}
		foreach ( $roots as $root ) {
			if ( ! is_dir( $root ) ) {
				continue;
			}
			try {
				$dir    = new \RecursiveDirectoryIterator( $root, \FilesystemIterator::SKIP_DOTS );
				$filter = new \RecursiveCallbackFilterIterator(
					$dir,
					function ( $c ) use ( $self ) {
						if ( $c->isDir() ) {
							if ( in_array( $c->getFilename(), array( 'node_modules', '.git', '.svn', 'cache', 'uploads' ), true ) ) {
								return false;
							}
							if ( 0 === strpos( wp_normalize_path( $c->getPathname() ), $self ) ) {
								return false;
							}
						}
						return true;
					}
				);
				$it = new \RecursiveIteratorIterator( $filter );
				foreach ( $it as $file ) {
					if ( ++$count > 20000 ) {
						break;
					}
					if ( ! $file->isFile() ) {
						continue;
					}
					if ( ! in_array( strtolower( $file->getExtension() ), $exts, true ) ) {
						continue;
					}
					$path  = wp_normalize_path( $file->getPathname() );
					$owner = $this->owner_of( $path );

					if ( ! isset( $groups[ $owner['key'] ] ) ) {
						$groups[ $owner['key'] ] = array(
							'key'     => $owner['key'],
							'label'   => $owner['label'],
							'changed' => 0,
							'total'   => 0,
							'newest'  => 0,
							'oldest'  => PHP_INT_MAX,
							'samples' => array(),
							'paths'   => array(),
						);
					}
					$g = &$groups[ $owner['key'] ];
					++$g['total'];

					$m = $file->getMTime();
					if ( $m >= $cutoff ) {
						++$g['changed'];
						++$changed;
						$g['newest'] = max( $g['newest'], $m );
						$g['oldest'] = min( $g['oldest'], $m );
						$g['samples'][ Paths::relative( $path ) ] = $m;
						$g['paths'][ $path ]                      = $m;
					}
					unset( $g );
				}
			} catch ( \Exception $e ) {
				continue;
			}
		}

		// Keep only groups that actually changed, and decide how each one reads.
		$out = array();
		foreach ( $groups as $g ) {
			if ( $g['changed'] < 1 ) {
				continue;
			}

			$spread = max( 0, $g['newest'] - $g['oldest'] );
			$ratio  = $g['total'] > 0 ? ( $g['changed'] / $g['total'] ) : 1.0;

			// A copy: most of the directory, written within a few minutes.
			$g['bulk']         = ( $g['changed'] >= 8 && $ratio >= 0.6 && $spread <= 600 );
			$g['ratio']        = $ratio;
			$g['remaining']    = $g['changed'];
			$g['official']     = 0;
			$g['differs']      = 0;
			$g['release']      = '';
			$g['no_sums']      = false;
			$g['official_all'] = false;

			// A minor WordPress update rewrites only the files that changed, so
			// it looks "targeted" by shape alone. Where the official checksums
			// are already cached, files identical to the release are an update,
			// whatever the shape; a file that differs from its release was
			// edited after install.
			if ( ! $g['bulk'] ) {
				$g = $this->verify_against_release( $g );
			}
			unset( $g['paths'] );

			arsort( $g['samples'] );
			$g['samples'] = array_slice( $g['samples'], 0, $g['bulk'] ? 3 : 12, true );

			$out[] = $g;
		}

		// Targeted changes first — those are the ones worth opening. A group
		// whose every file matches its official release reads like a copy.
		usort(
			$out,
			function ( $a, $b ) {
				$qa = $a['bulk'] || $a['official_all'];
				$qb = $b['bulk'] || $b['official_all'];
				if ( $qa !== $qb ) {
					return $qa ? 1 : -1;
				}
				return $b['newest'] - $a['newest'];
			}
		);

		return array(
			'groups'        => $out,
			'total_changed' => $changed,
		);
	}

	/**
	 * Compare a group's changed files with the official release, using only
	 * checksums the malware scan has already cached (no request is made here).
	 *
	 * Core and the site root are compared with the WordPress release on disk;
	 * a plugin folder with that wordpress.org plugin's release. Themes, must-use
	 * plugins, loose content files and premium plugins have nothing official to
	 * compare with and are left as they are.
	 *
	 * @param array $g Group, with 'paths' (absolute path => mtime).
	 * @return array Group with official / differs / remaining / release /
	 *               no_sums / official_all set, and samples reduced to the
	 *               files that are not identical to the release.
	 */
	private function verify_against_release( array $g ) {
		$sums = null;
		$base = '';

		if ( 'core' === $g['key'] || 'root' === $g['key'] ) {
			$base    = Paths::wordpress();
			$version = Core_Integrity::disk_version( $base );
			if ( '' === $version ) {
				global $wp_version;
				$version = (string) $wp_version;
			}
			$sums = Core_Integrity::core_checksums( $version, false );
			if ( is_array( $sums ) ) {
				/* translators: %s: WordPress version */
				$g['release'] = sprintf( __( 'WordPress %s', 'securelite-security' ), $version );
			} elseif ( 'core' === $g['key'] ) {
				$g['no_sums'] = true; // Nothing cached yet: a scan fetches them.
			}
		} elseif ( 0 === strpos( $g['key'], 'plugins:' ) ) {
			$slug     = substr( $g['key'], 8 );
			$versions = self::plugin_versions();
			if ( isset( $versions[ $slug ] ) ) {
				$files = Core_Integrity::plugin_checksums( $slug, $versions[ $slug ], false );
				if ( is_array( $files ) ) {
					$sums         = $files;
					$base         = trailingslashit( Paths::plugins() . $slug );
					/* translators: 1: plugin folder name, 2: plugin version */
					$g['release'] = sprintf( __( '%1$s %2$s from WordPress.org', 'securelite-security' ), $slug, $versions[ $slug ] );
				}
			}
		}

		if ( ! is_array( $sums ) || '' === $base ) {
			return $g;
		}

		$split = self::split_by_release( $g['paths'], $base, $sums );

		$g['official']     = count( $split['official'] );
		$g['differs']      = count( $split['differs'] );
		$g['remaining']    = $g['changed'] - $g['official'];
		$g['official_all'] = ( 0 === $g['remaining'] );

		$left = array();
		foreach ( array_merge( $split['differs'], $split['unknown'] ) as $path ) {
			$left[ Paths::relative( $path ) ] = $g['paths'][ $path ];
		}
		$g['samples'] = $left;
		return $g;
	}

	/**
	 * Sort changed files by what the official release says about them.
	 * Pure: no WordPress needed, so it is tested directly.
	 *
	 * @param array  $paths Absolute path => mtime.
	 * @param string $base  Folder the checksum paths are relative to (trailing slash).
	 * @param array  $sums  relpath => md5 (core), or relpath => md5 / {md5:...} (plugin).
	 * @return array{official:string[],differs:string[],unknown:string[]}
	 *         official = identical to the release; differs = in the release but
	 *         different; unknown = not part of the release at all.
	 */
	public static function split_by_release( array $paths, $base, array $sums ) {
		$base = rtrim( str_replace( '\\', '/', (string) $base ), '/' ) . '/';
		$out  = array(
			'official' => array(),
			'differs'  => array(),
			'unknown'  => array(),
		);
		foreach ( array_keys( $paths ) as $path ) {
			$norm = str_replace( '\\', '/', (string) $path );
			if ( 0 !== strpos( $norm, $base ) ) {
				$out['unknown'][] = $path;
				continue;
			}
			$rel = substr( $norm, strlen( $base ) );
			if ( ! isset( $sums[ $rel ] ) ) {
				$out['unknown'][] = $path;
				continue;
			}
			$entry = $sums[ $rel ];
			$md5   = is_array( $entry ) && isset( $entry['md5'] ) ? $entry['md5'] : $entry;
			if ( Core_Integrity::file_matches( $path, $md5 ) ) {
				$out['official'][] = $path;
			} else {
				$out['differs'][] = $path;
			}
		}
		return $out;
	}

	/**
	 * Installed plugin versions by folder name.
	 *
	 * @return array slug => version
	 */
	private static function plugin_versions() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$out = array();
		foreach ( (array) get_plugins() as $file => $data ) {
			if ( false !== strpos( $file, '/' ) && ! empty( $data['Version'] ) ) {
				$out[ dirname( $file ) ] = (string) $data['Version'];
			}
		}
		return $out;
	}

	/**
	 * Which plugin, theme or part of core does this path belong to?
	 *
	 * @param string $path Normalised absolute path.
	 * @return array{key:string,label:string}
	 */
	private function owner_of( $path ) {
		$content = Paths::content();
		$core    = Paths::wordpress();
		$bases   = array(
			'plugins' => Paths::plugins(),
			'themes'  => trailingslashit( wp_normalize_path( get_theme_root() ) ),
		);

		foreach ( $bases as $kind => $base ) {
			if ( Paths::is_inside( $path, $base ) ) {
				$rest = substr( $path, strlen( $base ) );
				$slug = strtok( $rest, '/' );
				if ( false !== $slug && '' !== $slug ) {
					return array(
						'key'   => $kind . ':' . $slug,
						'label' => ( 'plugins' === $kind )
							/* translators: %s: plugin folder name */
							? sprintf( __( 'Plugin — %s', 'securelite-security' ), $slug )
							/* translators: %s: theme folder name */
							: sprintf( __( 'Theme — %s', 'securelite-security' ), $slug ),
					);
				}
			}
		}

		if ( Paths::is_inside( $path, Paths::mu_plugins() ) ) {
			return array(
				'key'   => 'mu-plugins',
				'label' => __( 'Must-use plugins', 'securelite-security' ),
			);
		}
		if ( Paths::is_inside( $path, $core . 'wp-admin' ) || Paths::is_inside( $path, $core . 'wp-includes' ) ) {
			return array(
				'key'   => 'core',
				'label' => __( 'WordPress core', 'securelite-security' ),
			);
		}
		if ( Paths::is_inside( $path, $content ) ) {
			return array(
				'key'   => 'wp-content',
				'label' => __( 'Content folder (drop-ins and loose files)', 'securelite-security' ),
			);
		}

		return array(
			'key'   => 'root',
			'label' => __( 'Site root', 'securelite-security' ),
		);
	}

	/* ----------------------------------------------------------- actions ---- */

	public function do_logout_all() {
		$this->guard( 'securelite_logout_all' );

		$current = get_current_user_id();
		$n       = 0;
		foreach ( get_users( array( 'fields' => 'ID' ) ) as $uid ) {
			if ( (int) $uid === (int) $current ) {
				continue; // keep the admin who clicked signed in
			}
			$tokens = \WP_Session_Tokens::get_instance( (int) $uid );
			$tokens->destroy_all();
			++$n;
		}

		Queue::add( 'recovery_logout_all', array( 'users' => $n ), 2 );
		$this->back( 'logout', (string) $n );
	}

	/**
	 * Replace every key/salt define in wp-config.php source with a new random
	 * value. Pure function: takes and returns the file contents.
	 *
	 * @param string $content wp-config.php contents.
	 * @return array{0:string,1:int} New contents and how many defines were rotated.
	 */
	public static function rotate_salts( $content ) {
		$keys    = array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT' );
		$rotated = 0;
		foreach ( $keys as $k ) {
			// wp_generate_password(64, true, false): letters+digits+!@#$%^&*()
			// — none of which break a single-quoted PHP string.
			$val     = wp_generate_password( 64, true, false );
			$pattern = '/define\(\s*([\'"])' . preg_quote( $k, '/' ) . '\1\s*,\s*([\'"]).*?\2\s*\)\s*;/s';
			$count   = 0;
			// A callback, not a replacement string: in a replacement string a "$"
			// followed by a digit is a back-reference, and a generated key that
			// contains one (e.g. "$1") would splice a quote into wp-config.php
			// and take the site down with a parse error.
			$content = preg_replace_callback(
				$pattern,
				function () use ( $k, $val ) {
					return "define( '" . $k . "', '" . $val . "' );";
				},
				$content,
				1,
				$count
			);
			$rotated += $count;
		}

		return array( $content, $rotated );
	}

	public function do_regen_salts() {
		$this->guard( 'securelite_regen_salts' );

		$path = $this->wp_config_path();
		if ( '' === $path || ! wp_is_writable( $path ) ) {
			$this->back( 'error', __( 'wp-config.php was not found or is not writable.', 'securelite-security' ) );
		}

		$content = file_get_contents( $path );
		if ( false === $content ) {
			$this->back( 'error', __( 'Could not read wp-config.php.', 'securelite-security' ) );
		}

		// No copy of wp-config.php is ever written: the original stays in memory
		// and Hardening::write_config() verifies the write and restores it on
		// failure. The new keys are never logged, stored or displayed.
		$original = $content;

		list( $content, $rotated ) = self::rotate_salts( $content );

		if ( 0 === $rotated ) {
			$this->back( 'error', __( 'No salt definitions were found to rotate. Nothing changed.', 'securelite-security' ) );
		}

		$written = Hardening::write_config( $path, $original, $content, __( 'rotated the security keys (salts)', 'securelite-security' ) );
		if ( is_wp_error( $written ) ) {
			$this->back( 'error', $written->get_error_message() );
		}

		Queue::add( 'recovery_regen_salts', array( 'rotated' => $rotated ), 2 );
		// This invalidates every auth cookie — including ours — so we can't
		// redirect back into the admin. Send them to the login page.
		wp_safe_redirect( wp_login_url() );
		exit;
	}

	/**
	 * Accounts a password reset would touch: everyone in scope except the
	 * person clicking. Their own password is never changed here.
	 *
	 * @param string $scope 'admins' or 'all'.
	 * @return array[] Each: id, login.
	 */
	public function reset_targets( $scope ) {
		$args = array(
			'fields'  => array( 'ID', 'user_login' ),
			'orderby' => 'ID',
		);
		if ( 'admins' === $scope ) {
			$args['role'] = 'administrator';
		}
		$me  = get_current_user_id();
		$out = array();
		foreach ( get_users( $args ) as $u ) {
			if ( (int) $u->ID === (int) $me ) {
				continue;
			}
			$out[] = array(
				'id'    => (int) $u->ID,
				'login' => (string) $u->user_login,
			);
		}
		return $out;
	}

	public function do_reset_pw() {
		$this->guard( 'securelite_reset_pw' );

		$scope   = ( isset( $_POST['scope'] ) && 'all' === sanitize_key( wp_unslash( $_POST['scope'] ) ) ) ? 'all' : 'admins'; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified in guard() above.
		$notify  = ! empty( $_POST['notify'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified in guard() above.
		$targets = $this->reset_targets( $scope );

		if ( empty( $targets ) ) {
			$this->back( 'reset_none', $scope );
		}

		$current = get_current_user_id();
		$n       = 0;
		$sent    = 0;
		$failed  = 0;
		foreach ( $targets as $t ) {
			$uid = (int) $t['id'];
			if ( $uid === (int) $current ) {
				continue; // Never the acting admin's own password.
			}
			wp_set_password( wp_generate_password( 32, true, true ), $uid );

			// A new password alone leaves two doors open: session tokens in
			// the database, and application passwords, which keep working for
			// the REST API after a password change. An attacker who planted one
			// would walk straight back in.
			if ( class_exists( '\WP_Session_Tokens' ) ) {
				\WP_Session_Tokens::get_instance( $uid )->destroy_all();
			}
			if ( class_exists( '\WP_Application_Passwords' ) ) {
				\WP_Application_Passwords::delete_all_application_passwords( $uid );
			}
			++$n;

			if ( $notify && function_exists( 'retrieve_password' ) ) {
				$r = retrieve_password( $t['login'] );
				if ( true === $r ) {
					++$sent;
				} else {
					++$failed;
				}
			}
		}

		Queue::add( 'recovery_reset_pw', array( 'scope' => $scope, 'users' => $n, 'emailed' => $sent ), 2 );
		$this->back( 'reset', wp_json_encode( array( 'n' => $n, 'sent' => $sent, 'failed' => $failed, 'notify' => $notify ) ) );
	}

	/* ------------------------------------------------------------- helpers -- */

	private function guard( $nonce_action ) {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'securelite-security' ) );
		}
		check_admin_referer( $nonce_action );
	}

	/**
	 * Locate wp-config.php (see Paths::wp_config()).
	 *
	 * @return string
	 */
	private function wp_config_path() {
		return Paths::wp_config();
	}

	private function back( $status, $detail = '' ) {
		if ( '' !== $detail ) {
			set_transient( 'securelite_recovery_msg', $detail, 60 );
		}
		wp_safe_redirect(
			add_query_arg(
				array(
					'page'         => 'securelite-recovery',
					'sl_recovery'  => $status,
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}
}
