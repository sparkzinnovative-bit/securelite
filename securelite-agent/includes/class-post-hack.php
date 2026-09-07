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
			__( 'Recovery', 'securelite-agent' ),
			__( 'Recovery', 'securelite-agent' ),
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

		$uid = isset( $_POST['user_id'] ) ? (int) $_POST['user_id'] : 0;
		$new = isset( $_POST['new_login'] ) ? sanitize_user( wp_unslash( $_POST['new_login'] ), true ) : '';

		if ( ! $uid || ! get_userdata( $uid ) ) {
			$this->back( 'error', __( 'That user does not exist.', 'securelite-agent' ) );
		}
		if ( '' === $new || strlen( $new ) > 60 ) {
			$this->back( 'error', __( 'Enter a valid new username (letters, numbers, and @ . _ - only).', 'securelite-agent' ) );
		}
		if ( username_exists( $new ) ) {
			$this->back( 'error', __( 'That username is already taken.', 'securelite-agent' ) );
		}

		global $wpdb;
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
	 * Files modified within the last N days (possible injection entry points).
	 *
	 * @param int $days  Look-back window.
	 * @param int $limit Max files.
	 * @return array
	 */
	public function recent_files( $days = 7, $limit = 40 ) {
		$cutoff = time() - ( $days * DAY_IN_SECONDS );
		$exts   = array( 'php', 'phtml', 'js', 'html', 'htm', 'phar', 'inc' );
		$self   = wp_normalize_path( rtrim( SECURELITE_DIR, '/\\' ) );
		$found  = array();
		$count  = 0;

		$roots = array( ABSPATH, WP_CONTENT_DIR );
		foreach ( array_unique( $roots ) as $root ) {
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
					$m = $file->getMTime();
					if ( $m >= $cutoff ) {
						$found[ $file->getPathname() ] = $m;
					}
				}
			} catch ( \Exception $e ) {
				continue;
			}
		}

		arsort( $found );
		$found = array_slice( $found, 0, $limit, true );
		$out   = array();
		foreach ( $found as $path => $mtime ) {
			$out[] = array(
				'path'  => str_replace( ABSPATH, '', $path ),
				'mtime' => $mtime,
			);
		}
		return $out;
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

	public function do_regen_salts() {
		$this->guard( 'securelite_regen_salts' );

		$path = $this->wp_config_path();
		if ( '' === $path || ! is_writable( $path ) ) {
			$this->back( 'error', __( 'wp-config.php was not found or is not writable.', 'securelite-agent' ) );
		}

		$content = file_get_contents( $path );
		if ( false === $content ) {
			$this->back( 'error', __( 'Could not read wp-config.php.', 'securelite-agent' ) );
		}

		// Back it up first.
		@copy( $path, $path . '.securelite-bak-' . gmdate( 'YmdHis' ) );

		$keys    = array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT' );
		$rotated = 0;
		foreach ( $keys as $k ) {
			// wp_generate_password(64, true, false): letters+digits+!@#$%^&*()
			// — none of which break a single-quoted PHP string.
			$val     = wp_generate_password( 64, true, false );
			$pattern = '/define\(\s*([\'"])' . preg_quote( $k, '/' ) . '\1\s*,\s*([\'"]).*?\2\s*\)\s*;/s';
			$count   = 0;
			$content = preg_replace( $pattern, "define( '" . $k . "', '" . $val . "' );", $content, 1, $count );
			$rotated += $count;
		}

		if ( 0 === $rotated ) {
			$this->back( 'error', __( 'No salt definitions were found to rotate. Nothing changed.', 'securelite-agent' ) );
		}

		if ( false === file_put_contents( $path, $content ) ) {
			$this->back( 'error', __( 'Failed to write wp-config.php.', 'securelite-agent' ) );
		}

		Queue::add( 'recovery_regen_salts', array( 'rotated' => $rotated ), 2 );
		// This invalidates every auth cookie — including ours — so we can't
		// redirect back into the admin. Send them to the login page.
		wp_safe_redirect( wp_login_url() );
		exit;
	}

	public function do_reset_pw() {
		$this->guard( 'securelite_reset_pw' );

		$scope   = ( isset( $_POST['scope'] ) && 'all' === $_POST['scope'] ) ? 'all' : 'admins';
		$current = get_current_user_id();
		$args    = ( 'admins' === $scope ) ? array( 'role' => 'administrator' ) : array();
		$args['fields'] = 'ID';

		$n = 0;
		foreach ( get_users( $args ) as $uid ) {
			if ( (int) $uid === (int) $current ) {
				continue; // never reset the acting admin's own password
			}
			wp_set_password( wp_generate_password( 24, true, true ), (int) $uid );
			++$n;
		}

		Queue::add( 'recovery_reset_pw', array( 'scope' => $scope, 'users' => $n ), 2 );
		$this->back( 'reset', (string) $n );
	}

	/* ------------------------------------------------------------- helpers -- */

	private function guard( $nonce_action ) {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'securelite-agent' ) );
		}
		check_admin_referer( $nonce_action );
	}

	/**
	 * Locate wp-config.php (site root, or one level up).
	 *
	 * @return string
	 */
	private function wp_config_path() {
		if ( file_exists( ABSPATH . 'wp-config.php' ) ) {
			return ABSPATH . 'wp-config.php';
		}
		$up = dirname( ABSPATH ) . '/wp-config.php';
		if ( file_exists( $up ) && ! file_exists( dirname( ABSPATH ) . '/wp-settings.php' ) ) {
			return $up;
		}
		return '';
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
