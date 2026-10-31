<?php
/**
 * File_Integrity — event-driven first, frequent lightweight sweep as backstop.
 *
 * Honest limit (per the blueprint): an attacker writing a file via FTP/SSH/
 * exploit bypasses PHP, so no WP hook fires. We therefore hook the WP write
 * paths AND run a frequent sweep over a *small* set of high-risk paths, rather
 * than a full daily site scan. The combination closes the 24h window incumbents
 * leave open without the cost of scanning everything.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class File_Integrity {

	public function hooks() {
		add_action( 'securelite_integrity_sweep', array( $this, 'sweep' ) );
		// Updates: check BEFORE anything is installed, so a change made since the
		// last sweep is listed rather than absorbed; afterwards accept only the
		// files the update itself owns. Until 0.2.27 every update re-took the
		// snapshot of every watched file, which quietly accepted any edit the
		// sweep had not reached yet.
		add_filter( 'upgrader_pre_download', array( $this, 'note_download' ), 10, 4 );
		add_filter( 'upgrader_pre_install', array( $this, 'before_update' ), 10, 2 );
		// 0.2.28: what the update INTENDS to install — the package's own files,
		// hashed while WordPress still has them unpacked (it moves the folder
		// into place afterwards, so this is the only moment they can be read).
		add_filter( 'upgrader_source_selection', array( $this, 'note_package' ), 10, 4 );
		add_action( 'upgrader_process_complete', array( $this, 'after_update' ), 99, 2 );
		add_action( 'switch_theme', array( $this, 'after_theme_switch' ), 99 );
	}

	/** An update window older than this is stale (a run that never completed). */
	const UPDATE_WINDOW_MAX = 3600;

	/**
	 * The active theme's functions.php, and the child theme's when there is
	 * one (both run on every request). Keyed by theme slug.
	 *
	 * @return array<string,string>
	 */
	public function theme_functions() {
		$out = array();
		if ( function_exists( 'get_template' ) ) {
			$out[ (string) get_template() ] = wp_normalize_path( get_template_directory() . '/functions.php' );
		}
		if ( function_exists( 'get_stylesheet' ) && get_stylesheet() !== get_template() ) {
			$out[ (string) get_stylesheet() ] = wp_normalize_path( get_stylesheet_directory() . '/functions.php' );
		}
		return $out;
	}

	/** How many recent update decisions are kept for investigation. */
	const UPDATE_LOG_MAX = 50;

	/**
	 * The update run in progress: one ID per run (a bulk update is one run),
	 * where each theme package came from, what it intends to install, and the
	 * watched theme files as they were when the run started. Expires after
	 * UPDATE_WINDOW_MAX; an expired run accepts nothing.
	 *
	 * @param bool $create Start a new run when there is none (or it expired).
	 * @return array Empty when there is none and $create is false.
	 */
	private function run( $create = false ) {
		$run = State::get( 'integrity_update_run', array() );
		$run = is_array( $run ) ? $run : array();
		if ( ! empty( $run['started'] ) && time() - (int) $run['started'] <= self::UPDATE_WINDOW_MAX ) {
			return $run;
		}
		if ( ! $create ) {
			return array();
		}
		$run = array(
			'id'       => function_exists( 'wp_generate_uuid4' ) ? wp_generate_uuid4() : bin2hex( random_bytes( 16 ) ),
			'started'  => time(),
			'swept'    => false,
			'start'    => array(),
			'hosts'    => array(),
			'packages' => array(),
			'interceptors' => array(),
		);
		State::set( 'integrity_update_run', $run );
		return $run;
	}

	/**
	 * During an update WordPress passes array( 'theme' => slug, ... ) with no
	 * 'type' key; 'type' only appears on fresh installs and on
	 * upgrader_process_complete. Verified on WordPress 7.1.3.
	 *
	 * @param array $hook_extra Upgrader context.
	 * @return string Theme slug being updated, or ''.
	 */
	private static function updating_theme( $hook_extra ) {
		return ( is_array( $hook_extra ) && ! empty( $hook_extra['theme'] ) && is_string( $hook_extra['theme'] ) ) ? $hook_extra['theme'] : '';
	}

	/**
	 * upgrader_pre_download: note where a theme update's package comes from.
	 *
	 * @param mixed  $reply      Passed through untouched.
	 * @param string $package    Package URL.
	 * @param object $upgrader   Unused.
	 * @param array  $hook_extra Upgrader context.
	 * @return mixed
	 */
	public function note_download( $reply, $package = '', $upgrader = null, $hook_extra = array() ) {
		$slug = self::updating_theme( $hook_extra );
		if ( '' !== $slug ) {
			$run                          = $this->run( true );
			$host                         = is_string( $package ) ? (string) wp_parse_url( $package, PHP_URL_HOST ) : '';
			$run['hosts'][ $slug ]        = strtolower( $host );
			$run['interceptors'][ $slug ] = self::download_interceptors();
			State::set( 'integrity_update_run', $run );
		}
		return $reply;
	}

	/**
	 * Code hooked into WordPress's HTTP interception (pre_http_request), which
	 * can serve a download from somewhere other than the address requested.
	 * Hosting mirrors do this: Hostinger's Smart Auto Updates serves
	 * downloads.wordpress.org packages from its own cache this way (verified
	 * from its mu-plugin, 29 Oct 2026). Recorded for investigation only; it
	 * never decides anything, and no name is trusted.
	 *
	 * @return string[] Callback names, SecureLite's own left out.
	 */
	private static function download_interceptors() {
		$out  = array();
		$hook = isset( $GLOBALS['wp_filter']['pre_http_request'] ) ? $GLOBALS['wp_filter']['pre_http_request'] : null;
		$all  = ( is_object( $hook ) && isset( $hook->callbacks ) ) ? $hook->callbacks : ( is_array( $hook ) ? $hook : array() );
		foreach ( (array) $all as $callbacks ) {
			foreach ( (array) $callbacks as $cb ) {
				$fn = isset( $cb['function'] ) ? $cb['function'] : null;
				if ( is_string( $fn ) ) {
					$name = $fn;
				} elseif ( is_array( $fn ) && 2 === count( $fn ) ) {
					$name = ( is_object( $fn[0] ) ? get_class( $fn[0] ) : (string) $fn[0] ) . '::' . (string) $fn[1];
				} else {
					$name = 'closure';
				}
				if ( 0 !== strpos( ltrim( $name, '\\' ), 'SecureLite\\' ) ) {
					$out[] = substr( $name, 0, 120 );
				}
			}
		}
		return array_slice( array_values( array_unique( $out ) ), 0, 10 );
	}

	/**
	 * upgrader_pre_install: an update is about to write files. Sweep first (once
	 * per run), so anything that changed before the update is on the list and
	 * can never be absorbed, and record the watched theme files' starting state.
	 *
	 * @param mixed $response   Passed through untouched.
	 * @param array $hook_extra Upgrader context.
	 * @return mixed
	 */
	public function before_update( $response, $hook_extra = array() ) {
		$run = $this->run( true );
		if ( empty( $run['swept'] ) ) {
			$this->sweep();
			$run          = $this->run( true );
			$run['swept'] = true;
		}
		foreach ( $this->theme_functions() as $path ) {
			if ( ! array_key_exists( $path, $run['start'] ) ) {
				clearstatcache( true, $path );
				$run['start'][ $path ] = is_readable( $path ) ? (string) @md5_file( $path ) : '';
			}
		}
		State::set( 'integrity_update_run', $run );
		return $response;
	}

	/**
	 * upgrader_source_selection: hash the theme package's functions.php while
	 * it is still unpacked. This is the update's own expected hash.
	 *
	 * @param string $source        Unpacked package folder.
	 * @param string $remote_source Unused.
	 * @param object $upgrader      Unused.
	 * @param array  $hook_extra    Upgrader context.
	 * @return string $source untouched.
	 */
	public function note_package( $source, $remote_source = '', $upgrader = null, $hook_extra = array() ) {
		$slug = self::updating_theme( $hook_extra );
		if ( '' !== $slug && is_string( $source ) && ! is_wp_error( $source ) ) {
			$run  = $this->run( true );
			$file = rtrim( wp_normalize_path( $source ), '/' ) . '/functions.php';
			$run['packages'][ $slug ] = array(
				'hash'    => is_readable( $file ) ? (string) @md5_file( $file ) : '',
				'version' => self::style_version( rtrim( wp_normalize_path( $source ), '/' ) . '/style.css' ),
			);
			State::set( 'integrity_update_run', $run );
		}
		return $source;
	}

	/**
	 * A theme's Version, from its style.css header.
	 *
	 * @param string $file style.css.
	 * @return string
	 */
	private static function style_version( $file ) {
		$head = is_readable( $file ) ? (string) @file_get_contents( $file, false, null, 0, 8192 ) : '';
		return preg_match( '/^[ \t\/*#@]*Version:[ \t]*([0-9][0-9A-Za-z.\-+_]{0,30})/mi', $head, $m ) ? $m[1] : '';
	}

	/**
	 * Is this theme served by wordpress.org, according to WordPress's own
	 * update data? Then its package must come from downloads.wordpress.org.
	 *
	 * @param string $slug Theme slug.
	 * @return bool
	 */
	private static function is_wporg_theme( $slug ) {
		$t = function_exists( 'get_site_transient' ) ? get_site_transient( 'update_themes' ) : false;
		foreach ( array( 'response', 'no_update' ) as $k ) {
			if ( is_object( $t ) && isset( $t->{$k}[ $slug ] ) ) {
				$item = (array) $t->{$k}[ $slug ];
				$url  = isset( $item['url'] ) ? (string) $item['url'] : '';
				$pkg  = isset( $item['package'] ) ? (string) $item['package'] : '';
				if ( false !== strpos( $url, '//wordpress.org/themes/' ) || false !== strpos( $pkg, '//downloads.wordpress.org/' ) ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * upgrader_process_complete: accept a theme's functions.php only when the
	 * file on disk is exactly what the update package intended to install,
	 * and the file was at its approved state when the update began. Of the
	 * watched files, only a theme update rewrites one; plugin, core and
	 * translation updates and every install accept nothing. Time is never
	 * evidence: it only expires the run.
	 *
	 * @param object $upgrader   The upgrader (its result shows a failed update).
	 * @param array  $hook_extra Upgrader context: type, action, plugins/themes.
	 */
	public function after_update( $upgrader = null, $hook_extra = array() ) {
		$run = $this->run( false );
		State::delete( 'integrity_update_run' );
		$hook_extra = is_array( $hook_extra ) ? $hook_extra : array();

		$slugs = array();
		if ( isset( $hook_extra['type'], $hook_extra['action'] ) && 'theme' === $hook_extra['type'] && 'update' === $hook_extra['action'] ) {
			if ( ! empty( $hook_extra['themes'] ) && is_array( $hook_extra['themes'] ) ) {
				$slugs = $hook_extra['themes'];
			} elseif ( ! empty( $hook_extra['theme'] ) ) {
				$slugs = array( $hook_extra['theme'] );
			}
		}

		// A failed update is rolled back by WordPress at SHUTDOWN, after this
		// hook. The package may be on disk right now and match its own hash, but
		// it is about to be replaced by the old file: accept nothing, and don't
		// sweep (that would report a file that is about to be restored).
		$failed = is_object( $upgrader ) && isset( $upgrader->result ) && is_wp_error( $upgrader->result );

		if ( $run && $slugs && ! $failed ) {
			$baseline = State::get( 'integrity_baseline', array() );
			$baseline = is_array( $baseline ) ? $baseline : array();
			foreach ( $this->theme_functions() as $slug => $path ) {
				if ( ! in_array( $slug, $slugs, true ) ) {
					continue;
				}
				clearstatcache( true, $path );
				// Read ONCE: this exact value is compared and, if accepted, saved.
				// A write after this moment differs from the saved hash and is
				// caught by the next sweep.
				$installed = is_readable( $path ) ? (string) @md5_file( $path ) : '';
				$pkg       = isset( $run['packages'][ $slug ] ) ? (array) $run['packages'][ $slug ] : array();
				$expected  = isset( $pkg['hash'] ) ? (string) $pkg['hash'] : null;
				$start     = array_key_exists( $path, $run['start'] ) ? (string) $run['start'][ $path ] : null;
				$approved  = isset( $baseline[ $path ]['hash'] ) ? (string) $baseline[ $path ]['hash'] : null;
				// The host WordPress REQUESTED. A mirror hooked into the HTTP layer
				// can serve the bytes from elsewhere while this stays the same.
				$host      = isset( $run['hosts'][ $slug ] ) ? (string) $run['hosts'][ $slug ] : '';
				$via       = isset( $run['interceptors'][ $slug ] ) ? (array) $run['interceptors'][ $slug ] : array();

				if ( null !== $approved && $installed === $approved ) {
					continue; // Unchanged (an update that left it alone, or rolled back).
				}
				$reason = '';
				if ( null === $expected ) {
					$reason = 'no_package_hash';
				} elseif ( null === $start || null === $approved || $start !== $approved ) {
					$reason = 'not_at_approved_state_before_update';
				} elseif ( '' === $installed || $installed !== $expected ) {
					$reason = 'installed_file_differs_from_package';
				} elseif ( self::is_wporg_theme( $slug ) && 'downloads.wordpress.org' !== $host ) {
					$reason = 'wordpress_org_theme_from_other_host';
				}

				$record = array(
					'event_id'       => (string) $run['id'],
					'package'        => $slug . ( ! empty( $pkg['version'] ) ? ' ' . $pkg['version'] : '' ),
					'requested_host' => $host,
					'intercepted_by' => $via,
					'start_hash'     => (string) $start,
					'expected_hash'  => (string) $expected,
					'installed_hash' => $installed,
				);
				$accepted = false;
				if ( '' === $reason ) {
					/* translators: %s: theme slug */
					$accepted = $this->adopt( $path, sprintf( __( 'WordPress update of the theme %s', 'securelite-security' ), $slug ), true, $installed, array_merge( $record, array( 'trust' => 'package_matched' ) ) );
					$reason   = $accepted ? 'accepted' : 'listed_for_review';
				}
				$this->log_update_decision( array_merge( $record, array( 'path' => $this->relpath( $path ), 'decision' => $reason, 'at' => time() ) ) );
			}
		}

		if ( ! $failed ) {
			$this->sweep();
		}
	}

	/**
	 * Keep the last UPDATE_LOG_MAX update decisions, accepted or not.
	 *
	 * @param array $entry Decision.
	 */
	private function log_update_decision( array $entry ) {
		$log = (array) State::get( 'integrity_update_log', array() );
		array_unshift( $log, $entry );
		State::set( 'integrity_update_log', array_slice( $log, 0, self::UPDATE_LOG_MAX ) );
	}

	/**
	 * switch_theme: the newly active theme's functions.php was never watched,
	 * so take it as it is now (the same trust as on install) instead of
	 * reporting it as a new file. Only files with no snapshot yet; a file that
	 * already has one keeps being compared with it.
	 */
	public function after_theme_switch() {
		$this->adopt_missing_theme_files( __( 'theme switch', 'securelite-security' ) );
		$this->sweep();
	}

	/**
	 * Take a snapshot of the active theme files that have none yet.
	 *
	 * @param string $by Recorded as who accepted them.
	 * @return int How many were taken.
	 */
	public function adopt_missing_theme_files( $by ) {
		$baseline = State::get( 'integrity_baseline', array() );
		$baseline = is_array( $baseline ) ? $baseline : array();
		$n        = 0;
		foreach ( $this->theme_functions() as $path ) {
			if ( ! isset( $baseline[ $path ] ) && is_readable( $path ) && $this->adopt( $path, $by, false ) ) {
				++$n;
			}
		}
		return $n;
	}

	/**
	 * SecureLite itself just wrote this watched file (wp-config.php: a define,
	 * its removal on deactivation, the salt rotation after a hack) and read the
	 * result back. Take the new contents as the approved state and record why,
	 * so the next sweep doesn't report SecureLite's own edit as a change.
	 *
	 * Only when the file was EXACTLY at its approved state before the write and
	 * isn't waiting for review. Otherwise do nothing: whatever changed it first
	 * stays reported. The hash saved is the one of the contents SecureLite wrote
	 * and verified, never a fresh read.
	 *
	 * @param string $path        Absolute path written.
	 * @param string $before_hash md5 of the contents read before the write.
	 * @param string $after_hash  md5 of the contents written and verified.
	 * @param string $reason      What SecureLite changed.
	 * @param string $after       Contents written (for the wp-config shape), or null.
	 * @return bool Whether it was recorded.
	 */
	public function note_own_write( $path, $before_hash, $after_hash, $reason, $after = null ) {
		$path     = wp_normalize_path( (string) $path );
		$baseline = State::get( 'integrity_baseline', array() );
		$baseline = is_array( $baseline ) ? $baseline : array();
		if ( ! isset( $baseline[ $path ]['hash'] ) || (string) $baseline[ $path ]['hash'] !== (string) $before_hash ) {
			return false; // No snapshot yet, or the file had already changed: leave it to the sweep.
		}
		$user = function_exists( 'wp_get_current_user' ) ? wp_get_current_user() : null;
		$who  = ( $user && ! empty( $user->user_login ) ) ? (string) $user->user_login : '';
		$by   = '' !== $who
			/* translators: 1: what SecureLite changed, 2: user name */
			? sprintf( __( 'SecureLite: %1$s (requested by %2$s)', 'securelite-security' ), $reason, $who )
			/* translators: %s: what SecureLite changed */
			: sprintf( __( 'SecureLite: %s', 'securelite-security' ), $reason );
		$shape = ( null !== $after && self::is_config( $path ) ) ? Config_Shape::of( $after ) : null;
		return $this->adopt( $path, $by, true, (string) $after_hash, array( 'trust' => 'securelite_write', 'start_hash' => (string) $before_hash ), $shape );
	}

	/**
	 * Accept one file, recorded in integrity_accepted. A file on the open list
	 * is left for the owner.
	 *
	 * @param string      $path    Absolute path.
	 * @param string      $by      Recorded as who accepted it.
	 * @param bool        $changed Whether this replaces an existing snapshot.
	 * @param string|null $hash    The hash already read and verified; saved as
	 *                             is, never re-read. Null reads it now.
	 * @param array       $extra   More record fields (trust, event_id, hashes).
	 * @param array|null  $shape   wp-config shape of exactly what was written.
	 * @return bool
	 */
	private function adopt( $path, $by, $changed, $hash = null, array $extra = array(), $shape = null ) {
		$rel = $this->relpath( $path );
		foreach ( (array) State::get( 'integrity_last_changes', array() ) as $c ) {
			if ( is_array( $c ) && isset( $c['path'] ) && $rel === (string) $c['path'] ) {
				return false;
			}
		}
		$baseline = State::get( 'integrity_baseline', array() );
		$baseline = is_array( $baseline ) ? $baseline : array();
		$from     = isset( $baseline[ $path ]['version'] ) ? (string) $baseline[ $path ]['version'] : '';
		$entry    = self::entry( $path );
		if ( null !== $hash ) {
			$entry['hash'] = (string) $hash;
			// The shape must describe the same contents as the hash: what was
			// written, not a fresh read that may already include a later change.
			unset( $entry['shape'] );
			if ( is_array( $shape ) ) {
				$entry['shape'] = $shape;
			}
		}
		if ( isset( $baseline[ $path ]['hash'] ) && $baseline[ $path ]['hash'] === $entry['hash'] ) {
			return false; // Unchanged: nothing to accept or record.
		}
		$baseline[ $path ] = $entry;
		State::set( 'integrity_baseline', $baseline );
		$log = (array) State::get( 'integrity_accepted', array() );
		array_unshift(
			$log,
			array_merge(
				array(
					'path'   => $rel,
					'change' => $changed ? 'modified' : 'new',
					'hash'   => (string) $entry['hash'],
					'from'   => $from,
					'to'     => (string) $entry['version'],
					'by'     => (string) $by,
					'at'     => time(),
					'trust'  => 'first_use',
				),
				$extra
			)
		);
		State::set( 'integrity_accepted', array_slice( $log, 0, self::ACCEPT_LOG_MAX ) );
		return true;
	}

	/**
	 * High-risk paths that should rarely change and are common attack targets.
	 *
	 * @return string[]
	 */
	public function watch_paths() {
		$paths = array_merge(
			array(
				Paths::wp_config(),
				Paths::home() . '.htaccess',
			),
			// The parent theme's functions.php and, on a child-theme site, the
			// child's too: both run on every request. Until 0.2.27 only the
			// parent's was watched.
			array_values( $this->theme_functions() )
		);

		// mu-plugins (loads silently — a favorite persistence spot).
		$paths = array_merge( $paths, wp_get_mu_plugins() );

		// Drop-ins.
		$content = Paths::content();
		if ( '' !== $content ) {
			foreach ( array( 'object-cache.php', 'advanced-cache.php', 'db.php' ) as $dropin ) {
				$paths[] = $content . $dropin;
			}
		}

		// Any PHP that has appeared inside uploads (should never happen).
		$uploads = Paths::uploads();
		if ( '' !== $uploads ) {
			$paths = array_merge( $paths, $this->find_php( $uploads, 500 ) );
		}

		return array_values( array_unique( array_map( 'wp_normalize_path', array_filter( $paths ) ) ) );
	}

	/**
	 * Capture/refresh the known-good baseline of hashes.
	 *
	 * Runs on first install (and when a migration asks for a fresh one). Since
	 * 0.2.27 it no longer runs after WordPress updates: after_update() accepts
	 * only the files an update owns. A file that is on
	 * the list of changes waiting for the owner keeps its OLD baseline entry:
	 * updating a plugin must never quietly accept an unrelated change that was
	 * already being reported. Only the owner accepts those (accept_changes()).
	 */
	public function capture_baseline() {
		$old  = State::get( 'integrity_baseline', array() );
		$old  = is_array( $old ) ? $old : array();
		$open = array();
		foreach ( (array) State::get( 'integrity_last_changes', array() ) as $c ) {
			if ( is_array( $c ) && isset( $c['path'] ) ) {
				$open[ (string) $c['path'] ] = true;
			}
		}

		$baseline = array();
		foreach ( $this->watch_paths() as $path ) {
			if ( isset( $open[ $this->relpath( $path ) ] ) ) {
				if ( isset( $old[ $path ] ) ) {
					$baseline[ $path ] = $old[ $path ];
				}
				continue;
			}
			if ( is_readable( $path ) ) {
				$baseline[ $path ] = self::entry( $path );
			}
		}
		// A watched file that was deleted and is still waiting for review stays
		// in the baseline, so the deletion stays on the list.
		foreach ( $old as $path => $entry ) {
			if ( ! isset( $baseline[ $path ] ) && isset( $open[ $this->relpath( $path ) ] ) ) {
				$baseline[ $path ] = $entry;
			}
		}
		State::set( 'integrity_baseline', $baseline );
		State::set( 'integrity_captured_at', time() );
	}

	/**
	 * Baseline entry for a file as it is now.
	 *
	 * @param string $path File.
	 * @return array
	 */
	private static function entry( $path ) {
		$entry = array(
			'hash'    => @md5_file( $path ),
			'size'    => @filesize( $path ),
			'version' => self::header_version( $path ),
		);
		// wp-config.php also keeps its shape (setting names, include lines, no
		// values), so an alert can say what changed inside it.
		if ( self::is_config( $path ) ) {
			$shape = Config_Shape::of( (string) @file_get_contents( $path ) ); // phpcs:ignore
			if ( is_array( $shape ) ) {
				$entry['shape'] = $shape;
			}
		}
		return $entry;
	}

	/**
	 * Is this the site's wp-config.php?
	 *
	 * @param string $path File.
	 * @return bool
	 */
	private static function is_config( $path ) {
		if ( ! method_exists( __NAMESPACE__ . '\\Paths', 'wp_config' ) || ! class_exists( __NAMESPACE__ . '\\Config_Shape' ) ) {
			return false;
		}
		return wp_normalize_path( (string) $path ) === wp_normalize_path( Paths::wp_config() );
	}

	/**
	 * What changed inside wp-config.php, from its approved shape.
	 *
	 * @param string $path File.
	 * @param array  $base Its baseline entry.
	 * @return array Extra change fields ('details', 'warn'), or empty.
	 */
	private static function config_details( $path, array $base ) {
		if ( ! self::is_config( $path ) || empty( $base['shape'] ) ) {
			return array();
		}
		$now  = Config_Shape::of( (string) @file_get_contents( $path ) ); // phpcs:ignore
		$diff = Config_Shape::diff( $base['shape'], $now );
		if ( ! $diff['lines'] ) {
			return array();
		}
		return array(
			'details' => $diff['lines'],
			'warn'    => (bool) $diff['warn'],
		);
	}

	/**
	 * The Version line from a PHP file's header, the way WordPress reads plugin
	 * headers: the first 8 KB, a line like " * Version: 1.2.3".
	 *
	 * @param string $path File.
	 * @return string Empty when there is none.
	 */
	public static function header_version( $path ) {
		if ( ! preg_match( '/\.php$/i', (string) $path ) || ! is_readable( $path ) ) {
			return '';
		}
		$head = (string) @file_get_contents( $path, false, null, 0, 8192 );
		if ( preg_match( '/^[ \t\/*#@]*Version:[ \t]*([0-9][0-9A-Za-z.\-+_]{0,30})/mi', $head, $m ) ) {
			return $m[1];
		}
		return '';
	}

	/**
	 * Did the version go up? Both must be known: no version, or the same one,
	 * is an edit until shown otherwise.
	 *
	 * @param string $from Version in the baseline.
	 * @param string $to   Version now.
	 * @return bool
	 */
	public static function is_version_bump( $from, $to ) {
		return '' !== (string) $from && '' !== (string) $to && version_compare( (string) $to, (string) $from, '>' );
	}

	/**
	 * Does the file, as it is now, pass the malware scan? Unreadable or too
	 * large to scan counts as not clean.
	 *
	 * @param string $path File.
	 * @return bool
	 */
	private function scans_clean( $path ) {
		if ( ! class_exists( __NAMESPACE__ . '\\Malware_Scanner' ) ) {
			return false;
		}
		$read = false;
		$hit  = ( new Malware_Scanner() )->scan_file( $path, $read );
		return $read && empty( $hit );
	}

	/** How many acceptances the on-site record keeps. */
	const ACCEPT_LOG_MAX = 200;

	/**
	 * The owner says the listed changes are expected.
	 *
	 * Only the exact file contents the owner was shown are accepted: $approved
	 * maps each path to the hash on the page. A file that changed again after
	 * the page was opened stays on the list. Every acceptance is added to
	 * integrity_accepted (who, when, which hash); earlier records are never
	 * rewritten. Without $approved (older callers), what is on the list now is
	 * accepted, still file by file — never the whole site.
	 *
	 * @param array|null $approved path => hash shown to the owner.
	 * @param string     $by       Who accepted (user login).
	 * @return array{accepted:int, skipped:int}
	 */
	public function accept_changes( $approved = null, $by = '' ) {
		$baseline = State::get( 'integrity_baseline', array() );
		$baseline = is_array( $baseline ) ? $baseline : array();
		$abs      = array();
		foreach ( array_unique( array_merge( array_keys( $baseline ), $this->watch_paths() ) ) as $path ) {
			$abs[ $this->relpath( $path ) ] = $path;
		}

		$left     = array();
		$records  = array();
		$accepted = 0;
		$skipped  = 0;
		$now      = time();

		foreach ( (array) State::get( 'integrity_last_changes', array() ) as $c ) {
			if ( ! is_array( $c ) || ! isset( $c['path'] ) ) {
				continue;
			}
			$rel  = (string) $c['path'];
			$path = isset( $abs[ $rel ] ) ? $abs[ $rel ] : '';
			clearstatcache();
			$hash = ( '' !== $path && is_readable( $path ) ) ? (string) @md5_file( $path ) : '';

			if ( is_array( $approved ) ) {
				$shown = isset( $approved[ $rel ] ) ? (string) $approved[ $rel ] : null;
				if ( null === $shown ) {
					$left[] = $c;
					continue;
				}
				if ( $shown !== $hash ) {
					$left[] = $c;
					++$skipped;
					continue;
				}
			}

			if ( '' === $hash ) {
				if ( '' !== $path ) {
					unset( $baseline[ $path ] );
				}
			} else {
				$baseline[ $path ] = self::entry( $path );
			}
			$records[] = array(
				'path'   => $rel,
				'change' => isset( $c['change'] ) ? (string) $c['change'] : 'modified',
				'hash'   => $hash,
				'from'   => isset( $c['from'] ) ? (string) $c['from'] : '',
				'to'     => isset( $c['to'] ) ? (string) $c['to'] : '',
				'by'     => (string) $by,
				'at'     => $now,
				'trust'  => 'owner_accepted',
			);
			++$accepted;
		}

		State::set( 'integrity_baseline', $baseline );
		State::set( 'integrity_last_changes', $left );
		if ( ! $left ) {
			State::delete( 'notified_integrity' );
		}
		if ( $records ) {
			$log = (array) State::get( 'integrity_accepted', array() );
			State::set( 'integrity_accepted', array_slice( array_merge( $records, $log ), 0, self::ACCEPT_LOG_MAX ) );
		}
		// A file changed after the owner looked: check now, so the list shows
		// its new contents (and it is reported as new) instead of waiting for
		// the next scheduled sweep.
		if ( $skipped > 0 ) {
			$this->sweep();
		}
		return array(
			'accepted' => $accepted,
			'skipped'  => $skipped,
		);
	}

	/**
	 * 0.2.25 accepted some changes by itself when a file's Version went up and
	 * it passed the malware scan. That proves neither who made the change nor
	 * that it is safe, so 0.2.26 puts each one back on the list for the owner
	 * to confirm once. They are marked as already known, so they wait on the
	 * dashboard and are not sent out again as news.
	 */
	public function reopen_auto_accepted() {
		$log = State::get( 'integrity_routine', array() );
		if ( ! is_array( $log ) || ! $log ) {
			State::delete( 'integrity_routine' );
			return 0;
		}
		$baseline = State::get( 'integrity_baseline', array() );
		$baseline = is_array( $baseline ) ? $baseline : array();
		$abs      = array();
		foreach ( array_keys( $baseline ) as $path ) {
			$abs[ $this->relpath( $path ) ] = $path;
		}

		// The log is newest first: the newest entry gives the version now, the
		// oldest the version before SecureLite accepted anything.
		$files = array();
		foreach ( $log as $u ) {
			if ( ! is_array( $u ) || empty( $u['path'] ) ) {
				continue;
			}
			$rel = (string) $u['path'];
			if ( ! isset( $files[ $rel ] ) ) {
				$files[ $rel ] = $u;
			}
			$files[ $rel ]['from'] = isset( $u['from'] ) ? (string) $u['from'] : '';
		}

		$changes = (array) State::get( 'integrity_last_changes', array() );
		$listed  = array();
		foreach ( $changes as $c ) {
			if ( is_array( $c ) && isset( $c['path'] ) ) {
				$listed[ (string) $c['path'] ] = true;
			}
		}
		$reopened = 0;
		foreach ( $files as $rel => $u ) {
			if ( ! isset( $abs[ $rel ] ) || isset( $listed[ $rel ] ) ) {
				continue;
			}
			$path = $abs[ $rel ];
			// No known-good contents to go back to: mark the baseline as
			// unconfirmed so the file stays listed until the owner accepts it.
			$baseline[ $path ]['hash']    = 'unconfirmed';
			$baseline[ $path ]['version'] = $u['from'];
			$changes[] = array(
				'path'       => $rel,
				'change'     => 'modified',
				'kind'       => 'update',
				'from'       => $u['from'],
				'to'         => isset( $u['to'] ) ? (string) $u['to'] : '',
				'mtime'      => isset( $u['mtime'] ) ? (int) $u['mtime'] : 0,
				'first_seen' => 1,
				'note'       => 'auto_accepted',
				'hash'       => is_readable( $path ) ? (string) @md5_file( $path ) : '',
			);
			++$reopened;
		}
		State::set( 'integrity_baseline', $baseline );
		State::set( 'integrity_last_changes', $changes );
		State::delete( 'integrity_routine' );
		return $reopened;
	}

	/**
	 * Compare current state against the baseline and enqueue any drift.
	 *
	 * Nothing is accepted here. A change whose Version line went up and that
	 * passes the malware scan is marked as "most likely an update" so it can be
	 * reported calmly, but it stays on the list until the owner accepts it:
	 * whoever can write the file can also raise its version and use code no
	 * signature knows yet.
	 */
	public function sweep() {
		// New code, old state: until the update's migrations have run, the
		// baseline may lack files this version watches (0.2.27's child theme
		// functions.php), and each would be reported as changed. Wait for them.
		if ( class_exists( __NAMESPACE__ . '\\Activator' ) && Activator::upgrade_pending() ) {
			return;
		}
		// No snapshot taken since activation yet (it is taken on the first
		// admin page load, which may not have happened: activated with WP-CLI,
		// say). Take it now instead of reporting every watched file as new.
		if ( get_option( 'securelite_needs_baseline' ) ) {
			$this->capture_baseline();
			delete_option( 'securelite_needs_baseline' );
			State::set( 'integrity_last_sweep', time() );
			return;
		}

		$baseline = State::get( 'integrity_baseline', array() );
		if ( ! is_array( $baseline ) ) {
			$baseline = array();
		}

		$seen    = array();
		$changes = array();
		$fresh   = array();
		$rebased = false;
		$now     = time();

		// Each open change as the last sweep recorded it. A change keeps its
		// first-noticed date only while the file's contents stay the same; if
		// the file changes again, that is news again. Changes listed before
		// 0.2.24 have no date and before 0.2.26 no hash: already known.
		$before = array();
		foreach ( (array) State::get( 'integrity_last_changes', array() ) as $c ) {
			if ( is_array( $c ) && isset( $c['path'], $c['change'] ) ) {
				$c['first_seen'] = isset( $c['first_seen'] ) ? (int) $c['first_seen'] : 1;
				$before[ $c['path'] . '|' . $c['change'] ] = $c;
			}
		}
		$add = function ( $path, $change, $mtime, $hash = '', $extra = array() ) use ( &$changes, &$fresh, $before, $now ) {
			$rel  = $this->relpath( $path );
			$prev = isset( $before[ $rel . '|' . $change ] ) ? $before[ $rel . '|' . $change ] : null;
			$same = null !== $prev && ( ! isset( $prev['hash'] ) || (string) $prev['hash'] === (string) $hash );
			$c    = array(
				'path'       => $rel,
				'change'     => $change,
				'mtime'      => (int) $mtime,
				'first_seen' => $same ? (int) $prev['first_seen'] : $now,
				'hash'       => (string) $hash,
			);
			if ( $same && ! empty( $prev['note'] ) ) {
				$c['note'] = (string) $prev['note'];
			}
			$changes[] = array_merge( $c, $extra );
			if ( ! $same ) {
				$fresh[] = array_merge( $c, $extra );
			}
		};

		foreach ( $this->watch_paths() as $path ) {
			$seen[] = $path;
			if ( ! is_readable( $path ) ) {
				continue;
			}
			clearstatcache( true, $path );
			$hash = (string) @md5_file( $path );

			if ( ! isset( $baseline[ $path ] ) ) {
				$add( $path, 'new', @filemtime( $path ), $hash );
			} elseif ( $baseline[ $path ]['hash'] !== $hash ) {
				$add( $path, 'modified', @filemtime( $path ), $hash, array_merge( $this->looks_like_update( $path, $hash, $baseline[ $path ], $before ), self::config_details( $path, $baseline[ $path ] ) ) );
			} elseif ( ! isset( $baseline[ $path ]['version'] ) || ( self::is_config( $path ) && empty( $baseline[ $path ]['shape'] ) ) ) {
				// Baselines from before 0.2.25 have no version. The file is
				// unchanged, so its version now IS the baseline version.
				if ( ! isset( $baseline[ $path ]['version'] ) ) {
					$baseline[ $path ]['version'] = self::header_version( $path );
				}
				// Same for the wp-config shape, new in 0.2.31: built from one
				// read whose hash is checked again, so a change landing between
				// the two reads can never be folded into the approved state.
				if ( self::is_config( $path ) && empty( $baseline[ $path ]['shape'] ) ) {
					$data  = (string) @file_get_contents( $path ); // phpcs:ignore
					$shape = md5( $data ) === $hash ? Config_Shape::of( $data ) : null;
					if ( is_array( $shape ) ) {
						$baseline[ $path ]['shape'] = $shape;
					}
				}
				$rebased = true;
			}
		}

		// Detect deletions of previously-watched files.
		foreach ( array_keys( $baseline ) as $known ) {
			if ( ! in_array( $known, $seen, true ) && ! file_exists( $known ) ) {
				$add( $known, 'deleted', 0 );
			}
		}

		// Log only what is new this sweep — not the same change every few minutes.
		if ( $fresh ) {
			// PHP appearing in uploads is always high severity.
			$severity = 2;
			Queue::add( 'file_integrity', array( 'changes' => $fresh ), $severity );
		}

		// Always the current state, so a change that is accepted, reverted or
		// covered by a new baseline leaves the list instead of staying forever.
		State::set( 'integrity_last_changes', $changes );

		if ( $rebased ) {
			State::set( 'integrity_baseline', $baseline );
		}
		State::set( 'integrity_last_sweep', time() );
	}

	/**
	 * Does a modified file look like an update: its own Version went up and it
	 * passes the malware scan? Only a label for how calmly to report it — the
	 * change is never accepted on this basis. The scan runs once per version of
	 * the file, not on every sweep.
	 *
	 * @param string $path   File.
	 * @param string $hash   Its hash now.
	 * @param array  $base   Its baseline entry.
	 * @param array  $before Open changes from the last sweep.
	 * @return array Extra fields for the change ('kind', 'from', 'to'), or empty.
	 */
	private function looks_like_update( $path, $hash, array $base, array $before ) {
		$prev = isset( $before[ $this->relpath( $path ) . '|modified' ] ) ? $before[ $this->relpath( $path ) . '|modified' ] : null;
		if ( $prev && isset( $prev['hash'] ) && (string) $prev['hash'] === (string) $hash ) {
			return ( isset( $prev['kind'] ) && 'update' === $prev['kind'] )
				? array(
					'kind' => 'update',
					'from' => (string) $prev['from'],
					'to'   => (string) $prev['to'],
				)
				: array();
		}
		$from = isset( $base['version'] ) ? (string) $base['version'] : '';
		$to   = self::header_version( $path );
		if ( self::is_version_bump( $from, $to ) && $this->scans_clean( $path ) ) {
			return array(
				'kind' => 'update',
				'from' => $from,
				'to'   => $to,
			);
		}
		return array();
	}

	/**
	 * Find .php files under a directory (bounded for performance).
	 *
	 * @param string $dir   Base dir.
	 * @param int    $limit Max files.
	 * @return string[]
	 */
	private function find_php( $dir, $limit = 500 ) {
		$out = array();
		if ( ! is_dir( $dir ) ) {
			return $out;
		}
		try {
			$it = new \RecursiveIteratorIterator(
				new \RecursiveDirectoryIterator( $dir, \FilesystemIterator::SKIP_DOTS )
			);
			foreach ( $it as $file ) {
				if ( $file->isFile() && 'php' === strtolower( $file->getExtension() ) ) {
					$out[] = $file->getPathname();
					if ( count( $out ) >= $limit ) {
						break;
					}
				}
			}
		} catch ( \Exception $e ) {
			return $out;
		}
		return $out;
	}

	/**
	 * Path relative to the WordPress folder for cleaner reporting.
	 *
	 * @param string $path Absolute path.
	 * @return string
	 */
	private function relpath( $path ) {
		return Paths::relative( $path );
	}
}
