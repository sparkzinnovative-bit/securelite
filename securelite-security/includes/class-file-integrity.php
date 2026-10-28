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
		add_filter( 'upgrader_pre_install', array( $this, 'before_update' ), 10, 2 );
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

	/**
	 * upgrader_pre_install: an update is about to write files. Sweep first, so
	 * anything that changed before the update is on the list (and protected
	 * from being absorbed), and note when the update started.
	 *
	 * @param mixed $response   Passed through untouched.
	 * @param array $hook_extra Upgrader context.
	 * @return mixed
	 */
	public function before_update( $response, $hook_extra = array() ) {
		$started = (int) State::get( 'integrity_update_started', 0 );
		// One sweep per update run: a bulk update calls this once per item.
		if ( $started <= 0 || time() - $started > self::UPDATE_WINDOW_MAX ) {
			$this->sweep();
			State::set( 'integrity_update_started', time() );
		}
		return $response;
	}

	/**
	 * upgrader_process_complete: accept only what the update owns, and only if
	 * it changed during the update. Of the watched files, only a theme update
	 * legitimately rewrites one (that theme's functions.php). Plugin, core and
	 * translation updates own no watched file, so nothing is accepted for them
	 * and anything that changed is reported as usual.
	 *
	 * @param object $upgrader   Unused.
	 * @param array  $hook_extra Upgrader context: type, action, plugins/themes.
	 */
	public function after_update( $upgrader = null, $hook_extra = array() ) {
		$started = (int) State::get( 'integrity_update_started', 0 );
		State::delete( 'integrity_update_started' );
		$hook_extra = is_array( $hook_extra ) ? $hook_extra : array();

		if ( isset( $hook_extra['type'] ) && 'theme' === $hook_extra['type'] && $started > 0 && time() - $started <= self::UPDATE_WINDOW_MAX ) {
			$slugs = array();
			if ( ! empty( $hook_extra['themes'] ) && is_array( $hook_extra['themes'] ) ) {
				$slugs = $hook_extra['themes'];
			} elseif ( ! empty( $hook_extra['theme'] ) ) {
				$slugs = array( $hook_extra['theme'] );
			}
			$owned = array();
			foreach ( $this->theme_functions() as $slug => $path ) {
				if ( in_array( $slug, $slugs, true ) ) {
					$owned[ $slug ] = $path;
				}
			}
			foreach ( $owned as $slug => $path ) {
				clearstatcache( true, $path );
				$mtime = is_readable( $path ) ? (int) @filemtime( $path ) : 0;
				// Written during this update, not before it.
				if ( $mtime >= $started - 2 && $mtime <= time() + 2 ) {
					/* translators: %s: theme slug */
					$this->adopt( $path, sprintf( __( 'WordPress update of the theme %s', 'securelite-security' ), $slug ), true );
				}
			}
		}
		$this->sweep();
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
	 * Accept one file as it is now, recorded in integrity_accepted. A file on
	 * the open list is left for the owner.
	 *
	 * @param string $path    Absolute path.
	 * @param string $by      Recorded as who accepted it.
	 * @param bool   $changed Whether this replaces an existing snapshot.
	 * @return bool
	 */
	private function adopt( $path, $by, $changed ) {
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
		if ( isset( $baseline[ $path ]['hash'] ) && $baseline[ $path ]['hash'] === $entry['hash'] ) {
			return false; // Unchanged: nothing to accept or record.
		}
		$baseline[ $path ] = $entry;
		State::set( 'integrity_baseline', $baseline );
		$log = (array) State::get( 'integrity_accepted', array() );
		array_unshift(
			$log,
			array(
				'path'   => $rel,
				'change' => $changed ? 'modified' : 'new',
				'hash'   => (string) $entry['hash'],
				'from'   => $from,
				'to'     => (string) $entry['version'],
				'by'     => (string) $by,
				'at'     => time(),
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
		return array(
			'hash'    => @md5_file( $path ),
			'size'    => @filesize( $path ),
			'version' => self::header_version( $path ),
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
				$add( $path, 'modified', @filemtime( $path ), $hash, $this->looks_like_update( $path, $hash, $baseline[ $path ], $before ) );
			} elseif ( ! isset( $baseline[ $path ]['version'] ) ) {
				// Baselines from before 0.2.25 have no version. The file is
				// unchanged, so its version now IS the baseline version.
				$baseline[ $path ]['version'] = self::header_version( $path );
				$rebased                      = true;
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
