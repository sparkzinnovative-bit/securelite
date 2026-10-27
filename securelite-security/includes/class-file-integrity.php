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
		// Re-baseline legitimately after updates so we don't false-positive.
		add_action( 'upgrader_process_complete', array( $this, 'capture_baseline' ), 99 );
	}

	/**
	 * High-risk paths that should rarely change and are common attack targets.
	 *
	 * @return string[]
	 */
	public function watch_paths() {
		$paths = array(
			Paths::wp_config(),
			Paths::home() . '.htaccess',
			get_template_directory() . '/functions.php',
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
	 */
	public function capture_baseline() {
		$baseline = array();
		foreach ( $this->watch_paths() as $path ) {
			if ( is_readable( $path ) ) {
				$baseline[ $path ] = array(
					'hash'    => @md5_file( $path ),
					'size'    => @filesize( $path ),
					'version' => self::header_version( $path ),
				);
			}
		}
		State::set( 'integrity_baseline', $baseline );
		State::set( 'integrity_captured_at', time() );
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

	/**
	 * The owner says the current changes are expected: take the files as they
	 * are now as the new known-good state, and clear the list and its alert memo.
	 */
	public function accept_changes() {
		$this->capture_baseline();
		State::set( 'integrity_last_changes', array() );
		State::delete( 'notified_integrity' );
	}

	/**
	 * Compare current state against the baseline and enqueue any drift.
	 */
	public function sweep() {
		$baseline = State::get( 'integrity_baseline', array() );
		if ( ! is_array( $baseline ) ) {
			$baseline = array();
		}

		$seen    = array();
		$changes = array();
		$routine = array();
		$rebased = false;
		$now     = time();

		// When each open change was first noticed, carried over from the last
		// sweep. Until 0.2.24 a change stayed in the list with no date, so a file
		// the host edited once was reported as news in every summary after it.
		$before = array();
		foreach ( (array) State::get( 'integrity_last_changes', array() ) as $c ) {
			if ( is_array( $c ) && isset( $c['path'], $c['change'] ) ) {
				// A change listed before 0.2.24 has no date. It was already known,
				// so it must not come back as news after the update.
				$before[ $c['path'] . '|' . $c['change'] ] = isset( $c['first_seen'] ) ? (int) $c['first_seen'] : 1;
			}
		}
		$add = function ( $path, $change, $mtime ) use ( &$changes, $before, $now ) {
			$rel       = $this->relpath( $path );
			$key       = $rel . '|' . $change;
			$changes[] = array(
				'path'       => $rel,
				'change'     => $change,
				'mtime'      => (int) $mtime,
				'first_seen' => isset( $before[ $key ] ) ? $before[ $key ] : $now,
			);
		};

		foreach ( $this->watch_paths() as $path ) {
			$seen[] = $path;
			if ( ! is_readable( $path ) ) {
				continue;
			}
			clearstatcache( true, $path );
			$hash = @md5_file( $path );

			if ( ! isset( $baseline[ $path ] ) ) {
				$add( $path, 'new', @filemtime( $path ) );
			} elseif ( $baseline[ $path ]['hash'] !== $hash ) {
				$key = $this->relpath( $path ) . '|modified';
				// A change noticed for the first time that looks like an update
				// (the file's own Version went up) AND still passes the malware
				// scan is routine: logged, accepted, never an alert. Decided by
				// what the file is and contains, never by its name — a backdoor
				// can be called hostinger-anything.php as easily as a host's file.
				if ( ! isset( $before[ $key ] ) ) {
					$from = isset( $baseline[ $path ]['version'] ) ? (string) $baseline[ $path ]['version'] : '';
					$to   = self::header_version( $path );
					if ( self::is_version_bump( $from, $to ) && $this->scans_clean( $path ) ) {
						$baseline[ $path ] = array(
							'hash'    => $hash,
							'size'    => @filesize( $path ),
							'version' => $to,
						);
						$rebased   = true;
						$routine[] = array(
							'path'  => $this->relpath( $path ),
							'from'  => $from,
							'to'    => $to,
							'mtime' => (int) @filemtime( $path ),
							'at'    => $now,
						);
						continue;
					}
				}
				$add( $path, 'modified', @filemtime( $path ) );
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
		$fresh = array_values(
			array_filter(
				$changes,
				function ( $c ) use ( $now ) {
					return $c['first_seen'] >= $now;
				}
			)
		);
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
		if ( $routine ) {
			$log = (array) State::get( 'integrity_routine', array() );
			State::set( 'integrity_routine', array_slice( array_merge( $routine, $log ), 0, 20 ) );
		}
		State::set( 'integrity_last_sweep', time() );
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
