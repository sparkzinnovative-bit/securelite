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
			ABSPATH . 'wp-config.php',
			ABSPATH . '.htaccess',
			get_template_directory() . '/functions.php',
		);

		// mu-plugins (loads silently — a favorite persistence spot).
		if ( defined( 'WPMU_PLUGIN_DIR' ) && is_dir( WPMU_PLUGIN_DIR ) ) {
			$paths = array_merge( $paths, glob( WPMU_PLUGIN_DIR . '/*.php' ) ?: array() );
		}

		// Dropins.
		foreach ( array( 'object-cache.php', 'advanced-cache.php', 'db.php' ) as $dropin ) {
			$paths[] = WP_CONTENT_DIR . '/' . $dropin;
		}

		// Any PHP that has appeared inside uploads (should never happen).
		$uploads = wp_get_upload_dir();
		if ( ! empty( $uploads['basedir'] ) ) {
			$found = $this->find_php( $uploads['basedir'], 500 );
			$paths = array_merge( $paths, $found );
		}

		return array_values( array_unique( array_filter( $paths ) ) );
	}

	/**
	 * Capture/refresh the known-good baseline of hashes.
	 */
	public function capture_baseline() {
		$baseline = array();
		foreach ( $this->watch_paths() as $path ) {
			if ( is_readable( $path ) ) {
				$baseline[ $path ] = array(
					'hash' => @md5_file( $path ),
					'size' => @filesize( $path ),
				);
			}
		}
		State::set( 'integrity_baseline', $baseline );
		State::set( 'integrity_captured_at', time() );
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

		foreach ( $this->watch_paths() as $path ) {
			$seen[] = $path;
			if ( ! is_readable( $path ) ) {
				continue;
			}
			$hash = @md5_file( $path );

			if ( ! isset( $baseline[ $path ] ) ) {
				$changes[] = array(
					'path'   => $this->relpath( $path ),
					'change' => 'new',
				);
			} elseif ( $baseline[ $path ]['hash'] !== $hash ) {
				$changes[] = array(
					'path'   => $this->relpath( $path ),
					'change' => 'modified',
				);
			}
		}

		// Detect deletions of previously-watched files.
		foreach ( array_keys( $baseline ) as $known ) {
			if ( ! in_array( $known, $seen, true ) && ! file_exists( $known ) ) {
				$changes[] = array(
					'path'   => $this->relpath( $known ),
					'change' => 'deleted',
				);
			}
		}

		if ( ! empty( $changes ) ) {
			// PHP appearing in uploads is always high severity.
			$severity = 2;
			Queue::add( 'file_integrity', array( 'changes' => $changes ), $severity );
			State::set( 'integrity_last_changes', $changes );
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
	 * Path relative to ABSPATH for cleaner reporting.
	 *
	 * @param string $path Absolute path.
	 * @return string
	 */
	private function relpath( $path ) {
		return str_replace( ABSPATH, '', $path );
	}
}
