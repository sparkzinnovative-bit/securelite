<?php
/**
 * Core_Integrity — compares WordPress core and wordpress.org plugins against
 * the official checksums published by WordPress.org.
 *
 * Why: heuristics alone both miss and over-report. On a real hacked site the
 * webshells sat in the site root and in a core folder (wp-includes/js/...),
 * while stock library code in legitimate plugins was flagged as "backdoor".
 * Checksums settle both questions with certainty:
 *   - Any PHP file inside wp-admin or wp-includes that is not part of the
 *     installed WordPress release was put there by someone — Critical.
 *   - A core file whose contents differ from the release was changed — Critical.
 *   - A plugin file that matches the official wordpress.org release byte for
 *     byte is not malware, whatever the heuristics say.
 *
 * The comparison functions are static and take the checksum list as input so
 * they can be tested without WordPress or network access.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Core_Integrity {

	const CACHE_TTL      = 604800; // 7 days — checksums for a released version never change.
	const MISS_TTL       = 86400;  // Remember "no checksums available" for a day.
	const HTTP_TIMEOUT   = 8;

	/** Core folders where an added PHP file is never legitimate. */
	const CORE_DIRS = array( 'wp-admin', 'wp-includes' );

	/** Entry-point names attackers reuse to make a shell look like WordPress. */
	const IMPOSTOR_NAMES = array( 'wp-login.php', 'index.php', 'wp-config.php', 'xmlrpc.php', 'wp-load.php', 'wp-settings.php', 'admin-ajax.php' );

	/**
	 * Is this a file name PHP may execute? Covers the variants attackers use to
	 * slip past extension lists: .php5, .php56, .php8, .PhP7, .phtml, .phar …
	 *
	 * @param string $name File name or path.
	 * @return bool
	 */
	public static function is_php_name( $name ) {
		return (bool) preg_match( '/\.(?:php\d*|phtml|pht|phar|inc)$/i', (string) $name );
	}

	/**
	 * Compare a WordPress install against the official core checksums.
	 *
	 * @param string $root      WordPress folder (Paths::wordpress()), trailing slash.
	 * @param array  $checksums relpath => md5, as returned by the checksum API.
	 * @param int    $deadline  Unix time to stop by (0 = no limit).
	 * @return array {
	 *     @type array  $modified   Relpaths whose content differs from the release.
	 *     @type array  $added      Relpaths of executable files in core folders that are not in the release.
	 *     @type array  $added_root Relpaths of executable files in the root that are not in the release.
	 *     @type array  $config     Relpaths of .htaccess / .user.ini files inside core folders.
	 *     @type array  $verified   Relpaths that match the release (safe to skip in heuristics).
	 *     @type int    $checked    Number of core files hashed.
	 *     @type bool   $complete   False if the deadline cut the comparison short.
	 * }
	 */
	public static function compare_core( $root, array $checksums, $deadline = 0 ) {
		$root = rtrim( str_replace( '\\', '/', $root ), '/' ) . '/';
		$out  = array(
			'modified'   => array(),
			'added'      => array(),
			'added_root' => array(),
			'config'     => array(),
			'verified'   => array(),
			'checked'    => 0,
			'complete'   => true,
		);

		// 1. Every file the release ships must match. The checksum list names files
		//    by their path in the release zip; its wp-content/ entries are default
		//    themes and plugins the site may have removed, so they are skipped.
		foreach ( $checksums as $rel => $md5 ) {
			$rel = (string) $rel;
			if ( 0 === strpos( $rel, 'wp-content/' ) ) {
				continue; // Bundled themes/plugins are updated separately; not core.
			}
			if ( $deadline && time() > $deadline ) {
				$out['complete'] = false;
				return $out;
			}
			$path = $root . $rel;
			if ( ! is_file( $path ) ) {
				continue; // Missing files are noise (hosts remove readme.html etc.).
			}
			++$out['checked'];
			if ( self::file_matches( $path, $md5 ) ) {
				$out['verified'][] = $rel;
			} else {
				$out['modified'][] = $rel;
			}
		}

		// 2. Anything executable in a core folder that the release does not ship.
		foreach ( self::CORE_DIRS as $dir ) {
			if ( ! is_dir( $root . $dir ) ) {
				continue;
			}
			try {
				$it = new \RecursiveIteratorIterator( new \RecursiveDirectoryIterator( $root . $dir, \FilesystemIterator::SKIP_DOTS ) );
				foreach ( $it as $file ) {
					if ( $deadline && time() > $deadline ) {
						$out['complete'] = false;
						return $out;
					}
					if ( ! $file->isFile() ) {
						continue;
					}
					$rel  = substr( str_replace( '\\', '/', $file->getPathname() ), strlen( $root ) );
					$name = $file->getFilename();
					if ( isset( $checksums[ $rel ] ) ) {
						continue;
					}
					if ( self::is_php_name( $name ) ) {
						$out['added'][] = $rel;
					} elseif ( '.htaccess' === $name || '.user.ini' === strtolower( $name ) ) {
						$out['config'][] = $rel;
					}
				}
			} catch ( \Exception $e ) {
				$out['complete'] = false;
			}
		}

		// 3. Executable files in the root that are not part of WordPress.
		$allow = array( 'wp-config.php' );
		if ( function_exists( 'apply_filters' ) ) {
			$allow = (array) apply_filters( 'securelite_core_root_allow', array_merge( $allow, array( 'wordfence-waf.php' ) ) );
		}
		foreach ( (array) glob( $root . '*' ) as $path ) {
			if ( ! is_file( $path ) ) {
				continue;
			}
			$name = basename( $path );
			if ( isset( $checksums[ $name ] ) || in_array( $name, $allow, true ) || ! self::is_php_name( $name ) ) {
				continue;
			}
			$out['added_root'][] = $name;
		}

		sort( $out['added'] );
		sort( $out['added_root'] );
		return $out;
	}

	/**
	 * Does a file match an official hash? Accepts one md5 or a list (plugin
	 * checksum files list several when a file changed between builds). A
	 * difference only in line endings (CRLF from a Windows FTP upload or zip)
	 * counts as a match, as does a missing or extra final newline — the code is identical.
	 *
	 * @param string       $path Absolute path.
	 * @param string|array $md5  Expected hash(es).
	 * @return bool
	 */
	public static function file_matches( $path, $md5 ) {
		$want = array_map( 'strtolower', array_filter( (array) $md5, 'is_string' ) );
		if ( empty( $want ) ) {
			return false;
		}
		$have = @md5_file( $path );
		if ( false !== $have && in_array( $have, $want, true ) ) {
			return true;
		}
		$size = @filesize( $path );
		if ( false === $size || $size > 4194304 ) {
			return false;
		}
		$body = @file_get_contents( $path );
		if ( false === $body ) {
			return false;
		}
		// Whitespace-only differences: CRLF line endings, or a final newline
		// added or dropped by an editor or transfer. The code is identical.
		$lf   = str_replace( "\r\n", "\n", $body );
		$trim = rtrim( $lf, "\n" );
		foreach ( array( $lf, $trim, $trim . "\n" ) as $variant ) {
			if ( $variant !== $body && in_array( md5( $variant ), $want, true ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The WordPress version written in wp-includes/version.php on disk. This can
	 * differ from the running $wp_version when PHP's OPcache still serves the
	 * old file after core was replaced, or when an update stopped half way.
	 *
	 * @param string $root Install root.
	 * @return string Version, or '' if it cannot be read.
	 */
	public static function disk_version( $root ) {
		$file = rtrim( str_replace( '\\', '/', $root ), '/' ) . '/wp-includes/version.php';
		$src  = is_readable( $file ) ? (string) @file_get_contents( $file, false, null, 0, 8192 ) : '';
		return preg_match( '/\$wp_version\s*=\s*[\'"]([0-9][0-9A-Za-z.\-]*)[\'"]/', $src, $m ) ? $m[1] : '';
	}

	/**
	 * Move files that are genuine files of ANOTHER WordPress release out of the
	 * added/changed lists. A half-finished update or a new core copied over an
	 * old one leaves hundreds of real WordPress files that do not belong to the
	 * version on record; reporting each as malware buries any real finding.
	 *
	 * @param array  $cmp    compare_core() result.
	 * @param string $root   Install root.
	 * @param array  $others version => checksums map, for each other release to try.
	 * @return array $cmp with matched files removed and listed in
	 *               $cmp['other_release'][ version ] = relpaths.
	 */
	public static function match_other_releases( array $cmp, $root, array $others ) {
		$root                 = rtrim( str_replace( '\\', '/', $root ), '/' ) . '/';
		$cmp['other_release'] = isset( $cmp['other_release'] ) ? $cmp['other_release'] : array();
		foreach ( array( 'added', 'modified', 'added_root' ) as $list ) {
			$keep = array();
			foreach ( $cmp[ $list ] as $rel ) {
				$hit = '';
				foreach ( $others as $version => $sums ) {
					if ( is_array( $sums ) && isset( $sums[ $rel ] ) && self::file_matches( $root . $rel, $sums[ $rel ] ) ) {
						$hit = (string) $version;
						break;
					}
				}
				if ( '' === $hit ) {
					$keep[] = $rel;
				} else {
					$cmp['other_release'][ $hit ][] = $rel;
				}
			}
			$cmp[ $list ] = $keep;
		}
		return $cmp;
	}

	/**
	 * Files that WordPress itself deletes during updates because older releases
	 * shipped them ($_old_files in wp-admin/includes/update-core.php). Read as
	 * text, never included. Copying a new WordPress over an old install by FTP
	 * skips that cleanup and leaves these behind.
	 *
	 * @param string $root Install root.
	 * @return array relpath => true
	 */
	public static function old_core_files( $root ) {
		$file = rtrim( str_replace( '\\', '/', $root ), '/' ) . '/wp-admin/includes/update-core.php';
		$src  = is_readable( $file ) ? (string) @file_get_contents( $file ) : '';
		$out  = array();
		if ( preg_match( '/\$_old_files\s*=\s*array\s*\((.*?)\n\s*\);/s', $src, $m ) && preg_match_all( "/'((?:wp-admin|wp-includes)\/[^']+)'/", $m[1], $all ) ) {
			foreach ( $all[1] as $rel ) {
				$out[ $rel ] = true;
			}
		}
		return $out;
	}

	/**
	 * Latest WordPress release offered by WordPress.org, cached for 12 hours.
	 *
	 * @return string Version, or '' if unknown.
	 */
	public static function latest_version() {
		$cached = get_transient( 'securelite_wp_latest' );
		if ( is_string( $cached ) && '' !== $cached ) {
			return 'none' === $cached ? '' : $cached;
		}
		$res  = wp_remote_get( 'https://api.wordpress.org/core/version-check/1.7/', self::http_args() );
		$body = is_wp_error( $res ) ? null : json_decode( wp_remote_retrieve_body( $res ), true );
		$ver  = isset( $body['offers'][0]['version'] ) ? (string) $body['offers'][0]['version'] : '';
		if ( ! preg_match( '/^[0-9][0-9.]*$/', $ver ) ) {
			set_transient( 'securelite_wp_latest', 'none', self::MISS_TTL );
			return '';
		}
		set_transient( 'securelite_wp_latest', $ver, 43200 );
		return $ver;
	}

	/**
	 * Is a name one of the WordPress entry points, used outside its real place?
	 *
	 * @param string $rel Relpath from the install root.
	 * @return bool
	 */
	public static function is_impostor( $rel ) {
		$rel = str_replace( '\\', '/', (string) $rel );
		return false !== strpos( $rel, '/' ) && in_array( strtolower( basename( $rel ) ), self::IMPOSTOR_NAMES, true );
	}

	/**
	 * Verdict for one plugin file against that plugin's official checksums.
	 *
	 * @param string $path      Absolute path of the file.
	 * @param string $rel       Path inside the plugin folder (forward slashes).
	 * @param array  $checksums The "files" map from the plugin checksum JSON.
	 * @return string 'match' | 'changed' | 'extra'
	 */
	public static function plugin_file_verdict( $path, $rel, array $checksums ) {
		if ( ! isset( $checksums[ $rel ] ) ) {
			return 'extra';
		}
		$entry = $checksums[ $rel ];
		$md5   = is_array( $entry ) && isset( $entry['md5'] ) ? $entry['md5'] : $entry;
		return self::file_matches( $path, $md5 ) ? 'match' : 'changed';
	}

	/* ------------------------------------------------------------------ */
	/* WordPress-side fetching (cached).                                   */
	/* ------------------------------------------------------------------ */

	/**
	 * Request arguments. The user agent is set explicitly because WordPress's
	 * default one carries the site address, which these lookups do not need.
	 *
	 * @return array
	 */
	private static function http_args() {
		global $wp_version;
		return array(
			'timeout'    => self::HTTP_TIMEOUT,
			'user-agent' => 'WordPress/' . $wp_version,
		);
	}

	/**
	 * Official core checksums for a version (default: the running one), cached.
	 *
	 * @param string|null $version     WordPress version.
	 * @param bool        $allow_fetch False: answer from the cache only, never
	 *                                 contact WordPress.org (screens that are not
	 *                                 the malware scan use this, so the one
	 *                                 disclosed request stays the scan's).
	 * @return array|false|null relpath => md5; false if unavailable; null if
	 *                          not cached and $allow_fetch is false.
	 */
	public static function core_checksums( $version = null, $allow_fetch = true ) {
		global $wp_version;
		$version = null === $version ? (string) $wp_version : (string) $version;
		$locale  = function_exists( 'get_locale' ) ? get_locale() : 'en_US';
		$key     = 'securelite_core_sums_' . md5( $version . '|' . $locale );

		$cached = get_transient( $key );
		if ( is_array( $cached ) ) {
			return $cached;
		}
		if ( 'none' === $cached ) {
			return false;
		}
		if ( ! $allow_fetch ) {
			return null;
		}

		$sums = self::fetch_core( $version, $locale );
		if ( ! $sums && 'en_US' !== $locale ) {
			$sums = self::fetch_core( $version, 'en_US' ); // Localised packages ship the same PHP.
		}
		if ( ! $sums ) {
			set_transient( $key, 'none', self::MISS_TTL );
			return false;
		}
		set_transient( $key, $sums, self::CACHE_TTL );
		return $sums;
	}

	/**
	 * @param string $version WP version.
	 * @param string $locale  Locale.
	 * @return array|false
	 */
	private static function fetch_core( $version, $locale ) {
		$url  = add_query_arg(
			array(
				'version' => $version,
				'locale'  => $locale,
			),
			'https://api.wordpress.org/core/checksums/1.0/'
		);
		$res  = wp_remote_get( $url, self::http_args() );
		$body = is_wp_error( $res ) ? null : json_decode( wp_remote_retrieve_body( $res ), true );
		if ( empty( $body['checksums'] ) || ! is_array( $body['checksums'] ) ) {
			return false;
		}
		return $body['checksums'];
	}

	/**
	 * Official checksums for one wordpress.org plugin version, cached.
	 *
	 * @param string $slug    Plugin folder.
	 * @param string $version Installed version.
	 * @return array|false|null files map; false = plugin has no published checksums
	 *                          (premium/custom); null = not fetched (out of time / network).
	 */
	public static function plugin_checksums( $slug, $version, $allow_fetch = true ) {
		if ( '' === (string) $slug || '' === (string) $version ) {
			return false;
		}
		$key    = 'securelite_plug_sums_' . md5( $slug . '|' . $version );
		$cached = get_transient( $key );
		if ( is_array( $cached ) ) {
			return $cached;
		}
		if ( 'none' === $cached ) {
			return false;
		}
		if ( ! $allow_fetch ) {
			return null;
		}
		$url = 'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode( $slug ) . '/' . rawurlencode( $version ) . '.json';
		$res = wp_remote_get( $url, self::http_args() );
		if ( is_wp_error( $res ) ) {
			return null;
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		$body = json_decode( wp_remote_retrieve_body( $res ), true );
		if ( 200 !== $code || empty( $body['files'] ) || ! is_array( $body['files'] ) ) {
			if ( 404 === $code ) {
				set_transient( $key, 'none', self::MISS_TTL );
				return false;
			}
			return null;
		}
		set_transient( $key, $body['files'], self::CACHE_TTL );
		return $body['files'];
	}
}
