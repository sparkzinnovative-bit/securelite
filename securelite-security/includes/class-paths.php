<?php
/**
 * Paths — the one place SecureLite works out where things live on disk.
 *
 * Every location is resolved at runtime from WordPress's own functions
 * (get_home_path(), plugin_dir_path(), wp_upload_dir(), content_url(),
 * plugins_url(), site_url(), wp_get_mu_plugins()), never from hard-coded
 * folder names, so moved content directories, WordPress installed in its own
 * subdirectory, and multisite all resolve correctly.
 *
 * SecureLite only READS these locations (malware and integrity scanning). The
 * single file it writes outside the database is wp-config.php, and only when
 * the site owner turns a hardening switch on or off.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Paths {

	/** @var array<string,string> Resolved paths for this request. */
	private static $cache = array();

	/**
	 * Forget resolved paths (tests, and after a site's URLs change).
	 */
	public static function reset() {
		self::$cache = array();
	}

	/**
	 * The site's home folder — where its index.php and main .htaccess live.
	 * This is get_home_path(), which WordPress itself uses for .htaccess.
	 *
	 * @return string Normalized absolute path with a trailing slash.
	 */
	public static function home() {
		if ( ! isset( self::$cache['home'] ) ) {
			if ( ! function_exists( 'get_home_path' ) ) {
				require_once ABSPATH . 'wp-admin/includes/file.php';
			}
			self::$cache['home'] = trailingslashit( wp_normalize_path( get_home_path() ) );
		}
		return self::$cache['home'];
	}

	/**
	 * The folder WordPress is installed in — where wp-settings.php, wp-admin and
	 * wp-includes live. It is the home folder unless WordPress has been given its
	 * own subdirectory, in which case it is the home folder plus the part of the
	 * WordPress address (site_url) that goes beyond the site address (home_url).
	 *
	 * @return string Normalized absolute path with a trailing slash.
	 */
	public static function wordpress() {
		if ( isset( self::$cache['wordpress'] ) ) {
			return self::$cache['wordpress'];
		}

		$home      = self::home();
		$home_path = (string) wp_parse_url( home_url( '/' ), PHP_URL_PATH );
		$site_path = (string) wp_parse_url( site_url( '/' ), PHP_URL_PATH );
		$candidate = $home;
		if ( $site_path !== $home_path && 0 === strpos( $site_path, $home_path ) ) {
			$candidate = trailingslashit( $home . trim( substr( $site_path, strlen( $home_path ) ), '/' ) );
		}

		// get_home_path() works from the running script's location. In a CLI or
		// cron context with WordPress in a subdirectory that can point elsewhere,
		// so confirm the answer and, if wrong, take the folder of WordPress's own
		// wp-includes/class-wp.php.
		if ( ! is_file( $candidate . 'wp-settings.php' ) && class_exists( 'WP' ) ) {
			$ref  = new \ReflectionClass( 'WP' );
			$from = trailingslashit( wp_normalize_path( dirname( dirname( (string) $ref->getFileName() ) ) ) );
			if ( is_file( $from . 'wp-settings.php' ) ) {
				$candidate = $from;
			}
		}

		self::$cache['wordpress'] = $candidate;
		return $candidate;
	}

	/**
	 * Where wp-config.php is, by WordPress's own rule (wp-load.php): in the
	 * WordPress folder, or one level above it as long as that folder is not
	 * itself another WordPress install.
	 *
	 * @return string Absolute path, or '' when there is no wp-config.php.
	 */
	public static function wp_config() {
		$wp = self::wordpress();
		if ( is_file( $wp . 'wp-config.php' ) ) {
			return $wp . 'wp-config.php';
		}
		$up = trailingslashit( wp_normalize_path( dirname( $wp ) ) );
		if ( $up !== $wp && is_file( $up . 'wp-config.php' ) && ! is_file( $up . 'wp-settings.php' ) ) {
			return $up . 'wp-config.php';
		}
		return '';
	}

	/**
	 * The plugins folder: the folder this plugin is installed in.
	 *
	 * @return string Normalized absolute path with a trailing slash.
	 */
	public static function plugins() {
		if ( ! isset( self::$cache['plugins'] ) ) {
			self::$cache['plugins'] = trailingslashit( wp_normalize_path( dirname( plugin_dir_path( self::plugin_file() ) ) ) );
		}
		return self::$cache['plugins'];
	}

	/**
	 * The content folder (wp-content, or wherever the site has moved it).
	 *
	 * WordPress has no function that returns this path, so it is derived from
	 * ones that do: the plugins and themes folders sit directly inside it when
	 * their addresses sit directly inside content_url(). Otherwise the content
	 * address is mapped onto the WordPress folder.
	 *
	 * @return string Normalized absolute path with a trailing slash, or '' when
	 *                it cannot be determined.
	 */
	public static function content() {
		if ( isset( self::$cache['content'] ) ) {
			return self::$cache['content'];
		}

		$found = '';
		if ( self::same_url( content_url( 'plugins' ), plugins_url() ) ) {
			$found = trailingslashit( wp_normalize_path( dirname( self::plugins() ) ) );
		} elseif ( self::same_url( content_url( 'themes' ), get_theme_root_uri() ) ) {
			$found = trailingslashit( wp_normalize_path( dirname( get_theme_root() ) ) );
		} else {
			$content = (string) wp_parse_url( content_url( '/' ), PHP_URL_PATH );
			$site    = (string) wp_parse_url( site_url( '/' ), PHP_URL_PATH );
			if ( '' !== $site && 0 === strpos( $content, $site ) ) {
				$found = trailingslashit( self::wordpress() . trim( substr( $content, strlen( $site ) ), '/' ) );
			}
		}

		self::$cache['content'] = ( '' !== $found && is_dir( $found ) ) ? $found : '';
		return self::$cache['content'];
	}

	/**
	 * The must-use plugins folder, from the files WordPress loads from it.
	 *
	 * @return string Normalized absolute path with a trailing slash, or '' when
	 *                the site has no must-use plugins.
	 */
	public static function mu_plugins() {
		$files = function_exists( 'wp_get_mu_plugins' ) ? wp_get_mu_plugins() : array();
		return empty( $files ) ? '' : trailingslashit( wp_normalize_path( dirname( (string) reset( $files ) ) ) );
	}

	/**
	 * The uploads folder for the current site.
	 *
	 * @return string Normalized absolute path with a trailing slash, or ''.
	 */
	public static function uploads() {
		$up = wp_get_upload_dir();
		return ( empty( $up['error'] ) && ! empty( $up['basedir'] ) ) ? trailingslashit( wp_normalize_path( $up['basedir'] ) ) : '';
	}

	/**
	 * A path as the site owner would recognise it: relative to the WordPress
	 * folder when it is inside it, otherwise unchanged.
	 *
	 * @param string $path Absolute path.
	 * @return string
	 */
	public static function relative( $path ) {
		$norm = wp_normalize_path( (string) $path );
		$wp   = self::wordpress();
		return 0 === strpos( $norm, $wp ) ? substr( $norm, strlen( $wp ) ) : $norm;
	}

	/**
	 * The reverse of relative(): an absolute path for a path relative to the
	 * WordPress folder. Absolute paths are returned unchanged.
	 *
	 * @param string $path Relative or absolute path.
	 * @return string
	 */
	public static function absolute( $path ) {
		$path = wp_normalize_path( (string) $path );
		if ( '' !== $path && ( '/' === $path[0] || preg_match( '#^[A-Za-z]:/#', $path ) ) ) {
			return $path;
		}
		return self::wordpress() . ltrim( $path, '/' );
	}

	/**
	 * Folders the malware scan walks: the content folder, or, when that cannot
	 * be determined, the plugins, themes and uploads folders on their own.
	 *
	 * @return string[] Normalized absolute paths with trailing slashes.
	 */
	public static function content_roots() {
		$content = self::content();
		if ( '' !== $content ) {
			return array( $content );
		}
		$roots = array( self::plugins(), trailingslashit( wp_normalize_path( get_theme_root() ) ), self::uploads() );
		$mu    = self::mu_plugins();
		if ( '' !== $mu ) {
			$roots[] = $mu;
		}
		return array_values( array_unique( array_filter( $roots, 'is_dir' ) ) );
	}

	/**
	 * Is $path inside $dir? Both are normalized first.
	 *
	 * @param string $path Path to test.
	 * @param string $dir  Folder.
	 * @return bool
	 */
	public static function is_inside( $path, $dir ) {
		if ( '' === (string) $dir ) {
			return false;
		}
		return 0 === strpos( wp_normalize_path( (string) $path ), trailingslashit( wp_normalize_path( (string) $dir ) ) );
	}

	/**
	 * The main plugin file, also when called from uninstall.php.
	 *
	 * @return string
	 */
	private static function plugin_file() {
		return defined( 'SECURELITE_FILE' ) ? SECURELITE_FILE : dirname( __DIR__ ) . '/securelite-security.php';
	}

	/**
	 * Do two URLs point at the same place (ignoring scheme and trailing slash)?
	 *
	 * @param string $a URL.
	 * @param string $b URL.
	 * @return bool
	 */
	private static function same_url( $a, $b ) {
		$strip = function ( $u ) {
			return untrailingslashit( (string) preg_replace( '#^[a-z]+://#i', '', (string) $u ) );
		};
		return $strip( $a ) === $strip( $b );
	}
}
