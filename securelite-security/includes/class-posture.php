<?php
/**
 * Posture — configuration hardening checks.
 *
 * Findings come in two kinds, and the distinction is deliberate:
 *
 *  SCORED     Things the site owner can put right now, usually from inside this
 *             plugin. These move the posture score.
 *
 *  ADVISORY   Environment and maintenance hygiene — PHP version, unused plugins
 *             and themes. Real advice, but often outside the owner's immediate
 *             control (a host controls the PHP version; removing a plugin needs
 *             a decision). These are shown but NEVER affect the score.
 *
 * The reason for the split: a score nobody can reach 100 on stops being read. If
 * an outdated PHP version pins every site at 85 forever, owners learn to ignore
 * the number, and it can no longer tell them the thing it exists to tell them —
 * whether the protections they control are actually on.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Posture {

	/**
	 * PHP version we advise moving to. Deliberately a constant with a date so it
	 * is obvious when it has gone stale — review this each year, since a security
	 * plugin recommending an unsupported version is worse than saying nothing.
	 * Last reviewed: September 2026.
	 */
	const PHP_RECOMMENDED = '8.3';

	public function hooks() {
		add_action( 'securelite_heartbeat', array( $this, 'run_scan' ) );
		add_action( 'admin_init', array( $this, 'observe_proxy' ) );

		// The unused plugin/theme advisories must clear the moment the owner
		// acts on them, not on the next scheduled scan — otherwise the score
		// reads 100 while the notice stays up. WordPress's own actions cover
		// removals and switches made in wp-admin (including the AJAX delete
		// on the Plugins screen) and WP-CLI…
		foreach ( array( 'deleted_plugin', 'activated_plugin', 'deactivated_plugin', 'deleted_theme', 'switch_theme', 'upgrader_process_complete' ) as $hook ) {
			add_action( $hook, array( __CLASS__, 'rescan_later' ) );
		}
		// The waiting-updates advisory follows WordPress's own update check:
		// the time of WordPress's last check is part of the fingerprint below,
		// so the next SecureLite page after a refresh rescans. SecureLite never
		// checks for updates itself and never hooks the update routines.
		// …and SecureLite's own pages check for anything removed outside
		// WordPress (FTP, the host's file manager), before reading the findings.
		add_action( 'admin_init', array( $this, 'rescan_if_extensions_changed' ) );
	}

	/**
	 * Re-run the scan once, at the end of this request, after WordPress has
	 * finished changing the plugin or theme list.
	 */
	public static function rescan_later() {
		static $queued = false;
		if ( $queued ) {
			return;
		}
		$queued = true;
		add_action(
			'shutdown',
			static function () {
				self::forget_extension_lists();
				( new Posture() )->run_scan();
			}
		);
	}

	/**
	 * On SecureLite's own pages, re-scan straight away when the installed or
	 * active plugins and themes differ from what the last scan saw. This is
	 * what catches removals made outside WordPress (FTP, the host's file
	 * manager, WP-CLI), which fire no action.
	 */
	public function rescan_if_extensions_changed() {
		if ( wp_doing_ajax() || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only: which admin page is open.
		$page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
		if ( 0 !== strpos( $page, 'securelite' ) ) {
			return;
		}
		if ( null === State::get( 'posture_scanned_at', null ) ) {
			return; // Never scanned yet; the first scan has its own trigger.
		}
		self::forget_extension_lists();
		if ( State::get( 'posture_extensions', '' ) !== self::extensions_fingerprint() ) {
			$this->run_scan();
		}
	}

	/**
	 * WordPress keeps the plugin and theme lists cached — within the request
	 * that deleted something, and for up to half an hour (longer with an
	 * object cache) when files are removed outside WordPress. Drop those
	 * copies so the scan counts what is installed now.
	 */
	private static function forget_extension_lists() {
		if ( ! function_exists( 'wp_clean_plugins_cache' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		wp_clean_plugins_cache( false );
		if ( function_exists( 'search_theme_directories' ) ) {
			search_theme_directories( true );
		}
	}

	/**
	 * A short fingerprint of what is installed and what is active.
	 *
	 * @return string
	 */
	public static function extensions_fingerprint() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$all     = (array) get_plugins();
		$plugins = array();
		foreach ( $all as $file => $data ) {
			// The version is part of the fingerprint, so a plugin updated by FTP
			// clears its "update waiting" advisory on the next SecureLite page.
			$plugins[] = $file . '@' . ( is_array( $data ) && isset( $data['Version'] ) ? $data['Version'] : '' );
		}
		$themes  = function_exists( 'search_theme_directories' ) ? array_keys( (array) search_theme_directories() ) : array();
		sort( $plugins );
		sort( $themes );
		$parts = array(
			$plugins,
			$themes,
			(array) get_option( 'active_plugins', array() ),
			is_multisite() ? array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) : array(),
			(string) get_option( 'stylesheet' ),
			(string) get_option( 'template' ),
			self::update_check_times(),
		);
		return md5( (string) wp_json_encode( $parts ) );
	}

	/**
	 * When WordPress last refreshed its lists of available updates. Read only.
	 *
	 * @return array
	 */
	private static function update_check_times() {
		$out = array();
		foreach ( array( 'update_plugins', 'update_themes', 'update_core' ) as $name ) {
			$tx    = get_site_transient( $name );
			$out[] = is_object( $tx ) && isset( $tx->last_checked ) ? (int) $tx->last_checked : 0;
		}
		return $out;
	}

	/**
	 * Run all checks and store findings + score.
	 *
	 * @return array
	 */
	public function run_scan() {
		$findings = array();

		// 1. File editing enabled in admin (unless the admin has opted to allow it).
		if ( ( ! defined( 'DISALLOW_FILE_EDIT' ) || ! DISALLOW_FILE_EDIT ) && ! securelite_setting( 'allow_file_edit' ) ) {
			$findings[] = $this->finding( 'file_edit', 2, __( 'Built-in theme/plugin file editor is enabled.', 'securelite-security' ), __( 'Add define(\'DISALLOW_FILE_EDIT\', true); to wp-config.php.', 'securelite-security' ) );
		}

		// 2. Debug display on in production.
		if ( defined( 'WP_DEBUG' ) && WP_DEBUG && defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY ) {
			$findings[] = $this->finding( 'debug_display', 2, __( 'WP_DEBUG_DISPLAY is on — errors may leak to visitors.', 'securelite-security' ), __( 'Set WP_DEBUG_DISPLAY to false on production.', 'securelite-security' ) );
		}

		// 3. Default 'admin' username exists.
		if ( username_exists( 'admin' ) ) {
			$findings[] = $this->finding( 'admin_user', 1, __( 'A user named "admin" exists — a common brute-force target.', 'securelite-security' ), __( 'Create a new admin with a unique name and remove "admin".', 'securelite-security' ) );
		}

		// 4. XML-RPC reachable (and not blocked by us).
		if ( ! securelite_setting( 'block_xmlrpc' ) ) {
			$findings[] = $this->finding( 'xmlrpc', 1, __( 'XML-RPC accepts account passwords and pingbacks, which bots use to guess passwords and to attack other sites.', 'securelite-security' ), __( 'Turn on XML-RPC protection in SecureLite settings.', 'securelite-security' ) );
		}

		// 5. Not served over HTTPS (skipped on local/dev hosts, where http is normal).
		if ( ! is_ssl() && 'https' !== wp_parse_url( home_url(), PHP_URL_SCHEME ) && ! $this->is_local_site() ) {
			$findings[] = $this->finding( 'no_https', 2, __( 'Site does not appear to enforce HTTPS.', 'securelite-security' ), __( 'Install an SSL certificate and force HTTPS.', 'securelite-security' ) );
		}

		// 7. No password policy. Scored, because it is one toggle away — and
		// because a weak administrator password makes every other protection on
		// this list a speed bump rather than a wall.
		if ( empty( securelite_setting( 'password_policy' ) ) ) {
			$findings[] = $this->finding(
				'password_policy',
				2,
				__( 'Weak passwords are not being refused.', 'securelite-security' ),
				__( 'Turn on the password policy in SecureLite settings. WordPress warns about weak passwords but still accepts them.', 'securelite-security' )
			);
		}

		/* ------------------------------------------------------------------
		 * Advisory from here down. Shown to the owner, never scored — see the
		 * class docblock for why.
		 * ---------------------------------------------------------------- */

		// A0. Administrator accounts. Advisory because the right number is a
		// judgement about who does what here, not something we can assert — and
		// a finding nobody can clear is one they stop reading.
		$admins = Password_Policy::admin_accounts();

		if ( $admins['total'] > 3 ) {
			$findings[] = $this->finding(
				'admin_count',
				1,
				sprintf(
					/* translators: %d: number of administrator accounts */
					_n( '%d administrator account exists.', '%d administrator accounts exist.', $admins['total'], 'securelite-security' ),
					$admins['total']
				),
				__( 'Every administrator is another password that can be the weak one. Demote anyone who does not genuinely need full access.', 'securelite-security' ),
				false
			);
		}

		if ( $admins['dormant'] > 0 ) {
			$findings[] = $this->finding(
				'admin_dormant',
				1,
				sprintf(
					/* translators: %d: number of dormant administrator accounts */
					_n( '%d administrator has not signed in for six months.', '%d administrators have not signed in for six months.', $admins['dormant'], 'securelite-security' ),
					$admins['dormant']
				),
				__( 'An account nobody uses is an account nobody notices being used. Remove it, or drop it to a lower role until it is needed again.', 'securelite-security' ),
				false
			);
		}

		// A1. PHP behind the recommended version. The host usually controls this.
		if ( version_compare( PHP_VERSION, self::PHP_RECOMMENDED, '<' ) ) {
			$findings[] = $this->finding(
				'php_version',
				1,
				sprintf( /* translators: %s: current PHP version */ __( 'PHP %s is behind the currently recommended version.', 'securelite-security' ), PHP_VERSION ),
				sprintf( /* translators: %s: recommended PHP version */ __( 'Ask your host to move this site to PHP %s or newer.', 'securelite-security' ), self::PHP_RECOMMENDED ),
				false
			);
		}

		// A2/A3. Unused plugins and themes still on disk. Deactivated code is
		// still code an attacker can reach, and it stops getting updated because
		// nobody thinks of it as installed.
		$unused = $this->unused_extensions();

		if ( $unused['plugins'] > 0 ) {
			$findings[] = $this->finding(
				'inactive_plugins',
				1,
				sprintf(
					/* translators: %d: number of inactive plugins */
					_n( '%d inactive plugin is still installed.', '%d inactive plugins are still installed.', $unused['plugins'], 'securelite-security' ),
					$unused['plugins']
				),
				__( 'Delete plugins you are not using — deactivating leaves the code in place, and it will not be updated.', 'securelite-security' ),
				false
			);
		}

		if ( $unused['themes'] > 0 ) {
			$findings[] = $this->finding(
				'inactive_themes',
				1,
				sprintf(
					/* translators: %d: number of inactive themes */
					_n( '%d inactive theme is still installed.', '%d inactive themes are still installed.', $unused['themes'], 'securelite-security' ),
					$unused['themes']
				),
				__( 'Delete themes you are not using. Your active theme, its parent, and one default fallback are not counted here.', 'securelite-security' ),
				false
			);
		}

		// A4/A5/A6. Updates waiting. Outdated plugins are how most WordPress
		// sites are broken into, but updating is maintenance the owner does
		// (or switches on in WordPress itself), not something SecureLite
		// should do or score: an update can break a site, and a score that
		// drops every time a plugin author ships a release is noise. So this
		// is advisory, it names what is waiting, and it links to WordPress's
		// own Updates screen. It reads only what WordPress already fetched.
		$waiting = self::pending_updates(
			self::installed_plugin_versions(),
			get_site_transient( 'update_plugins' ),
			self::installed_theme_versions(),
			get_site_transient( 'update_themes' ),
			get_site_transient( 'update_core' ),
			isset( $GLOBALS['wp_version'] ) ? (string) $GLOBALS['wp_version'] : ''
		);
		$updates_link = array(
			'url'   => self_admin_url( 'update-core.php' ),
			'label' => __( 'Go to Updates', 'securelite-security' ),
		);

		if ( '' !== $waiting['core'] ) {
			$f         = $this->finding(
				'update_core',
				1,
				/* translators: %s: WordPress version number */
				sprintf( __( 'WordPress %s is available.', 'securelite-security' ), $waiting['core'] ),
				__( 'WordPress updates often fix security problems. Back up, then update from the Updates screen.', 'securelite-security' ),
				false
			);
			$f['link'] = $updates_link;
			$findings[] = $f;
		}

		if ( $waiting['plugins'] ) {
			$count     = count( $waiting['plugins'] );
			$f         = $this->finding(
				'update_plugins',
				1,
				sprintf(
					/* translators: 1: number of plugins, 2: plugin names */
					_n( '%1$d plugin has an update waiting: %2$s.', '%1$d plugins have updates waiting: %2$s.', $count, 'securelite-security' ),
					$count,
					self::name_list( $waiting['plugins'] )
				),
				__( 'Outdated plugins are the most common way WordPress sites are broken into. Update them from the Updates screen, or turn on automatic updates for them on the Plugins screen.', 'securelite-security' ),
				false
			);
			$f['link'] = $updates_link;
			$findings[] = $f;
		}

		if ( $waiting['themes'] ) {
			$count     = count( $waiting['themes'] );
			$f         = $this->finding(
				'update_themes',
				1,
				sprintf(
					/* translators: 1: number of themes, 2: theme names */
					_n( '%1$d theme has an update waiting: %2$s.', '%1$d themes have updates waiting: %2$s.', $count, 'securelite-security' ),
					$count,
					self::name_list( $waiting['themes'] )
				),
				__( 'Update themes from the Updates screen. If you edited a theme directly rather than through a child theme, those edits will be replaced.', 'securelite-security' ),
				false
			);
			$f['link'] = $updates_link;
			$findings[] = $f;
		}

		$untrusted = (string) get_transient( 'securelite_proxy_untrusted' );
		if ( '' !== $untrusted && securelite_setting( 'behind_proxy' ) ) {
			$findings[] = $this->finding(
				'proxy_untrusted',
				2,
				sprintf(
					/* translators: %s: IP address the request came from */
					__( 'Proxy mode is on, but requests arrive from %s, which is not a trusted proxy. Forwarded IP headers are being ignored, so lockouts and rate limits may treat many visitors as one address.', 'securelite-security' ),
					$untrusted
				),
				__( 'In Settings → General, turn on the Cloudflare preset if you use Cloudflare, or add your proxy or load balancer address to Trusted proxies.', 'securelite-security' )
			);
		}
		$hidden = (string) get_transient( 'securelite_proxy_unknown' );
		if ( '' !== $hidden && ! securelite_setting( 'behind_proxy' ) ) {
			$findings[] = $this->finding(
				'proxy_unknown',
				2,
				__( 'Visitors reach your site through a proxy or load balancer, so SecureLite cannot see their real addresses. Until it can, rate limiting and the hourly comment limit are paused (they would add up everyone\'s visits), and a login lockout would lock out everyone.', 'securelite-security' ),
				__( 'In Settings → General, turn on "Behind a proxy/CDN".', 'securelite-security' )
			);
		}

		// Score: start at 100, subtract weighted SCORED findings only.
		$penalty   = 0;
		$advisories = 0;
		foreach ( $findings as $f ) {
			if ( empty( $f['scored'] ) ) {
				++$advisories;
				continue;
			}
			$penalty += ( 2 === $f['severity'] ) ? 15 : 8;
		}
		$score = max( 0, 100 - $penalty );

		State::set( 'posture_findings', $findings );
		State::set( 'posture_score', $score );
		State::set( 'posture_scanned_at', time() );
		State::set( 'posture_extensions', self::extensions_fingerprint() );

		if ( ! empty( $findings ) ) {
			Queue::add(
				'posture_scan',
				array(
					'score'      => $score,
					'count'      => count( $findings ) - $advisories,
					'advisories' => $advisories,
				),
				0
			);
		}

		return array(
			'score'    => $score,
			'findings' => $findings,
		);
	}

	/**
	 * Watch how an administrator's own request arrives, and remember proxy
	 * misconfiguration for the next posture scan.
	 *
	 * Cron runs have no visitor, so the evidence has to be collected from a real
	 * request — the admin's is the one we can trust to be representative. Writes
	 * happen only when the observed state changes, not on every admin page.
	 */
	public function observe_proxy() {
		if ( ! current_user_can( 'manage_options' ) || wp_doing_ajax() ) {
			return;
		}
		$diag = securelite_ip_diagnostic();
		$on   = (bool) securelite_setting( 'behind_proxy' );

		// Proxy mode is on, a forwarded header arrived, but the connection did
		// not come from a trusted proxy — the header is being ignored, so every
		// visitor behind that proxy shares one address for lockouts.
		$untrusted = ( $on && $diag['forwarded'] && ! $diag['remote_trusted'] ) ? $diag['remote'] : '';
		// A host's own proxy (private address) with proxy mode off: every
		// visitor shares its address. (Cloudflare is recognised automatically.)
		$hidden = securelite_ip_is_shared() ? $diag['remote'] : '';
		if ( false !== get_transient( 'securelite_proxy_cf_off' ) ) {
			delete_transient( 'securelite_proxy_cf_off' );
		}

		foreach ( array( 'securelite_proxy_untrusted' => $untrusted, 'securelite_proxy_unknown' => $hidden ) as $key => $value ) {
			$stored = (string) get_transient( $key );
			if ( '' === $value && '' !== $stored ) {
				delete_transient( $key );
			} elseif ( '' !== $value && $stored !== $value ) {
				set_transient( $key, $value, WEEK_IN_SECONDS );
			}
		}
	}

	/**
	 * What WordPress's own update check says is waiting, limited to what is
	 * still installed and still older than the offered version — so a plugin
	 * deleted, or updated by FTP, since WordPress last checked is not counted.
	 *
	 * Pure: takes the values, reads nothing, so it can be tested without WordPress.
	 *
	 * @param array  $plugins   Installed plugins: file => [ 'Name' => …, 'Version' => … ].
	 * @param mixed  $plugin_tx The update_plugins site transient.
	 * @param array  $themes    Installed themes: stylesheet => [ 'Name' => …, 'Version' => … ].
	 * @param mixed  $theme_tx  The update_themes site transient.
	 * @param mixed  $core_tx   The update_core site transient.
	 * @param string $wp        Running WordPress version.
	 * @return array{plugins:string[],themes:string[],core:string}
	 */
	public static function pending_updates( array $plugins, $plugin_tx, array $themes, $theme_tx, $core_tx, $wp ) {
		$out = array(
			'plugins' => array(),
			'themes'  => array(),
			'core'    => '',
		);

		$offers = ( is_object( $plugin_tx ) && isset( $plugin_tx->response ) && is_array( $plugin_tx->response ) ) ? $plugin_tx->response : array();
		foreach ( $offers as $file => $offer ) {
			$new = is_object( $offer ) && isset( $offer->new_version ) ? (string) $offer->new_version : ( is_array( $offer ) && isset( $offer['new_version'] ) ? (string) $offer['new_version'] : '' );
			if ( '' === $new || ! isset( $plugins[ $file ] ) ) {
				continue;
			}
			$have = isset( $plugins[ $file ]['Version'] ) ? (string) $plugins[ $file ]['Version'] : '';
			if ( '' === $have || version_compare( $have, $new, '<' ) ) {
				$out['plugins'][] = ( isset( $plugins[ $file ]['Name'] ) && '' !== $plugins[ $file ]['Name'] ) ? (string) $plugins[ $file ]['Name'] : (string) $file;
			}
		}

		$offers = ( is_object( $theme_tx ) && isset( $theme_tx->response ) && is_array( $theme_tx->response ) ) ? $theme_tx->response : array();
		foreach ( $offers as $slug => $offer ) {
			$new = is_array( $offer ) && isset( $offer['new_version'] ) ? (string) $offer['new_version'] : ( is_object( $offer ) && isset( $offer->new_version ) ? (string) $offer->new_version : '' );
			if ( '' === $new || ! isset( $themes[ $slug ] ) ) {
				continue;
			}
			$have = isset( $themes[ $slug ]['Version'] ) ? (string) $themes[ $slug ]['Version'] : '';
			if ( '' === $have || version_compare( $have, $new, '<' ) ) {
				$out['themes'][] = ( isset( $themes[ $slug ]['Name'] ) && '' !== $themes[ $slug ]['Name'] ) ? (string) $themes[ $slug ]['Name'] : (string) $slug;
			}
		}

		$updates = ( is_object( $core_tx ) && isset( $core_tx->updates ) && is_array( $core_tx->updates ) ) ? $core_tx->updates : array();
		foreach ( $updates as $u ) {
			if ( ! is_object( $u ) || ! isset( $u->response, $u->current ) || 'upgrade' !== $u->response ) {
				continue;
			}
			if ( '' !== $wp && version_compare( $wp, (string) $u->current, '<' ) ) {
				$out['core'] = (string) $u->current;
				break;
			}
		}

		sort( $out['plugins'] );
		sort( $out['themes'] );
		return $out;
	}

	/**
	 * "Elementor, WooCommerce, Yoast SEO and 2 more".
	 *
	 * @param string[] $names Names.
	 * @return string
	 */
	public static function name_list( array $names ) {
		$shown = array_slice( $names, 0, 3 );
		$rest  = count( $names ) - count( $shown );
		$list  = implode( ', ', $shown );
		if ( $rest > 0 ) {
			$list .= ' ' . sprintf(
				/* translators: %d: number of further items */
				_n( 'and %d more', 'and %d more', $rest, 'securelite-security' ),
				$rest
			);
		}
		return $list;
	}

	/**
	 * Installed plugins: file => [ Name, Version ].
	 *
	 * @return array
	 */
	private static function installed_plugin_versions() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$out = array();
		foreach ( (array) get_plugins() as $file => $data ) {
			$out[ $file ] = array(
				'Name'    => isset( $data['Name'] ) ? (string) $data['Name'] : '',
				'Version' => isset( $data['Version'] ) ? (string) $data['Version'] : '',
			);
		}
		return $out;
	}

	/**
	 * Installed themes: stylesheet => [ Name, Version ].
	 *
	 * @return array
	 */
	private static function installed_theme_versions() {
		$out = array();
		if ( ! function_exists( 'wp_get_themes' ) ) {
			return $out;
		}
		foreach ( (array) wp_get_themes() as $slug => $theme ) {
			$out[ $slug ] = array(
				'Name'    => (string) $theme->get( 'Name' ),
				'Version' => (string) $theme->get( 'Version' ),
			);
		}
		return $out;
	}

	/**
	 * Count plugins and themes that are installed but not in use.
	 *
	 * Mirrors the allowances WordPress Site Health makes: the active theme, its
	 * parent when it is a child theme, and one default fallback theme are all
	 * legitimate to keep, so none of them are counted.
	 *
	 * @return array{plugins:int,themes:int}
	 */
	private function unused_extensions() {
		$out = array(
			'plugins' => 0,
			'themes'  => 0,
		);

		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		if ( function_exists( 'get_plugins' ) ) {
			$installed = array_keys( (array) get_plugins() );
			$active    = (array) get_option( 'active_plugins', array() );

			if ( is_multisite() ) {
				$active = array_merge( $active, array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) );
			}

			$out['plugins'] = max( 0, count( array_diff( $installed, $active ) ) );
		}

		if ( function_exists( 'wp_get_themes' ) ) {
			$current = wp_get_theme();
			$keep    = array( $current->get_stylesheet() );

			if ( $current->parent() ) {
				$keep[] = $current->get_template();
			}
			if ( defined( 'WP_DEFAULT_THEME' ) && WP_DEFAULT_THEME ) {
				$keep[] = WP_DEFAULT_THEME;
			}

			$out['themes'] = max( 0, count( array_diff( array_keys( (array) wp_get_themes() ), $keep ) ) );
		}

		return $out;
	}

	/**
	 * Is this a local / development site? Used to suppress the HTTPS finding,
	 * which is noise on a dev machine.
	 *
	 * @return bool
	 */
	private function is_local_site() {
		$host = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
		if ( '' === $host ) {
			return false;
		}
		if ( in_array( $host, array( 'localhost', '127.0.0.1', '::1' ), true ) ) {
			return true;
		}
		foreach ( array( '.local', '.test', '.localhost', '.dev', '.example' ) as $tld ) {
			if ( substr( $host, -strlen( $tld ) ) === $tld ) {
				return true;
			}
		}
		// Private IP ranges.
		if ( filter_var( $host, FILTER_VALIDATE_IP ) && ! filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			return true;
		}
		return false;
	}

	/**
	 * Build a finding row.
	 *
	 * @param string $id       Stable identifier.
	 * @param int    $severity 1 medium, 2 high.
	 * @param string $message  What is wrong.
	 * @param string $fix      What to do about it.
	 * @param bool   $scored   Whether this finding moves the posture score.
	 *                         False for environment/maintenance advice.
	 * @return array
	 */
	private function finding( $id, $severity, $message, $fix, $scored = true ) {
		return array(
			'id'       => $id,
			'severity' => (int) $severity,
			'message'  => $message,
			'fix'      => $fix,
			'scored'   => (bool) $scored,
		);
	}
}
