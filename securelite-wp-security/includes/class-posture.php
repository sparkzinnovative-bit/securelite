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
			$findings[] = $this->finding( 'file_edit', 2, __( 'Built-in theme/plugin file editor is enabled.', 'securelite-wp-security' ), __( 'Add define(\'DISALLOW_FILE_EDIT\', true); to wp-config.php.', 'securelite-wp-security' ) );
		}

		// 2. Debug display on in production.
		if ( defined( 'WP_DEBUG' ) && WP_DEBUG && defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY ) {
			$findings[] = $this->finding( 'debug_display', 2, __( 'WP_DEBUG_DISPLAY is on — errors may leak to visitors.', 'securelite-wp-security' ), __( 'Set WP_DEBUG_DISPLAY to false on production.', 'securelite-wp-security' ) );
		}

		// 3. Default 'admin' username exists.
		if ( username_exists( 'admin' ) ) {
			$findings[] = $this->finding( 'admin_user', 1, __( 'A user named "admin" exists — a common brute-force target.', 'securelite-wp-security' ), __( 'Create a new admin with a unique name and remove "admin".', 'securelite-wp-security' ) );
		}

		// 4. XML-RPC reachable (and not blocked by us).
		if ( ! securelite_setting( 'block_xmlrpc' ) ) {
			$findings[] = $this->finding( 'xmlrpc', 1, __( 'XML-RPC is enabled and can be abused for amplification attacks.', 'securelite-wp-security' ), __( 'Enable XML-RPC blocking in SecureLite settings.', 'securelite-wp-security' ) );
		}

		// 5. Not served over HTTPS (skipped on local/dev hosts, where http is normal).
		if ( ! is_ssl() && 'https' !== wp_parse_url( home_url(), PHP_URL_SCHEME ) && ! $this->is_local_site() ) {
			$findings[] = $this->finding( 'no_https', 2, __( 'Site does not appear to enforce HTTPS.', 'securelite-wp-security' ), __( 'Install an SSL certificate and force HTTPS.', 'securelite-wp-security' ) );
		}

		// 7. No password policy. Scored, because it is one toggle away — and
		// because a weak administrator password makes every other protection on
		// this list a speed bump rather than a wall.
		if ( empty( securelite_setting( 'password_policy' ) ) ) {
			$findings[] = $this->finding(
				'password_policy',
				2,
				__( 'Weak passwords are not being refused.', 'securelite-wp-security' ),
				__( 'Turn on the password policy in SecureLite settings. WordPress warns about weak passwords but still accepts them.', 'securelite-wp-security' )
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
					_n( '%d administrator account exists.', '%d administrator accounts exist.', $admins['total'], 'securelite-wp-security' ),
					$admins['total']
				),
				__( 'Every administrator is another password that can be the weak one. Demote anyone who does not genuinely need full access.', 'securelite-wp-security' ),
				false
			);
		}

		if ( $admins['dormant'] > 0 ) {
			$findings[] = $this->finding(
				'admin_dormant',
				1,
				sprintf(
					/* translators: %d: number of dormant administrator accounts */
					_n( '%d administrator has not signed in for six months.', '%d administrators have not signed in for six months.', $admins['dormant'], 'securelite-wp-security' ),
					$admins['dormant']
				),
				__( 'An account nobody uses is an account nobody notices being used. Remove it, or drop it to a lower role until it is needed again.', 'securelite-wp-security' ),
				false
			);
		}

		// A1. PHP behind the recommended version. The host usually controls this.
		if ( version_compare( PHP_VERSION, self::PHP_RECOMMENDED, '<' ) ) {
			$findings[] = $this->finding(
				'php_version',
				1,
				sprintf( /* translators: %s: current PHP version */ __( 'PHP %s is behind the currently recommended version.', 'securelite-wp-security' ), PHP_VERSION ),
				sprintf( /* translators: %s: recommended PHP version */ __( 'Ask your host to move this site to PHP %s or newer.', 'securelite-wp-security' ), self::PHP_RECOMMENDED ),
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
					_n( '%d inactive plugin is still installed.', '%d inactive plugins are still installed.', $unused['plugins'], 'securelite-wp-security' ),
					$unused['plugins']
				),
				__( 'Delete plugins you are not using — deactivating leaves the code in place, and it will not be updated.', 'securelite-wp-security' ),
				false
			);
		}

		if ( $unused['themes'] > 0 ) {
			$findings[] = $this->finding(
				'inactive_themes',
				1,
				sprintf(
					/* translators: %d: number of inactive themes */
					_n( '%d inactive theme is still installed.', '%d inactive themes are still installed.', $unused['themes'], 'securelite-wp-security' ),
					$unused['themes']
				),
				__( 'Delete themes you are not using. Your active theme, its parent, and one default fallback are not counted here.', 'securelite-wp-security' ),
				false
			);
		}

		$untrusted = (string) get_transient( 'securelite_proxy_untrusted' );
		if ( '' !== $untrusted && securelite_setting( 'behind_proxy' ) ) {
			$findings[] = $this->finding(
				'proxy_untrusted',
				2,
				sprintf(
					/* translators: %s: IP address the request came from */
					__( 'Proxy mode is on, but requests arrive from %s, which is not a trusted proxy. Forwarded IP headers are being ignored, so lockouts and rate limits may treat many visitors as one address.', 'securelite-wp-security' ),
					$untrusted
				),
				__( 'In Settings → General, turn on the Cloudflare preset if you use Cloudflare, or add your proxy or load balancer address to Trusted proxies.', 'securelite-wp-security' )
			);
		}
		$cf_off = (string) get_transient( 'securelite_proxy_cf_off' );
		if ( '' !== $cf_off && ! securelite_setting( 'behind_proxy' ) ) {
			$findings[] = $this->finding(
				'proxy_cloudflare_off',
				2,
				__( 'Your site is behind Cloudflare, but proxy mode is off. Every visitor appears as a Cloudflare address, so one attacker could get everyone locked out.', 'securelite-wp-security' ),
				__( 'In Settings → General, turn on "Behind a proxy/CDN" and the Cloudflare preset.', 'securelite-wp-security' )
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
		// The connection comes from Cloudflare but proxy mode is off — every
		// visitor appears as a Cloudflare edge address.
		$cf_off = ( ! $on && securelite_ip_in_list( $diag['remote'], securelite_cloudflare_ranges() ) ) ? $diag['remote'] : '';

		foreach ( array( 'securelite_proxy_untrusted' => $untrusted, 'securelite_proxy_cf_off' => $cf_off ) as $key => $value ) {
			$stored = (string) get_transient( $key );
			if ( '' === $value && '' !== $stored ) {
				delete_transient( $key );
			} elseif ( '' !== $value && $stored !== $value ) {
				set_transient( $key, $value, WEEK_IN_SECONDS );
			}
		}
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
