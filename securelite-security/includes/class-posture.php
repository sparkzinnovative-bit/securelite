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

	/**
	 * Critical flaws in PHP itself, with the first fixed version of each
	 * supported line. A security plugin cannot block these (PHP is attacked
	 * before WordPress runs); it can only tell the owner their PHP is missing
	 * the fix. Shipped with each release; SecureLite Cloud keeps the list
	 * current between releases. Hosts sometimes backport a fix without changing
	 * the version number, so the wording is "may be missing", never a verdict.
	 *
	 * Lines older than the oldest listed got no fix from PHP itself.
	 */
	const PHP_ADVISORIES = array(
		array(
			'name'  => 'PHP2Shell',
			'cves'  => 'CVE-2026-109618, CVE-2026-109619',
			'date'  => '2026-10-21',
			'fixed' => array(
				'8.2' => '8.2.35',
				'8.3' => '8.3.36',
				'8.4' => '8.4.27',
				'8.5' => '8.5.12',
			),
		),
	);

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

		// A0. A known critical flaw in this PHP build. Said first, and instead of
		// the general "behind the recommended version" note.
		$php_fix = self::php_advisory_findings( PHP_VERSION );
		foreach ( $php_fix as $f ) {
			$row           = $this->finding( $f['id'], 2, $f['message'], $f['fix'], false );
			$row['urgent'] = true; // Shown on its own, first — not among "when you get the chance".
			$findings[]    = $row;
		}

		// A1. PHP behind the recommended version. The host usually controls this.
		if ( ! $php_fix && version_compare( PHP_VERSION, self::PHP_RECOMMENDED, '<' ) ) {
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
	/**
	 * Which listed PHP flaws this PHP version may be missing the fix for.
	 *
	 * @param string $version PHP version, e.g. "8.3.35".
	 * @return array<int,array{id:string,message:string,fix:string}>
	 */
	public static function php_advisory_findings( $version ) {
		if ( ! preg_match( '/^(\d+)\.(\d+)\.(\d+)/', (string) $version, $m ) ) {
			return array();
		}
		$line = $m[1] . '.' . $m[2];
		$ver  = $m[1] . '.' . $m[2] . '.' . $m[3];
		$out  = array();
		foreach ( self::PHP_ADVISORIES as $adv ) {
			$lines  = array_keys( $adv['fixed'] );
			$oldest = $lines[0];
			$id     = 'php_advisory_' . sanitize_key( strtolower( $adv['name'] ) );
			if ( isset( $adv['fixed'][ $line ] ) ) {
				if ( version_compare( $ver, $adv['fixed'][ $line ], '<' ) ) {
					$out[] = array(
						'id'      => $id,
						'message' => sprintf(
							/* translators: 1: PHP version, 2: flaw name, 3: CVE numbers */
							__( 'Your PHP %1$s may be missing the fix for %2$s (%3$s), a critical flaw in PHP itself that lets attackers take over the server. No WordPress plugin can block it.', 'securelite-security' ),
							$ver,
							$adv['name'],
							$adv['cves']
						),
						'fix'     => sprintf(
							/* translators: 1: first fixed version, 2: PHP version line */
							__( 'Ask your host to update PHP to %1$s or newer, or to confirm their %2$s build already includes the fix. If your hosting panel lets you choose the PHP version, a newer line also works once it shows the fixed version.', 'securelite-security' ),
							$adv['fixed'][ $line ],
							$line
						),
					);
				}
			} elseif ( version_compare( $line, $oldest, '<' ) ) {
				$out[] = array(
					'id'      => $id,
					'message' => sprintf(
						/* translators: 1: PHP version, 2: flaw name, 3: CVE numbers, 4: oldest fixed line */
						__( 'Your PHP %1$s no longer gets security fixes from PHP itself. %2$s (%3$s), a critical flaw that lets attackers take over the server, was fixed only for PHP %4$s and newer. No WordPress plugin can block it.', 'securelite-security' ),
						$ver,
						$adv['name'],
						$adv['cves'],
						$oldest
					),
					'fix'     => __( 'Ask your host whether their build includes the fix, and move the site to a supported PHP version (8.3 or newer) as soon as you can.', 'securelite-security' ),
				);
			}
		}
		return $out;
	}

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
