<?php
/**
 * Support — self-help, a copyable system report, and the site's configured
 * support contact.
 *
 * The system report is the point of this screen. A support request that arrives
 * with versions, active protections, last scan results and any conflicting
 * security plugin already attached is diagnosable on the first reply instead of
 * the fifth. It is read-only, contains nothing an administrator cannot already
 * see, and deliberately omits the trusted-IP list and any usernames. The one
 * address it does print is the reader's own, because "why am I not being locked
 * out?" is almost always answered by looking at it.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Support {

	/**
	 * Plugin folders whose presence alongside SecureLite is worth knowing about.
	 * Two security plugins writing wp-config.php or .htaccess is a real source of
	 * "my setting does nothing" reports, so the report names them up front.
	 */
	const KNOWN_SECURITY_SLUGS = array(
		'wordfence'                            => 'Wordfence',
		'better-wp-security'                   => 'Solid Security',
		'ithemes-security-pro'                 => 'Solid Security Pro',
		'sucuri-scanner'                       => 'Sucuri',
		'all-in-one-wp-security-and-firewall'  => 'All In One WP Security',
		'wp-cerber'                            => 'Cerber Security',
		'ninjafirewall'                        => 'NinjaFirewall',
		'defender-security'                    => 'Defender',
		'sg-security'                          => 'SiteGround Security',
		'kadence-security'                     => 'Kadence Security',
		'limit-login-attempts-reloaded'        => 'Limit Login Attempts Reloaded',
		'wps-hide-login'                       => 'WPS Hide Login',
		'two-factor'                           => 'Two Factor',
		'malcare-security'                     => 'MalCare',
	);

	public function hooks() {
		// Priority 99 so this lands last in the submenu.
		add_action( 'admin_menu', array( $this, 'menu' ), 99 );
	}

	public function menu() {
		add_submenu_page(
			'securelite',
			__( 'Support', 'securelite-wp-security' ),
			__( 'Support', 'securelite-wp-security' ),
			'manage_options',
			'securelite-support',
			array( $this, 'render' )
		);
	}

	public function render() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		require SECURELITE_DIR . 'admin/views/support.php';
	}

	/* ------------------------------------------------------------- contact */

	/**
	 * The support contact configured for this site, if any.
	 *
	 * Empty on a fresh install by design: the shipped plugin carries no
	 * promotion. An agency running SecureLite for clients fills this in so their
	 * own details appear on the sites they look after.
	 *
	 * @return array{name:string,link:string,note:string}|null
	 */
	public function contact() {
		$name = trim( (string) securelite_setting( 'support_name', '' ) );
		$link = trim( (string) securelite_setting( 'support_link', '' ) );
		$note = trim( (string) securelite_setting( 'support_note', '' ) );

		if ( '' === $name && '' === $link ) {
			return null;
		}

		return array(
			'name' => $name,
			'link' => $link,
			'note' => $note,
		);
	}

	/**
	 * Turn a configured contact link into something clickable, whether it was
	 * entered as a URL or an email address.
	 *
	 * @param string $link Raw setting value.
	 * @return string Safe href, or '' when it is neither.
	 */
	public function contact_href( $link ) {
		$link = trim( (string) $link );
		if ( '' === $link ) {
			return '';
		}
		if ( is_email( $link ) ) {
			return 'mailto:' . sanitize_email( $link );
		}
		$url = esc_url_raw( $link );
		return $url ? $url : '';
	}

	/* -------------------------------------------------------------- report */

	/**
	 * Build the copyable system report.
	 *
	 * @return string Plain text.
	 */
	public function system_report() {
		global $wp_version;

		$o    = get_option( 'securelite_settings', array() );
		$get  = function ( $k, $d = '' ) use ( $o ) {
			return isset( $o[ $k ] ) ? $o[ $k ] : $d;
		};
		$flag = function ( $v ) {
			return ! empty( $v ) ? 'on' : 'off';
		};

		$lines = array();
		$lines[] = '### SecureLite system report';
		$lines[] = 'Generated: ' . gmdate( 'Y-m-d H:i' ) . ' UTC';
		$lines[] = '';

		$lines[] = '## Environment';
		$lines[] = 'Site URL:        ' . home_url( '/' );
		$lines[] = 'SecureLite:      ' . ( defined( 'SECURELITE_VERSION' ) ? SECURELITE_VERSION : 'unknown' );
		$lines[] = 'WordPress:       ' . ( isset( $wp_version ) ? $wp_version : 'unknown' );
		$lines[] = 'PHP:             ' . PHP_VERSION;
		$lines[] = 'Server:          ' . ( isset( $_SERVER['SERVER_SOFTWARE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) : 'unknown' );
		$lines[] = 'Multisite:       ' . ( is_multisite() ? 'yes' : 'no' );
		$lines[] = 'GD / Imagick:    ' . ( extension_loaded( 'gd' ) ? 'gd' : '-' ) . ' / ' . ( extension_loaded( 'imagick' ) ? 'imagick' : '-' );
		$lines[] = '';

		$lines[] = '## Protections';
		$lines[] = 'Agent enabled:   ' . $flag( $get( 'enabled', 1 ) );
		$lines[] = 'Firewall:        ' . $flag( $get( 'firewall' ) ) . ' (' . ( 'block' === $get( 'firewall_mode', 'monitor' ) ? 'block' : 'monitor' ) . ')';
		$lines[] = 'Rate limiting:   ' . $flag( $get( 'rate_limit' ) ) . ' (' . ( 'block' === $get( 'rate_mode', 'monitor' ) ? 'block' : 'monitor' ) . ', ' . (int) $get( 'rate_max', 240 ) . '/' . (int) $get( 'rate_window', 60 ) . 's)';
		$lines[] = 'Login lockout:   ' . $flag( $get( 'login_protection' ) ) . ' (' . (int) $get( 'max_attempts', 5 ) . ' attempts, ' . (int) $get( 'lockout_minutes', 15 ) . ' min)';
		$lines[] = 'Two-factor:      ' . $flag( $get( 'two_factor' ) );
		$lines[] = 'Hide login:      ' . $flag( $get( 'hide_login' ) );
		$lines[] = 'Block XML-RPC:   ' . $flag( $get( 'block_xmlrpc' ) );
		$lines[] = 'Block user enum: ' . $flag( $get( 'disable_user_enum' ) );
		$lines[] = 'Malware scan:    ' . $flag( $get( 'malware_scan' ) );
		$lines[] = 'File integrity:  ' . $flag( $get( 'file_integrity' ) );

		// Count only — the addresses themselves stay out of a pasteable report.
		$allow = function_exists( 'securelite_allowlist' ) ? securelite_allowlist() : array();
		$lines[] = 'Trusted IPs:     ' . count( $allow ) . ' configured';
		$lines[] = '';

		$lines[] = '## Results';

		$vp = State::get( 'verification_passed', null );
		$vt = State::get( 'verification_total', null );
		$vs = (int) State::get( 'verification_skipped', 0 );
		$va = State::get( 'verification_at', null );
		if ( null !== $vt ) {
			$lines[] = 'Verification:    ' . (int) $vp . '/' . (int) $vt
				. ( $vs ? ' (' . $vs . ' skipped)' : '' )
				. ( $va ? ', ' . gmdate( 'Y-m-d H:i', (int) $va ) . ' UTC' : '' );
		} else {
			$lines[] = 'Verification:    never run';
		}

		$findings = State::get( 'malware_findings', array() );
		$scanned  = State::get( 'malware_scanned_at', null );
		$lines[]  = 'Malware scan:    ' . ( $scanned ? gmdate( 'Y-m-d H:i', (int) $scanned ) . ' UTC' : 'never run' )
			. ', ' . ( is_array( $findings ) ? count( $findings ) : 0 ) . ' findings';

		$score = State::get( 'posture_score', null );
		$lines[] = 'Posture score:   ' . ( null === $score ? 'not scanned' : (int) $score . '/100' );
		$lines[] = '';

		$lines[] = '## Lockout state';
		foreach ( $this->lockout_lines() as $line ) {
			$lines[] = $line;
		}
		$lines[] = '';

		$lines[] = '## Environment notes';

		// The exact conflict class that cost an evening: another plugin owning a
		// constant SecureLite also manages.
		if ( defined( 'DISALLOW_FILE_EDIT' ) ) {
			$lines[] = 'DISALLOW_FILE_EDIT is defined (' . ( DISALLOW_FILE_EDIT ? 'true' : 'false' ) . ')';
		} else {
			$lines[] = 'DISALLOW_FILE_EDIT is not defined';
		}
		$lines[] = 'SECURELITE_ALLOW_IP: ' . ( defined( 'SECURELITE_ALLOW_IP' ) ? 'set in wp-config' : 'not set' );

		$others = $this->other_security_plugins();
		$lines[] = 'Other security plugins active: ' . ( empty( $others ) ? 'none detected' : implode( ', ', $others ) );

		return implode( "\n", $lines );
	}

	/* ------------------------------------------------------------- lockout */

	/**
	 * The lockout section.
	 *
	 * Every remote diagnosis of "it isn't locking me out" comes down to one of
	 * five things, and none of them are visible from the outside: the address is
	 * trusted, login protection is off, the counter is below the threshold, the
	 * window rolled over between attempts, or another plugin answered the login
	 * before SecureLite got a look. This prints all five so the answer is in the
	 * first message rather than the fifth.
	 *
	 * @return string[]
	 */
	private function lockout_lines() {
		$enf  = new Enforcer();
		$user = wp_get_current_user();
		$snap = $enf->lockout_snapshot( null, ( $user && $user->exists() ) ? $user->user_login : '' );

		$out = array();

		$out[] = 'Login protection: ' . ( $snap['enabled'] ? 'on' : 'OFF — no failed login is being counted' );
		$out[] = 'Your address:     ' . $snap['ip'] . ( $snap['trusted'] ? '  [TRUSTED]' : '' );

		if ( $snap['trusted'] ) {
			$out[] = '                  Trusted addresses are never locked out. This is the';
			$out[] = '                  usual reason the lockout appears not to work while testing.';
		}

		$out[] = 'Thresholds:       ' . $snap['max'] . ' failed logins, or ' . $snap['totp_max'] . ' wrong 2FA codes, within ' . $snap['window'] . ' min';
		$out[] = 'Lock duration:    ' . $snap['window'] . ' min by address, ' . $snap['user_lock'] . ' min by account (capped)';

		$out[] = 'This address:     ' . $this->counter_line( $snap['ip_count'], $snap['max'] );
		$out[] = 'Your own account: ' . ( null === $snap['user'] ? 'not signed in' : $this->counter_line( $snap['user'], $snap['max'] ) );
		$out[] = 'Wrong 2FA codes:  ' . $this->counter_line( $snap['totp'], $snap['totp_max'] );

		// A guess at "admin" counts double, so the arithmetic surprises people.
		$out[] = 'Note:             guesses at "admin" or "administrator" count double.';

		$chain = $this->authenticate_chain();
		$out[] = 'Login handled by: ' . ( empty( $chain ) ? 'unknown' : implode( ', ', $chain ) );
		$out[] = '                  Listed in the order they run. Anything before securelite-wp-security';
		$out[] = '                  can answer the login first, and SecureLite never sees it.';

		return $out;
	}

	/**
	 * One counter, in words.
	 *
	 * @param array $c   Counter from Enforcer::lockout_snapshot().
	 * @param int   $max Threshold it is measured against.
	 * @return string
	 */
	private function counter_line( $c, $max ) {
		if ( empty( $c['exists'] ) ) {
			return 'no failures recorded';
		}

		$text = (int) $c['count'] . ' of ' . (int) $max;

		if ( ! empty( $c['locked'] ) ) {
			return $text . ' — LOCKED until ' . gmdate( 'Y-m-d H:i', (int) $c['until'] ) . ' UTC';
		}

		if ( ! empty( $c['first'] ) ) {
			$text .= ', window opened ' . gmdate( 'Y-m-d H:i', (int) $c['first'] ) . ' UTC';
		}

		return $text . ', not locked';
	}

	/**
	 * Which plugins have a hand in authentication, in the order they run.
	 *
	 * Two security plugins on the `authenticate` filter is the quiet cause of
	 * half the "my lockout does nothing" reports: whichever runs first can
	 * return a WP_Error, and the rest of the chain is never consulted.
	 *
	 * @return string[] e.g. array( '5 securelite-wp-security', '10 better-wp-security' ).
	 */
	private function authenticate_chain() {
		global $wp_filter;

		if ( ! isset( $wp_filter['authenticate'] ) || ! isset( $wp_filter['authenticate']->callbacks ) ) {
			return array();
		}

		$callbacks = $wp_filter['authenticate']->callbacks;
		ksort( $callbacks, SORT_NUMERIC );

		$out = array();
		foreach ( $callbacks as $priority => $registered ) {
			$origins = array();
			foreach ( $registered as $entry ) {
				$origin = $this->callback_origin( isset( $entry['function'] ) ? $entry['function'] : null );
				if ( '' !== $origin ) {
					$origins[ $origin ] = true;
				}
			}
			foreach ( array_keys( $origins ) as $origin ) {
				$out[] = (int) $priority . ' ' . $origin;
			}
		}

		return $out;
	}

	/**
	 * Where a callable was defined, as a plugin slug or a coarse label.
	 *
	 * Reflection on a third-party callable can throw for reasons that are none
	 * of our business, so every failure degrades to 'unknown' rather than
	 * taking the support screen down with it.
	 *
	 * @param callable|null $callback Registered callable.
	 * @return string
	 */
	private function callback_origin( $callback ) {
		if ( null === $callback ) {
			return '';
		}

		$file = '';

		try {
			if ( is_string( $callback ) && false !== strpos( $callback, '::' ) ) {
				list( $class, $method ) = explode( '::', $callback, 2 );
				$ref  = new \ReflectionMethod( $class, $method );
				$file = (string) $ref->getFileName();
			} elseif ( is_string( $callback ) ) {
				$ref = new \ReflectionFunction( $callback );
				if ( $ref->isInternal() ) {
					return 'php';
				}
				$file = (string) $ref->getFileName();
			} elseif ( $callback instanceof \Closure ) {
				$ref  = new \ReflectionFunction( $callback );
				$file = (string) $ref->getFileName();
			} elseif ( is_array( $callback ) && 2 === count( $callback ) ) {
				$ref  = new \ReflectionMethod( $callback[0], $callback[1] );
				$file = (string) $ref->getFileName();
			} elseif ( is_object( $callback ) && method_exists( $callback, '__invoke' ) ) {
				$ref  = new \ReflectionMethod( $callback, '__invoke' );
				$file = (string) $ref->getFileName();
			}
		} catch ( \Throwable $e ) {
			return 'unknown';
		}

		if ( '' === $file ) {
			return 'unknown';
		}

		$file = wp_normalize_path( $file );

		if ( defined( 'WPMU_PLUGIN_DIR' ) && 0 === strpos( $file, wp_normalize_path( WPMU_PLUGIN_DIR ) ) ) {
			return 'mu-plugin';
		}

		if ( defined( 'WP_PLUGIN_DIR' ) ) {
			$plugins = trailingslashit( wp_normalize_path( WP_PLUGIN_DIR ) );
			if ( 0 === strpos( $file, $plugins ) ) {
				$slug = strtok( substr( $file, strlen( $plugins ) ), '/' );
				return $slug ? $slug : 'plugin';
			}
		}

		$themes = wp_normalize_path( get_theme_root() );
		if ( '' !== $themes && 0 === strpos( $file, $themes ) ) {
			return 'theme';
		}

		if ( 0 === strpos( $file, wp_normalize_path( ABSPATH ) ) ) {
			return 'wordpress';
		}

		return 'unknown';
	}

	/**
	 * Other active security plugins, by display name.
	 *
	 * @return string[]
	 */
	private function other_security_plugins() {
		$active = (array) get_option( 'active_plugins', array() );

		if ( is_multisite() ) {
			$active = array_merge( $active, array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) );
		}

		$found = array();
		foreach ( $active as $file ) {
			$slug = strtok( (string) $file, '/' );
			if ( isset( self::KNOWN_SECURITY_SLUGS[ $slug ] ) ) {
				$found[] = self::KNOWN_SECURITY_SLUGS[ $slug ];
			}
		}

		return array_values( array_unique( $found ) );
	}
}
