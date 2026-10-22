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
			__( 'Support', 'securelite-security' ),
			__( 'Support', 'securelite-security' ),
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

	/* ---------------------------------------------------------- help lines */

	/** Tags allowed in a help line. */
	const HELP_KSES = array( 'a' => array( 'href' => true, 'target' => true, 'rel' => true ) );

	/** PixelGravitas pages, one per kind of problem. */
	const HELP_PAGES = array(
		'malware' => 'https://pixelgravitas.com/website-maintenance/malware-removal/',
		'server'  => 'https://pixelgravitas.com/website-security/',
	);

	/**
	 * One or two plain lines offering hands-on help, shown only where the
	 * person is already looking at a problem: malware findings, a failed check
	 * the plugin cannot fix itself, and the Support screen.
	 *
	 * When the site has a support contact (an agency looking after it), the
	 * line points to them instead, never to PixelGravitas. Nothing is sent
	 * anywhere; it is an ordinary link the person may choose to open.
	 *
	 * @param string $context 'malware', 'server' or 'support'.
	 * @return string Safe HTML, or '' when there is nothing to add.
	 */
	public static function help_line( $context ) {
		$self    = new self();
		$contact = $self->contact();

		if ( $contact ) {
			if ( 'support' === $context ) {
				return ''; // The Support screen already leads with the contact.
			}
			$href = $self->contact_href( $contact['link'] );
			$name = '' !== $contact['name'] ? $contact['name'] : __( 'the person who looks after this site', 'securelite-security' );
			$who  = '' !== $href ? self::help_anchor( $href, $name ) : esc_html( $name );
			/* translators: %s: name of the person or agency who looks after the site, linked */
			return sprintf( esc_html__( 'If you are unsure what to do next, contact %s.', 'securelite-security' ), $who );
		}

		$malware = self::help_anchor( self::help_url( 'malware', $context ), __( 'malware removal service', 'securelite-security' ) );
		$server  = self::help_anchor( self::help_url( 'server', $context ), __( 'server hardening', 'securelite-security' ) );

		switch ( $context ) {
			case 'malware':
				/* translators: %s: linked words "malware removal service" */
				return sprintf( esc_html__( 'If you are unsure how to identify or remove malware, you can book a %s with the PixelGravitas security team.', 'securelite-security' ), $malware );
			case 'server':
				/* translators: %s: linked words "server hardening" */
				return sprintf( esc_html__( 'This needs a change on the web server. If you would rather not make it yourself, you can book %s with the PixelGravitas security team.', 'securelite-security' ), $server );
			case 'support':
				/* translators: 1: linked words "malware removal service", 2: linked words "server hardening" */
				return sprintf( esc_html__( 'Need hands-on help? SecureLite is made by PixelGravitas. You can book a %1$s or %2$s with our security team.', 'securelite-security' ), $malware, $server );
		}
		return '';
	}

	/** The issue each kind of help pre-selects in the PixelGravitas form. */
	const HELP_NEED = array(
		'malware' => 'security',
		'server'  => 'security',
	);

	/**
	 * PixelGravitas page for a kind of problem, opened straight at its short
	 * request form (#final) with the matching issue pre-selected, and tagged
	 * with where the link was shown so we can tell which help line is useful.
	 * The tag names the screen only — nothing about the site.
	 *
	 * @param string $page    Key of HELP_PAGES.
	 * @param string $context Where the link appears.
	 * @return string
	 */
	private static function help_url( $page, $context ) {
		return add_query_arg(
			array(
				'utm_source'   => 'securelite',
				'utm_medium'   => 'plugin',
				'utm_campaign' => sanitize_key( $context ),
				'need'         => self::HELP_NEED[ $page ],
			),
			self::HELP_PAGES[ $page ]
		) . '#final';
	}

	/**
	 * An outbound link that opens in a new tab.
	 *
	 * @param string $href URL.
	 * @param string $text Link text.
	 * @return string
	 */
	private static function help_anchor( $href, $text ) {
		return '<a href="' . esc_url( $href ) . '" target="_blank" rel="noopener noreferrer">' . esc_html( $text ) . '</a>';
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
		$lines[] = 'Firewall:        ' . $flag( $get( 'firewall' ) ) . ' (' . ( 'block' === $get( 'firewall_mode', 'block' ) ? 'block' : 'monitor' ) . ')';
		$lines[] = 'Rate limiting:   ' . $flag( $get( 'rate_limit' ) ) . ' (' . ( 'block' === $get( 'rate_mode', 'block' ) ? 'block' : 'monitor' ) . ', ' . (int) $get( 'rate_max', 240 ) . '/' . (int) $get( 'rate_window', 60 ) . 's)';
		$lines[] = 'Login lockout:   ' . $flag( $get( 'login_protection' ) ) . ' (' . (int) $get( 'max_attempts', 5 ) . ' attempts, ' . (int) $get( 'lockout_minutes', 15 ) . ' min)';
		$lines[] = 'Two-factor:      ' . $flag( $get( 'two_factor' ) );
		$lines[] = 'Hide login:      ' . $flag( $get( 'hide_login' ) );
		$lines[] = 'Protect XML-RPC: ' . $flag( $get( 'block_xmlrpc' ) );
		$lines[] = 'Comment shield:  ' . $flag( $get( 'comment_shield', 1 ) ) . ' (' . (int) $get( 'comment_limit', 5 ) . '/hour per address, form ' . ( get_option( 'securelite_comment_form_seen' ) ? 'seen' : 'not seen yet' ) . ')';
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

		$lines[] = '## Notifications';
		$lines[] = 'Mode:            ' . ( new Notifier() )->mode();
		foreach ( ( new Notifier() )->status_lines(
			function ( $t ) {
				return gmdate( 'Y-m-d H:i', $t ) . ' UTC';
			}
		) as $line ) {
			$lines[] = $line;
		}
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
		$out[] = '                  Listed in the order they run. Anything before securelite-security';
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
	 * @return string[] e.g. array( '5 securelite-security', '10 better-wp-security' ).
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

		if ( Paths::is_inside( $file, Paths::mu_plugins() ) ) {
			return 'mu-plugin';
		}

		$plugins = Paths::plugins();
		if ( Paths::is_inside( $file, $plugins ) ) {
			$slug = strtok( substr( $file, strlen( $plugins ) ), '/' );
			return $slug ? $slug : 'plugin';
		}

		if ( Paths::is_inside( $file, get_theme_root() ) ) {
			return 'theme';
		}

		if ( Paths::is_inside( $file, Paths::wordpress() ) ) {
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
