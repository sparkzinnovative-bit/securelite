<?php
/**
 * Support — self-help, a copyable system report, and the site's configured
 * support contact.
 *
 * The system report is the point of this screen. A support request that arrives
 * with versions, active protections, last scan results and any conflicting
 * security plugin already attached is diagnosable on the first reply instead of
 * the fifth. It is read-only, contains nothing an administrator cannot already
 * see, and deliberately omits the trusted-IP list and any usernames.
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
			__( 'Support', 'securelite-agent' ),
			__( 'Support', 'securelite-agent' ),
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
		$lines[] = 'Rate limiting:   ' . $flag( $get( 'rate_limit' ) ) . ' (' . ( 'monitor' === $get( 'rate_mode', 'block' ) ? 'monitor' : 'block' ) . ', ' . (int) $get( 'rate_max', 120 ) . '/' . (int) $get( 'rate_window', 60 ) . 's)';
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
