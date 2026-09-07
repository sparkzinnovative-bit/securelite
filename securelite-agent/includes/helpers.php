<?php
/**
 * Global helper functions.
 *
 * @package SecureLite
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Best-effort real client IP, respecting a configurable trusted-proxy setting.
 * Defaults to REMOTE_ADDR (the only value an attacker cannot spoof without
 * controlling the network path). Proxy headers are only honored when the admin
 * explicitly opts in, to avoid IP-spoofing of lockouts.
 *
 * @return string
 */
function securelite_client_ip() {
	$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? wp_unslash( $_SERVER['REMOTE_ADDR'] ) : '';
	$opts   = get_option( 'securelite_settings', array() );

	if ( ! empty( $opts['behind_proxy'] ) ) {
		foreach ( array( 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP' ) as $header ) {
			if ( ! empty( $_SERVER[ $header ] ) ) {
				$value = wp_unslash( $_SERVER[ $header ] );
				$parts = explode( ',', $value );
				$ip    = trim( $parts[0] );
				if ( filter_var( $ip, FILTER_VALIDATE_IP ) ) {
					return $ip;
				}
			}
		}
	}

	return filter_var( $remote, FILTER_VALIDATE_IP ) ? $remote : '0.0.0.0';
}

/**
 * Current request user-agent (sanitized, truncated).
 *
 * @return string
 */
function securelite_user_agent() {
	$ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) : '';
	return substr( sanitize_text_field( $ua ), 0, 255 );
}

/**
 * Read a single setting with default.
 *
 * @param string $key     Setting key.
 * @param mixed  $default Default value.
 * @return mixed
 */
function securelite_setting( $key, $default = null ) {
	$opts = get_option( 'securelite_settings', array() );
	return isset( $opts[ $key ] ) ? $opts[ $key ] : $default;
}

/**
 * The trusted-IP allowlist: the saved setting, plus anything defined in
 * wp-config.php as SECURELITE_ALLOW_IP (comma- or whitespace-separated).
 *
 * The constant is the escape hatch. An admin who has locked themselves out
 * cannot reach the settings screen to add their IP, but they can almost always
 * edit wp-config.php — so this works with file access alone, no database.
 *
 * @return array<int,string> IPs and/or CIDR ranges.
 */
function securelite_allowlist() {
	$raw = (string) securelite_setting( 'allowlist_ips', '' );

	if ( defined( 'SECURELITE_ALLOW_IP' ) && SECURELITE_ALLOW_IP ) {
		$raw .= "\n" . (string) SECURELITE_ALLOW_IP;
	}

	$out = array();
	foreach ( preg_split( '/[\s,]+/', $raw ) as $entry ) {
		$entry = trim( (string) $entry );
		if ( '' !== $entry ) {
			$out[] = $entry;
		}
	}

	// Bounded: this runs on every request that reaches the limiter.
	return array_slice( array_values( array_unique( $out ) ), 0, 100 );
}

/**
 * Is this IP trusted?
 *
 * Trusted IPs are exempt from the brute-force lockout and the rate limiter.
 * Deliberately NOT the firewall: allowlisting an office IP should not hand an
 * unfiltered path to every machine behind that NAT, and logged-in
 * administrators already bypass the WAF via Firewall::should_bypass().
 *
 * @param string|null $ip IP to test, or null for the current client.
 * @return bool
 */
function securelite_ip_allowed( $ip = null ) {
	$ip = ( null === $ip ) ? securelite_client_ip() : (string) $ip;

	if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
		return false;
	}

	foreach ( securelite_allowlist() as $entry ) {
		if ( securelite_ip_in_range( $ip, $entry ) ) {
			return true;
		}
	}
	return false;
}

/**
 * Is this a well-formed allowlist entry (exact IP, or CIDR with sane bits)?
 * Used at save time so a typo is rejected rather than stored as dead trust.
 *
 * @param string $entry Candidate entry.
 * @return bool
 */
function securelite_valid_ip_entry( $entry ) {
	$entry = trim( (string) $entry );
	if ( '' === $entry ) {
		return false;
	}

	if ( false === strpos( $entry, '/' ) ) {
		return (bool) filter_var( $entry, FILTER_VALIDATE_IP );
	}

	list( $subnet, $bits ) = explode( '/', $entry, 2 );
	$subnet = trim( $subnet );
	$bits   = trim( $bits );

	if ( ! ctype_digit( $bits ) || ! filter_var( $subnet, FILTER_VALIDATE_IP ) ) {
		return false;
	}

	$max  = filter_var( $subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ? 128 : 32;
	$bits = (int) $bits;

	// "/0" is rejected — it would trust every address on the internet.
	return ( $bits >= 1 && $bits <= $max );
}

/**
 * Match an IP against one allowlist entry — an exact address, or a CIDR range
 * (IPv4 or IPv6). Comparison is done on packed bytes so both families work
 * through the same path.
 *
 * @param string $ip    Validated IP address.
 * @param string $entry Allowlist entry.
 * @return bool
 */
function securelite_ip_in_range( $ip, $entry ) {
	if ( false === strpos( $entry, '/' ) ) {
		return 0 === strcasecmp( $ip, $entry );
	}

	list( $subnet, $bits ) = explode( '/', $entry, 2 );

	if ( '' === trim( $bits ) || ! ctype_digit( trim( $bits ) ) ) {
		return false;
	}
	$bits = (int) trim( $bits );

	$ip_packed = @inet_pton( $ip );          // phpcs:ignore
	$sn_packed = @inet_pton( trim( $subnet ) ); // phpcs:ignore

	// Both must parse, and both must be the same family (4 vs 16 bytes).
	if ( false === $ip_packed || false === $sn_packed || strlen( $ip_packed ) !== strlen( $sn_packed ) ) {
		return false;
	}

	$max = strlen( $ip_packed ) * 8;
	if ( $bits < 0 || $bits > $max ) {
		return false;
	}
	if ( 0 === $bits ) {
		return false; // "/0" would trust the whole internet — never honor it.
	}

	$whole_bytes = intdiv( $bits, 8 );
	$rem_bits    = $bits % 8;

	if ( $whole_bytes > 0 && substr( $ip_packed, 0, $whole_bytes ) !== substr( $sn_packed, 0, $whole_bytes ) ) {
		return false;
	}
	if ( 0 === $rem_bits ) {
		return true;
	}

	$mask = chr( ( 0xFF << ( 8 - $rem_bits ) ) & 0xFF );
	return ( $ip_packed[ $whole_bytes ] & $mask ) === ( $sn_packed[ $whole_bytes ] & $mask );
}
