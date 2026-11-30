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
 * The real client IP.
 *
 * REMOTE_ADDR is the only value an attacker cannot forge — it is the address
 * that actually opened the connection. Forwarded headers (X-Forwarded-For,
 * CF-Connecting-IP, X-Real-IP) are plain request headers that anyone can send.
 *
 * So even with "Behind a proxy/CDN" switched on, a forwarded header is only
 * believed when the connection itself came from a proxy we trust: a private or
 * loopback address (a reverse proxy or load balancer on the same network), a
 * Cloudflare edge when the Cloudflare preset is on, or an address the owner
 * listed. A request that reaches the server directly with a forged header gets
 * its REMOTE_ADDR — the lockout, rate limiter and allowlist all key on the
 * attacker's real address, not on whatever they typed.
 *
 * X-Forwarded-For is read right to left, skipping trusted hops, because each
 * proxy APPENDS the address it received from. The leftmost entry is whatever
 * the client claimed and is never trusted on its own.
 *
 * @return string
 */
function securelite_client_ip() {
	$simulated = securelite_simulated_ip();
	if ( null !== $simulated ) {
		return $simulated;
	}
	$diag = securelite_ip_diagnostic();
	return $diag['ip'];
}

/**
 * The visitor an address belongs to, for counting limits and lockouts.
 *
 * An IPv4 address is one connection, so it counts on its own. An IPv6
 * connection is normally given a whole /64 block (the first four groups), and
 * devices change the rest by themselves, often daily, for privacy. A bot can
 * use a fresh address from its block for every request, so limits counted per
 * full IPv6 address would never be reached. Limits and lockouts therefore
 * count per /64; the security log still records the full address.
 *
 * IPv4 written in IPv6 form (::ffff:203.0.113.5) is IPv4.
 *
 * @param string $ip Address.
 * @return string The IPv4 address, or the IPv6 block as "2001:db8:1:2::/64".
 */
function securelite_ip_bucket( $ip ) {
	$ip = (string) $ip;
	if ( false === strpos( $ip, ':' ) ) {
		return $ip;
	}
	$bin = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- an invalid address simply counts as itself.
	if ( false === $bin || 16 !== strlen( $bin ) ) {
		return $ip;
	}
	if ( str_repeat( "\0", 10 ) . "\xff\xff" === substr( $bin, 0, 12 ) ) {
		return (string) inet_ntop( substr( $bin, 12 ) );
	}
	return inet_ntop( substr( $bin, 0, 8 ) . str_repeat( "\0", 8 ) ) . '/64';
}

/**
 * Is the visitor hidden behind a proxy SecureLite cannot see past?
 *
 * True when the connection comes from a private or local network address (a
 * proxy or load balancer run by the host) with a forwarded-address header,
 * and SecureLite has not been told to trust it. Every visitor then shares
 * that one address, so limits counted per address (rate limiting, comments
 * an hour) would add up everyone's visits: they are not applied. A visitor
 * cannot cause this: their connection would have to come from inside the
 * host's own network. Turning on "Behind a proxy/CDN" fixes it.
 *
 * @return bool
 */
function securelite_ip_is_shared() {
	if ( null !== securelite_simulated_ip() ) {
		return false;
	}
	$diag = securelite_ip_diagnostic();
	if ( 'REMOTE_ADDR' !== $diag['source'] || ! $diag['forwarded'] ) {
		return false;
	}
	return false === filter_var( $diag['remote'], FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
}

/**
 * The address Attack Simulation's in-process login test runs as.
 *
 * When a host firewall stops the simulation's test logins before WordPress
 * sees them, the brute-force check runs SecureLite's lockout inside the
 * current admin request instead. Every lockout counter, trusted-IP check and
 * logged event keys on securelite_client_ip(), and in that request the client
 * is the administrator. Running the test as the administrator would lock them
 * out of their own site, so for the length of the test the client address is
 * a reserved documentation address (192.0.2.0/24, RFC 5737) that no real
 * visitor can have.
 *
 * Only PHP code in the same request can set this. Nothing in a request (no
 * header, parameter or cookie) reaches it. Pass null to clear it.
 *
 * @param string|null|false $ip Address to run as, null to clear, false to read.
 * @return string|null The address in force, or null when none.
 */
function securelite_simulated_ip( $ip = false ) {
	static $simulated = null;
	if ( false !== $ip ) {
		$simulated = ( is_string( $ip ) && filter_var( $ip, FILTER_VALIDATE_IP ) ) ? $ip : null;
	}
	return $simulated;
}

/**
 * Work out the client IP and explain how it was reached. Used by
 * securelite_client_ip(), and shown on the settings screen so an owner can see
 * whether their proxy setup is actually being recognised.
 *
 * @return array{ip:string,remote:string,source:string,remote_trusted:bool,forwarded:bool}
 */
function securelite_ip_diagnostic() {
	// phpcs:disable WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- every value is validated with FILTER_VALIDATE_IP before use.
	$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? trim( (string) wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
	$remote = filter_var( $remote, FILTER_VALIDATE_IP ) ? $remote : '0.0.0.0';

	$headers = array();
	foreach ( array( 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP' ) as $header ) {
		$headers[ $header ] = isset( $_SERVER[ $header ] ) ? trim( (string) wp_unslash( $_SERVER[ $header ] ) ) : '';
	}
	// phpcs:enable WordPress.Security.ValidatedSanitizedInput.InputNotSanitized

	$out = array(
		'ip'             => $remote,
		'remote'         => $remote,
		'source'         => 'REMOTE_ADDR',
		'remote_trusted' => false,
		'forwarded'      => '' !== implode( '', $headers ),
	);

	// Cloudflare is recognised automatically. A connection that really comes
	// from Cloudflare's published edge addresses carries the visitor's address
	// in CF-Connecting-IP, which Cloudflare sets itself; a visitor cannot make
	// their connection come from Cloudflare's network, so they cannot fake it.
	// Without this, every visitor on a Cloudflare site looks like one of a few
	// Cloudflare addresses and shares one set of limits.
	if ( '' !== $headers['HTTP_CF_CONNECTING_IP']
		&& filter_var( $headers['HTTP_CF_CONNECTING_IP'], FILTER_VALIDATE_IP )
		&& securelite_ip_in_list( $remote, securelite_cloudflare_ranges() ) ) {
		$out['ip']             = $headers['HTTP_CF_CONNECTING_IP'];
		$out['source']         = 'CF-Connecting-IP';
		$out['remote_trusted'] = true;
		return $out;
	}

	$opts = get_option( 'securelite_settings', array() );
	if ( empty( $opts['behind_proxy'] ) ) {
		return $out;
	}

	$trusted               = securelite_trusted_proxies();
	$out['remote_trusted'] = securelite_ip_in_list( $remote, $trusted );
	if ( ! $out['remote_trusted'] ) {
		return $out; // Direct connection: any forwarded header is forged or stray.
	}

	// Cloudflare sets CF-Connecting-IP itself, so it is authoritative — but only
	// when the connection really is from a Cloudflare edge.
	if ( ! empty( $opts['proxy_cloudflare'] ) && '' !== $headers['HTTP_CF_CONNECTING_IP']
		&& securelite_ip_in_list( $remote, securelite_cloudflare_ranges() )
		&& filter_var( $headers['HTTP_CF_CONNECTING_IP'], FILTER_VALIDATE_IP ) ) {
		$out['ip']     = $headers['HTTP_CF_CONNECTING_IP'];
		$out['source'] = 'CF-Connecting-IP';
		return $out;
	}

	if ( '' !== $headers['HTTP_X_FORWARDED_FOR'] ) {
		$hops = array();
		foreach ( explode( ',', $headers['HTTP_X_FORWARDED_FOR'] ) as $hop ) {
			$hop = trim( $hop );
			// "1.2.3.4:5678" and "[2001:db8::1]:443" appear from some proxies.
			if ( preg_match( '/^\[([^\]]+)\](?::\d+)?$/', $hop, $m ) ) {
				$hop = $m[1];
			} elseif ( substr_count( $hop, ':' ) === 1 && preg_match( '/^([\d.]+):\d+$/', $hop, $m ) ) {
				$hop = $m[1];
			}
			if ( ! filter_var( $hop, FILTER_VALIDATE_IP ) ) {
				// A malformed hop means the chain cannot be trusted past this
				// point. Stop, and use what we have established so far.
				$hops = array();
				break;
			}
			$hops[] = $hop;
		}
		if ( $hops ) {
			$candidate = $hops[0];
			for ( $i = count( $hops ) - 1; $i >= 0; $i-- ) {
				$candidate = $hops[ $i ];
				if ( ! securelite_ip_in_list( $candidate, $trusted ) ) {
					break;
				}
			}
			$out['ip']     = $candidate;
			$out['source'] = 'X-Forwarded-For';
			return $out;
		}
	}

	if ( '' !== $headers['HTTP_X_REAL_IP'] && filter_var( $headers['HTTP_X_REAL_IP'], FILTER_VALIDATE_IP ) ) {
		$out['ip']     = $headers['HTTP_X_REAL_IP'];
		$out['source'] = 'X-Real-IP';
	}

	return $out;
}

/**
 * Addresses allowed to tell us who the client is.
 *
 * @return string[] IPs and CIDR ranges.
 */
function securelite_trusted_proxies() {
	// Private and loopback ranges: a connection from one of these came from
	// inside the server's own network, which an internet attacker cannot do.
	$list = array( '127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '::1', 'fc00::/7' );

	$opts = get_option( 'securelite_settings', array() );
	if ( ! empty( $opts['proxy_cloudflare'] ) ) {
		$list = array_merge( $list, securelite_cloudflare_ranges() );
	}
	if ( ! empty( $opts['trusted_proxies'] ) ) {
		foreach ( preg_split( '/[\s,]+/', (string) $opts['trusted_proxies'] ) as $entry ) {
			$entry = trim( (string) $entry );
			if ( '' !== $entry && securelite_valid_ip_entry( $entry ) ) {
				$list[] = $entry;
			}
		}
	}
	return array_slice( $list, 0, 150 );
}

/**
 * Cloudflare's published edge ranges (cloudflare.com/ips), current as of
 * September 2026. They change rarely; the filter lets a site update them
 * without waiting for a plugin release.
 *
 * @return string[]
 */
function securelite_cloudflare_ranges() {
	$ranges = array(
		'173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
		'141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
		'197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
		'104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
		'2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
		'2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
	);
	/**
	 * Filter the Cloudflare edge ranges trusted by the Cloudflare preset.
	 *
	 * @param string[] $ranges CIDR ranges.
	 */
	return (array) apply_filters( 'securelite_cloudflare_ranges', $ranges );
}

/**
 * Is an IP inside any entry of a list of IPs / CIDR ranges?
 *
 * @param string   $ip   IP address.
 * @param string[] $list Entries.
 * @return bool
 */
function securelite_ip_in_list( $ip, $list ) {
	if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
		return false;
	}
	foreach ( (array) $list as $entry ) {
		if ( securelite_ip_in_range( $ip, (string) $entry ) ) {
			return true;
		}
	}
	return false;
}

/**
 * Current request user-agent (sanitized, truncated).
 *
 * @return string
 */
function securelite_user_agent() {
	$ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
	return substr( $ua, 0, 255 );
}

/**
 * Is this WordPress Playground (including the Live Preview on WordPress.org)?
 *
 * Playground runs PHP compiled to WebAssembly, in the browser or in Node, with
 * no web server. Two marks no real host has: the server name PHP.wasm, and
 * post_message_to_js(), a function built into Playground's PHP. Both come
 * from the runtime, never from the visitor's request. Only used to word
 * results correctly; no protection behaves differently because of it.
 *
 * @return bool
 */
function securelite_is_playground() {
	if ( function_exists( 'post_message_to_js' ) ) {
		return true;
	}
	$software = isset( $_SERVER['SERVER_SOFTWARE'] ) ? (string) wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- compared to a fixed prefix, never stored or output.
	return 0 === stripos( $software, 'PHP.wasm' );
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

if ( ! defined( 'SECURELITE_EMAIL_MAX' ) ) {
	// 0.2.32: 3 (0.2.31 allowed 5). Alerts are for the people who act on them.
	define( 'SECURELITE_EMAIL_MAX', 3 );
	// A list saved under 0.2.31 keeps all its addresses (up to 5) until the
	// owner next saves the setting, so nobody stops getting alerts unnoticed.
	define( 'SECURELITE_EMAIL_MAX_SAVED', 5 );
}

/**
 * Split a "Send to" value into addresses. Commas, semicolons and spaces all
 * separate, so pasting from a mail client works.
 *
 * @param string   $raw What was typed or saved.
 * @param int|null $max At most this many; default SECURELITE_EMAIL_MAX.
 * @return array{valid:string[], invalid:string[], dropped:int, count:int}
 */
function securelite_email_list( $raw, $max = null ) {
	$max     = null === $max ? SECURELITE_EMAIL_MAX : (int) $max;
	$valid   = array();
	$invalid = array();
	foreach ( preg_split( '/[\s,;]+/', (string) $raw, -1, PREG_SPLIT_NO_EMPTY ) as $addr ) {
		if ( is_email( $addr ) ) {
			$clean = function_exists( 'sanitize_email' ) ? sanitize_email( $addr ) : $addr;
			if ( ! in_array( strtolower( $clean ), array_map( 'strtolower', $valid ), true ) ) {
				$valid[] = $clean;
			}
		} else {
			$invalid[] = $addr;
		}
	}
	return array(
		'valid'   => array_slice( $valid, 0, $max ),
		'invalid' => $invalid,
		'dropped' => max( 0, count( $valid ) - $max ),
		'count'   => count( $valid ),
	);
}

/**
 * The three ways back in after a lockout, with this site's real values filled
 * in. Shared by the settings card and the one-time recovery email so the two can
 * never disagree.
 *
 * @param string $ip Address to pre-fill in the define() line.
 * @return array{define:string,folder:string,folder_off:string,cli:string}
 */
function securelite_recovery_instructions( $ip ) {
	// An IPv6 address changes by itself; its /64 block keeps matching.
	$ip     = filter_var( $ip, FILTER_VALIDATE_IP ) ? securelite_ip_bucket( $ip ) : '203.0.113.45';
	$folder = defined( 'SECURELITE_BASENAME' ) ? dirname( SECURELITE_BASENAME ) : 'securelite-security';
	return array(
		'define'     => "define( 'SECURELITE_ALLOW_IP', '" . $ip . "' );",
		'folder'     => \SecureLite\Paths::relative( \SecureLite\Paths::plugins() . $folder ),
		'folder_off' => \SecureLite\Paths::relative( \SecureLite\Paths::plugins() . $folder . '-off' ),
		'cli'        => 'wp plugin deactivate ' . $folder,
	);
}

/**
 * Is this IP already listed in a SECURELITE_ALLOW_IP constant?
 *
 * @param string $ip IP address.
 * @return bool
 */
function securelite_ip_in_config_constant( $ip ) {
	if ( ! defined( 'SECURELITE_ALLOW_IP' ) || ! SECURELITE_ALLOW_IP ) {
		return false;
	}
	return securelite_ip_in_list( $ip, preg_split( '/[\s,]+/', (string) SECURELITE_ALLOW_IP, -1, PREG_SPLIT_NO_EMPTY ) );
}

/**
 * Would trusting this address trust other people too? True when the address
 * is a shared proxy rather than the person — a Cloudflare edge, or a proxy that
 * forwards the real IP while proxy mode is not set up to read it.
 *
 * @return string '' when the current address is safe to trust, otherwise the reason.
 */
function securelite_shared_ip_reason() {
	$diag = securelite_ip_diagnostic();
	if ( securelite_ip_in_list( $diag['ip'], securelite_cloudflare_ranges() ) ) {
		return __( 'The address SecureLite sees is a Cloudflare server shared by huge numbers of visitors, not your own. Trusting it would exempt all of them. In Settings → General, turn on "Behind a proxy/CDN" and the Cloudflare preset, save, and try again.', 'securelite-security' );
	}
	if ( securelite_setting( 'behind_proxy' ) && $diag['forwarded'] && ! $diag['remote_trusted'] ) {
		return __( 'Your connection arrives through a proxy SecureLite has not been told to trust, so the address it sees belongs to the proxy, not to you. Trusting it would exempt everyone using that proxy. Add the proxy under Settings → General → Trusted proxies, save, and try again.', 'securelite-security' );
	}
	return '';
}

/**
 * Does one of the plugin's own tables exist under the current table prefix?
 *
 * Cached per table name for the rest of the request. The plugin's code can run
 * under a prefix it was never set up for — WordPress's installer running for a
 * new multisite site, or Plugin Check's temporary test install — and reading or
 * writing a missing table there must be a quiet no-op, not a database error.
 *
 * @param string $table Full table name.
 * @param bool   $reset Forget the cached answer (after creating tables).
 * @return bool
 */
function securelite_table_ready( $table, $reset = false ) {
	global $wpdb;
	static $ready = array();
	if ( $reset ) {
		$ready = array();
		return false;
	}
	if ( ! isset( $ready[ $table ] ) ) {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- existence check for the plugin's own table; cached above.
		$ready[ $table ] = ( $table === $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) ) );
	}
	return $ready[ $table ];
}
