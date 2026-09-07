<?php
/**
 * Firewall — lightweight request filtering (WAF).
 *
 * Inspects incoming request data (query string, POST body, cookies, URI, and
 * user-agent) for common attack signatures: SQL injection, XSS, directory
 * traversal / LFI, and known scanner tools. It is defense-in-depth, NOT a
 * substitute for parameterized queries — its job is to stop obvious payloads
 * before they reach a *vulnerable third-party* plugin or theme.
 *
 * Two modes:
 *   - monitor : log what it WOULD block (default; safe to roll out).
 *   - block   : return 403 on a match.
 *
 * Logged-in administrators are trusted and never filtered — they legitimately
 * submit HTML, code, and SQL through the admin, and filtering them is the #1
 * source of false positives.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Firewall {

	/** Max characters scanned per value (perf guard). */
	const MAX_LEN = 8192;

	public function hooks() {
		// Run early, but on 'init' (priority 0) so the current user and
		// pluggable functions are available for the admin-bypass check.
		add_action( 'init', array( $this, 'inspect' ), 0 );
	}

	/**
	 * Signature sets, grouped by category.
	 *
	 * @return array<string,string[]>
	 */
	public function signatures() {
		return array(
			'sqli' => array(
				'/\bunion\b[\s\/\*]+\bselect\b/i',
				'/\bunion\b[\s\S]{0,40}\bselect\b/i',
				'/[\'"`]\s*(or|and)\s+[\'"`]?\w+[\'"`]?\s*(=|like)\s*[\'"`]?\w+/i',
				'/\b(or|and)\b\s+[\'"`]?\d+[\'"`]?\s*=\s*[\'"`]?\d+/i',
				'/\binformation_schema\b/i',
				'/\b(sleep|benchmark|pg_sleep)\s*\(/i',
				'/\bwaitfor\s+delay\b/i',
				'/\bload_file\s*\(/i',
				'/\binto\s+(outfile|dumpfile)\b/i',
				'/;\s*(drop|alter|create|truncate|insert|update|delete)\s+/i',
				'/\/\*!\d*/',
				'/\b(extractvalue|updatexml)\s*\(/i',
			),
			'xss' => array(
				'/<\s*script[\s>]/i',
				'/<\s*\/\s*script\s*>/i',
				'/javascript\s*:/i',
				'/\bon(error|load|click|mouseover|focus|submit|toggle|start|animationstart)\s*=/i',
				'/<\s*iframe[\s>]/i',
				'/<\s*img[^>]+\bon[a-z]+\s*=/i',
				'/<\s*svg[^>]*\bon[a-z]+\s*=/i',
				'/document\s*\.\s*cookie/i',
				'/(?:%3c|<)\s*script/i',
			),
			'traversal' => array(
				'/\.\.[\/\\\\]/',
				'/\.\.(?:%2f|%5c)/i',
				'/\/etc\/(passwd|shadow|hosts)\b/i',
				'/\b(?:php|file|data|phar|expect|zip|glob):\/\//i',
				'/\/proc\/self\/environ/i',
				'/\bwp-config\.php\b/i',
			),
		);
	}

	/**
	 * Known scanner / attack-tool user agents.
	 *
	 * @return string
	 */
	private function bad_ua_pattern() {
		return '/\b(sqlmap|nikto|acunetix|nessus|nmap|masscan|wpscan|dirbuster|gobuster|hydra|havij|jsql|arachni|zgrab|nuclei|fimap|wfuzz|xsser|paros|w3af|openvas)\b/i';
	}

	/**
	 * Main entry: scan the request and act on the result.
	 */
	public function inspect() {
		if ( $this->should_bypass() ) {
			return;
		}

		// Virtual patch: an executable file upload from a non-admin is
		// categorically malicious, so it is ALWAYS blocked — regardless of
		// monitor/block mode. This neutralizes unauthenticated file-upload
		// vulnerabilities such as the Elementor Pro Forms RCE (CVE-2026-32475)
		// before the vulnerable plugin ever processes the file.
		$upload_hit = $this->scan_uploads();
		if ( $upload_hit ) {
			if ( ! Verification::is_selftest_request() ) {
				$this->record( $upload_hit, true );
				Queue::add( 'firewall_blocked', $upload_hit, 2 );
			}
			$this->deny();
		}

		$hit = $this->scan();
		if ( ! $hit ) {
			return;
		}

		$blocking = ( 'block' === securelite_setting( 'firewall_mode', 'monitor' ) );

		// Our own Security Verification probes: keep the block/allow behavior
		// identical (honest results) but don't pollute the log with self-tests.
		if ( ! Verification::is_selftest_request() ) {
			$this->record( $hit, $blocking );
			Queue::add( $blocking ? 'firewall_blocked' : 'firewall_alert', $hit, 2 );
		}

		if ( $blocking ) {
			$this->deny();
		}
		// Monitor mode: logged only, request proceeds untouched.
	}

	/**
	 * Send a 403 and stop.
	 */
	private function deny() {
		if ( ! headers_sent() ) {
			status_header( 403 );
			nocache_headers();
			header( 'Content-Type: text/plain; charset=utf-8' );
		}
		exit( 'Request blocked by SecureLite.' );
	}

	/**
	 * Inspect uploaded files for executable types or PHP content.
	 *
	 * @return array|false
	 */
	private function scan_uploads() {
		if ( empty( $_FILES ) ) {
			return false;
		}

		$danger = array(
			'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'pht', 'phps',
			'phar', 'shtml', 'cgi', 'pl', 'asp', 'aspx', 'jsp', 'jspx', 'htaccess',
			'exe', 'sh',
		);

		foreach ( $this->collect_files( $_FILES ) as $f ) {
			$name = strtolower( (string) $f['name'] );
			if ( '' === $name ) {
				continue;
			}

			// Any dotted segment matching a dangerous type (catches shell.php,
			// shell.php.jpg, shell.pHp, etc.).
			$parts = explode( '.', $name );
			array_shift( $parts );
			foreach ( $parts as $ext ) {
				if ( in_array( $ext, $danger, true ) ) {
					return $this->hit( 'upload_executable', 'upload:' . $f['name'], $f['name'] );
				}
			}

			// Content sniff: a PHP opening tag in the uploaded bytes, whatever
			// the extension claims to be.
			$tmp = isset( $f['tmp_name'] ) ? (string) $f['tmp_name'] : '';
			if ( '' !== $tmp && is_uploaded_file( $tmp ) && is_readable( $tmp ) ) {
				$head = @file_get_contents( $tmp, false, null, 0, 4096 );
				if ( false !== $head && preg_match( '/<\?php|<\?=|<\?\s|<script\s+language\s*=\s*[\'"]?php/i', $head ) ) {
					return $this->hit( 'upload_php_content', 'upload:' . $f['name'], $f['name'] );
				}
			}
		}

		return false;
	}

	/**
	 * Flatten $_FILES (single, multiple, and nested field shapes) into a list
	 * of { name, tmp_name } pairs.
	 *
	 * @param array $files $_FILES.
	 * @return array
	 */
	private function collect_files( $files ) {
		$out = array();
		foreach ( $files as $info ) {
			if ( ! isset( $info['name'] ) ) {
				continue;
			}
			$this->walk_files( $info['name'], isset( $info['tmp_name'] ) ? $info['tmp_name'] : '', $out );
		}
		return $out;
	}

	private function walk_files( $names, $tmps, &$out ) {
		if ( is_array( $names ) ) {
			foreach ( $names as $k => $v ) {
				$t = ( is_array( $tmps ) && isset( $tmps[ $k ] ) ) ? $tmps[ $k ] : '';
				$this->walk_files( $v, $t, $out );
			}
			return;
		}
		$out[] = array(
			'name'     => (string) $names,
			'tmp_name' => is_array( $tmps ) ? '' : (string) $tmps,
		);
	}

	/**
	 * Trust admins, CLI, and cron — never filter them.
	 *
	 * @return bool
	 */
	private function should_bypass() {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return true;
		}
		if ( defined( 'DOING_CRON' ) && DOING_CRON ) {
			return true;
		}
		if ( function_exists( 'current_user_can' ) && current_user_can( 'manage_options' ) ) {
			return true;
		}
		return false;
	}

	/**
	 * Scan all request surfaces; return the first match or false.
	 *
	 * @return array|false
	 */
	private function scan() {
		$sigs = $this->signatures();

		// 1. User-agent against the bad-tool list.
		$ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) : '';
		if ( '' !== $ua && preg_match( $this->bad_ua_pattern(), $ua ) ) {
			return $this->hit( 'bad_bot', 'user-agent', $ua );
		}

		// 2. The request URI (raw + decoded).
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : '';
		foreach ( $this->candidates( $uri ) as $cand ) {
			foreach ( $sigs as $cat => $patterns ) {
				foreach ( $patterns as $rx ) {
					if ( preg_match( $rx, $cand ) ) {
						return $this->hit( $cat, 'url', $cand );
					}
				}
			}
		}

		// 3. GET / POST / COOKIE values (flattened).
		$sources = array(
			'query'  => isset( $_GET ) ? $_GET : array(),      // phpcs:ignore WordPress.Security.NonceVerification
			'body'   => isset( $_POST ) ? $_POST : array(),     // phpcs:ignore WordPress.Security.NonceVerification
			'cookie' => isset( $_COOKIE ) ? $_COOKIE : array(),
		);
		foreach ( $sources as $where => $bag ) {
			foreach ( $this->flatten( $bag ) as $param => $value ) {
				foreach ( $this->candidates( $value ) as $cand ) {
					foreach ( $sigs as $cat => $patterns ) {
						foreach ( $patterns as $rx ) {
							if ( preg_match( $rx, $cand ) ) {
								return $this->hit( $cat, $where . ':' . $param, $cand );
							}
						}
					}
				}
			}
		}

		return false;
	}

	/**
	 * Candidate strings to test for a raw value: the value itself and a
	 * URL-decoded copy (to catch %-encoded payloads), each length-capped.
	 *
	 * @param string $value Raw value.
	 * @return string[]
	 */
	private function candidates( $value ) {
		$value = (string) $value;
		if ( '' === $value ) {
			return array();
		}
		$value   = substr( $value, 0, self::MAX_LEN );
		$decoded = rawurldecode( $value );
		$out     = array( $value );
		if ( $decoded !== $value ) {
			$out[] = substr( $decoded, 0, self::MAX_LEN );
		}
		return $out;
	}

	/**
	 * Flatten a (possibly nested) request array into param => scalar pairs.
	 *
	 * @param mixed  $data   Data.
	 * @param string $prefix Key prefix.
	 * @return array<string,string>
	 */
	private function flatten( $data, $prefix = '' ) {
		$out = array();
		if ( is_array( $data ) ) {
			foreach ( $data as $k => $v ) {
				$key = '' === $prefix ? (string) $k : $prefix . '.' . $k;
				$out += $this->flatten( $v, $key );
			}
		} elseif ( is_scalar( $data ) ) {
			$out[ $prefix ] = (string) wp_unslash( $data );
		}
		return $out;
	}

	/**
	 * Build a compact, safe hit record.
	 *
	 * @param string $category sqli|xss|traversal|bad_bot.
	 * @param string $param    Where it matched.
	 * @param string $sample   Offending value.
	 * @return array
	 */
	private function hit( $category, $param, $sample ) {
		return array(
			'category' => $category,
			'param'    => substr( sanitize_text_field( $param ), 0, 64 ),
			'sample'   => substr( sanitize_text_field( $sample ), 0, 160 ),
			'ua'       => securelite_user_agent(),
		);
	}

	/**
	 * Keep a short ring buffer of recent matches for the dashboard.
	 *
	 * @param array $hit      Hit record.
	 * @param bool  $blocking Whether this was blocked.
	 */
	private function record( $hit, $blocking ) {
		$ring = State::get( 'firewall_recent', array() );
		if ( ! is_array( $ring ) ) {
			$ring = array();
		}
		array_unshift(
			$ring,
			array_merge(
				$hit,
				array(
					'ip'      => securelite_client_ip(),
					'at'      => time(),
					'blocked' => (bool) $blocking,
				)
			)
		);
		State::set( 'firewall_recent', array_slice( $ring, 0, 15 ) );
		State::set( 'firewall_last_at', time() );
	}
}
