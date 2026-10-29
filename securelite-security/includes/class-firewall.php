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
 * Editors, authors and contributors are the #2 source. A post that explains
 * `javascript:` links or quotes an `onclick=` attribute matches the XSS set,
 * and in block mode the save is refused and the draft is lost. So for users who
 * can edit posts, the POST body of an admin, admin-ajax or REST request is not
 * scanned. Their URL, query string, cookies and uploads still are: those are
 * where a stolen session is actually used, and none of them carry post content.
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
				// wp-config.php only when the WHOLE value is a path to it —
				// "wp-config.php", "../../wp-config.php", "/var/www/wp-config.php",
				// optionally null-byte truncated. A sentence that merely mentions
				// the file ("add this line to wp-config.php") is not an attack.
				'/^\s*(?:[a-z]:)?[\/\\\\.]*(?:[\w.\-]+[\/\\\\]+)*wp-config\.php\s*(?:(?:\x00|%00).*)?$/is',
			),
		);
	}

	/**
	 * Signatures for submitted text (POST bodies).
	 *
	 * Text people write — a community post, a comment, a contact form, a
	 * review — often MENTIONS what an attack looks like: "../uploads was 777",
	 * "never click javascript: links", "back up first; delete the old folder".
	 * The URL, query and cookie signatures match those fragments anywhere,
	 * which blocked ordinary members on a PeepSo community (tested 29 Oct 2026:
	 * four posts and comments refused with 403). An attack payload has a shape
	 * prose doesn't: a path with no spaces, a script URL where a URL goes, a
	 * handler inside a tag, a real SQL statement. So in bodies only, these
	 * patterns require that shape; everything else is unchanged. The URL, query
	 * string and cookies keep the strict signatures().
	 *
	 * @return array<string,string[]>
	 */
	public function body_signatures() {
		$sigs = $this->signatures();
		$swap = array(
			'traversal' => array(
				'/\.\.[\/\\\\]/' => array(
					// The whole value is a path (no whitespace) that climbs.
					'/^\s*\S*\.\.[\/\\\\]\S*\s*$/',
					// Climbing more than once: ../../ is a payload, not a sentence.
					'/(?:\.\.[\/\\\\]){2,}/',
					// Climbing towards a file an attacker wants.
					'/\.\.[\/\\\\](?:[\w.\-]+[\/\\\\])*(?:wp-config\.php|\.env\b|\.htaccess\b|etc[\/\\\\]passwd\b)/i',
				),
				// Encoded prose is still prose: PeepSo posts a URL-encoded copy of
				// each post ("Check%20..%2Fuploads%20permissions", verified 29 Oct).
				// The encoded climb counts only in the shapes a payload has.
				'/\.\.(?:%2f|%5c)/i' => array(
					'/(?:\.\.(?:%2f|%5c)){2,}/i',
					'/\.\.(?:%2f|%5c)(?:[\w.\-]+(?:%2f|%5c))*(?:wp-config\.php|\.env\b|\.htaccess\b|etc(?:%2f|%5c)passwd\b)/i',
					// A whole value with no space, plain or encoded, that climbs.
					'/^(?:(?!%20|\+|\s).)*\.\.(?:%2f|%5c)(?:(?!%20|\+|\s).)*$/is',
				),
			),
			'xss'       => array(
				'/javascript\s*:/i'  => array(
					// A script URL as the whole value (a link or website field).
					'/^\s*javascript\s*:/i',
					// A script URL where a URL goes.
					'/\b(?:href|src|action|formaction|xlink:href|data|srcdoc|background|poster|lowsrc|dynsrc)\s*=\s*[\'"`]?\s*javascript\s*:/i',
					// Anywhere inside a tag.
					'/<[^>]*javascript\s*:/i',
				),
				'/\bon(error|load|click|mouseover|focus|submit|toggle|start|animationstart)\s*=/i' => array(
					// An event handler inside a tag, any tag.
					'/<[^>]*\bon[a-z]+\s*=/i',
				),
				// Real payloads that read document.cookie are already caught by
				// the script tag and handler rules; the words alone are prose.
				'/document\s*\.\s*cookie/i' => array(),
			),
			'sqli'      => array(
				'/;\s*(drop|alter|create|truncate|insert|update|delete)\s+/i' => array(
					// A real statement after the semicolon, not "; update me later".
					'/;\s*(?:drop|alter|truncate)\s+(?:table|database|schema|column|view|index|user)\b/i',
					'/;\s*insert\s+into\b/i',
					'/;\s*update\s+[`"\w.]+\s+set\b/i',
					'/;\s*delete\s+from\b/i',
					'/;\s*create\s+(?:table|database|schema|user|function|procedure|trigger)\b/i',
				),
			),
		);
		foreach ( $swap as $cat => $map ) {
			$out = array();
			foreach ( $sigs[ $cat ] as $rx ) {
				if ( array_key_exists( $rx, $map ) ) {
					foreach ( $map[ $rx ] as $narrow ) {
						$out[] = $narrow;
					}
				} else {
					$out[] = $rx;
				}
			}
			$sigs[ $cat ] = $out;
		}
		return $sigs;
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

		// Attack Simulation's reach check: prove that a real HTTP request got
		// as far as this inspection. Only for a request carrying the run's
		// secret token; it adds a response header and changes nothing else.
		if ( Verification::is_selftest_request() && ! headers_sent() ) {
			header( Verification::FIREWALL_SEEN_HEADER . ': 1' );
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

		$blocking = ( 'block' === securelite_setting( 'firewall_mode', 'block' ) );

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
		// Read-only inspection before any upload handler runs; there is no nonce
		// at this point, and none is needed to refuse a file.
		// phpcs:disable WordPress.Security.NonceVerification.Missing
		if ( empty( $_FILES ) ) {
			return false;
		}

		$files = $_FILES;
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		foreach ( $this->collect_files( $files ) as $f ) {
			// Content sniff reads only a real upload's first 4 KB.
			$head = '';
			$tmp  = isset( $f['tmp_name'] ) ? (string) $f['tmp_name'] : '';
			if ( '' !== $tmp && is_uploaded_file( $tmp ) && is_readable( $tmp ) ) {
				$read = @file_get_contents( $tmp, false, null, 0, 4096 );
				$head = false === $read ? '' : $read;
			}
			$hit = $this->check_file( (string) $f['name'], $head );
			if ( $hit ) {
				return $hit;
			}
		}

		return false;
	}

	/**
	 * Judge one uploaded file by its name and first bytes. The same rule for a
	 * real upload and for Attack Simulation, which hands it a name and content
	 * held in memory — no file is ever written.
	 *
	 * @param string $filename Client-supplied file name.
	 * @param string $head     First bytes of the file (up to 4 KB).
	 * @return array|false
	 */
	public function check_file( $filename, $head = '' ) {
		$danger = array(
			'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'pht', 'phps',
			'phar', 'shtml', 'cgi', 'pl', 'asp', 'aspx', 'jsp', 'jspx', 'htaccess',
			'exe', 'sh',
		);

		$name = strtolower( (string) $filename );
		if ( '' === $name ) {
			return false;
		}

		// Any dotted segment matching a dangerous type (catches shell.php,
		// shell.php.jpg, shell.pHp, etc.).
		$parts = explode( '.', $name );
		array_shift( $parts );
		foreach ( $parts as $ext ) {
			if ( in_array( $ext, $danger, true ) ) {
				return $this->hit( 'upload_executable', 'upload:' . $filename, $filename );
			}
		}

		// Content sniff: a PHP opening tag in the uploaded bytes, whatever the
		// extension claims to be.
		$head = substr( (string) $head, 0, 4096 );
		if ( '' !== $head && preg_match( '/<\?php|<\?=|<\?\s|<script\s+language\s*=\s*[\'"]?php/i', $head ) ) {
			return $this->hit( 'upload_php_content', 'upload:' . $filename, $filename );
		}
		return false;
	}

	/**
	 * Attack Simulation: what this firewall would do with a request, worked out
	 * without the request ever being sent.
	 *
	 * Runs the same signature matching and upload rule as inspect(), on values
	 * passed in rather than read from this request, and judges them as an
	 * anonymous visitor (inspect() exempts administrators, and the simulation
	 * runs inside an administrator's request). Records nothing, logs nothing,
	 * sends nothing, and never exits.
	 *
	 * @param array $req {
	 *     @type string $ua     User-Agent.
	 *     @type string $uri    Request URI.
	 *     @type array  $query  Query-string values.
	 *     @type array  $body   POST values.
	 *     @type array  $cookie Cookies.
	 *     @type array  $files  List of [ name, head ] pairs.
	 * }
	 * @return array{action:string,hit:array|false} action is block | log | allow.
	 */
	public function evaluate( array $req ) {
		foreach ( (array) ( isset( $req['files'] ) ? $req['files'] : array() ) as $f ) {
			$hit = $this->check_file( isset( $f[0] ) ? (string) $f[0] : '', isset( $f[1] ) ? (string) $f[1] : '' );
			if ( $hit ) {
				return array( 'action' => 'block', 'hit' => $hit ); // The upload patch blocks in every mode.
			}
		}

		$hit = $this->match_request(
			isset( $req['ua'] ) ? (string) $req['ua'] : '',
			isset( $req['uri'] ) ? (string) $req['uri'] : '/',
			array(
				'query'  => isset( $req['query'] ) ? (array) $req['query'] : array(),
				'body'   => isset( $req['body'] ) ? (array) $req['body'] : array(),
				'cookie' => isset( $req['cookie'] ) ? (array) $req['cookie'] : array(),
			)
		);
		if ( ! $hit ) {
			return array( 'action' => 'allow', 'hit' => false );
		}
		$blocking = ( 'block' === securelite_setting( 'firewall_mode', 'block' ) );
		return array( 'action' => $blocking ? 'block' : 'log', 'hit' => $hit );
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
	 * Is this a user who can write content, saving it through the admin,
	 * admin-ajax or the REST API? Their POST body is post content and is
	 * exempt from signature matching — see the class docblock.
	 *
	 * Deliberately not the front end: a comment form or a contact form posted
	 * by a logged-in editor is still inspected like anyone else's.
	 *
	 * @return bool
	 */
	public function is_content_editor_request() {
		if ( ! function_exists( 'current_user_can' ) || ! current_user_can( 'edit_posts' ) ) {
			return false;
		}
		if ( is_admin() ) {
			return true; // wp-admin screens and admin-ajax.php (autosave, page builders).
		}
		return $this->is_rest_request();
	}

	/**
	 * REST detection that works at init priority 0, before core defines
	 * REST_REQUEST in parse_request.
	 *
	 * @return bool
	 */
	private function is_rest_request() {
		if ( isset( $_GET['rest_route'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- routing check only.
			return true;
		}
		if ( ! function_exists( 'rest_get_url_prefix' ) ) {
			return false;
		}
		$uri    = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- compared to a prefix only.
		$path   = (string) wp_parse_url( $uri, PHP_URL_PATH );
		$prefix = (string) wp_parse_url( home_url( '/' . rest_get_url_prefix() . '/' ), PHP_URL_PATH );
		return '' !== $prefix && 0 === strpos( $path, $prefix );
	}

	/**
	 * Scan all request surfaces; return the first match or false.
	 *
	 * @return array|false
	 */
	private function scan() {
		// Raw on purpose: the WAF must see exactly what an attacker sent. Values
		// are only matched here; anything recorded goes through hit(), which
		// sanitizes before storage.
		// phpcs:disable WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$ua  = isset( $_SERVER['HTTP_USER_AGENT'] ) ? (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) : '';
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : '';
		// phpcs:enable WordPress.Security.ValidatedSanitizedInput.InputNotSanitized

		// A firewall inspects every request before any handler runs, so there is
		// no nonce to verify here — this code only reads, it never acts on the input.
		$sources = array(
			'query'  => isset( $_GET ) ? $_GET : array(),      // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			'body'   => isset( $_POST ) ? $_POST : array(),     // phpcs:ignore WordPress.Security.NonceVerification.Missing
			'cookie' => isset( $_COOKIE ) ? $_COOKIE : array(),
		);
		if ( $this->is_content_editor_request() ) {
			unset( $sources['body'] );
		}
		return $this->match_request( $ua, $uri, $sources );
	}

	/**
	 * Match a request's parts against the signature sets; return the first hit.
	 * Shared by inspect() and Attack Simulation's evaluate().
	 *
	 * @param string $ua      User-Agent.
	 * @param string $uri     Request URI.
	 * @param array  $sources where => values (query, body, cookie).
	 * @return array|false
	 */
	private function match_request( $ua, $uri, $sources ) {
		$sigs = $this->signatures();

		// 1. User-agent against the bad-tool list.
		if ( '' !== $ua && preg_match( $this->bad_ua_pattern(), $ua ) ) {
			return $this->hit( 'bad_bot', 'user-agent', $ua );
		}

		// 2. The request URI (raw + decoded).
		foreach ( $this->candidates( $uri ) as $cand ) {
			foreach ( $sigs as $cat => $patterns ) {
				foreach ( $patterns as $rx ) {
					if ( preg_match( $rx, $cand ) ) {
						return $this->hit( $cat, 'url', $cand );
					}
				}
			}
		}

		// 3. GET / POST / COOKIE values (flattened). Submitted text is matched
		// against body_signatures(), which tell prose from payload.
		$body_sigs = $this->body_signatures();
		foreach ( $sources as $where => $bag ) {
			$set = ( 'body' === $where ) ? $body_sigs : $sigs;
			foreach ( $this->flatten( $bag ) as $param => $value ) {
				foreach ( $this->candidates( $value ) as $cand ) {
					foreach ( $set as $cat => $patterns ) {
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
	 * @param string $category sqli|xss|traversal|bad_bot|upload_*.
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
			// Who tripped it. Feeds the false-positive matrix: a monitor-mode hit
			// from an "editor" is a tuning question; from a "guest" it is traffic.
			'role'     => $this->current_role(),
		);
	}

	/**
	 * The current user's primary role, or "guest".
	 *
	 * @return string
	 */
	private function current_role() {
		if ( ! function_exists( 'wp_get_current_user' ) ) {
			return 'guest';
		}
		$user = wp_get_current_user();
		if ( ! $user || empty( $user->ID ) ) {
			return 'guest';
		}
		$roles = (array) $user->roles;
		return $roles ? sanitize_key( (string) reset( $roles ) ) : 'user';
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
