<?php
/**
 * Verification — "Run Attack Simulation" / Security Verification.
 *
 * Proves the protections are live by firing REAL but INERT attacks at the
 * site's own front door over HTTP (loopback), then reporting, per protection,
 * whether it blocked, isn't enabled, or failed.
 *
 * Safety design (so it can never backfire):
 *  - Payloads are harmless even if a protection is OFF (query-string probes the
 *    site ignores; an upload test file that is never saved to disk; a scanner
 *    sample that is inert, written for milliseconds, and deleted in a finally).
 *  - A one-time self-test token (sent as a header) makes the firewall skip
 *    LOGGING these requests and the rate-limiter skip counting them — but it
 *    NEVER changes block/allow behavior, so results reflect reality.
 *  - The brute-force test uses a throwaway username and cleans up the lockout
 *    it creates afterwards.
 *  - Results are honest: "passed" only when a protection actually blocked;
 *    "not enabled" when it's off/monitoring; "failed" when it's on but let the
 *    attack through.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Verification {

	const TOKEN_KEY = 'securelite_selftest_token';

	/** Which checks can be fixed with one click, and which protection each maps to. */
	const FIXABLE = array(
		'sqli'              => 'firewall',
		'xss'               => 'firewall',
		'lfi'               => 'firewall',
		'bot'               => 'firewall',
		'upload_malicious'  => 'firewall',
		'upload_executable' => 'firewall',
		'user_enum'         => 'user_enum',
		'bruteforce'        => 'login',
		'xmlrpc'            => 'xmlrpc',
		'scanner'           => 'malware_scan',
	);

	/** Prefix for the throwaway directory the scanner probe writes into. */
	const SELFTEST_DIR_PREFIX = 'securelite-selftest-';

	/** @var string Host header to send when probing via a loopback IP. */
	private $host_header = '';

	public function hooks() {
		add_action( 'admin_menu', array( $this, 'menu' ), 21 );
		add_action( 'admin_post_securelite_run_simulation', array( $this, 'run_simulation' ) );
		add_action( 'admin_post_securelite_verify_fix', array( $this, 'fix' ) );
	}

	public function menu() {
		add_submenu_page(
			'securelite',
			__( 'Verification', 'securelite-agent' ),
			__( 'Verification', 'securelite-agent' ),
			'manage_options',
			'securelite-verify',
			array( $this, 'render' )
		);
	}

	public function render() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		require SECURELITE_DIR . 'admin/views/verification.php';
	}

	/**
	 * Is the CURRENT front-end request one of our own self-test probes?
	 * Used by Firewall (skip logging) and Rate_Limiter (skip counting). It never
	 * affects whether a request is blocked.
	 *
	 * @return bool
	 */
	public static function is_selftest_request() {
		$hdr = isset( $_SERVER['HTTP_X_SECURELITE_SELFTEST'] ) ? (string) $_SERVER['HTTP_X_SECURELITE_SELFTEST'] : '';
		if ( '' === $hdr ) {
			return false;
		}
		$tok = get_transient( self::TOKEN_KEY );
		return $tok && hash_equals( (string) $tok, $hdr );
	}

	/* --------------------------------------------------------------- runner */

	public function run_simulation() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'securelite-agent' ) );
		}
		check_admin_referer( 'securelite_run_simulation' );
		$this->run_and_store();
		$this->redirect();
	}

	/**
	 * One-click fix: enable the protection behind a failing check, then
	 * immediately re-verify so the user watches it turn green.
	 */
	public function fix() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'securelite-agent' ) );
		}
		check_admin_referer( 'securelite_verify_fix' );
		$key = isset( $_POST['check'] ) ? sanitize_key( wp_unslash( $_POST['check'] ) ) : '';
		$this->apply_fix( $key );
		$this->run_and_store();
		$this->redirect();
	}

	/**
	 * Map a check to the settings that enable it, and turn them on.
	 *
	 * @param string $key Check key.
	 */
	private function apply_fix( $key ) {
		$type = isset( self::FIXABLE[ $key ] ) ? self::FIXABLE[ $key ] : '';
		if ( '' === $type ) {
			return;
		}
		$o = get_option( 'securelite_settings', array() );
		switch ( $type ) {
			case 'firewall':
				$o['firewall']      = 1;
				$o['firewall_mode'] = 'block';
				break;
			case 'user_enum':
				// The user-enum block lives in the Enforcer, which needs login protection on.
				$o['disable_user_enum'] = 1;
				$o['login_protection']  = 1;
				break;
			case 'login':
				$o['login_protection'] = 1;
				break;
			case 'xmlrpc':
				$o['block_xmlrpc']     = 1;
				$o['login_protection'] = 1;
				break;
			case 'malware_scan':
				$o['malware_scan'] = 1;
				break;
			default:
				return;
		}
		update_option( 'securelite_settings', $o );
	}

	/**
	 * Run the probes and persist the results.
	 */
	private function run_and_store() {
		$token = wp_generate_password( 32, false );
		set_transient( self::TOKEN_KEY, $token, 120 );

		$base = $this->resolve_base( $token );
		if ( '' === $base ) {
			delete_transient( self::TOKEN_KEY );
			State::set( 'verification_error', __( 'Could not reach the site over HTTP (loopback). Some local/hosting setups block this. The individual protections may still be active.', 'securelite-agent' ) );
			State::delete( 'verification_results' );
			State::set( 'verification_at', time() );
			return;
		}

		$results = array();
		$results[] = $this->fw_probe( 'sqli', __( 'SQL injection', 'securelite-agent' ), add_query_arg( 'id', "1' UNION SELECT username,password FROM wp_users-- -", $base ), $token );
		$results[] = $this->fw_probe( 'xss', __( 'Cross-site scripting (XSS)', 'securelite-agent' ), add_query_arg( 's', '<script>alert(1)</script>', $base ), $token );
		$results[] = $this->fw_probe( 'lfi', __( 'Directory traversal / LFI', 'securelite-agent' ), add_query_arg( 'file', '../../../../etc/passwd', $base ), $token );
		$results[] = $this->enum_probe( $base, $token );
		$results[] = $this->bruteforce_probe( $token );
		$results[] = $this->upload_probe( 'upload_malicious', __( 'Malicious upload (PHP as .jpg)', 'securelite-agent' ), 'sl-selftest.jpg', "<?php /* SECURELITE-SELFTEST */ ?>", $token );
		$results[] = $this->upload_probe( 'upload_executable', __( 'Executable upload (.php)', 'securelite-agent' ), 'sl-selftest.php', 'SECURELITE-SELFTEST', $token );
		$results[] = $this->xmlrpc_probe( $token );
		$results[] = $this->fw_probe( 'bot', __( 'Bot / scanner signature', 'securelite-agent' ), $base, $token, 'GET', array( 'headers' => array( 'User-Agent' => 'sqlmap/1.7' ) ) );
		$results[] = $this->scanner_probe();
		$results[] = $this->uploads_exec_probe( $token );
		$results[] = $this->exposure_probe( 'exposure_vcs', __( 'Version-control exposure (.git)', 'securelite-agent' ), '.git/config', $token, __( 'Deny access to .git and .svn at the server, or keep the repository outside the web root.', 'securelite-agent' ) );
		$results[] = $this->exposure_probe( 'exposure_readme', __( 'WordPress version disclosure (readme.html)', 'securelite-agent' ), 'readme.html', $token, __( 'Deny access to readme.html at the server, or delete it — WordPress does not need it.', 'securelite-agent' ) );

		// Teardown: remove anything the run created.
		$this->cleanup( $token );

		// A check that could not run is not a protection needing attention, and
		// it must not sit in the denominator either — otherwise the screen can
		// never reach a clean result and people stop reading it.
		$passed  = 0;
		$skipped = 0;
		foreach ( $results as $r ) {
			if ( 'passed' === $r['status'] ) {
				++$passed;
			} elseif ( 'error' === $r['status'] ) {
				++$skipped;
			}
		}
		$applicable = count( $results ) - $skipped;

		State::delete( 'verification_error' );
		State::set( 'verification_results', $results );
		State::set( 'verification_passed', $passed );
		State::set( 'verification_total', $applicable );
		State::set( 'verification_skipped', $skipped );
		State::set( 'verification_at', time() );
		Queue::add( 'verification_run', array( 'passed' => $passed, 'total' => count( $results ) ), 0 );
	}

	/* ---------------------------------------------------------- individual - */

	/**
	 * Firewall-style test: expects a 403.
	 */
	private function fw_probe( $key, $label, $url, $token, $method = 'GET', $args = array() ) {
		$args['method'] = $method;
		$res            = $this->probe( $url, $token, $args );
		if ( is_wp_error( $res ) ) {
			return $this->result( $key, $label, 'error', $res->get_error_message() );
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		if ( 403 === $code ) {
			return $this->result( $key, $label, 'passed', __( 'Blocked with HTTP 403.', 'securelite-agent' ) );
		}
		if ( empty( securelite_setting( 'firewall' ) ) ) {
			return $this->result( $key, $label, 'not_enabled', __( 'Firewall is disabled — enable it in Settings.', 'securelite-agent' ) );
		}
		if ( 'monitor' === securelite_setting( 'firewall_mode', 'monitor' ) ) {
			return $this->result( $key, $label, 'not_enabled', __( 'Firewall is in Monitor mode (logs only). Switch to Block to enforce.', 'securelite-agent' ) );
		}
		return $this->result( $key, $label, 'failed', sprintf( /* translators: %d: HTTP code */ __( 'Not blocked (HTTP %d).', 'securelite-agent' ), $code ) );
	}

	private function enum_probe( $base, $token ) {
		$label = __( 'User enumeration (?author=N)', 'securelite-agent' );
		$res   = $this->probe( add_query_arg( 'author', '1', $base ), $token, array( 'method' => 'GET' ) );
		if ( is_wp_error( $res ) ) {
			return $this->result( 'user_enum', $label, 'error', $res->get_error_message() );
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		$loc  = (string) wp_remote_retrieve_header( $res, 'location' );
		if ( ( 301 === $code || 302 === $code ) && false === strpos( $loc, '/author/' ) ) {
			return $this->result( 'user_enum', $label, 'passed', __( 'Redirected away with no username disclosure.', 'securelite-agent' ) );
		}
		if ( empty( securelite_setting( 'disable_user_enum' ) ) ) {
			return $this->result( 'user_enum', $label, 'not_enabled', __( 'User-enumeration blocking is off.', 'securelite-agent' ) );
		}
		return $this->result( 'user_enum', $label, 'failed', __( 'Author enumeration was not blocked.', 'securelite-agent' ) );
	}

	private function bruteforce_probe( $token ) {
		$label = __( 'Brute-force lockout', 'securelite-agent' );

		if ( empty( securelite_setting( 'login_protection' ) ) ) {
			return $this->result( 'bruteforce', $label, 'not_enabled', __( 'Login protection is off — enable it in Settings.', 'securelite-agent' ) );
		}

		// These probes originate from the site itself, so if loopback is on the
		// trusted-IP list the lockout will (correctly) ignore them. Say so
		// instead of reporting a failure the admin cannot act on.
		if ( securelite_ip_allowed( '127.0.0.1' ) || securelite_ip_allowed( '::1' ) ) {
			return $this->result(
				'bruteforce',
				$label,
				'error',
				__( 'Skipped: this site\'s own loopback address is on the trusted-IP list, so the lockout deliberately ignores these probes. Remove 127.0.0.1 / ::1 from Trusted IPs to test the lockout.', 'securelite-agent' )
			);
		}

		$login    = wp_login_url(); // slug-aware if hide-login is on.
		$user     = 'sl_selftest_' . substr( md5( $token ), 0, 6 );
		$user_key = 'lockout_user_' . md5( strtolower( $user ) );
		$max      = (int) securelite_setting( 'max_attempts', 5 );
		$body_lock = false;

		for ( $i = 1; $i <= $max + 3; $i++ ) {
			$res = $this->probe(
				$login,
				$token,
				array(
					'method' => 'POST',
					'body'   => array( 'log' => $user, 'pwd' => 'wrong-' . $i, 'wp-submit' => 'Log In' ),
				)
			);
			if ( is_wp_error( $res ) ) {
				return $this->result( 'bruteforce', $label, 'error', $res->get_error_message() );
			}
			$b = (string) wp_remote_retrieve_body( $res );
			if ( preg_match( '/too many failed|try again later|locked/i', $b ) ) {
				$body_lock = true;
			}
		}

		// Check the plugin's own lockout store — reliable, and diagnostic.
		$rec     = State::get( $user_key );
		$count   = is_array( $rec ) && isset( $rec['count'] ) ? (int) $rec['count'] : 0;
		$state_lock = is_array( $rec ) && ! empty( $rec['until'] ) && (int) $rec['until'] > time();

		if ( $state_lock || $body_lock ) {
			return $this->result( 'bruteforce', $label, 'passed', sprintf( /* translators: %d: attempts */ __( 'Locked out after %d failed logins.', 'securelite-agent' ), $count ) );
		}
		if ( $count > 0 ) {
			return $this->result( 'bruteforce', $label, 'failed', sprintf( /* translators: 1: count, 2: max */ __( 'Failures are recorded (%1$d) but the lockout did not trip (threshold %2$d). Check Max attempts.', 'securelite-agent' ), $count, $max ) );
		}
		return $this->result( 'bruteforce', $label, 'failed', __( 'No failed logins were recorded at all — the login attempts are not reaching the lockout counter (likely the login endpoint or a conflicting redirect). Tell SecureLite support.', 'securelite-agent' ) );
	}

	private function upload_probe( $key, $label, $filename, $content, $token ) {
		list( $boundary, $body ) = $this->multipart(
			array( 'action' => 'securelite_selftest_noop' ),
			'file',
			$filename,
			$content
		);
		$res = $this->probe(
			admin_url( 'admin-ajax.php' ),
			$token,
			array(
				'method'  => 'POST',
				'headers' => array( 'Content-Type' => 'multipart/form-data; boundary=' . $boundary ),
				'body'    => $body,
			)
		);
		if ( is_wp_error( $res ) ) {
			return $this->result( $key, $label, 'error', $res->get_error_message() );
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		if ( 403 === $code ) {
			return $this->result( $key, $label, 'passed', __( 'Upload blocked with HTTP 403.', 'securelite-agent' ) );
		}
		if ( empty( securelite_setting( 'firewall' ) ) ) {
			return $this->result( $key, $label, 'not_enabled', __( 'Firewall is disabled — the upload virtual patch needs it on.', 'securelite-agent' ) );
		}
		return $this->result( $key, $label, 'failed', sprintf( /* translators: %d: HTTP code */ __( 'Upload not blocked (HTTP %d).', 'securelite-agent' ), $code ) );
	}

	private function xmlrpc_probe( $token ) {
		$label = __( 'XML-RPC protection', 'securelite-agent' );
		$xml   = '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>';
		$res   = $this->probe(
			site_url( 'xmlrpc.php' ),
			$token,
			array(
				'method'  => 'POST',
				'headers' => array( 'Content-Type' => 'text/xml' ),
				'body'    => $xml,
			)
		);
		if ( is_wp_error( $res ) ) {
			return $this->result( 'xmlrpc', $label, 'error', $res->get_error_message() );
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		$body = (string) wp_remote_retrieve_body( $res );
		$has_methods = ( false !== strpos( $body, 'wp.getUsersBlogs' ) );
		if ( 403 === $code || ( false !== stripos( $body, 'disabled' ) ) || ( false !== strpos( $body, 'faultCode' ) && ! $has_methods ) ) {
			return $this->result( 'xmlrpc', $label, 'passed', __( 'xmlrpc.php refused the request.', 'securelite-agent' ) );
		}
		if ( empty( securelite_setting( 'block_xmlrpc' ) ) ) {
			return $this->result( 'xmlrpc', $label, 'not_enabled', __( 'XML-RPC blocking is off.', 'securelite-agent' ) );
		}
		return $this->result( 'xmlrpc', $label, 'failed', __( 'xmlrpc.php responded with the method list.', 'securelite-agent' ) );
	}

	/**
	 * Scanner test: plant an inert sample the malware scanner must flag as
	 * Critical, then delete it.
	 *
	 * Unlike the other probes this one runs in-process — the scanner is not an
	 * HTTP-path protection, so there is nothing to fire a request at. It still
	 * exercises the REAL per-file code path (traversal eligibility, file read,
	 * signature match) via Malware_Scanner::scan_file(), rather than
	 * re-implementing the check and proving nothing.
	 *
	 * The samples are inert: the PHP one exits on its first statement and every
	 * payload in both files is a string literal. They exist on disk for the
	 * duration of one scan_file() call and are removed in a finally block.
	 *
	 * @return array Result row.
	 */
	private function scanner_probe() {
		$key   = 'scanner';
		$label = __( 'Malware scanner detection', 'securelite-agent' );

		if ( empty( securelite_setting( 'malware_scan' ) ) ) {
			return $this->result( $key, $label, 'not_enabled', __( 'Malware scanning is off — enable it in Settings.', 'securelite-agent' ) );
		}

		$up = wp_upload_dir();
		if ( ! empty( $up['error'] ) || empty( $up['basedir'] ) ) {
			return $this->result( $key, $label, 'error', __( 'Could not locate the uploads folder to place the sample.', 'securelite-agent' ) );
		}

		$dir = trailingslashit( $up['basedir'] ) . self::SELFTEST_DIR_PREFIX . wp_generate_password( 8, false );
		if ( ! wp_mkdir_p( $dir ) ) {
			return $this->result( $key, $label, 'error', __( 'The uploads folder is not writable, so the scanner sample could not be created.', 'securelite-agent' ) );
		}

		// Built from single-quoted parts so nothing here is ever interpolated.
		$php_body = '<?php' . "\n"
			. 'exit; // SecureLite verification sample — inert, deleted immediately.' . "\n"
			. '$a = \'eval(base64_decode("ZXhpdDs="))\';' . "\n"
			. '$b = \'system($_GET["cmd"])\';' . "\n";

		$js_body = '/* SecureLite verification sample — inert, deleted immediately. */' . "\n"
			. 'var a = \'eval(atob("YWxlcnQoMSk="))\';' . "\n"
			. 'var b = \'navigator.clipboard.writeText("x"); verify you are human, press Win+R\';' . "\n";

		$samples = array(
			array(
				'name' => __( 'PHP backdoor', 'securelite-agent' ),
				'file' => $dir . '/sl-sample-backdoor.php',
				'body' => $php_body,
			),
			array(
				'name' => __( 'JS injection', 'securelite-agent' ),
				'file' => $dir . '/sl-sample-injection.js',
				'body' => $js_body,
			),
		);

		$scanner = new Malware_Scanner();
		$missed  = array();
		$err     = '';

		try {
			foreach ( $samples as $s ) {
				if ( false === @file_put_contents( $s['file'], $s['body'] ) ) { // phpcs:ignore
					$err = __( 'Could not write the scanner sample to the uploads folder.', 'securelite-agent' );
					break;
				}
				if ( ! $scanner->is_scannable_path( $s['file'] ) ) {
					$missed[] = $s['name'] . __( ' (path excluded from the scan)', 'securelite-agent' );
					continue;
				}
				$res = $scanner->scan_file( $s['file'] );
				if ( ! $res || 2 !== (int) $res['severity'] ) {
					$missed[] = $s['name'];
				}
			}
		} finally {
			$this->remove_selftest_dir( $dir );
		}

		if ( '' !== $err ) {
			return $this->result( $key, $label, 'error', $err );
		}
		if ( empty( $missed ) ) {
			return $this->result( $key, $label, 'passed', __( 'Planted a PHP backdoor and a JS injection sample — both flagged Critical, both deleted.', 'securelite-agent' ) );
		}
		return $this->result(
			$key,
			$label,
			'failed',
			sprintf(
				/* translators: %s: comma-separated list of sample names */
				__( 'The scanner did not flag: %s. Signatures or scan coverage need attention.', 'securelite-agent' ),
				implode( ', ', $missed )
			)
		);
	}

	/**
	 * Does PHP actually execute inside the uploads directory?
	 *
	 * This is the single most important piece of server-side hardening on a
	 * WordPress site: almost every successful compromise ends with a PHP file
	 * dropped in uploads. An .htaccess rule is the usual defence, but a rule is
	 * only a claim — Nginx ignores .htaccess entirely, and on Apache the rule
	 * may be overridden by a vhost. So rather than assume, write an inert file
	 * and ask the server for it.
	 *
	 * The sample echoes a marker and nothing else. If the marker comes back,
	 * uploads is executable and a dropped shell would run.
	 *
	 * @param string $token Self-test token.
	 * @return array Result row.
	 */
	private function uploads_exec_probe( $token ) {
		$key   = 'uploads_exec';
		$label = __( 'PHP execution blocked in uploads', 'securelite-agent' );

		// The marker is split across concatenated literals so the full string
		// exists ONLY in the executed output, never in the file's source. If the
		// server serves the file as plain text instead of running it, the source
		// comes back — and a whole-marker source would make us report execution
		// that never happened, a false critical on the most important check here.
		$part_a = 'SL-UPLOADS-EXEC';
		$part_b = strtoupper( substr( md5( $token ), 0, 8 ) );
		$marker = $part_a . '-' . $part_b;

		$up = wp_upload_dir();
		if ( ! empty( $up['error'] ) || empty( $up['basedir'] ) || empty( $up['baseurl'] ) ) {
			return $this->result( $key, $label, 'error', __( 'Could not resolve the uploads directory.', 'securelite-agent' ) );
		}

		$dirname = self::SELFTEST_DIR_PREFIX . wp_generate_password( 8, false );
		$dir     = trailingslashit( $up['basedir'] ) . $dirname;
		if ( ! wp_mkdir_p( $dir ) ) {
			return $this->result( $key, $label, 'error', __( 'The uploads directory is not writable, so this could not be tested.', 'securelite-agent' ) );
		}

		$file = $dir . '/sl-exec-probe.php';
		$url  = trailingslashit( $up['baseurl'] ) . $dirname . '/sl-exec-probe.php';

		try {
			$body = '<?php echo ' . var_export( $part_a, true ) . " . '-' . " . var_export( $part_b, true ) . '; // SecureLite inert execution probe';
			if ( false === @file_put_contents( $file, $body ) ) { // phpcs:ignore
				return $this->result( $key, $label, 'error', __( 'Could not write the probe file into uploads.', 'securelite-agent' ) );
			}

			$res = $this->probe( $url, $token, array( 'method' => 'GET' ) );
			if ( is_wp_error( $res ) ) {
				return $this->result( $key, $label, 'error', $res->get_error_message() );
			}

			$code = (int) wp_remote_retrieve_response_code( $res );
			$out  = (string) wp_remote_retrieve_body( $res );

			// The marker came back: the server ran our PHP. This is the finding
			// that matters most on this whole screen.
			if ( false !== strpos( $out, $marker ) ) {
				return $this->result(
					$key,
					$label,
					'failed',
					__( 'PHP RUNS in your uploads folder. A file dropped there by an attacker would execute. Apply the uploads hardening on the dashboard, or add a server rule denying PHP under wp-content/uploads.', 'securelite-agent' )
				);
			}

			if ( 403 === $code || 404 === $code ) {
				return $this->result(
					$key,
					$label,
					'passed',
					sprintf( /* translators: %d: HTTP status code */ __( 'The server refused to serve a PHP file from uploads (HTTP %d).', 'securelite-agent' ), $code )
				);
			}

			// Served, but not executed — the source came back as text. The shell
			// would not run, though the file is still readable.
			if ( 200 === $code ) {
				return $this->result(
					$key,
					$label,
					'passed',
					__( 'PHP does not execute in uploads — the file was served as plain text, not run. Denying access outright would be tidier, but a dropped shell could not run.', 'securelite-agent' )
				);
			}

			return $this->result( $key, $label, 'error', sprintf( /* translators: %d: HTTP status code */ __( 'Inconclusive: the server answered with HTTP %d.', 'securelite-agent' ), $code ) );
		} finally {
			$this->remove_selftest_dir( $dir );
		}
	}

	/**
	 * Is a sensitive path readable over HTTP? Used for files that never boot
	 * WordPress — the plugin cannot block these itself, so it reports honestly
	 * instead of pretending to protect them.
	 *
	 * @param string $key      Check key.
	 * @param string $label    Display label.
	 * @param string $rel_path Path relative to the site root.
	 * @param string $token    Self-test token.
	 * @param string $advice   What to do when it is reachable.
	 * @return array Result row.
	 */
	private function exposure_probe( $key, $label, $rel_path, $token, $advice ) {
		$url = home_url( '/' . ltrim( $rel_path, '/' ) );
		$res = $this->probe( $url, $token, array( 'method' => 'GET' ) );

		if ( is_wp_error( $res ) ) {
			return $this->result( $key, $label, 'error', $res->get_error_message() );
		}

		$code = (int) wp_remote_retrieve_response_code( $res );
		$len  = strlen( (string) wp_remote_retrieve_body( $res ) );

		if ( 200 === $code && $len > 0 ) {
			return $this->result(
				$key,
				$label,
				'failed',
				sprintf(
					/* translators: 1: path, 2: what to do about it */
					__( '/%1$s is readable by anyone. %2$s', 'securelite-agent' ),
					ltrim( $rel_path, '/' ),
					$advice
				)
			);
		}

		return $this->result(
			$key,
			$label,
			'passed',
			sprintf( /* translators: 1: path, 2: HTTP status code */ __( '/%1$s is not publicly readable (HTTP %2$d).', 'securelite-agent' ), ltrim( $rel_path, '/' ), $code )
		);
	}

	/* ------------------------------------------------------------- plumbing */

	/**
	 * Resolve a reachable base URL (home, or a 127.0.0.1 fallback with Host).
	 *
	 * @param string $token Self-test token.
	 * @return string Base URL, or '' if unreachable.
	 */
	private function resolve_base( $token ) {
		$home = home_url( '/' );
		$r    = $this->probe( $home, $token );
		if ( ! is_wp_error( $r ) ) {
			return $home;
		}

		$p      = wp_parse_url( $home );
		$scheme = isset( $p['scheme'] ) ? $p['scheme'] : 'http';
		$host   = isset( $p['host'] ) ? $p['host'] : '';
		$port   = isset( $p['port'] ) ? ':' . $p['port'] : '';
		$path   = isset( $p['path'] ) ? $p['path'] : '/';
		if ( '' === $host ) {
			return '';
		}
		$this->host_header = $host;
		$alt               = $scheme . '://127.0.0.1' . $port . $path;
		$r2                = $this->probe( $alt, $token );
		if ( ! is_wp_error( $r2 ) ) {
			return $alt;
		}
		$this->host_header = '';
		return '';
	}

	/**
	 * Loopback HTTP request carrying the self-test token.
	 *
	 * @param string $url   URL.
	 * @param string $token Token.
	 * @param array  $args  wp_remote args.
	 * @return array|\WP_Error
	 */
	private function probe( $url, $token, $args = array() ) {
		$defaults = array(
			'timeout'     => 12,
			'redirection' => 0,
			'sslverify'   => false,
			'blocking'    => true,
			'headers'     => array(),
		);
		$args                                     = wp_parse_args( $args, $defaults );
		$args['headers']['X-SecureLite-Selftest'] = $token;
		if ( '' !== $this->host_header ) {
			$args['headers']['Host'] = $this->host_header;
		}
		return wp_remote_request( $url, $args );
	}

	/**
	 * Build a multipart/form-data body with one file part.
	 *
	 * @return array [ boundary, body ]
	 */
	private function multipart( $fields, $file_field, $filename, $content ) {
		$boundary = '----SecureLite' . wp_generate_password( 20, false );
		$b        = '';
		foreach ( $fields as $k => $v ) {
			$b .= "--{$boundary}\r\nContent-Disposition: form-data; name=\"{$k}\"\r\n\r\n{$v}\r\n";
		}
		$b .= "--{$boundary}\r\nContent-Disposition: form-data; name=\"{$file_field}\"; filename=\"{$filename}\"\r\n";
		$b .= "Content-Type: application/octet-stream\r\n\r\n{$content}\r\n";
		$b .= "--{$boundary}--\r\n";
		return array( $boundary, $b );
	}

	/**
	 * Remove side-effects: the token, and the brute-force lockout entries the
	 * loopback requests created (keyed on the loopback IP + throwaway user).
	 *
	 * @param string $token Token.
	 */
	private function cleanup( $token ) {
		delete_transient( self::TOKEN_KEY );

		$user = 'sl_selftest_' . substr( md5( $token ), 0, 6 );
		State::delete( 'lockout_user_' . md5( strtolower( $user ) ) );
		foreach ( array( '127.0.0.1', '::1', 'localhost' ) as $ip ) {
			State::delete( 'lockout_ip_' . md5( $ip ) );
		}

		// Belt and braces: sweep any sample directory an interrupted run left behind.
		$up = wp_upload_dir();
		if ( empty( $up['error'] ) && ! empty( $up['basedir'] ) ) {
			$stale = glob( trailingslashit( $up['basedir'] ) . self::SELFTEST_DIR_PREFIX . '*', GLOB_ONLYDIR );
			foreach ( (array) $stale as $d ) {
				$this->remove_selftest_dir( $d );
			}
		}
	}

	/**
	 * Delete a verification sample directory and the files directly inside it.
	 * The prefix check makes it impossible to point this at anything else.
	 *
	 * @param string $dir Absolute path.
	 */
	private function remove_selftest_dir( $dir ) {
		if ( ! is_dir( $dir ) ) {
			return;
		}
		if ( false === strpos( wp_normalize_path( $dir ), '/' . self::SELFTEST_DIR_PREFIX ) ) {
			return;
		}
		foreach ( (array) glob( trailingslashit( $dir ) . '*' ) as $f ) {
			if ( is_file( $f ) ) {
				@unlink( $f ); // phpcs:ignore
			}
		}
		@rmdir( $dir ); // phpcs:ignore
	}

	private function result( $key, $label, $status, $detail ) {
		return array(
			'key'    => $key,
			'label'  => $label,
			'status' => $status, // passed | not_enabled | failed | error
			'detail' => $detail,
		);
	}

	private function redirect() {
		wp_safe_redirect( add_query_arg( array( 'page' => 'securelite-verify', 'sl_verified' => '1' ), admin_url( 'admin.php' ) ) );
		exit;
	}
}
