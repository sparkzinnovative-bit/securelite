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
		'uploads_exec'      => 'uploads',
	);

	/** Prefix for the throwaway directory the scanner probe writes into. */
	const SELFTEST_DIR_PREFIX = 'securelite-selftest-';

	/** @var string Host header to send when probing via a loopback IP. */
	private $host_header = '';

	/** Transient holding a live, step-by-step run between requests. */
	const RUN_KEY = 'securelite_sim_run';

	/** How long a live run's token and context survive between steps. */
	const RUN_TTL = 600;

	public function hooks() {
		add_action( 'admin_menu', array( $this, 'menu' ), 21 );
		add_action( 'admin_post_securelite_run_simulation', array( $this, 'run_simulation' ) );
		add_action( 'admin_post_securelite_verify_fix', array( $this, 'fix' ) );

		// The live, one-check-at-a-time run the Verification screen drives. The
		// form post above stays as the no-JavaScript path to the same results.
		add_action( 'wp_ajax_securelite_sim_start', array( $this, 'ajax_start' ) );
		add_action( 'wp_ajax_securelite_sim_step', array( $this, 'ajax_step' ) );
		add_action( 'wp_ajax_securelite_sim_finish', array( $this, 'ajax_finish' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'live_script_data' ), 20 );
	}

	/**
	 * Every check, in the order it runs: key => [ label, what is happening now ].
	 *
	 * @return array<string,array{0:string,1:string}>
	 */
	public function checks() {
		return array(
			'sqli'              => array( __( 'SQL injection', 'securelite-wp-security' ), __( 'Sending an SQL injection payload…', 'securelite-wp-security' ) ),
			'xss'               => array( __( 'Cross-site scripting (XSS)', 'securelite-wp-security' ), __( 'Injecting a script tag…', 'securelite-wp-security' ) ),
			'lfi'               => array( __( 'Directory traversal / LFI', 'securelite-wp-security' ), __( 'Requesting /etc/passwd through a traversal path…', 'securelite-wp-security' ) ),
			'user_enum'         => array( __( 'User enumeration (?author=N)', 'securelite-wp-security' ), __( 'Trying to discover usernames…', 'securelite-wp-security' ) ),
			'bruteforce'        => array( __( 'Brute-force lockout', 'securelite-wp-security' ), __( 'Guessing passwords until the lock trips…', 'securelite-wp-security' ) ),
			'upload_malicious'  => array( __( 'Malicious upload (PHP as .jpg)', 'securelite-wp-security' ), __( 'Uploading PHP disguised as an image…', 'securelite-wp-security' ) ),
			'upload_executable' => array( __( 'Executable upload (.php)', 'securelite-wp-security' ), __( 'Uploading a .php file…', 'securelite-wp-security' ) ),
			'xmlrpc'            => array( __( 'XML-RPC protection', 'securelite-wp-security' ), __( 'Calling XML-RPC the way password bots do…', 'securelite-wp-security' ) ),
			'bot'               => array( __( 'Bot / scanner signature', 'securelite-wp-security' ), __( 'Knocking as a known attack scanner…', 'securelite-wp-security' ) ),
			'scanner'           => array( __( 'Malware scanner detection', 'securelite-wp-security' ), __( 'Planting an inert backdoor sample for the scanner…', 'securelite-wp-security' ) ),
			'uploads_exec'      => array( __( 'PHP execution blocked in uploads', 'securelite-wp-security' ), __( 'Checking whether PHP runs in your uploads folder…', 'securelite-wp-security' ) ),
			'exposure_vcs'      => array( __( 'Version-control exposure (.git)', 'securelite-wp-security' ), __( 'Looking for a downloadable .git folder…', 'securelite-wp-security' ) ),
			'exposure_readme'   => array( __( 'WordPress version disclosure (readme.html)', 'securelite-wp-security' ), __( 'Checking whether readme.html reveals your version…', 'securelite-wp-security' ) ),
			'backup_exposure'   => array( __( 'wp-config backup exposure', 'securelite-wp-security' ), __( 'Trying to download a configuration backup…', 'securelite-wp-security' ) ),
		);
	}

	/**
	 * Run one check by key.
	 *
	 * @param string $key   Check key from checks().
	 * @param string $token Self-test token.
	 * @param string $base  Reachable base URL.
	 * @return array Result row.
	 */
	private function run_check( $key, $token, $base ) {
		$label = $this->checks()[ $key ][0];
		switch ( $key ) {
			case 'sqli':
				return $this->fw_probe( 'sqli', $label, add_query_arg( 'id', "1' UNION SELECT username,password FROM wp_users-- -", $base ), $token );
			case 'xss':
				return $this->fw_probe( 'xss', $label, add_query_arg( 's', '<script>alert(1)</script>', $base ), $token );
			case 'lfi':
				return $this->fw_probe( 'lfi', $label, add_query_arg( 'file', '../../../../etc/passwd', $base ), $token );
			case 'user_enum':
				return $this->enum_probe( $base, $token );
			case 'bruteforce':
				return $this->bruteforce_probe( $token );
			case 'upload_malicious':
				return $this->upload_probe( 'upload_malicious', $label, 'sl-selftest.jpg', '<?php /* SECURELITE-SELFTEST */ ?>', $token );
			case 'upload_executable':
				return $this->upload_probe( 'upload_executable', $label, 'sl-selftest.php', 'SECURELITE-SELFTEST', $token );
			case 'xmlrpc':
				return $this->xmlrpc_probe( $token );
			case 'bot':
				return $this->fw_probe( 'bot', $label, $base, $token, 'GET', array( 'headers' => array( 'User-Agent' => 'sqlmap/1.7' ) ) );
			case 'scanner':
				return $this->scanner_probe();
			case 'uploads_exec':
				return $this->uploads_exec_probe( $token );
			case 'exposure_vcs':
				return $this->exposure_probe( 'exposure_vcs', $label, '.git/config', $token, __( 'Deny access to .git and .svn at the server, or keep the repository outside the web root.', 'securelite-wp-security' ) );
			case 'exposure_readme':
				return $this->exposure_probe( 'exposure_readme', $label, 'readme.html', $token, __( 'Deny access to readme.html at the server, or delete it — WordPress does not need it.', 'securelite-wp-security' ), '/<br\s*\/?>\s*Version\s+\d+\.\d+/i' );
			case 'backup_exposure':
				return $this->config_backup_probe( $token );
		}
		return $this->result( $key, $label, 'error', __( 'Unknown check.', 'securelite-wp-security' ) );
	}

	/**
	 * Which of these results can be fixed with one click right now.
	 *
	 * @param array $results Result rows.
	 * @return string[] Check keys.
	 */
	public static function fixable_now( $results ) {
		$keys = array();
		foreach ( (array) $results as $r ) {
			if ( ! isset( self::FIXABLE[ $r['key'] ] ) || in_array( $r['status'], array( 'passed', 'error' ), true ) ) {
				continue;
			}
			// Re-applying a rule the server is already ignoring would only loop.
			if ( 'uploads_exec' === $r['key'] && ( new Hardening() )->is_protected() ) {
				continue;
			}
			$keys[] = $r['key'];
		}
		return $keys;
	}

	/**
	 * The detail line to show for a saved result.
	 *
	 * A saved report can outlive the state it describes. If the uploads rule was
	 * missing when the test ran but is in place now, the saved text would tell
	 * the owner to click a button that is (correctly) no longer shown.
	 *
	 * @param array $r Result row.
	 * @return string
	 */
	public static function display_detail( $r ) {
		if ( 'uploads_exec' === $r['key'] && 'failed' === $r['status']
			&& isset( $r['rule_present'] ) && false === $r['rule_present']
			&& ( new Hardening() )->is_protected() ) {
			return __( 'SecureLite\'s protection rule has been added since this test ran. Click Run again to confirm it works.', 'securelite-wp-security' );
		}
		return (string) $r['detail'];
	}

	/**
	 * Give the live screen its endpoint, nonce and words.
	 *
	 * @param string $hook Admin page hook.
	 */
	public function live_script_data( $hook ) {
		if ( false === strpos( (string) $hook, 'securelite-verify' ) || ! wp_script_is( 'securelite-admin', 'enqueued' ) ) {
			return;
		}
		wp_localize_script(
			'securelite-admin',
			'SecureLiteSim',
			array(
				'ajax'    => admin_url( 'admin-ajax.php' ),
				'nonce'   => wp_create_nonce( 'securelite_sim' ),
				'fixNonce' => wp_create_nonce( 'securelite_verify_fix' ),
				'post'    => admin_url( 'admin-post.php' ),
				'report'  => add_query_arg( array( 'page' => 'securelite-verify', 'sl_verified' => '1' ), admin_url( 'admin.php' ) ),
				'autorun' => isset( $_GET['sl_autorun'] ) ? 1 : 0, // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display flag only; the run itself is nonce-checked.
				'i18n'    => array(
					'title'    => __( 'Attacking your site', 'securelite-wp-security' ),
					'sub'      => __( 'Real attacks, harmless payloads. Nothing is saved and everything is cleaned up.', 'securelite-wp-security' ),
					/* translators: 1: checks finished, 2: total checks */
					'progress' => __( '%1$d of %2$d', 'securelite-wp-security' ),
					'queued'   => __( 'Waiting', 'securelite-wp-security' ),
					'passed'   => __( 'Passed', 'securelite-wp-security' ),
					'failed'   => __( 'Failed', 'securelite-wp-security' ),
					'off'      => __( 'Not enabled', 'securelite-wp-security' ),
					'error'    => __( 'Skipped', 'securelite-wp-security' ),
					'cleaning' => __( 'Cleaning up everything the test created…', 'securelite-wp-security' ),
					'doneAll'  => __( 'Every attack was blocked', 'securelite-wp-security' ),
					/* translators: 1: blocked count, 2: total */
					'done'     => __( '%1$d of %2$d protections held', 'securelite-wp-security' ),
					'subAll'   => __( 'Every protection blocked its attack. Everything the test created has been removed.', 'securelite-wp-security' ),
					'subFix'   => __( 'Use the buttons below to fix anything that did not hold, then re-test.', 'securelite-wp-security' ),
					'fix'      => __( 'Enable & re-test', 'securelite-wp-security' ),
					'print'    => __( 'Print / save report', 'securelite-wp-security' ),
					'again'    => __( 'Run again', 'securelite-wp-security' ),
					'start'    => __( 'Could not start the simulation:', 'securelite-wp-security' ),
					'retry'    => __( 'Run it again', 'securelite-wp-security' ),
					'lost'     => __( 'This check could not run — the request did not complete.', 'securelite-wp-security' ),
				),
			)
		);
	}

	/**
	 * Common guard for the live endpoints.
	 */
	private function ajax_guard() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'You do not have permission to do this.', 'securelite-wp-security' ) ), 403 );
		}
		check_ajax_referer( 'securelite_sim', 'nonce' );
	}

	/**
	 * Start a live run: token, reachable base URL, and the list of checks.
	 */
	public function ajax_start() {
		$this->ajax_guard();

		$token = wp_generate_password( 32, false );
		set_transient( self::TOKEN_KEY, $token, self::RUN_TTL );

		$base = $this->resolve_base( $token );
		if ( '' === $base ) {
			delete_transient( self::TOKEN_KEY );
			$msg = __( 'Could not reach the site over HTTP (loopback). Some local/hosting setups block this. The individual protections may still be active.', 'securelite-wp-security' );
			State::set( 'verification_error', $msg );
			State::delete( 'verification_results' );
			State::set( 'verification_at', time() );
			wp_send_json_error( array( 'message' => $msg ) );
		}

		set_transient(
			self::RUN_KEY,
			array(
				'token'   => $token,
				'base'    => $base,
				'host'    => $this->host_header,
				'results' => array(),
			),
			self::RUN_TTL
		);

		$list = array();
		foreach ( $this->checks() as $key => $c ) {
			$list[] = array( 'key' => $key, 'label' => $c[0], 'doing' => $c[1] );
		}
		wp_send_json_success( array( 'checks' => $list ) );
	}

	/**
	 * Run one check of the live run.
	 */
	public function ajax_step() {
		$this->ajax_guard();

		$key = isset( $_POST['check'] ) ? sanitize_key( wp_unslash( $_POST['check'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified by check_ajax_referer() in ajax_guard().
		$run = get_transient( self::RUN_KEY );
		if ( ! is_array( $run ) || ! isset( $this->checks()[ $key ] ) ) {
			wp_send_json_error( array( 'message' => __( 'The simulation expired. Run it again.', 'securelite-wp-security' ) ) );
		}

		// Keep the token alive for slow hosts: each step renews the window.
		set_transient( self::TOKEN_KEY, $run['token'], self::RUN_TTL );
		$this->host_header = (string) $run['host'];

		$result                   = $this->run_check( $key, $run['token'], $run['base'] );
		$run['results'][ $key ]   = $result;
		set_transient( self::RUN_KEY, $run, self::RUN_TTL );

		wp_send_json_success( $result );
	}

	/**
	 * Clean up and store the live run exactly as a form-posted run would.
	 */
	public function ajax_finish() {
		$this->ajax_guard();

		$run = get_transient( self::RUN_KEY );
		delete_transient( self::RUN_KEY );
		if ( ! is_array( $run ) ) {
			wp_send_json_error( array( 'message' => __( 'The simulation expired. Run it again.', 'securelite-wp-security' ) ) );
		}

		// Checks the browser never got to (closed tab, lost connection) are
		// recorded as skipped rather than silently missing from the report.
		$results = array();
		foreach ( $this->checks() as $key => $c ) {
			$results[] = isset( $run['results'][ $key ] )
				? $run['results'][ $key ]
				: $this->result( $key, $c[0], 'error', __( 'Did not run — the simulation was interrupted.', 'securelite-wp-security' ) );
		}

		$this->cleanup( $run['token'] );
		$summary            = $this->store_results( $results );
		$summary['fixable'] = self::fixable_now( $results );
		wp_send_json_success( $summary );
	}

	public function menu() {
		add_submenu_page(
			'securelite',
			__( 'Verification', 'securelite-wp-security' ),
			__( 'Verification', 'securelite-wp-security' ),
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
		$hdr = isset( $_SERVER['HTTP_X_SECURELITE_SELFTEST'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_SECURELITE_SELFTEST'] ) ) : '';
		if ( '' === $hdr ) {
			return false;
		}
		$tok = get_transient( self::TOKEN_KEY );
		return $tok && hash_equals( (string) $tok, $hdr );
	}

	/* --------------------------------------------------------------- runner */

	public function run_simulation() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'securelite-wp-security' ) );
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
			wp_die( esc_html__( 'You do not have permission to do this.', 'securelite-wp-security' ) );
		}
		check_admin_referer( 'securelite_verify_fix' );
		$key = isset( $_POST['check'] ) ? sanitize_key( wp_unslash( $_POST['check'] ) ) : '';
		$this->apply_fix( $key );
		// Re-test on the live screen so the fix is seen turning green check by
		// check. Without JavaScript the page offers the Run button as usual.
		wp_safe_redirect( add_query_arg( array( 'page' => 'securelite-verify', 'sl_autorun' => '1' ), admin_url( 'admin.php' ) ) );
		exit;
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
			case 'uploads':
				// Not a setting: write the managed rule into uploads/.htaccess. A
				// failure is reported on the screen the owner is looking at, because
				// the re-test alone would only repeat "PHP runs" without saying why.
				$res = ( new Hardening() )->apply();
				if ( is_wp_error( $res ) ) {
					set_transient( 'securelite_verify_fix_error_' . get_current_user_id(), $res->get_error_message(), 5 * MINUTE_IN_SECONDS );
				}
				return;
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
			State::set( 'verification_error', __( 'Could not reach the site over HTTP (loopback). Some local/hosting setups block this. The individual protections may still be active.', 'securelite-wp-security' ) );
			State::delete( 'verification_results' );
			State::set( 'verification_at', time() );
			return;
		}

		$results = array();
		foreach ( array_keys( $this->checks() ) as $key ) {
			$results[] = $this->run_check( $key, $token, $base );
		}

		// Teardown: remove anything the run created.
		$this->cleanup( $token );
		$this->store_results( $results );
	}

	/**
	 * Score and persist a finished run.
	 *
	 * @param array $results Result rows.
	 * @return array{passed:int,total:int,skipped:int}
	 */
	private function store_results( $results ) {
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

		return array(
			'passed'  => $passed,
			'total'   => $applicable,
			'skipped' => $skipped,
		);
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
			return $this->result( $key, $label, 'passed', __( 'Blocked with HTTP 403.', 'securelite-wp-security' ) );
		}
		if ( empty( securelite_setting( 'firewall' ) ) ) {
			return $this->result( $key, $label, 'not_enabled', __( 'Firewall is disabled — enable it in Settings.', 'securelite-wp-security' ) );
		}
		if ( 'monitor' === securelite_setting( 'firewall_mode', 'monitor' ) ) {
			return $this->result( $key, $label, 'not_enabled', __( 'Firewall is in Monitor mode (logs only). Switch to Block to enforce.', 'securelite-wp-security' ) );
		}
		return $this->result( $key, $label, 'failed', sprintf( /* translators: %d: HTTP code */ __( 'Not blocked (HTTP %d).', 'securelite-wp-security' ), $code ) );
	}

	private function enum_probe( $base, $token ) {
		$label = __( 'User enumeration (?author=N)', 'securelite-wp-security' );
		$res   = $this->probe( add_query_arg( 'author', '1', $base ), $token, array( 'method' => 'GET' ) );
		if ( is_wp_error( $res ) ) {
			return $this->result( 'user_enum', $label, 'error', $res->get_error_message() );
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		$loc  = (string) wp_remote_retrieve_header( $res, 'location' );
		if ( ( 301 === $code || 302 === $code ) && false === strpos( $loc, '/author/' ) ) {
			return $this->result( 'user_enum', $label, 'passed', __( 'Redirected away with no username disclosure.', 'securelite-wp-security' ) );
		}
		if ( empty( securelite_setting( 'disable_user_enum' ) ) ) {
			return $this->result( 'user_enum', $label, 'not_enabled', __( 'User-enumeration blocking is off.', 'securelite-wp-security' ) );
		}
		return $this->result( 'user_enum', $label, 'failed', __( 'Author enumeration was not blocked.', 'securelite-wp-security' ) );
	}

	private function bruteforce_probe( $token ) {
		$label = __( 'Brute-force lockout', 'securelite-wp-security' );

		if ( empty( securelite_setting( 'login_protection' ) ) ) {
			return $this->result( 'bruteforce', $label, 'not_enabled', __( 'Login protection is off — enable it in Settings.', 'securelite-wp-security' ) );
		}

		// These probes originate from the site itself, so if loopback is on the
		// trusted-IP list the lockout will (correctly) ignore them. Say so
		// instead of reporting a failure the admin cannot act on.
		if ( securelite_ip_allowed( '127.0.0.1' ) || securelite_ip_allowed( '::1' ) ) {
			return $this->result(
				'bruteforce',
				$label,
				'error',
				__( 'Skipped: this site\'s own loopback address is on the trusted-IP list, so the lockout deliberately ignores these probes. Remove 127.0.0.1 / ::1 from Trusted IPs to test the lockout.', 'securelite-wp-security' )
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
			// The username lock tripping is not the whole test. The address lock
			// is what stops an attacker who simply switches to another username,
			// so try a username that has never failed, from the same address. If
			// it is not refused, the address lock is not holding — report that
			// rather than a pass.
			$fresh = $this->probe(
				$login,
				$token,
				array(
					'method' => 'POST',
					'body'   => array( 'log' => 'sl_selftest_fresh_' . substr( md5( $token ), 6, 6 ), 'pwd' => 'wrong-fresh', 'wp-submit' => 'Log In' ),
				)
			);
			$fresh_body = is_wp_error( $fresh ) ? '' : (string) wp_remote_retrieve_body( $fresh );
			if ( ! preg_match( '/too many failed|try again later/i', $fresh_body ) ) {
				return $this->result(
					'bruteforce',
					$label,
					'failed',
					__( 'The username was locked, but the same address could keep guessing with a different username. Another plugin may be answering the login before SecureLite — see "I entered the wrong password several times and was not locked out" on the Support screen.', 'securelite-wp-security' )
				);
			}
			return $this->result( 'bruteforce', $label, 'passed', sprintf( /* translators: %d: attempts */ __( 'Locked out after %d failed logins, and the address stayed locked when a different username was tried.', 'securelite-wp-security' ), $count ) );
		}
		if ( $count > 0 ) {
			return $this->result( 'bruteforce', $label, 'failed', sprintf( /* translators: 1: count, 2: max */ __( 'Failures are recorded (%1$d) but the lockout did not trip (threshold %2$d). Check Max attempts.', 'securelite-wp-security' ), $count, $max ) );
		}
		return $this->result( 'bruteforce', $label, 'failed', __( 'No failed logins were recorded at all — the login attempts are not reaching the lockout counter (likely the login endpoint or a conflicting redirect). Tell SecureLite support.', 'securelite-wp-security' ) );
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
			return $this->result( $key, $label, 'passed', __( 'Upload blocked with HTTP 403.', 'securelite-wp-security' ) );
		}
		if ( empty( securelite_setting( 'firewall' ) ) ) {
			return $this->result( $key, $label, 'not_enabled', __( 'Firewall is disabled — the upload virtual patch needs it on.', 'securelite-wp-security' ) );
		}
		return $this->result( $key, $label, 'failed', sprintf( /* translators: %d: HTTP code */ __( 'Upload not blocked (HTTP %d).', 'securelite-wp-security' ), $code ) );
	}

	private function xmlrpc_probe( $token ) {
		$label = __( 'XML-RPC protection', 'securelite-wp-security' );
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
			return $this->result( 'xmlrpc', $label, 'passed', __( 'xmlrpc.php refused the request.', 'securelite-wp-security' ) );
		}
		if ( empty( securelite_setting( 'block_xmlrpc' ) ) ) {
			return $this->result( 'xmlrpc', $label, 'not_enabled', __( 'XML-RPC blocking is off.', 'securelite-wp-security' ) );
		}
		return $this->result( 'xmlrpc', $label, 'failed', __( 'xmlrpc.php responded with the method list.', 'securelite-wp-security' ) );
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
		$label = __( 'Malware scanner detection', 'securelite-wp-security' );

		if ( empty( securelite_setting( 'malware_scan' ) ) ) {
			return $this->result( $key, $label, 'not_enabled', __( 'Malware scanning is off — enable it in Settings.', 'securelite-wp-security' ) );
		}

		$up = wp_upload_dir();
		if ( ! empty( $up['error'] ) || empty( $up['basedir'] ) ) {
			return $this->result( $key, $label, 'error', __( 'Could not locate the uploads folder to place the sample.', 'securelite-wp-security' ) );
		}

		$dir = trailingslashit( $up['basedir'] ) . self::SELFTEST_DIR_PREFIX . wp_generate_password( 8, false );
		if ( ! wp_mkdir_p( $dir ) ) {
			return $this->result( $key, $label, 'error', __( 'The uploads folder is not writable, so the scanner sample could not be created.', 'securelite-wp-security' ) );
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
				'name' => __( 'PHP backdoor', 'securelite-wp-security' ),
				'file' => $dir . '/sl-sample-backdoor.php',
				'body' => $php_body,
			),
			array(
				'name' => __( 'JS injection', 'securelite-wp-security' ),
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
					$err = __( 'Could not write the scanner sample to the uploads folder.', 'securelite-wp-security' );
					break;
				}
				if ( ! $scanner->is_scannable_path( $s['file'] ) ) {
					$missed[] = $s['name'] . __( ' (path excluded from the scan)', 'securelite-wp-security' );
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
			return $this->result( $key, $label, 'passed', __( 'Planted a PHP backdoor and a JS injection sample — both flagged Critical, both deleted.', 'securelite-wp-security' ) );
		}
		return $this->result(
			$key,
			$label,
			'failed',
			sprintf(
				/* translators: %s: comma-separated list of sample names */
				__( 'The scanner did not flag: %s. Signatures or scan coverage need attention.', 'securelite-wp-security' ),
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
		$label = __( 'PHP execution blocked in uploads', 'securelite-wp-security' );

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
			return $this->result( $key, $label, 'error', __( 'Could not resolve the uploads directory.', 'securelite-wp-security' ) );
		}

		$dirname = self::SELFTEST_DIR_PREFIX . wp_generate_password( 8, false );
		$dir     = trailingslashit( $up['basedir'] ) . $dirname;
		if ( ! wp_mkdir_p( $dir ) ) {
			return $this->result( $key, $label, 'error', __( 'The uploads directory is not writable, so this could not be tested.', 'securelite-wp-security' ) );
		}

		$file = $dir . '/sl-exec-probe.php';
		$url  = trailingslashit( $up['baseurl'] ) . $dirname . '/sl-exec-probe.php';

		try {
			// Both parts are [A-Z0-9-] only (a constant and hex from md5), so single
			// quotes are a complete literal — nothing from input reaches this file.
			$body = "<?php echo '" . $part_a . "' . '-' . '" . $part_b . "'; // SecureLite inert execution probe";
			if ( false === @file_put_contents( $file, $body ) ) { // phpcs:ignore
				return $this->result( $key, $label, 'error', __( 'Could not write the probe file into uploads.', 'securelite-wp-security' ) );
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
				if ( ( new Hardening() )->is_protected() ) {
					// The rule is written but not obeyed: the server is not reading
					// .htaccess at all. Saying "apply the hardening" again would send
					// the owner round in a circle.
					$r = $this->result(
						$key,
						$label,
						'failed',
						__( 'PHP RUNS in your uploads folder even though SecureLite\'s rule is in wp-content/uploads/.htaccess, so your server is ignoring .htaccess files. On Apache, set AllowOverride All (or at least AuthConfig) for your site; on nginx or LiteSpeed, add a rule that denies .php under /wp-content/uploads/ in the site configuration, or ask your host to.', 'securelite-wp-security' )
					);
					$r['rule_present'] = true;
					return $r;
				}
				$r = $this->result(
					$key,
					$label,
					'failed',
					__( 'PHP RUNS in your uploads folder. A file dropped there by an attacker would execute. Enable & re-test adds a rule to wp-content/uploads/.htaccess that stops it on Apache; on nginx, add a server rule denying .php under /wp-content/uploads/.', 'securelite-wp-security' )
				);
				$r['rule_present'] = false;
				return $r;
			}

			if ( 403 === $code || 404 === $code ) {
				return $this->result(
					$key,
					$label,
					'passed',
					sprintf( /* translators: %d: HTTP status code */ __( 'The server refused to serve a PHP file from uploads (HTTP %d).', 'securelite-wp-security' ), $code )
				);
			}

			// Served, but not executed — the source came back as text. The shell
			// would not run, though the file is still readable.
			if ( 200 === $code ) {
				return $this->result(
					$key,
					$label,
					'passed',
					__( 'PHP does not execute in uploads — the file was served as plain text, not run. Denying access outright would be tidier, but a dropped shell could not run.', 'securelite-wp-security' )
				);
			}

			return $this->result( $key, $label, 'error', sprintf( /* translators: %d: HTTP status code */ __( 'Inconclusive: the server answered with HTTP %d.', 'securelite-wp-security' ), $code ) );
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
	private function exposure_probe( $key, $label, $rel_path, $token, $advice, $leak_pattern = '' ) {
		$url = home_url( '/' . ltrim( $rel_path, '/' ) );
		$res = $this->probe( $url, $token, array( 'method' => 'GET' ) );

		if ( is_wp_error( $res ) ) {
			return $this->result( $key, $label, 'error', $res->get_error_message() );
		}

		$code = (int) wp_remote_retrieve_response_code( $res );
		$body = (string) wp_remote_retrieve_body( $res );
		$len  = strlen( $body );

		// Some files are public on every WordPress site and only matter if they
		// give something away. Modern readme.html carries no version number, so
		// failing on the file merely existing would be a false alarm.
		if ( 200 === $code && $len > 0 && '' !== $leak_pattern && ! preg_match( $leak_pattern, $body ) ) {
			return $this->result(
				$key,
				$label,
				'passed',
				sprintf( /* translators: %s: path */ __( '/%s is public but does not reveal your WordPress version.', 'securelite-wp-security' ), ltrim( $rel_path, '/' ) )
			);
		}

		if ( 200 === $code && $len > 0 ) {
			return $this->result(
				$key,
				$label,
				'failed',
				sprintf(
					/* translators: 1: path, 2: what to do about it */
					__( '/%1$s is readable by anyone. %2$s', 'securelite-wp-security' ),
					ltrim( $rel_path, '/' ),
					$advice
				)
			);
		}

		return $this->result(
			$key,
			$label,
			'passed',
			sprintf( /* translators: 1: path, 2: HTTP status code */ __( '/%1$s is not publicly readable (HTTP %2$d).', 'securelite-wp-security' ), ltrim( $rel_path, '/' ), $code )
		);
	}

	/**
	 * Prove that wp-config backups cannot be downloaded.
	 *
	 * SecureLite keeps backups of wp-config.php whenever it writes a define into
	 * it. A backup of wp-config.php is the database password and every auth salt
	 * in one file, so where it is kept and whether the server will hand it out
	 * matters more than almost anything else the plugin does.
	 *
	 * Asserting it rather than assuming it is the point. The directory carries a
	 * deny rule, but .htaccess is ignored entirely on nginx, so the only honest
	 * answer comes from asking the server for a file and seeing what it returns.
	 *
	 * A decoy is planted for the duration of the probe and removed in a finally —
	 * a real backup is never exposed to the test, and nothing is left behind. The
	 * decoy contains a DB_PASSWORD line so the assertion is on the exact string
	 * that would leak, not on a proxy for it.
	 *
	 * @param string $token Self-test token.
	 * @return array
	 */
	private function config_backup_probe( $token ) {
		$key   = 'backup_exposure';
		$label = __( 'wp-config backup exposure', 'securelite-wp-security' );

		$hardening = new Hardening();
		$dir       = $hardening->backup_dir();
		if ( is_wp_error( $dir ) ) {
			return $this->result( $key, $label, 'error', $dir->get_error_message() );
		}

		$marker = 'SECURELITE-BACKUP-PROBE-' . wp_generate_password( 16, false );
		$name   = 'securelite-probe-' . wp_generate_password( 12, false ) . '.bak';
		$path   = trailingslashit( $dir ) . $name;

		$decoy = "<?php\n/* " . $marker . " — inert SecureLite self-test file, safe to delete. */\n"
			. "define( 'DB_PASSWORD', '" . $marker . "' );\n";

		if ( false === @file_put_contents( $path, $decoy ) ) { // phpcs:ignore
			return $this->result( $key, $label, 'error', __( 'Could not write a test file to the backup directory.', 'securelite-wp-security' ) );
		}

		try {
			$url = content_url( '/' . Hardening::BACKUP_DIR_NAME . '/' . $name );
			$res = $this->probe( $url, $token, array( 'method' => 'GET' ) );

			if ( is_wp_error( $res ) ) {
				return $this->result( $key, $label, 'error', $res->get_error_message() );
			}

			$code = (int) wp_remote_retrieve_response_code( $res );
			$body = (string) wp_remote_retrieve_body( $res );

			if ( false !== strpos( $body, $marker ) ) {
				return $this->result(
					$key,
					$label,
					'failed',
					__( 'A file in the backup directory was served over HTTP in full. On this server anyone who guesses a filename can read a backup of wp-config.php — your database password and every auth key. Deny access to wp-content/securelite-backups/ in your server configuration (on nginx, .htaccess is ignored and this must be done in the site config).', 'securelite-wp-security' )
				);
			}

			return $this->result(
				$key,
				$label,
				'passed',
				sprintf(
					/* translators: %d: HTTP status code */
					__( 'Backup files are not readable over HTTP (the server answered %d and returned no contents). wp-config backups are kept outside the site root with unguessable names.', 'securelite-wp-security' ),
					$code
				)
			);
		} finally {
			@unlink( $path ); // phpcs:ignore
		}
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
		$ips = State::get( 'selftest_ips', array() );
		$ips = array_merge( array( '127.0.0.1', '::1', 'localhost' ), is_array( $ips ) ? $ips : array() );
		foreach ( array_unique( $ips ) as $ip ) {
			State::delete( 'lockout_ip_' . md5( $ip ) );
			State::delete( 'lockout_totp_' . md5( $ip ) );
			State::delete( 'lockout_strikes_' . md5( $ip ) );
		}
		State::delete( 'selftest_ips' );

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
