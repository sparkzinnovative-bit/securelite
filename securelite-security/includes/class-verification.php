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
		add_action( 'admin_post_securelite_review', array( $this, 'review_action' ) );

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
			'sqli'              => array( __( 'SQL injection', 'securelite-security' ), __( 'Sending an SQL injection payload…', 'securelite-security' ) ),
			'xss'               => array( __( 'Cross-site scripting (XSS)', 'securelite-security' ), __( 'Injecting a script tag…', 'securelite-security' ) ),
			'lfi'               => array( __( 'Directory traversal / LFI', 'securelite-security' ), __( 'Requesting /etc/passwd through a traversal path…', 'securelite-security' ) ),
			'user_enum'         => array( __( 'User enumeration (?author=N)', 'securelite-security' ), __( 'Trying to discover usernames…', 'securelite-security' ) ),
			'bruteforce'        => array( __( 'Brute-force lockout', 'securelite-security' ), __( 'Guessing passwords until the lock trips…', 'securelite-security' ) ),
			'upload_malicious'  => array( __( 'Malicious upload (PHP as .jpg)', 'securelite-security' ), __( 'Uploading PHP disguised as an image…', 'securelite-security' ) ),
			'upload_executable' => array( __( 'Executable upload (.php)', 'securelite-security' ), __( 'Uploading a .php file…', 'securelite-security' ) ),
			'xmlrpc'            => array( __( 'XML-RPC protection', 'securelite-security' ), __( 'Calling XML-RPC the way password bots do…', 'securelite-security' ) ),
			'bot'               => array( __( 'Bot / scanner signature', 'securelite-security' ), __( 'Knocking as a known attack scanner…', 'securelite-security' ) ),
			'scanner'           => array( __( 'Malware scanner detection', 'securelite-security' ), __( 'Showing the scanner a backdoor and an injection sample…', 'securelite-security' ) ),
			'uploads_exec'      => array( __( 'PHP execution blocked in uploads', 'securelite-security' ), __( 'Checking whether PHP runs in your uploads folder…', 'securelite-security' ) ),
			'exposure_vcs'      => array( __( 'Version-control exposure (.git)', 'securelite-security' ), __( 'Looking for a downloadable .git folder…', 'securelite-security' ) ),
			'exposure_readme'   => array( __( 'WordPress version disclosure (readme.html)', 'securelite-security' ), __( 'Checking whether readme.html reveals your version…', 'securelite-security' ) ),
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
				return $this->fw_probe(
					'bot',
					$label,
					$base,
					$token,
					'GET',
					array(
						'user-agent' => 'sqlmap/1.7',
						'headers'    => array(
							'User-Agent'                => 'sqlmap/1.7',
							'X-SecureLite-Selftest-UA' => 'sqlmap/1.7',
						),
					)
				);
			case 'scanner':
				return $this->scanner_probe();
			case 'uploads_exec':
				return $this->uploads_exec_probe( $token );
			case 'exposure_vcs':
				return $this->exposure_probe( 'exposure_vcs', $label, '.git/config', $token, __( 'Deny access to .git and .svn at the server, or keep the repository outside the web root.', 'securelite-security' ) );
			case 'exposure_readme':
				return $this->exposure_probe( 'exposure_readme', $label, 'readme.html', $token, __( 'Deny access to readme.html at the server, or delete it — WordPress does not need it.', 'securelite-security' ), '/<br\s*\/?>\s*Version\s+\d+\.\d+/i' );
		}
		return $this->result( $key, $label, 'error', __( 'Unknown check.', 'securelite-security' ) );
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
			// Login protection already on: "Enable & re-test" would change nothing.
			if ( 'bruteforce' === $r['key'] && ! empty( securelite_setting( 'login_protection' ) ) ) {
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
	 * missing when the test ran but is in place now, say so instead of repeating
	 * the advice to add it.
	 *
	 * @param array $r Result row.
	 * @return string
	 */
	public static function display_detail( $r ) {
		if ( 'uploads_exec' === $r['key'] && 'failed' === $r['status']
			&& isset( $r['rule_present'] ) && false === $r['rule_present']
			&& ( new Hardening() )->is_protected() ) {
			return __( 'A rule refusing PHP has been added to the uploads .htaccess since this test ran. Click Run again to confirm the server enforces it.', 'securelite-security' );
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
				'ruleUrl'  => admin_url( 'admin.php?page=securelite#securelite-uploads-protection' ),
				'help'     => wp_kses( Support::help_line( 'server' ), Support::HELP_KSES ),
				'post'    => admin_url( 'admin-post.php' ),
				'report'  => add_query_arg( array( 'page' => 'securelite-verify', 'sl_verified' => '1' ), admin_url( 'admin.php' ) ),
				'autorun' => isset( $_GET['sl_autorun'] ) ? 1 : 0, // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display flag only; the run itself is nonce-checked.
				'only'    => implode( ',', self::requested_retest() ),
				'review'  => self::review_should_ask() ? array(
					'leave'   => self::review_url( 'leave' ),
					'dismiss' => self::review_url( 'dismiss' ),
				) : false,
				'i18n'    => array(
					'title'    => __( 'Attacking your site', 'securelite-security' ),
					'sub'      => __( 'Real attacks, harmless payloads. Nothing is saved and everything is cleaned up.', 'securelite-security' ),
					/* translators: 1: checks finished, 2: total checks */
					'progress' => __( '%1$d of %2$d', 'securelite-security' ),
					'queued'   => __( 'Waiting', 'securelite-security' ),
					'passed'   => __( 'Passed', 'securelite-security' ),
					'failed'   => __( 'Failed', 'securelite-security' ),
					'off'      => __( 'Not enabled', 'securelite-security' ),
					'error'    => __( 'Skipped', 'securelite-security' ),
					'cleaning' => __( 'Cleaning up everything the test created…', 'securelite-security' ),
					'doneAll'  => __( 'Every attack was blocked', 'securelite-security' ),
					/* translators: 1: blocked count, 2: total */
					'done'     => __( '%1$d of %2$d protections held', 'securelite-security' ),
					'subAll'   => __( 'Every protection blocked its attack. Everything the test created has been removed.', 'securelite-security' ),
					'subFix'   => __( 'Use the buttons below to fix anything that did not hold, then re-test.', 'securelite-security' ),
					'fix'      => __( 'Enable & re-test', 'securelite-security' ),
					'rule'     => __( 'Show the rule to add', 'securelite-security' ),
					'print'    => __( 'Print / save report', 'securelite-security' ),
					'again'    => __( 'Run again', 'securelite-security' ),
					'start'    => __( 'Could not start the simulation:', 'securelite-security' ),
					/* translators: 1: HTTP status code, 2: the returned page's title, prefixed with a dash, or empty */
					'notJson'  => __( 'the server answered with a web page instead of a result (HTTP %1$s%2$s). This is usually a firewall or another security plugin blocking admin-ajax.php, a hosting time limit, or a PHP error — the PHP error log would show which.', 'securelite-security' ),
					'classic'  => __( 'Run it without live progress', 'securelite-security' ),
					'retestTitle' => __( 'Re-testing what you just turned on', 'securelite-security' ),
					'retestSub'   => __( 'Only the affected checks run. The others keep their earlier result. Use Run again for a full test.', 'securelite-security' ),
					'retested'    => __( 'Re-tested just now', 'securelite-security' ),
					'fixAll'      => __( 'Enable all & re-test', 'securelite-security' ),
					'reviewAsk'   => __( 'Glad SecureLite is working for you? A short review on WordPress.org helps other site owners find it.', 'securelite-security' ),
					'reviewLeave' => __( 'Leave a review', 'securelite-security' ),
					'reviewLater' => __( 'Not now', 'securelite-security' ),
					/* translators: %1$d: number of protections that can be turned on */
					'fixAllNote'  => __( '%1$d protections can be turned on with one click.', 'securelite-security' ),
					'retry'    => __( 'Run it again', 'securelite-security' ),
					'lost'     => __( 'This check could not run — the request did not complete.', 'securelite-security' ),
				),
			)
		);
	}

	/**
	 * Common guard for the live endpoints.
	 */
	private function ajax_guard() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'You do not have permission to do this.', 'securelite-security' ) ), 403 );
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
			$msg = __( 'Could not reach the site over HTTP (loopback). Some local/hosting setups block this. The individual protections may still be active.', 'securelite-security' );
			State::set( 'verification_error', $msg );
			State::delete( 'verification_results' );
			State::set( 'verification_at', time() );
			wp_send_json_error( array( 'message' => $msg ) );
		}

		// A re-test after "Enable & re-test" runs only the affected checks; the
		// rest of the saved report is kept.
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified by check_ajax_referer() in ajax_guard().
		$raw  = isset( $_POST['only'] ) ? sanitize_text_field( wp_unslash( $_POST['only'] ) ) : '';
		$only = '' === $raw ? array() : array_values( array_intersect( array_map( 'sanitize_key', explode( ',', $raw ) ), array_keys( $this->checks() ) ) );
		$prev = State::get( 'verification_results', array() );
		if ( $only && ( ! is_array( $prev ) || ! $prev ) ) {
			$only = array(); // Nothing saved to merge into: run everything.
		}

		set_transient(
			self::RUN_KEY,
			array(
				'token'   => $token,
				'base'    => $base,
				'host'    => $this->host_header,
				'only'    => $only,
				'results' => array(),
			),
			self::RUN_TTL
		);

		$list = array();
		foreach ( $this->checks() as $key => $c ) {
			$list[] = array( 'key' => $key, 'label' => $c[0], 'doing' => $c[1] );
		}
		// For a partial re-test, hand back the earlier results so the screen can
		// show them while only the affected checks run.
		$earlier = array();
		if ( $only ) {
			foreach ( (array) $prev as $r ) {
				if ( isset( $r['key'] ) && ! in_array( $r['key'], $only, true ) ) {
					$earlier[ $r['key'] ] = array(
						'status' => (string) $r['status'],
						'detail' => self::display_detail( $r ),
					);
				}
			}
		}
		wp_send_json_success(
			array(
				'checks'  => $list,
				'only'    => $only,
				'earlier' => (object) $earlier,
			)
		);
	}

	/**
	 * Run one check of the live run.
	 */
	public function ajax_step() {
		$this->ajax_guard();

		$key = isset( $_POST['check'] ) ? sanitize_key( wp_unslash( $_POST['check'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified by check_ajax_referer() in ajax_guard().
		$run = get_transient( self::RUN_KEY );
		if ( ! is_array( $run ) || ! isset( $this->checks()[ $key ] ) ) {
			wp_send_json_error( array( 'message' => __( 'The simulation expired. Run it again.', 'securelite-security' ) ) );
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
			wp_send_json_error( array( 'message' => __( 'The simulation expired. Run it again.', 'securelite-security' ) ) );
		}

		// A partial re-test keeps the saved result for every check it did not run.
		$earlier = array();
		if ( ! empty( $run['only'] ) ) {
			foreach ( (array) State::get( 'verification_results', array() ) as $r ) {
				if ( isset( $r['key'] ) ) {
					$earlier[ $r['key'] ] = $r;
				}
			}
		}

		// Checks the browser never got to (closed tab, lost connection) are
		// recorded as skipped rather than silently missing from the report.
		$results = array();
		foreach ( $this->checks() as $key => $c ) {
			if ( isset( $run['results'][ $key ] ) ) {
				$results[] = $run['results'][ $key ];
			} elseif ( ! empty( $run['only'] ) && ! in_array( $key, $run['only'], true ) && isset( $earlier[ $key ] ) ) {
				$results[] = $earlier[ $key ];
			} else {
				$results[] = $this->result( $key, $c[0], 'error', __( 'Did not run — the simulation was interrupted.', 'securelite-security' ) );
			}
		}

		$this->cleanup( $run['token'] );
		$summary            = $this->store_results( $results );
		$summary['fixable'] = self::fixable_now( $results );
		wp_send_json_success( $summary );
	}

	public function menu() {
		add_submenu_page(
			'securelite',
			__( 'Verification', 'securelite-security' ),
			__( 'Verification', 'securelite-security' ),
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
	/** Response header WordPress adds to its answers to simulation probes. */
	const SEEN_HEADER = 'X-SecureLite-Selftest-Seen';

	/** Response header naming the path a probe finally reached. */
	const PATH_HEADER = 'X-SecureLite-Selftest-Path';

	/**
	 * Called at the start of every request. If it is an Attack Simulation probe,
	 * add a header to whatever WordPress sends back — including SecureLite's own
	 * 403/429 refusals, which exit later. A probe answer WITHOUT this header was
	 * produced before WordPress ran: by the host's firewall (Imunify360,
	 * ModSecurity, LiteSpeed's login protection) or by a page cache.
	 */
	public static function mark_selftest_response() {
		if ( empty( $_SERVER['HTTP_X_SECURELITE_SELFTEST'] ) || headers_sent() ) {
			return;
		}
		if ( self::is_selftest_request() ) {
			header( self::SEEN_HEADER . ': 1' );
			self::make_anonymous();
			self::apply_test_user_agent();

			// Where this request ended up. Some environments follow redirects
			// for the site (browser Playground sends its requests through the
			// browser), so a check that expects a redirect sees only the final
			// page; this tells it which page that was.
			$uri = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- reduced to a bounded, header-safe path below.
			$uri = substr( (string) preg_replace( '/[^\x21-\x7E]/', '', $uri ), 0, 300 );
			header( self::PATH_HEADER . ': ' . $uri );
		}
	}

	/**
	 * The bot check pretends to be an attack tool by its User-Agent. Browsers do
	 * not let a page set that header, so where the site's requests go through a
	 * browser (browser Playground) the probe arrived as an ordinary visitor. The
	 * probe therefore also names its User-Agent in a test header, which is used
	 * for that one verified request only.
	 */
	private static function apply_test_user_agent() {
		if ( empty( $_SERVER['HTTP_X_SECURELITE_SELFTEST_UA'] ) ) {
			return;
		}
		$ua = substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_SECURELITE_SELFTEST_UA'] ) ), 0, 255 );
		if ( '' !== $ua ) {
			$_SERVER['HTTP_USER_AGENT'] = $ua;
		}
	}

	/**
	 * A simulation probe is an attack from an anonymous visitor, so it must be
	 * judged as one. Some environments send the administrator's login cookie
	 * with the site's requests to itself — WordPress Playground in the browser
	 * routes them through the browser, which attaches the cookie — and every
	 * protection rightly exempts administrators, so each check "failed". A
	 * verified probe is therefore never logged in. This only ever removes
	 * privilege: the token is secret, lives two minutes, and is only created by
	 * an administrator starting a run.
	 */
	private static function make_anonymous() {
		add_filter( 'determine_current_user', '__return_zero', PHP_INT_MAX );
		if ( function_exists( 'wp_set_current_user' ) && did_action( 'set_current_user' ) ) {
			wp_set_current_user( 0 );
		}
	}

	/**
	 * Did WordPress (and so SecureLite) produce this probe response?
	 *
	 * @param array|\WP_Error $res Response.
	 * @return bool
	 */
	public static function reached_wordpress( $res ) {
		return ! is_wp_error( $res ) && '' !== (string) wp_remote_retrieve_header( $res, self::SEEN_HEADER );
	}

	/**
	 * When a probe never reached WordPress, describe what happened instead.
	 * Returns null when WordPress answered (normal evaluation applies).
	 *
	 * - Refused with an error code by the server  -> the attack WAS blocked, by the host: 'host_blocked'.
	 * - Connection dropped / timed out             -> 'host_dropped' (cannot tell what stopped it).
	 * - Answered 2xx/3xx without WordPress         -> 'cache' (a page cache served it).
	 *
	 * @param array|\WP_Error $res Response.
	 * @return array|null { kind, code, detail }
	 */
	public static function upstream_outcome( $res ) {
		if ( is_wp_error( $res ) ) {
			return array(
				'kind'   => 'host_dropped',
				'code'   => 0,
				'detail' => sprintf(
					/* translators: %s: transport error message */
					__( 'The request never got an answer from WordPress — the connection was dropped or timed out (%s). This is usually a firewall on your hosting server (Imunify360, ModSecurity, LiteSpeed) cutting off the test, sometimes after banning this site\'s own address for a short time. SecureLite could not test its own protection here. Wait a minute and run again; if it repeats, ask your host to allow requests from the server\'s own IP.', 'securelite-security' ),
					$res->get_error_message()
				),
			);
		}
		if ( self::reached_wordpress( $res ) ) {
			return null;
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		if ( $code >= 400 ) {
			return array(
				'kind'   => 'host_blocked',
				'code'   => $code,
				'detail' => sprintf(
					/* translators: %d: HTTP status code */
					__( 'Blocked by your hosting server (HTTP %d) before the request reached WordPress. The attack was stopped by the host\'s firewall, so SecureLite\'s own rule was not needed or tested.', 'securelite-security' ),
					$code
				),
			);
		}
		return array(
			'kind'   => 'cache',
			'code'   => $code,
			'detail' => sprintf(
				/* translators: %d: HTTP status code */
				__( 'Your server answered this request itself (HTTP %d) without running WordPress — usually a page cache, or a security challenge page from your host. SecureLite could not be tested. Purge the cache and run again; if it repeats, your host is answering these requests itself.', 'securelite-security' ),
				$code
			),
		);
	}

	/**
	 * Turn an upstream outcome into a result row for an attack-style probe.
	 * A host block is a pass (the attack was stopped); anything else could not
	 * be tested and is reported as skipped, never as a failure SecureLite
	 * cannot fix.
	 *
	 * @param string $key     Check key.
	 * @param string $label   Label.
	 * @param array  $outcome upstream_outcome() result.
	 * @return array
	 */
	private function upstream_result( $key, $label, $outcome ) {
		return $this->result( $key, $label, 'host_blocked' === $outcome['kind'] ? 'passed' : 'error', $outcome['detail'] );
	}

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
			wp_die( esc_html__( 'You do not have permission to do this.', 'securelite-security' ) );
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
			wp_die( esc_html__( 'You do not have permission to do this.', 'securelite-security' ) );
		}
		check_admin_referer( 'securelite_verify_fix' );
		$key = isset( $_POST['check'] ) ? sanitize_key( wp_unslash( $_POST['check'] ) ) : '';

		if ( 'all' === $key ) {
			$saved = State::get( 'verification_results', array() );
			$keys  = self::fixable_now( is_array( $saved ) ? $saved : array() );
		} else {
			$keys = isset( self::FIXABLE[ $key ] ) ? array( $key ) : array();
		}
		foreach ( $keys as $k ) {
			$this->apply_fix( $k );
		}

		// Re-test on the live screen, but only the checks the change can affect
		// — not all thirteen attacks again. "Run again" is the full run.
		$args = array( 'page' => 'securelite-verify', 'sl_autorun' => '1' );
		$only = self::retest_keys( $keys );
		if ( $only ) {
			$args['sl_retest'] = implode( ',', $only );
		}
		wp_safe_redirect( add_query_arg( $args, admin_url( 'admin.php' ) ) );
		exit;
	}

	/**
	 * The checks whose result can change when the given checks are fixed: the
	 * same feature, plus everything behind login protection when a fix turns
	 * login protection on (user enumeration and XML-RPC need it too).
	 *
	 * @param string[] $keys Checks being fixed.
	 * @return string[] Check keys, in the simulation's order.
	 */
	public static function retest_keys( $keys ) {
		$types = array();
		foreach ( (array) $keys as $k ) {
			if ( isset( self::FIXABLE[ $k ] ) ) {
				$types[] = self::FIXABLE[ $k ];
			}
		}
		if ( array_intersect( $types, array( 'login', 'user_enum', 'xmlrpc' ) ) ) {
			$types = array_merge( $types, array( 'login', 'user_enum', 'xmlrpc' ) );
		}
		$out = array();
		foreach ( self::FIXABLE as $k => $type ) {
			if ( in_array( $type, $types, true ) ) {
				$out[] = $k;
			}
		}
		return $out;
	}

	/**
	 * Re-test list from the address, limited to real checks. Empty = full run.
	 *
	 * @return string[]
	 */
	public static function requested_retest() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display hint only; every run is nonce-checked.
		$raw = isset( $_GET['sl_retest'] ) ? sanitize_text_field( wp_unslash( $_GET['sl_retest'] ) ) : '';
		if ( '' === $raw ) {
			return array();
		}
		return array_values( array_intersect( array_map( 'sanitize_key', explode( ',', $raw ) ), array_keys( self::FIXABLE ) ) );
	}

	/** User meta: this person has answered the review request (either way). */
	const REVIEW_META = 'securelite_review_asked';

	/** Where a review is written. */
	const REVIEW_URL = 'https://wordpress.org/support/plugin/securelite-security/reviews/#new-post';

	/**
	 * Ask this person for a review? Once per person, never on a site an agency
	 * looks after (its client did not choose the plugin), and only shown by the
	 * screen after a run in which every attack was blocked.
	 *
	 * @return bool
	 */
	public static function review_should_ask() {
		if ( get_user_meta( get_current_user_id(), self::REVIEW_META, true ) ) {
			return false;
		}
		return null === ( new Support() )->contact();
	}

	/**
	 * Address for "Leave a review" or "Not now". Both are answers: either one
	 * stops the line from ever showing again for this person.
	 *
	 * @param string $answer 'leave' or 'dismiss'.
	 * @return string
	 */
	public static function review_url( $answer ) {
		return wp_nonce_url( add_query_arg( array( 'action' => 'securelite_review', 'answer' => $answer ), admin_url( 'admin-post.php' ) ), 'securelite_review' );
	}

	/**
	 * Record the answer; "Leave a review" then goes on to WordPress.org.
	 */
	public function review_action() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'securelite-security' ) );
		}
		check_admin_referer( 'securelite_review' );
		$answer = isset( $_GET['answer'] ) ? sanitize_key( wp_unslash( $_GET['answer'] ) ) : '';
		update_user_meta( get_current_user_id(), self::REVIEW_META, 'leave' === $answer ? 'left' : 'dismissed' );
		if ( 'leave' === $answer ) {
			wp_redirect( self::REVIEW_URL ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- fixed wordpress.org address.
			exit;
		}
		wp_safe_redirect( add_query_arg( array( 'page' => 'securelite-verify' ), admin_url( 'admin.php' ) ) );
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
			State::set( 'verification_error', __( 'Could not reach the site over HTTP (loopback). Some local/hosting setups block this. The individual protections may still be active.', 'securelite-security' ) );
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
		// A fresh address every run, so no page cache or CDN can answer with a
		// response it stored on an earlier run (results that flip between runs).
		$nc             = strtolower( wp_generate_password( 10, false ) );
		$url            = add_query_arg( 'sl_nc', $nc, $url );
		$args['method'] = $method;
		$res            = $this->probe( $url, $token, $args );

		// Some sites redirect the request first (http to https, www to bare
		// domain, or another plugin's redirect) before the firewall sees it. An
		// attacker's request would follow that redirect with the attack still in
		// it, so follow it the same way (twice at most) and judge where it lands.
		$hops = 0;
		while ( $hops < 2 && ! is_wp_error( $res ) && in_array( (int) wp_remote_retrieve_response_code( $res ), array( 301, 302, 303, 307, 308 ), true ) ) {
			$loc = (string) wp_remote_retrieve_header( $res, 'location' );
			if ( '' === $loc || false === strpos( $loc, $nc ) ) {
				break; // Redirected somewhere that dropped the attack.
			}
			if ( 0 === strpos( $loc, '/' ) ) {
				$loc = home_url( $loc );
			}
			$res = $this->probe( $loc, $token, $args );
			++$hops;
		}
		$upstream       = self::upstream_outcome( $res );
		if ( $upstream ) {
			return $this->upstream_result( $key, $label, $upstream );
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		if ( 403 === $code ) {
			return $this->result( $key, $label, 'passed', __( 'Blocked with HTTP 403.', 'securelite-security' ) );
		}
		if ( empty( securelite_setting( 'firewall' ) ) ) {
			return $this->result( $key, $label, 'not_enabled', __( 'Firewall is disabled — enable it in Settings.', 'securelite-security' ) );
		}
		if ( 'monitor' === securelite_setting( 'firewall_mode', 'monitor' ) ) {
			return $this->result( $key, $label, 'not_enabled', __( 'Firewall is in Monitor mode (logs only). Switch to Block to enforce.', 'securelite-security' ) );
		}
		if ( $code >= 300 && $code < 400 ) {
			return $this->result(
				$key,
				$label,
				'error',
				sprintf(
					/* translators: 1: HTTP status code, 2: where it redirected to */
					__( 'Could not test: the site redirected the test request (HTTP %1$d to %2$s) and dropped the attack from the address, so SecureLite\'s firewall never saw it. Usually another plugin or a redirect rule on the site. Run again; if it repeats, that redirect is answering first.', 'securelite-security' ),
					$code,
					esc_url_raw( (string) wp_remote_retrieve_header( $res, 'location' ) )
				)
			);
		}
		return $this->result( $key, $label, 'failed', sprintf( /* translators: %d: HTTP code */ __( 'Not blocked (HTTP %d).', 'securelite-security' ), $code ) );
	}

	private function enum_probe( $base, $token ) {
		$label = __( 'User enumeration (?author=N)', 'securelite-security' );
		$res      = $this->probe( add_query_arg( 'author', '1', $base ), $token, array( 'method' => 'GET' ) );
		$upstream = self::upstream_outcome( $res );
		if ( $upstream ) {
			return $this->upstream_result( 'user_enum', $label, $upstream );
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		$loc  = (string) wp_remote_retrieve_header( $res, 'location' );
		if ( ( 301 === $code || 302 === $code ) && false === strpos( $loc, '/author/' ) ) {
			return $this->result( 'user_enum', $label, 'passed', __( 'Redirected away with no username disclosure.', 'securelite-security' ) );
		}

		// The redirect was followed before the answer reached us (browser
		// Playground does this): judge by the page it ended on instead.
		$final = (string) wp_remote_retrieve_header( $res, self::PATH_HEADER );
		if ( 200 === $code && '' !== $final ) {
			$leaked = false !== strpos( $final, '/author/' ) || preg_match( '/[?&]author=/', $final );
			if ( ! $leaked ) {
				return $this->result( 'user_enum', $label, 'passed', __( 'Redirected away with no username disclosure.', 'securelite-security' ) );
			}
		}
		if ( empty( securelite_setting( 'disable_user_enum' ) ) ) {
			return $this->result( 'user_enum', $label, 'not_enabled', __( 'User-enumeration blocking is off.', 'securelite-security' ) );
		}
		return $this->result( 'user_enum', $label, 'failed', __( 'Author enumeration was not blocked.', 'securelite-security' ) );
	}

	private function bruteforce_probe( $token ) {
		$label = __( 'Brute-force lockout', 'securelite-security' );

		if ( empty( securelite_setting( 'login_protection' ) ) ) {
			return $this->result( 'bruteforce', $label, 'not_enabled', __( 'Login protection is off — enable it in Settings.', 'securelite-security' ) );
		}

		// These probes originate from the site itself, so if loopback is on the
		// trusted-IP list the lockout will (correctly) ignore them. Say so
		// instead of reporting a failure the admin cannot act on.
		if ( securelite_ip_allowed( '127.0.0.1' ) || securelite_ip_allowed( '::1' ) ) {
			return $this->bruteforce_inprocess(
				$token,
				__( 'This site\'s own address is on your trusted-IP list, so test logins sent from the server would be ignored. SecureLite ran the same test inside WordPress instead:', 'securelite-security' ),
				false
			);
		}

		$login    = wp_login_url(); // slug-aware if hide-login is on.
		$user     = 'sl_selftest_' . substr( md5( $token ), 0, 6 );
		$user_key = 'lockout_user_' . md5( strtolower( $user ) );
		$max      = (int) securelite_setting( 'max_attempts', 5 );
		$body_lock = false;

		$host_cut = 0;
		for ( $i = 1; $i <= $max + 3; $i++ ) {
			$res = $this->probe(
				$login,
				$token,
				array(
					'method' => 'POST',
					'body'   => array( 'log' => $user, 'pwd' => 'wrong-' . $i, 'wp-submit' => 'Log In' ),
				)
			);
			$upstream = self::upstream_outcome( $res );
			if ( $upstream && 1 === $i ) {
				// The very first login never reached WordPress: the host filters
				// automated logins. That is protection, but not SecureLite's, and
				// nothing in SecureLite's settings can change it.
				return $this->bruteforce_inprocess( $token, $this->login_filtered_detail( $upstream ) );
			}
			if ( $upstream ) {
				$host_cut = $i - 1; // WordPress saw this many before the host stepped in.
				break;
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

		if ( $host_cut && ! $state_lock && ! $body_lock ) {
			return $this->bruteforce_inprocess(
				$token,
				sprintf(
					/* translators: 1: attempts that reached WordPress, 2: SecureLite's threshold */
					__( 'Your hosting server cut off the test logins after %1$d attempts, before SecureLite\'s limit of %2$d. SecureLite ran the same test inside WordPress instead:', 'securelite-security' ),
					$host_cut,
					$max
				)
			);
		}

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
					'body'   => array( 'log' => self::fresh_user( $token ), 'pwd' => 'wrong-fresh', 'wp-submit' => 'Log In' ),
				)
			);
			$fresh_body = is_wp_error( $fresh ) ? '' : (string) wp_remote_retrieve_body( $fresh );
			$fresh_up   = self::upstream_outcome( $fresh );
			if ( $fresh_up && 'host_blocked' === $fresh_up['kind'] ) {
				return $this->result( 'bruteforce', $label, 'passed', sprintf( /* translators: 1: attempts, 2: HTTP code */ __( 'Locked out after %1$d failed logins; further attempts from this address were then refused by your hosting server (HTTP %2$d).', 'securelite-security' ), $count, $fresh_up['code'] ) );
			}
			if ( ! preg_match( '/too many failed|try again later/i', $fresh_body ) ) {
				return $this->result(
					'bruteforce',
					$label,
					'failed',
					__( 'The username was locked, but the same address could keep guessing with a different username. Another plugin may be answering the login before SecureLite — see "I entered the wrong password several times and was not locked out" on the Support screen.', 'securelite-security' )
				);
			}
			return $this->result( 'bruteforce', $label, 'passed', sprintf( /* translators: %d: attempts */ __( 'Locked out after %d failed logins, and the address stayed locked when a different username was tried.', 'securelite-security' ), $count ) );
		}
		if ( $count > 0 ) {
			return $this->result( 'bruteforce', $label, 'failed', sprintf( /* translators: 1: count, 2: max */ __( 'Failures are recorded (%1$d) but the lockout did not trip (threshold %2$d). Check Max attempts.', 'securelite-security' ), $count, $max ) );
		}
		return $this->result( 'bruteforce', $label, 'failed', __( 'No failed logins were recorded at all — the login attempts are not reaching the lockout counter (likely the login endpoint or a conflicting redirect). Tell SecureLite support.', 'securelite-security' ) );
	}

	/**
	 * Lead-in for a brute-force result whose test logins the host answered.
	 *
	 * Says only what was observed. The host refusing one automated test login
	 * does not mean it stops every bot: on the db89 host a plain client got a
	 * 403 while a browser-like one got through to a dropped connection. So no
	 * "the host is already blocking bots" — that is reassurance nobody measured.
	 *
	 * @param array $upstream upstream_outcome() result.
	 * @return string
	 */
	private function login_filtered_detail( $upstream ) {
		if ( 'host_blocked' === $upstream['kind'] ) {
			return sprintf(
				/* translators: %d: HTTP status code */
				__( 'Your hosting server refused the test login (HTTP %d) before WordPress saw it, so it could not be tested from outside. SecureLite ran the same test inside WordPress instead:', 'securelite-security' ),
				$upstream['code']
			);
		}
		return __( 'The test login never reached WordPress (your hosting server or a page cache answered it), so it could not be tested from outside. SecureLite ran the same test inside WordPress instead:', 'securelite-security' );
	}

	/**
	 * The brute-force check, run inside this request instead of over HTTP.
	 *
	 * Used when test logins cannot reach WordPress from the server itself: the
	 * host's firewall refuses them, cuts them off early, or loopback is trusted.
	 * It runs SecureLite's real lockout code in the real order through
	 * Enforcer::simulate_attempt(), as a reserved documentation address
	 * (192.0.2.0/24) — never the administrator's — and fires no hooks, so no
	 * other plugin records anything against anyone.
	 *
	 * What it proves: the lock trips at the configured limit, a fresh username
	 * from the locked address is refused, and so is a correct password. What it
	 * cannot prove: that no other plugin answers a real login before SecureLite.
	 * The result says so rather than claiming a full pass.
	 *
	 * Writes only the lockout counters for the test address and two test
	 * usernames; cleanup() removes them.
	 *
	 * @param string $token Run token.
	 * @param string $intro Why the HTTP test could not run (ends with a colon).
	 * @param bool   $host  The host's own filtering stopped the HTTP test.
	 * @return array Result row.
	 */
	private function bruteforce_inprocess( $token, $intro, $host = true ) {
		$label = __( 'Brute-force lockout', 'securelite-security' );
		$ip    = self::inprocess_ip( $token );
		$user  = self::inprocess_user( $token );
		$fresh = self::fresh_user( $token );
		$max   = max( 1, (int) securelite_setting( 'max_attempts', 5 ) );

		if ( securelite_ip_allowed( $ip ) ) {
			return $this->result( 'bruteforce', $label, 'error', __( 'Not tested: test logins from the server could not reach the lockout, and the address range SecureLite tests from inside WordPress (192.0.2.0/24) is on your trusted-IP list. Remove it from Trusted IPs to run this check.', 'securelite-security' ) );
		}

		// Start clean: a run that died before its cleanup must not read as a
		// lock that tripped after zero attempts.
		foreach ( array( 'lockout_ip_', 'lockout_totp_', 'lockout_strikes_' ) as $prefix ) {
			State::delete( $prefix . md5( $ip ) );
		}
		foreach ( array( $user, $fresh ) as $name ) {
			State::delete( 'lockout_user_' . md5( strtolower( $name ) ) );
		}

		// Remember the address so cleanup lifts exactly this lock.
		$seen = State::get( 'selftest_ips', array() );
		$seen = is_array( $seen ) ? $seen : array();
		if ( ! in_array( $ip, $seen, true ) ) {
			$seen[] = $ip;
			State::set( 'selftest_ips', array_slice( $seen, -5 ) );
		}

		$enforcer = new Enforcer();
		$tripped  = 0;
		securelite_simulated_ip( $ip );
		try {
			for ( $i = 1; $i <= $max + 1; $i++ ) {
				if ( self::is_lock( $enforcer->simulate_attempt( $user ) ) ) {
					$tripped = $i - 1;
					break;
				}
			}
			$fresh_refused = $tripped && self::is_lock( $enforcer->simulate_attempt( $fresh ) );
			$right_refused = $tripped && self::is_lock( $enforcer->simulate_attempt( $user, true ) );
		} finally {
			// Never leave this request running as the test address.
			securelite_simulated_ip( null );
		}

		if ( ! $tripped ) {
			return $this->result(
				'bruteforce',
				$label,
				'failed',
				$intro . ' ' . sprintf(
					/* translators: 1: attempts made, 2: threshold */
					__( '%1$d failed logins did not trip the lockout (limit %2$d). Tell SecureLite support.', 'securelite-security' ),
					$max + 1,
					$max
				)
			);
		}
		if ( ! $fresh_refused ) {
			return $this->result( 'bruteforce', $label, 'failed', $intro . ' ' . __( 'the username was locked, but the same address could keep guessing with a different username. Tell SecureLite support.', 'securelite-security' ) );
		}
		if ( ! $right_refused ) {
			return $this->result( 'bruteforce', $label, 'failed', $intro . ' ' . __( 'the address was locked, but a correct password still got in from it. Tell SecureLite support.', 'securelite-security' ) );
		}
		$detail = $intro . ' ' . sprintf(
			/* translators: %d: failed logins before the lock */
			_n(
				'locked after %d failed login, and the address stayed locked for a different username and for a correct password.',
				'locked after %d failed logins, and the address stayed locked for a different username and for a correct password.',
				$tripped,
				'securelite-security'
			),
			$tripped
		);
		if ( $host ) {
			$detail .= ' ' . __( 'Logins that get past your host meet this lockout.', 'securelite-security' );
		}
		return $this->result( 'bruteforce', $label, 'passed', $detail );
	}

	/**
	 * The documentation address the in-process test runs as (192.0.2.1–254).
	 *
	 * @param string $token Run token.
	 * @return string
	 */
	public static function inprocess_ip( $token ) {
		return '192.0.2.' . ( 1 + ( hexdec( substr( md5( (string) $token ), 0, 2 ) ) % 254 ) );
	}

	/**
	 * Username the in-process test guesses with. Never a real account.
	 *
	 * @param string $token Run token.
	 * @return string
	 */
	public static function inprocess_user( $token ) {
		return 'sl_selftest_in_' . substr( md5( (string) $token ), 0, 6 );
	}

	/**
	 * Username tried from an already-locked address, by both tests.
	 *
	 * @param string $token Run token.
	 * @return string
	 */
	public static function fresh_user( $token ) {
		return 'sl_selftest_fresh_' . substr( md5( (string) $token ), 6, 6 );
	}

	/**
	 * Is this result SecureLite's lock refusal?
	 *
	 * @param mixed $result Result of a login attempt.
	 * @return bool
	 */
	private static function is_lock( $result ) {
		return is_wp_error( $result ) && in_array( 'securelite_locked', $result->get_error_codes(), true );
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
		$upstream = self::upstream_outcome( $res );
		if ( $upstream ) {
			return $this->upstream_result( $key, $label, $upstream );
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		if ( 403 === $code ) {
			return $this->result( $key, $label, 'passed', __( 'Upload blocked with HTTP 403.', 'securelite-security' ) );
		}
		if ( empty( securelite_setting( 'firewall' ) ) ) {
			return $this->result( $key, $label, 'not_enabled', __( 'Firewall is disabled — the upload virtual patch needs it on.', 'securelite-security' ) );
		}
		return $this->result( $key, $label, 'failed', sprintf( /* translators: %d: HTTP code */ __( 'Upload not blocked (HTTP %d).', 'securelite-security' ), $code ) );
	}

	private function xmlrpc_probe( $token ) {
		$label = __( 'XML-RPC protection', 'securelite-security' );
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
		$upstream = self::upstream_outcome( $res );
		if ( $upstream ) {
			return $this->upstream_result( 'xmlrpc', $label, $upstream );
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		$body = (string) wp_remote_retrieve_body( $res );
		$has_methods = ( false !== strpos( $body, 'wp.getUsersBlogs' ) );
		if ( 403 === $code || ( false !== stripos( $body, 'disabled' ) ) || ( false !== strpos( $body, 'faultCode' ) && ! $has_methods ) ) {
			return $this->result( 'xmlrpc', $label, 'passed', __( 'xmlrpc.php refused the request.', 'securelite-security' ) );
		}
		if ( empty( securelite_setting( 'block_xmlrpc' ) ) ) {
			return $this->result( 'xmlrpc', $label, 'not_enabled', __( 'XML-RPC blocking is off.', 'securelite-security' ) );
		}
		return $this->result( 'xmlrpc', $label, 'failed', __( 'xmlrpc.php responded with the method list.', 'securelite-security' ) );
	}

	/**
	 * Scanner test: the malware scanner must flag a backdoor and a JS injection
	 * sample as Critical.
	 *
	 * Runs in-process — the scanner is not an HTTP-path protection. It uses the
	 * scanner's REAL coverage check (is_scannable_path) and signature matching
	 * (scan_content, the same code scan_file runs on every file), with samples
	 * held in memory. Nothing is written to disk.
	 *
	 * @return array Result row.
	 */
	private function scanner_probe() {
		$key   = 'scanner';
		$label = __( 'Malware scanner detection', 'securelite-security' );

		if ( empty( securelite_setting( 'malware_scan' ) ) ) {
			return $this->result( $key, $label, 'not_enabled', __( 'Malware scanning is off — enable it in Settings.', 'securelite-security' ) );
		}

		$up = wp_get_upload_dir();
		if ( ! empty( $up['error'] ) || empty( $up['basedir'] ) ) {
			return $this->result( $key, $label, 'error', __( 'Could not locate the uploads folder.', 'securelite-security' ) );
		}

		// Built from single-quoted parts so nothing here is ever interpolated.
		// Held in memory only — nothing is written to disk.
		$php_body = '<?php' . "\n"
			. 'exit;' . "\n"
			. '$a = \'eval(base64_decode("ZXhpdDs="))\';' . "\n"
			. '$b = \'system($_GET["cmd"])\';' . "\n";

		$js_body = 'var a = \'eval(atob("YWxlcnQoMSk="))\';' . "\n"
			. 'var b = \'navigator.clipboard.writeText("x"); verify you are human, press Win+R\';' . "\n";

		// Where an attacker would drop them: is that location inside the scan?
		$where   = trailingslashit( $up['basedir'] ) . gmdate( 'Y/m' ) . '/';
		$samples = array(
			array( __( 'PHP backdoor', 'securelite-security' ), $where . 'cache.php', 'php', $php_body ),
			array( __( 'JS injection', 'securelite-security' ), $where . 'jquery-migrate.js', 'js', $js_body ),
		);

		$scanner = new Malware_Scanner();
		$missed  = array();
		foreach ( $samples as $sample ) {
			list( $name, $path, $ext, $body ) = $sample;
			if ( ! $scanner->is_scannable_path( $path ) ) {
				$missed[] = $name . __( ' (location excluded from the scan)', 'securelite-security' );
				continue;
			}
			$res = $scanner->scan_content( $body, $ext );
			if ( ! $res || 2 !== (int) $res['severity'] ) {
				$missed[] = $name;
			}
		}

		if ( empty( $missed ) ) {
			return $this->result( $key, $label, 'passed', __( 'A PHP backdoor and a JS injection sample, in a location the scan covers, were both flagged Critical.', 'securelite-security' ) );
		}
		return $this->result(
			$key,
			$label,
			'failed',
			sprintf(
				/* translators: %s: comma-separated list of sample names */
				__( 'The scanner did not flag: %s. Signatures or scan coverage need attention.', 'securelite-security' ),
				implode( ', ', $missed )
			)
		);
	}

	/**
	 * Is PHP blocked from running in the uploads directory?
	 *
	 * Almost every successful compromise ends with a PHP file dropped in
	 * uploads. This check writes nothing. It asks the server for a .php address
	 * in uploads that does not exist and reads who answered:
	 *
	 *  - Refused (any 4xx but 404) before WordPress ran, while a harmless .txt
	 *    in the same folder is answered normally: the server — an .htaccess rule,
	 *    the nginx configuration or the host's firewall — refuses PHP there.
	 *  - Answered by WordPress, or a plain 404 from the server: the request was
	 *    allowed through, so a real PHP file at that address would run.
	 *
	 * @param string $token Self-test token.
	 * @return array Result row.
	 */
	private function uploads_exec_probe( $token ) {
		$key   = 'uploads_exec';
		$label = __( 'PHP execution blocked in uploads', 'securelite-security' );
		$up    = wp_get_upload_dir();
		if ( ! empty( $up['error'] ) || empty( $up['baseurl'] ) ) {
			return $this->result( $key, $label, 'error', __( 'Could not locate the uploads folder.', 'securelite-security' ) );
		}

		$url = trailingslashit( (string) $up['baseurl'] ) . 'securelite-probe-' . strtolower( wp_generate_password( 12, false ) ) . '.php';
		$res = $this->probe( $url, $token, array( 'method' => 'GET' ) );
		if ( is_wp_error( $res ) ) {
			return $this->result( $key, $label, 'error', $res->get_error_message() );
		}

		$code      = (int) wp_remote_retrieve_response_code( $res );
		$wordpress = self::reached_wordpress( $res );
		$rule      = ( new Hardening() )->is_protected();
		$where     = Paths::relative( Paths::uploads() );

		// Refused before WordPress ran. 401/403 is Apache/nginx refusing the file;
		// other codes (LiteSpeed's 444, a WAF's 406 or 429) come from a host
		// firewall, which may be refusing PHP in uploads — or briefly refusing this
		// server's own address after the earlier probes. A control request for a
		// harmless .txt in the same folder tells the two apart.
		if ( ! $wordpress && $code >= 400 && 404 !== $code ) {
			$control_url = trailingslashit( (string) $up['baseurl'] ) . 'securelite-probe-' . strtolower( wp_generate_password( 12, false ) ) . '.txt';
			$control     = $this->probe( $control_url, $token, array( 'method' => 'GET' ) );
			$c_code      = is_wp_error( $control ) ? 0 : (int) wp_remote_retrieve_response_code( $control );
			$c_normal    = ! is_wp_error( $control ) && ( 404 === $c_code || self::reached_wordpress( $control ) );

			if ( $c_normal ) {
				return $this->result(
					$key,
					$label,
					'passed',
					sprintf(
						/* translators: 1: uploads folder, 2: HTTP status code */
						__( 'Your server refuses .php files in %1$s (HTTP %2$d) while answering other files there normally, so a PHP file dropped there cannot run.', 'securelite-security' ),
						$where,
						$code
					)
				);
			}

			return $this->result(
				$key,
				$label,
				'error',
				sprintf(
					/* translators: 1: HTTP status code for the .php request, 2: what happened to the .txt request */
					__( 'Your hosting server refused the test request for a .php file in uploads (HTTP %1$d), but it also refused a plain .txt request there (%2$s). That usually means the host\'s firewall is briefly blocking this server\'s own address after the earlier attack checks, so this could not be tested. Wait a minute and run again.', 'securelite-security' ),
					$code,
					0 === $c_code ? __( 'connection dropped', 'securelite-security' ) : 'HTTP ' . $c_code
				)
			);
		}

		if ( ! $wordpress && 404 !== $code ) {
			return $this->result(
				$key,
				$label,
				'error',
				sprintf(
					/* translators: %d: HTTP status code */
					__( 'Inconclusive: the server answered with HTTP %d.', 'securelite-security' ),
					$code
				)
			);
		}

		if ( $rule && $wordpress ) {
			// The rule is in the file, but the request for the missing test file
			// was handed to WordPress. LiteSpeed (Hostinger and many other hosts)
			// sends requests for missing files to WordPress before it applies the
			// uploads rule, so this read-only test cannot tell whether the rule
			// would stop a real file. Say so, and how to check by hand.
			$r = $this->result(
				$key,
				$label,
				'error',
				sprintf(
					/* translators: %s: uploads folder */
					__( 'Could not confirm. The rule refusing PHP is in %s, but the test request there was answered by WordPress, and this test never creates a PHP file, so it cannot tell whether the rule would stop a real one. Some servers, LiteSpeed in particular, pass requests for missing files to WordPress before applying the rule. To check by hand: upload a file named test.php containing <?php echo "RAN"; to that folder and open it in your browser. "RAN" means PHP runs there; "403 Forbidden" means the rule works. Delete the file afterwards.', 'securelite-security' ),
					$where
				)
			);
			$r['rule_present'] = true;
			return $r;
		}

		if ( $rule ) {
			// The rule is in the file, but the server let the request through.
			$r = $this->result(
				$key,
				$label,
				'failed',
				__( 'The uploads .htaccess contains a rule refusing PHP, but your server does not apply it — it ignores .htaccess files there. On Apache, set AllowOverride All (or at least AuthConfig) for the site; on nginx, add the rule shown on the SecureLite dashboard to the site configuration, or ask your host to.', 'securelite-security' )
			);
			$r['rule_present'] = true;
			return $r;
		}

		$r = $this->result(
			$key,
			$label,
			'failed',
			sprintf(
				/* translators: %s: uploads folder */
				__( 'Nothing stops PHP running in %s. A file dropped there by an attacker could execute. The SecureLite dashboard shows the rule to add for Apache, LiteSpeed or nginx.', 'securelite-security' ),
				$where
			)
		);
		$r['rule_present'] = false;
		return $r;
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
				sprintf( /* translators: %s: path */ __( '/%s is public but does not reveal your WordPress version.', 'securelite-security' ), ltrim( $rel_path, '/' ) )
			);
		}

		if ( 200 === $code && $len > 0 ) {
			return $this->result(
				$key,
				$label,
				'failed',
				sprintf(
					/* translators: 1: path, 2: what to do about it */
					__( '/%1$s is readable by anyone. %2$s', 'securelite-security' ),
					ltrim( $rel_path, '/' ),
					$advice
				)
			);
		}

		return $this->result(
			$key,
			$label,
			'passed',
			sprintf( /* translators: 1: path, 2: HTTP status code */ __( '/%1$s is not publicly readable (HTTP %2$d).', 'securelite-security' ), ltrim( $rel_path, '/' ), $code )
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
		// WordPress Playground (including the Live Preview on WordPress.org)
		// signs in every request that lacks this cookie, so a deliberately
		// wrong login would be accepted and the brute-force test could never
		// see a failure. The cookie means nothing anywhere else.
		$args['cookies'] = array_merge(
			isset( $args['cookies'] ) && is_array( $args['cookies'] ) ? $args['cookies'] : array(),
			array( 'playground_auto_login_already_happened' => '1' )
		);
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

		$users = array( 'sl_selftest_' . substr( md5( $token ), 0, 6 ), self::inprocess_user( $token ), self::fresh_user( $token ) );
		foreach ( $users as $user ) {
			State::delete( 'lockout_user_' . md5( strtolower( $user ) ) );
		}
		$ips = State::get( 'selftest_ips', array() );
		$ips = array_merge( array( '127.0.0.1', '::1', 'localhost' ), is_array( $ips ) ? $ips : array() );
		foreach ( array_unique( $ips ) as $ip ) {
			State::delete( 'lockout_ip_' . md5( $ip ) );
			State::delete( 'lockout_totp_' . md5( $ip ) );
			State::delete( 'lockout_strikes_' . md5( $ip ) );
		}
		State::delete( 'selftest_ips' );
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
