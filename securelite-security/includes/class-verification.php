<?php
/**
 * Verification — "Run Attack Simulation" / Security Verification.
 *
 * Proves each protection is live by running real attacks against SecureLite's
 * real rules, then reporting, per protection, whether it blocked, isn't
 * enabled, or failed.
 *
 * Safe on a live site by construction (0.2.17). See docs/attack-simulation-
 * safety.md in the repository for the per-check safety model.
 *
 *  - NO attack traffic and NO logins leave WordPress. Every attack check runs
 *    inside the administrator's own request: the SQL injection, XSS, traversal,
 *    attack-tool and upload payloads are handed to the firewall's matching
 *    code as values held in memory; enumeration, XML-RPC and the login
 *    lockout are checked against the code and hooks that guard them. Nothing
 *    for a host firewall, a CDN or another security plugin to see or react
 *    to, so nothing to ban the server's own address for.
 *  - The brute-force check runs the real lockout as a reserved documentation
 *    address (192.0.2.0/24) that no real visitor can have, fires no hooks, and
 *    deletes its own counters before the step returns. Nothing it does is
 *    logged or reaches the daily digest.
 *  - Three server-configuration checks need the web server's own answer and
 *    make plain file requests (no attack payload): PHP in uploads, and — only
 *    when the file is actually present on disk — .git and readme.html.
 *  - A closed tab cannot strand anything: each step finishes server-side, and
 *    a new run sweeps whatever a crashed run left behind.
 *  - Results are honest: "passed" only when the protection would refuse the
 *    attack; "not enabled" when it's off or monitoring; "failed" when it's on
 *    but would let the attack through.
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
		'reach'             => 'firewall',
		'sqli'              => 'firewall',
		'xss'               => 'firewall',
		'lfi'               => 'firewall',
		'bot'               => 'firewall',
		'upload_malicious'  => 'firewall',
		'upload_executable' => 'firewall',
		'user_enum'         => 'user_enum',
		'bruteforce'        => 'login',
		'xmlrpc'            => 'xmlrpc',
		'comment_spam'      => 'comment_shield',
		'smart'             => 'smart',
		'scanner'           => 'malware_scan',
	);

	/** @var string Host header to send when probing via a loopback IP. */
	private $host_header = '';

	/**
	 * @var string|null Reachable base URL for the server-configuration checks:
	 * null until one of them first needs it, '' when the site cannot reach
	 * itself. Resolved lazily so a run (or a re-test) that never needs the
	 * server's answer makes no request at all.
	 */
	private $base = null;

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
			'reach'             => array( __( 'Real requests reach SecureLite', 'securelite-security' ), __( 'Sending one normal request to your site…', 'securelite-security' ) ),
			'sqli'              => array( __( 'SQL injection', 'securelite-security' ), __( 'Running an SQL injection through the firewall rules…', 'securelite-security' ) ),
			'xss'               => array( __( 'Cross-site scripting (XSS)', 'securelite-security' ), __( 'Running a script injection through the firewall rules…', 'securelite-security' ) ),
			'lfi'               => array( __( 'Directory traversal / LFI', 'securelite-security' ), __( 'Running a traversal to /etc/passwd through the firewall rules…', 'securelite-security' ) ),
			'user_enum'         => array( __( 'User enumeration (?author=N)', 'securelite-security' ), __( 'Checking that usernames cannot be discovered…', 'securelite-security' ) ),
			'bruteforce'        => array( __( 'Brute-force lockout', 'securelite-security' ), __( 'Guessing passwords from a test address until the lock trips…', 'securelite-security' ) ),
			'upload_malicious'  => array( __( 'Malicious upload (PHP as .jpg)', 'securelite-security' ), __( 'Showing the upload rule PHP disguised as an image…', 'securelite-security' ) ),
			'upload_executable' => array( __( 'Executable upload (.php)', 'securelite-security' ), __( 'Showing the upload rule a .php file…', 'securelite-security' ) ),
			'xmlrpc'            => array( __( 'XML-RPC protection', 'securelite-security' ), __( 'Checking XML-RPC is closed to password bots…', 'securelite-security' ) ),
			'comment_spam'      => array( __( 'Comment spam from bots', 'securelite-security' ), __( 'Showing the comment shield a bot\'s spam comment…', 'securelite-security' ) ),
			'smart'             => array( __( 'Login bots without a real browser', 'securelite-security' ), __( 'Sending a password bot\'s login without a browser…', 'securelite-security' ) ),
			'bot'               => array( __( 'Bot / scanner signature', 'securelite-security' ), __( 'Running a known attack tool\'s signature through the firewall…', 'securelite-security' ) ),
			'scanner'           => array( __( 'Malware scanner detection', 'securelite-security' ), __( 'Showing the scanner a backdoor and an injection sample…', 'securelite-security' ) ),
			'uploads_exec'      => array( __( 'PHP execution blocked in uploads', 'securelite-security' ), __( 'Checking whether PHP runs in your uploads folder…', 'securelite-security' ) ),
			'exposure_vcs'      => array( __( 'Version-control exposure (.git)', 'securelite-security' ), __( 'Looking for a .git folder that could be downloaded…', 'securelite-security' ) ),
			'exposure_readme'   => array( __( 'WordPress version disclosure (readme.html)', 'securelite-security' ), __( 'Checking whether readme.html reveals your version…', 'securelite-security' ) ),
		);
	}

	/**
	 * Run one check by key.
	 *
	 * @param string $key   Check key from checks().
	 * @param string $token Self-test token.
	 * @param string|null $base Reachable base URL if already known (tests);
	 *                          normally null, and found by base() when needed.
	 * @return array Result row.
	 */
	private function run_check( $key, $token, $base = null ) {
		if ( null !== $base ) {
			$this->base = $base;
		}
		$label = $this->checks()[ $key ][0];
		switch ( $key ) {
			case 'reach':
				return $this->reach_check( $label, $token );
			case 'sqli':
				return $this->firewall_check( 'sqli', $label, array( 'query' => array( 'id' => "1' UNION SELECT username,password FROM wp_users-- -" ) ) );
			case 'xss':
				return $this->firewall_check( 'xss', $label, array( 'query' => array( 's' => '<script>alert(1)</script>' ) ) );
			case 'lfi':
				return $this->firewall_check( 'lfi', $label, array( 'query' => array( 'file' => '../../../../etc/passwd' ) ) );
			case 'user_enum':
				return $this->enum_check( $label );
			case 'bruteforce':
				return $this->bruteforce_check( $token, $label );
			case 'upload_malicious':
				return $this->firewall_check( 'upload_malicious', $label, array( 'files' => array( array( 'sl-selftest.jpg', '<?php /* SECURELITE-SELFTEST */ ?>' ) ) ) );
			case 'upload_executable':
				return $this->firewall_check( 'upload_executable', $label, array( 'files' => array( array( 'sl-selftest.php', 'SECURELITE-SELFTEST' ) ) ) );
			case 'xmlrpc':
				return $this->xmlrpc_check( $label );
			case 'comment_spam':
				return $this->comment_check( $label );
			case 'smart':
				return $this->smart_check( $token, $label );
			case 'bot':
				return $this->firewall_check( 'bot', $label, array( 'ua' => 'sqlmap/1.7' ) );
			case 'scanner':
				return $this->scanner_probe();
			case 'uploads_exec':
				if ( '' === $this->base( $token ) ) {
					return $this->unreachable( $key, $label );
				}
				return $this->uploads_exec_probe( $token );
			case 'exposure_vcs':
				return $this->vcs_check( $label, $token );
			case 'exposure_readme':
				return $this->readme_check( $label, $token );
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
					'title'    => __( 'Testing your protections', 'securelite-security' ),
					'sub'      => __( 'Real attacks, run against SecureLite\'s real rules inside WordPress, plus one normal request to confirm real traffic reaches them. Nothing harmful is sent and nothing is left behind.', 'securelite-security' ),
					/* translators: 1: checks finished, 2: total checks */
					'progress' => __( '%1$d of %2$d', 'securelite-security' ),
					'queued'   => __( 'Waiting', 'securelite-security' ),
					'passed'   => __( 'Passed', 'securelite-security' ),
					'failed'   => __( 'Failed', 'securelite-security' ),
					'off'      => __( 'Not enabled', 'securelite-security' ),
					'error'    => __( 'Skipped', 'securelite-security' ),
					'cleaning' => __( 'Finishing up…', 'securelite-security' ),
					'doneAll'  => __( 'Every attack was blocked', 'securelite-security' ),
					/* translators: 1: blocked count, 2: total */
					'done'     => __( '%1$d of %2$d protections held', 'securelite-security' ),
					'subAll'   => __( 'Every protection blocked its attack, and real requests reach them. Nothing the test used was left behind.', 'securelite-security' ),
					// When a check could not run, "real requests reach them" was never
					// shown, so the line says what was tested instead.
					'subSkip1' => __( 'Every protection that could be tested blocked its attack. 1 check could not run and is not counted. Nothing the test used was left behind.', 'securelite-security' ),
					/* translators: %1$d: number of checks that could not run (2 or more) */
					'subSkipN' => __( 'Every protection that could be tested blocked its attack. %1$d checks could not run and are not counted. Nothing the test used was left behind.', 'securelite-security' ),
					'scope'    => self::scope_text(),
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
		self::sweep_leftovers();

		$token = wp_generate_password( 32, false );
		set_transient( self::TOKEN_KEY, $token, self::RUN_TTL );

		// Only the server-configuration checks need the site to answer itself,
		// and they find out when they first need to (see base()). If it cannot,
		// those checks report why and every other check still runs.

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
				'base'    => null,
				'host'    => '',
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

		// A step that has started finishes, even if the tab is closed mid-check,
		// so its own cleanup always runs.
		ignore_user_abort( true );

		// Keep the token alive for slow hosts: each step renews the window.
		set_transient( self::TOKEN_KEY, $run['token'], self::RUN_TTL );
		$this->host_header = (string) $run['host'];
		$this->base        = isset( $run['base'] ) ? $run['base'] : null;

		$result                 = $this->run_check( $key, $run['token'] );
		$run['results'][ $key ] = $result;
		$run['base']            = $this->base; // Remembered once found, for the steps after.
		$run['host']            = $this->host_header;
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
		self::sweep_leftovers(); // A run that died mid-step is tidied the next time anyone looks.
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

	/** Response header the firewall adds when it inspected a simulation request. */
	const FIREWALL_SEEN_HEADER = 'X-SecureLite-Firewall-Seen';

	/**
	 * What a simulation report does and does not cover, in plain words. Shown
	 * under every result, live and saved, and printed with the report.
	 *
	 * @return string
	 */
	public static function scope_text() {
		return __( 'What this tests: SecureLite\'s own protections, against real attacks run inside WordPress, and that a real request to your site reaches them. Your host\'s or CDN\'s own firewall is not part of this test.', 'securelite-security' );
	}

	/**
	 * Layers in front of WordPress that can be named from evidence already in
	 * hand: the response headers of a request to this site, and the headers
	 * of the administrator's own request, which arrived from the internet.
	 * Detection only — none of them is tested.
	 *
	 * @param array $response_headers Lower-cased header name => value.
	 * @param array $server           $_SERVER of the administrator's request.
	 * @return string[] Display names, in a stable order.
	 */
	public static function edge_layers( $response_headers, $server ) {
		$h = array();
		foreach ( (array) $response_headers as $k => $v ) {
			$h[ strtolower( (string) $k ) ] = strtolower( is_array( $v ) ? implode( ',', $v ) : (string) $v );
		}
		$get = function ( $name ) use ( $h ) {
			return isset( $h[ $name ] ) ? $h[ $name ] : '';
		};
		$srv = function ( $name ) use ( $server ) {
			return isset( $server[ $name ] ) ? strtolower( (string) $server[ $name ] ) : '';
		};

		$found  = array();
		$remote = $srv( 'REMOTE_ADDR' );
		if ( '' !== $get( 'cf-ray' ) || false !== strpos( $get( 'server' ), 'cloudflare' ) || '' !== $srv( 'HTTP_CF_RAY' )
			|| ( '' !== $remote && function_exists( 'securelite_ip_in_list' ) && securelite_ip_in_list( $remote, securelite_cloudflare_ranges() ) ) ) {
			$found[] = 'Cloudflare';
		}
		if ( '' !== $get( 'x-sucuri-id' ) || false !== strpos( $get( 'server' ), 'sucuri' ) || '' !== $srv( 'HTTP_X_SUCURI_CLIENTIP' ) ) {
			$found[] = 'Sucuri';
		}
		if ( '' !== $get( 'x-amz-cf-id' ) || false !== strpos( $get( 'via' ), 'cloudfront' ) || '' !== $srv( 'HTTP_CLOUDFRONT_VIEWER_ADDRESS' ) ) {
			$found[] = 'Amazon CloudFront';
		}
		if ( ( '' !== $get( 'x-served-by' ) && false !== strpos( $get( 'x-served-by' ), 'cache-' ) ) || '' !== $get( 'fastly-debug-digest' ) ) {
			$found[] = 'Fastly';
		}
		if ( '' !== $get( 'x-qc-pop' ) || '' !== $get( 'x-qc-cache' ) ) {
			$found[] = 'QUIC.cloud';
		}
		if ( false !== strpos( $get( 'server' ), 'litespeed' ) || '' !== $get( 'x-litespeed-cache' ) || false !== strpos( $srv( 'SERVER_SOFTWARE' ), 'litespeed' ) ) {
			$found[] = 'LiteSpeed';
		}
		if ( '' !== $get( 'x-varnish' ) || false !== strpos( $get( 'via' ), 'varnish' ) ) {
			$found[] = 'Varnish';
		}
		return $found;
	}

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
		// — not every check again. "Run again" is the full run.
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
			case 'comment_shield':
				$o['comment_shield'] = 1;
				break;
			case 'smart':
				$o['smart_protection'] = 1;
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
		ignore_user_abort( true );
		self::sweep_leftovers();

		$token = wp_generate_password( 32, false );
		set_transient( self::TOKEN_KEY, $token, 120 );

		$results = array();
		foreach ( array_keys( $this->checks() ) as $key ) {
			$results[] = $this->run_check( $key, $token );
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
	 * Where a protection's code is attached to WordPress, if it is.
	 *
	 * The simulation never sends a request, so before trusting a rule it checks
	 * that the rule is actually wired into this site's requests — another
	 * plugin can remove a callback, and a protection that is switched on but not
	 * attached protects nothing.
	 *
	 * @param string $hook   Action or filter name.
	 * @param string $class  Fully-qualified class of the callback's object.
	 * @param string $method Method name.
	 * @return array{priority:int,object:object}|null
	 */
	public static function find_callback( $hook, $class, $method ) {
		global $wp_filter;
		if ( empty( $wp_filter[ $hook ] ) ) {
			return null;
		}
		$by_priority = is_object( $wp_filter[ $hook ] ) && isset( $wp_filter[ $hook ]->callbacks ) ? $wp_filter[ $hook ]->callbacks : (array) $wp_filter[ $hook ];
		foreach ( $by_priority as $priority => $callbacks ) {
			foreach ( (array) $callbacks as $cb ) {
				$fn = isset( $cb['function'] ) ? $cb['function'] : null;
				if ( is_array( $fn ) && isset( $fn[0], $fn[1] ) && is_object( $fn[0] ) && $fn[0] instanceof $class && $method === $fn[1] ) {
					return array( 'priority' => (int) $priority, 'object' => $fn[0] );
				}
			}
		}
		return null;
	}

	/** Words for a firewall rule category. */
	private static function rule_name( $category ) {
		$names = array(
			'sqli'               => __( 'SQL injection', 'securelite-security' ),
			'xss'                => __( 'cross-site scripting', 'securelite-security' ),
			'traversal'          => __( 'directory traversal', 'securelite-security' ),
			'bad_bot'            => __( 'attack tool', 'securelite-security' ),
			'upload_executable'  => __( 'executable upload', 'securelite-security' ),
			'upload_php_content' => __( 'PHP hidden in an upload', 'securelite-security' ),
		);
		return isset( $names[ $category ] ) ? $names[ $category ] : (string) $category;
	}

	/**
	 * Firewall check: hand an attack to the firewall's real matching code, as
	 * values held in memory, and see what it would do. Nothing is sent.
	 *
	 * @param string $key   Check key.
	 * @param string $label Label.
	 * @param array  $req   Simulated request for Firewall::evaluate().
	 * @return array Result row.
	 */
	private function firewall_check( $key, $label, array $req ) {
		$upload = ! empty( $req['files'] );
		if ( empty( securelite_setting( 'firewall' ) ) ) {
			return $this->result(
				$key,
				$label,
				'not_enabled',
				$upload ? __( 'Firewall is disabled — the upload virtual patch needs it on.', 'securelite-security' ) : __( 'Firewall is disabled — enable it in Settings.', 'securelite-security' )
			);
		}

		$live = self::find_callback( 'init', 'SecureLite\\Firewall', 'inspect' );
		if ( ! $live ) {
			return $this->result( $key, $label, 'failed', __( 'The firewall is switched on but is not running on this site\'s requests — something removed it. Deactivate other security or optimisation plugins one at a time to find which, or tell SecureLite support.', 'securelite-security' ) );
		}

		$out  = $live['object']->evaluate( $req );
		$rule = $out['hit'] ? self::rule_name( $out['hit']['category'] ) : '';
		if ( 'block' === $out['action'] ) {
			return $this->result(
				$key,
				$label,
				'passed',
				sprintf(
					/* translators: %s: name of the firewall rule that matched */
					__( 'Would be refused with HTTP 403 by the %s rule.', 'securelite-security' ),
					$rule
				)
			);
		}
		if ( 'log' === $out['action'] ) {
			return $this->result( $key, $label, 'not_enabled', __( 'Firewall is in Monitor mode (logs only). Switch to Block to enforce.', 'securelite-security' ) );
		}
		return $this->result( $key, $label, 'failed', __( 'The firewall\'s rules did not recognise this attack. Tell SecureLite support.', 'securelite-security' ) );
	}

	/**
	 * Why a protection that lives in the login module is not running.
	 *
	 * User-enumeration and XML-RPC blocking are part of login protection.
	 *
	 * @return string
	 */
	private static function needs_login_protection() {
		return __( 'This protection runs as part of Login protection, which is off. Enable & re-test turns both on.', 'securelite-security' );
	}

	/**
	 * User enumeration: the ?author=N redirect and the closed REST user list,
	 * checked against the code that guards them. Nothing is sent.
	 *
	 * @param string $label Label.
	 * @return array Result row.
	 */
	private function enum_check( $label ) {
		if ( empty( securelite_setting( 'disable_user_enum' ) ) ) {
			return $this->result( 'user_enum', $label, 'not_enabled', __( 'User-enumeration blocking is off.', 'securelite-security' ) );
		}
		$front = self::find_callback( 'init', 'SecureLite\\Enforcer', 'block_user_enumeration' );
		$rest  = self::find_callback( 'rest_endpoints', 'SecureLite\\Enforcer', 'restrict_users_endpoint' );
		if ( ! $front && ! $rest && empty( securelite_setting( 'login_protection' ) ) ) {
			return $this->result( 'user_enum', $label, 'not_enabled', self::needs_login_protection() );
		}
		if ( ! $front || ! $rest ) {
			return $this->result( 'user_enum', $label, 'failed', __( 'User-enumeration blocking is switched on but is not attached to this site\'s requests — something removed it. Tell SecureLite support.', 'securelite-security' ) );
		}
		if ( ! Enforcer::is_enum_query( array( 'author' => '1' ) ) ) {
			return $this->result( 'user_enum', $label, 'failed', __( 'A request for ?author=1 was not recognised as enumeration. Tell SecureLite support.', 'securelite-security' ) );
		}
		return $this->result( 'user_enum', $label, 'passed', __( 'A request for ?author=1 would be sent to the home page with no username, and the REST API\'s user list is closed to visitors.', 'securelite-security' ) );
	}

	/**
	 * XML-RPC: is it actually off on this site? Checked against WordPress's own
	 * switch, after every plugin has had its say. Nothing is sent.
	 *
	 * @param string $label Label.
	 * @return array Result row.
	 */
	private function xmlrpc_check( $label ) {
		if ( empty( securelite_setting( 'block_xmlrpc' ) ) ) {
			return $this->result( 'xmlrpc', $label, 'not_enabled', __( 'XML-RPC protection is off.', 'securelite-security' ) );
		}
		if ( ! self::find_callback( 'authenticate', 'SecureLite\\Enforcer', 'pre_auth_gate' ) ) {
			if ( empty( securelite_setting( 'login_protection' ) ) ) {
				return $this->result( 'xmlrpc', $label, 'not_enabled', self::needs_login_protection() );
			}
			return $this->result( 'xmlrpc', $label, 'failed', __( 'XML-RPC protection is switched on but SecureLite\'s login module is not running — something removed it. Tell SecureLite support.', 'securelite-security' ) );
		}
		// Pingbacks: ask the real methods filter, as an XML-RPC request would.
		$methods = apply_filters( 'xmlrpc_methods', array( 'pingback.ping' => 1, 'pingback.extensions.getPingbacks' => 1, 'wp.getUsersBlogs' => 1 ) ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core's own filter, read to see its final value.
		if ( isset( $methods['pingback.ping'] ) || isset( $methods['pingback.extensions.getPingbacks'] ) ) {
			return $this->result( 'xmlrpc', $label, 'failed', __( 'SecureLite switches pingbacks off, but another plugin adds them back. Check plugins that change XML-RPC.', 'securelite-security' ) );
		}

		// Account passwords: run the real refusal on this request's own login
		// chain, check that only non-password methods remain, then put the chain
		// back exactly as it was. No login is attempted.
		$removed = array();
		try {
			foreach ( Enforcer::XMLRPC_PASSWORD_AUTH as $cb ) {
				if ( false !== has_filter( 'authenticate', $cb ) ) {
					$removed[ $cb ] = has_filter( 'authenticate', $cb );
				}
			}
			Enforcer::refuse_xmlrpc_passwords();
			$left = array();
			foreach ( Enforcer::XMLRPC_PASSWORD_AUTH as $cb ) {
				if ( false !== has_filter( 'authenticate', $cb ) ) {
					$left[] = $cb;
				}
			}
		} finally {
			remove_filter( 'xmlrpc_login_error', array( 'SecureLite\\Enforcer', 'xmlrpc_login_refused' ), 10 );
			foreach ( $removed as $cb => $prio ) {
				add_filter( 'authenticate', $cb, (int) $prio, 3 );
			}
		}
		if ( $left ) {
			return $this->result( 'xmlrpc', $label, 'failed', __( 'SecureLite could not take account passwords off XML-RPC: they are attached in a way it cannot remove, usually by another plugin. Tell SecureLite support.', 'securelite-security' ) );
		}

		return $this->result( 'xmlrpc', $label, 'passed', __( 'Password guessing through XML-RPC is blocked, and pingbacks are off. Jetpack, and apps that use an application password, still work.', 'securelite-security' ) );
	}

	/**
	 * Comment spam: show the real comment shield what bots send, in memory.
	 * Nothing is posted and nothing is written.
	 *
	 * @param string $label Label.
	 * @return array Result row.
	 */
	private function comment_check( $label ) {
		if ( empty( securelite_setting( 'comment_shield', 1 ) ) ) {
			return $this->result( 'comment_spam', $label, 'not_enabled', __( 'Spam comment blocking is off — enable it in Settings.', 'securelite-security' ) );
		}
		if ( ! self::find_callback( 'plugins_loaded', 'SecureLite\\Comment_Shield', 'check_submission' ) || ! self::find_callback( 'comment_form_field_comment', 'SecureLite\\Comment_Shield', 'shield_field' ) ) {
			return $this->result( 'comment_spam', $label, 'failed', __( 'The comment shield is switched on but is not attached to your comment form — something removed it. Tell SecureLite support.', 'securelite-security' ) );
		}

		$seen  = (int) get_option( Comment_Shield::SEEN_OPTION, 0 );
		$limit = (int) securelite_setting( 'comment_limit', Comment_Shield::DEFAULT_LIMIT );
		$now   = time();
		$field = Comment_Shield::field_name();
		$spam  = 'Cheap pills online https://example.invalid/';

		// The per-address limit applies on every site.
		if ( 'refuse:limit' !== Comment_Shield::decide( array( $field => 'hi', Comment_Shield::MARKER => '1' ), $seen, $now, $limit, $limit, false ) ) {
			return $this->result( 'comment_spam', $label, 'failed', __( 'A flood of comments from one address would not be stopped.', 'securelite-security' ) );
		}

		if ( ! $seen ) {
			return $this->result( 'comment_spam', $label, 'passed', __( 'Floods of comments from one visitor are refused. Your comment form has not been shown yet (comments may be closed, which stops bots too); the full check starts the first time it is.', 'securelite-security' ) );
		}

		$direct = Comment_Shield::decide( array( 'comment' => $spam, 'author' => 'bot' ), $seen, $now, 0, $limit, false, 0, false );
		$decoy  = Comment_Shield::decide( array( $field => $spam, 'comment' => $spam, Comment_Shield::MARKER => '1' ), $seen, $now, 0, $limit, false );
		$human  = Comment_Shield::decide( array( $field => 'Thank you, this helped.', 'comment' => '', Comment_Shield::MARKER => '1' ), $seen, $now, 0, $limit, false );

		if ( 'allow' !== $human ) {
			return $this->result( 'comment_spam', $label, 'failed', __( 'A normal comment from your form would not get through. Tell SecureLite support.', 'securelite-security' ) );
		}
		if ( 0 !== strpos( $decoy, 'refuse:' ) ) {
			return $this->result( 'comment_spam', $label, 'failed', __( 'A bot filling in the hidden box would not be stopped.', 'securelite-security' ) );
		}
		if ( 0 !== strpos( $direct, 'refuse:' ) ) {
			return $this->result( 'comment_spam', $label, 'failed', __( 'A bot posting straight to WordPress, without your form, would not be stopped.', 'securelite-security' ) );
		}
		if ( $now - $seen < Comment_Shield::GRACE ) {
			return $this->result( 'comment_spam', $label, 'passed', __( 'Spam bots are refused, and so are floods of comments from one visitor. In this first week, a few comments sent from copies of your pages saved before SecureLite (by a cache) may wait for your approval instead; none are published without you.', 'securelite-security' ) );
		}
		return $this->result( 'comment_spam', $label, 'passed', __( 'Spam bots are refused, and so are floods of comments from one visitor. A normal comment gets through.', 'securelite-security' ) );
	}

	/**
	 * Smart protection, run inside this request: a login sent to wp-login.php
	 * without a browser's proof must stop at the check page before WordPress
	 * looks at the password, and a login with a real proof must get through.
	 * Runs as a reserved test address with no cookies set and nothing logged;
	 * the real request, cookies and address are put back afterwards.
	 *
	 * @param string $token Run token.
	 * @param string $label Label.
	 * @return array Result row.
	 */
	private function smart_check( $token, $label ) {
		if ( ! Smart::enabled() ) {
			return $this->result( 'smart', $label, 'not_enabled', __( 'Smart protection is off — enable it in Settings.', 'securelite-security' ) );
		}
		if ( false === has_filter( 'login_init', array( 'SecureLite\\Smart', 'check_login' ) ) ) {
			return $this->result( 'smart', $label, 'failed', __( 'Smart protection is switched on but is not attached to your login page — something removed it. Tell SecureLite support.', 'securelite-security' ) );
		}

		$method  = isset( $_SERVER['REQUEST_METHOD'] ) ? $_SERVER['REQUEST_METHOD'] : null; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- saved and put back unchanged.
		$cookies = $_COOKIE;
		$stopped = array();
		$run     = function ( $proof ) use ( &$stopped ) {
			unset( $_COOKIE[ Smart::PASS_COOKIE ], $_COOKIE[ Smart::PROOF_COOKIE ] );
			if ( null !== $proof ) {
				$_COOKIE[ Smart::PROOF_COOKIE ] = $proof;
			}
			Smart::reset();
			$before = count( $stopped );
			Smart::check_login();
			return count( $stopped ) > $before;
		};

		securelite_simulated_ip( self::inprocess_ip( $token ) );
		Smart::$dry      = true;
		Smart::$on_check = function ( $why ) use ( &$stopped ) {
			$stopped[] = $why;
		};
		$_SERVER['REQUEST_METHOD'] = 'POST';
		try {
			$bot     = $run( null );
			$forged  = $run( Smart::challenge() . ':1' );
			$browser = $run( Smart::solve( Smart::challenge() ) );
		} finally {
			Smart::$on_check = null;
			Smart::$dry      = false;
			Smart::reset();
			$_COOKIE = $cookies;
			if ( null === $method ) {
				unset( $_SERVER['REQUEST_METHOD'] );
			} else {
				$_SERVER['REQUEST_METHOD'] = $method;
			}
			securelite_simulated_ip( null );
		}

		if ( ! $bot ) {
			return $this->result( 'smart', $label, 'failed', __( 'A login sent without a browser was not stopped. Tell SecureLite support.', 'securelite-security' ) );
		}
		if ( ! $forged ) {
			return $this->result( 'smart', $label, 'failed', __( 'A login with a made-up browser check got through. Tell SecureLite support.', 'securelite-security' ) );
		}
		if ( $browser ) {
			return $this->result( 'smart', $label, 'failed', __( 'A real browser\'s login was stopped. Turn off Smart protection in Settings and tell SecureLite support.', 'securelite-security' ) );
		}
		return $this->result( 'smart', $label, 'passed', __( 'A password bot sending logins straight to WordPress, without a browser, was stopped before your password was checked, and so was one with a made-up check. A real browser\'s login went through. Spam comments and traffic floods meet the same check.', 'securelite-security' ) );
	}

	/**
	 * Brute force: confirm SecureLite's checks are attached to the login, then
	 * run the real lockout inside WordPress. No login is ever sent.
	 *
	 * @param string $token Run token.
	 * @param string $label Label.
	 * @return array Result row.
	 */
	private function bruteforce_check( $token, $label ) {
		if ( empty( securelite_setting( 'login_protection' ) ) ) {
			return $this->result( 'bruteforce', $label, 'not_enabled', __( 'Login protection is off — enable it in Settings.', 'securelite-security' ) );
		}

		// Every point where a real login meets the lockout.
		$gates = array(
			array( 'authenticate', 'pre_auth_gate' ),
			array( 'authenticate', 'post_auth_gate' ),
			array( 'authenticate', 'ip_lock_final_gate' ),
			array( 'wp_login_failed', 'register_failure' ),
		);
		foreach ( $gates as $g ) {
			if ( ! self::find_callback( $g[0], 'SecureLite\\Enforcer', $g[1] ) ) {
				return $this->result( 'bruteforce', $label, 'failed', __( 'Login protection is switched on, but SecureLite\'s lockout is not attached to the login — something removed it, so real logins would never be counted. Deactivate other login or security plugins one at a time to find which, or tell SecureLite support.', 'securelite-security' ) );
			}
		}

		return $this->bruteforce_inprocess(
			$token,
			__( 'Tested inside WordPress from a reserved test address, so no login was sent and no real address was touched:', 'securelite-security' ),
			false
		);
	}

	/**
	 * The brute-force check, run inside this request instead of over HTTP.
	 *
	 * Since 0.2.17 this is the only brute-force test: no login is ever sent. It
	 * runs SecureLite's real lockout code in the real order through
	 * Enforcer::simulate_attempt(), as a reserved documentation address
	 * (192.0.2.0/24) — never the administrator's, never the server's — and
	 * fires no hooks, so no other plugin records anything against anyone, and
	 * nothing reaches SecureLite's log (Queue::add() is silent while the test
	 * address is in force).
	 *
	 * What it proves: the lock trips at the configured limit, a fresh username
	 * from the locked address is refused, and so is a correct password. What it
	 * cannot prove on its own: that real logins reach it. bruteforce_check()
	 * covers that half first, by confirming each of SecureLite's login gates is
	 * attached to WordPress's login.
	 *
	 * Writes only the lockout counters for the test address and two test
	 * usernames, and deletes them before returning (see sweep_leftovers()).
	 *
	 * @param string $token Run token.
	 * @param string $intro Lead-in for the result (ends with a colon).
	 * @param bool   $host  Add the line about logins that get past the host.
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
			State::delete( $prefix . md5( securelite_ip_bucket( $ip ) ) );
		}
		foreach ( array( $user, $fresh ) as $name ) {
			State::delete( 'lockout_user_' . md5( strtolower( $name ) ) );
		}

		// Written down BEFORE anything is created, so that if this request dies
		// mid-test (a fatal error, a host's time limit) the next run — or the
		// next visit to the Verification screen — removes it.
		State::set( self::PENDING_KEY, array( 'ip' => $ip, 'users' => array( $user, $fresh ) ) );

		$enforcer      = new Enforcer();
		$tripped       = 0;
		$fresh_refused = false;
		$right_refused = false;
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
			// Never leave this request running as the test address, and never
			// leave the test's counters behind: they are gone before this step
			// returns, whatever happened above.
			securelite_simulated_ip( null );
			self::sweep_leftovers();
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

	/**
	 * Do real requests reach SecureLite's firewall?
	 *
	 * The attack checks prove SecureLite's rules refuse each attack. This one
	 * proves the other half: that a real HTTP request to the site gets as far
	 * as those rules, through the web server, any page cache and every other
	 * plugin. It sends one ordinary page request — no attack, no login, no
	 * body — with a random value so no cache can answer it, and passes only if
	 * the firewall itself marked the answer.
	 *
	 * It also names any CDN or proxy it can see in front of the site, from
	 * headers already in hand. Those are detected, never tested.
	 *
	 * @param string $label Label.
	 * @param string $token Run token.
	 * @return array Result row.
	 */
	private function reach_check( $label, $token ) {
		if ( empty( securelite_setting( 'firewall' ) ) ) {
			return $this->result( 'reach', $label, 'not_enabled', __( 'Firewall is disabled, so there is nothing for requests to reach — enable it in Settings.', 'securelite-security' ) );
		}
		if ( '' === $this->base( $token ) ) {
			return $this->unreachable( 'reach', $label );
		}

		$res = $this->probe( add_query_arg( 'sl_reach', strtolower( wp_generate_password( 12, false ) ), $this->base( $token ) ), $token, array( 'method' => 'GET' ) );
		if ( securelite_is_playground() && ! self::reached_wordpress( $res ) ) {
			return $this->playground_skip( 'reach', $label );
		}
		if ( is_wp_error( $res ) ) {
			return $this->result( 'reach', $label, 'error', sprintf( /* translators: %s: transport error */ __( 'Could not test: the request to your site did not complete (%s). Run again; if it repeats, your host may be refusing requests from the server to itself.', 'securelite-security' ), $res->get_error_message() ) );
		}

		$code    = (int) wp_remote_retrieve_response_code( $res );
		$fw_seen = '' !== (string) wp_remote_retrieve_header( $res, self::FIREWALL_SEEN_HEADER );
		$wp_seen = self::reached_wordpress( $res );
		$headers = wp_remote_retrieve_headers( $res );
		$headers = is_object( $headers ) && method_exists( $headers, 'getAll' ) ? $headers->getAll() : (array) $headers;
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- only matched against fixed patterns, never stored or output.
		$edge = self::edge_layers( $headers, $_SERVER );

		$edge_note = $edge
			? ' ' . sprintf(
				/* translators: %s: names of services, such as "Cloudflare, LiteSpeed" */
				__( 'Detected in front of your site: %s. Its own protection is not part of this test.', 'securelite-security' ),
				implode( ', ', $edge )
			)
			: '';

		if ( $fw_seen ) {
			return $this->result(
				'reach',
				$label,
				'passed',
				sprintf(
					/* translators: %d: HTTP status code */
					__( 'A normal request to your site was inspected by SecureLite\'s firewall (HTTP %d), so the attacks above would meet the same rules.', 'securelite-security' ),
					$code
				) . $edge_note
			);
		}
		if ( $wp_seen ) {
			return $this->result(
				'reach',
				$label,
				'failed',
				__( 'The request reached WordPress, but SecureLite\'s firewall never inspected it, so something stops it running on your site\'s requests. Deactivate other security or optimisation plugins one at a time to find which, or tell SecureLite support.', 'securelite-security' ) . $edge_note
			);
		}

		$up = self::upstream_outcome( $res );
		return $this->result(
			'reach',
			$label,
			'error',
			( 'cache' === $up['kind']
				? sprintf( /* translators: %d: HTTP status code */ __( 'Could not confirm: your server answered the request itself (HTTP %d) without running WordPress — usually a page cache that ignores the address\'s query string. Purge the cache and run again.', 'securelite-security' ), $code )
				: sprintf( /* translators: %d: HTTP status code */ __( 'Could not confirm: your hosting server refused a normal request from the server to itself (HTTP %d) before WordPress ran. Run again in a minute; if it repeats, ask your host whether it blocks a site\'s requests to itself.', 'securelite-security' ), $code )
			) . $edge_note
		);
	}

	/** State: what an in-progress brute-force check has created, for crash recovery. */
	const PENDING_KEY = 'selftest_pending';

	/**
	 * Remove anything a simulation step created and did not get to clean up.
	 *
	 * Called at the end of every brute-force step, at the start of every run,
	 * and when the Verification screen loads. Only ever removes counters for the
	 * reserved test address and the generated test usernames, which no real
	 * visitor or account can have, so it can never lift a real lockout.
	 */
	public static function sweep_leftovers() {
		$pending = State::get( self::PENDING_KEY );
		if ( ! is_array( $pending ) ) {
			return;
		}
		$ip = isset( $pending['ip'] ) ? (string) $pending['ip'] : '';
		if ( 0 === strpos( $ip, '192.0.2.' ) ) {
			foreach ( array( 'lockout_ip_', 'lockout_totp_', 'lockout_strikes_' ) as $prefix ) {
				State::delete( $prefix . md5( securelite_ip_bucket( $ip ) ) );
			}
		}
		foreach ( (array) ( isset( $pending['users'] ) ? $pending['users'] : array() ) as $name ) {
			if ( 0 === strpos( (string) $name, 'sl_selftest_' ) ) {
				State::delete( 'lockout_user_' . md5( strtolower( (string) $name ) ) );
			}
		}
		State::delete( self::PENDING_KEY );
	}

	/**
	 * A server-configuration check that needs the site to answer itself, on a
	 * site that cannot.
	 *
	 * @param string $key   Check key.
	 * @param string $label Label.
	 * @return array Result row.
	 */
	private function unreachable( $key, $label ) {
		if ( securelite_is_playground() ) {
			return $this->playground_skip( $key, $label );
		}
		return $this->result( $key, $label, 'error', __( 'Could not test: this check asks your web server for a file, and the site could not reach itself over HTTP (some hosts and local setups block this). The other checks do not need it.', 'securelite-security' ) );
	}

	/**
	 * The folder the site is served from (where /.git would be), which is not
	 * the WordPress folder when WordPress lives in a subdirectory.
	 *
	 * @return string[] Distinct candidate roots, with trailing slashes.
	 */
	private static function site_roots() {
		return array_values( array_unique( array( Paths::wordpress(), Paths::home() ) ) );
	}

	/**
	 * .git / .svn exposure. If there is no repository folder on disk there is
	 * nothing to expose and no request is made; only when one exists does the
	 * check ask the server whether it hands it out.
	 *
	 * @param string $label Label.
	 * @param string $token Run token.
	 * @return array Result row.
	 */
	private function vcs_check( $label, $token ) {
		$advice = __( 'Deny access to .git and .svn at the server, or keep the repository outside the web root.', 'securelite-security' );
		foreach ( self::site_roots() as $root ) {
			foreach ( array( '.git' => '.git/config', '.svn' => '.svn/wc.db' ) as $dir => $probe ) {
				if ( @is_dir( $root . $dir ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- open_basedir may forbid the parent; that just means "not here".
					if ( '' === $this->base( $token ) ) {
						return $this->unreachable( 'exposure_vcs', $label );
					}
					return $this->exposure_probe( 'exposure_vcs', $label, $probe, $token, $advice );
				}
			}
		}
		return $this->result( 'exposure_vcs', $label, 'passed', __( 'There is no .git or .svn folder in your site\'s root, so there is nothing to download. No request was needed.', 'securelite-security' ) );
	}

	/**
	 * readme.html version disclosure. Read from disk first: a missing file, or
	 * one that names no version (modern WordPress), gives nothing away and needs
	 * no request.
	 *
	 * @param string $label Label.
	 * @param string $token Run token.
	 * @return array Result row.
	 */
	private function readme_check( $label, $token ) {
		$pattern = '/<br\s*\/?>\s*Version\s+\d+\.\d+/i';
		$file    = Paths::wordpress() . 'readme.html';
		if ( ! file_exists( $file ) ) {
			return $this->result( 'exposure_readme', $label, 'passed', __( '/readme.html does not exist on this site. No request was needed.', 'securelite-security' ) );
		}
		$body = (string) @file_get_contents( $file, false, null, 0, 65536 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local, read-only.
		if ( ! preg_match( $pattern, $body ) ) {
			return $this->result( 'exposure_readme', $label, 'passed', __( '/readme.html is present but does not reveal your WordPress version. No request was needed.', 'securelite-security' ) );
		}
		if ( '' === $this->base( $token ) ) {
			return $this->unreachable( 'exposure_readme', $label );
		}
		return $this->exposure_probe( 'exposure_readme', $label, 'readme.html', $token, __( 'Deny access to readme.html at the server, or delete it — WordPress does not need it.', 'securelite-security' ), $pattern );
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
	 * uploads. The check first requests a REAL PHP file there that does nothing
	 * (see real_file_check()): refused = blocked, an empty page = PHP ran, the
	 * source = served as text. Only if that cannot decide does it fall back to
	 * asking for a .php address that does not exist and reading who answered:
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
		// Decided before any request: Playground runs every .php path it is
		// asked for, so any answer here would describe the preview, not a site.
		if ( securelite_is_playground() ) {
			return $this->playground_skip( $key, $label );
		}

		$decided = $this->real_file_check( $up, $token, $key, $label );
		if ( null !== $decided ) {
			return $decided;
		}

		$url = trailingslashit( (string) $up['baseurl'] ) . 'securelite-probe-' . strtolower( wp_generate_password( 12, false ) ) . '.php';
		// Follow a redirect that only changes http/https or www — the host
		// canonicalising the address. Without this, a site that forces HTTPS
		// answers 301 and the check never reaches the uploads folder at all.
		$res = $this->probe_same_file( $url, $token );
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
			$c_code   = 0;
			$c_normal = $this->control_is_normal( $up, $token, $c_code );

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

		if ( ! $wordpress && $code >= 300 && $code < 400 ) {
			// Still a redirect: it went to another site or another address,
			// so this request never reached the uploads folder.
			$to = (string) wp_remote_retrieve_header( $res, 'location' );
			$r  = $this->result(
				$key,
				$label,
				'error',
				sprintf(
					/* translators: 1: HTTP status code, 2: redirect target, 3: uploads folder */
					__( 'Could not test: the server redirected the request for %3$s (HTTP %1$d to %2$s) instead of answering it, so this check never reached the folder. To check by hand: upload a file named test.php containing <?php echo "RAN"; to that folder and open it in your browser. "RAN" means PHP runs there; "403 Forbidden" means it is blocked. Delete the file afterwards.', 'securelite-security' ),
					$code,
					'' === $to ? __( 'an unnamed address', 'securelite-security' ) : $to,
					$where
				)
			);
			$r['rule_present'] = $rule;
			return $r;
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
			// The rule is in the file, and the request for the missing test file
			// was handed to WordPress — LiteSpeed (Hostinger and many others) and
			// Apache with WordPress's rewrite rules do this for any missing file,
			// so a live answer is not possible without a PHP file to ask for, and
			// SecureLite creates none. Like the .git and readme checks, decide
			// from the server's own setup instead: whether the web server is one
			// that follows .htaccess rules at all.
			$follows = self::server_follows_htaccess();
			if ( 'yes' === $follows ) {
				$r = $this->result(
					$key,
					$label,
					'passed',
					sprintf(
						/* translators: 1: uploads folder, 2: web server name */
						__( 'The rule that stops PHP running in %1$s is in place, and your server (%2$s) follows this kind of rule. Checked from your server\'s setup: there is no PHP file in that folder to test with live.', 'securelite-security' ),
						$where,
						self::server_name()
					)
				);
				$r['rule_present'] = true;
				return $r;
			}
			if ( 'no' === $follows ) {
				$r = $this->result(
					$key,
					$label,
					'failed',
					sprintf(
						/* translators: %s: uploads folder */
						__( 'The rule is in %s, but your server (nginx) ignores this kind of rule, so it does not stop PHP there. Ask your host to add the nginx rule shown on the SecureLite dashboard.', 'securelite-security' ),
						$where
					)
				);
				$r['rule_present'] = true;
				return $r;
			}
			$r = $this->result(
				$key,
				$label,
				'error',
				sprintf(
					/* translators: %s: uploads folder */
					__( 'The rule that stops PHP running in %s is in place, but SecureLite could not tell which web server this is, so it cannot say whether the rule is followed. Your host can confirm in a minute.', 'securelite-security' ),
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
	 * Does this web server follow .htaccess rules? Read from what the server
	 * tells PHP about itself on every request.
	 *
	 * @return string yes (Apache, LiteSpeed/OpenLiteSpeed) | no (nginx) | unknown.
	 */
	public static function server_follows_htaccess() {
		$sw = isset( $_SERVER['SERVER_SOFTWARE'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) ) : '';
		if ( false !== strpos( $sw, 'litespeed' ) || 0 === strpos( $sw, 'apache' ) ) {
			return 'yes';
		}
		if ( 0 === strpos( $sw, 'nginx' ) || 0 === strpos( $sw, 'openresty' ) ) {
			return 'no';
		}
		return 'unknown';
	}

	/**
	 * The web server's plain name, for result wording.
	 *
	 * @return string
	 */
	private static function server_name() {
		$sw = isset( $_SERVER['SERVER_SOFTWARE'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) ) : '';
		if ( false !== strpos( $sw, 'openlitespeed' ) ) {
			return 'OpenLiteSpeed';
		}
		if ( false !== strpos( $sw, 'litespeed' ) ) {
			return 'LiteSpeed';
		}
		return 'Apache';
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
	 * The reachable base URL, found the first time a check needs it.
	 *
	 * @param string $token Self-test token.
	 * @return string Base URL, or '' if the site cannot reach itself.
	 */
	private function base( $token ) {
		if ( null === $this->base ) {
			$this->base = $this->resolve_base( $token );
		}
		return $this->base;
	}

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
	 * Decide the uploads question with a real PHP file that does nothing.
	 *
	 * Uses a file that is ALREADY in uploads and provably inert (only <?php and
	 * comments) — many plugins leave a "Silence is golden" index.php there.
	 * Nothing is written: WordPress.org review (29Sep26/T3) refused a probe file
	 * created in uploads, and SecureLite writes no file but wp-config.php.
	 * A PHP file is never requested unless its content has been read and shown
	 * to do nothing, because if PHP runs there, requesting it runs it.
	 *
	 * @param array  $up    wp_get_upload_dir().
	 * @param string $token Self-test token.
	 * @param string $key   Check key.
	 * @param string $label Label.
	 * @return array|null Result row, or null when this could not decide.
	 */
	private function real_file_check( $up, $token, $key, $label ) {
		$basedir = isset( $up['basedir'] ) ? untrailingslashit( (string) $up['basedir'] ) : '';
		if ( '' === $basedir || ! is_dir( $basedir ) ) {
			return null;
		}
		$rule  = ( new Hardening() )->is_protected();
		$where = Paths::relative( Paths::uploads() );

		$file = self::find_inert_php( $basedir );
		if ( '' === $file ) {
			return null; // Nothing suitable already there; this check creates nothing.
		}

		$rel = ltrim( str_replace( '\\', '/', substr( $file, strlen( $basedir ) ) ), '/' );
		$url = trailingslashit( (string) $up['baseurl'] ) . implode( '/', array_map( 'rawurlencode', explode( '/', $rel ) ) );
		$res = $this->probe_same_file( $url, $token );
		if ( is_wp_error( $res ) || self::reached_wordpress( $res ) ) {
			return null;
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		$body = trim( (string) wp_remote_retrieve_body( $res ) );

		if ( $code >= 400 && 404 !== $code ) {
			// Refused. Rule out the host firewall briefly refusing everything
			// from this server with a harmless .txt request in the same folder.
			$c_code = 0;
			if ( ! $this->control_is_normal( $up, $token, $c_code ) ) {
				return null;
			}
			$r = $this->result(
				$key,
				$label,
				'passed',
				sprintf(
					/* translators: 1: uploads folder, 2: HTTP status code */
					__( 'Your server refused to run a real PHP file in %1$s (HTTP %2$d) while answering other files there normally, so a PHP file dropped there cannot run.', 'securelite-security' ),
					$where,
					$code
				)
			);
			$r['rule_present'] = $rule;
			return $r;
		}

		if ( 200 === $code && '' === $body ) {
			// The file only holds comments: an empty page means PHP ran it.
			$r = $this->result(
				$key,
				$label,
				'failed',
				$rule
					? __( 'PHP runs in your uploads folder: a real PHP file there was executed, even though the uploads .htaccess contains a rule refusing it, so your server does not apply that rule. On Apache, set AllowOverride All (or at least AuthConfig) for the site; on nginx, add the rule shown on the SecureLite dashboard to the site configuration, or ask your host to.', 'securelite-security' )
					: sprintf(
						/* translators: %s: uploads folder */
						__( 'PHP runs in %s: a real PHP file there was executed. A file dropped there by an attacker would run too. The SecureLite dashboard shows the rule to add for Apache, LiteSpeed or nginx.', 'securelite-security' ),
						$where
					)
			);
			$r['rule_present'] = $rule;
			return $r;
		}

		if ( 200 === $code && false !== stripos( $body, '<?php' ) ) {
			$r = $this->result(
				$key,
				$label,
				'passed',
				sprintf(
					/* translators: %s: uploads folder */
					__( 'PHP does not run in %s: the server sent a PHP file\'s source code instead of running it, so a dropped file cannot execute. Anyone can read PHP files there, though; the rule refusing them stops them being served at all.', 'securelite-security' ),
					$where
				)
			);
			$r['rule_present'] = $rule;
			return $r;
		}

		return null; // 404 (media served elsewhere), a cache page, a redirect away.
	}

	/**
	 * Does a request for a missing .txt in uploads get an ordinary answer?
	 *
	 * @param array  $up     wp_get_upload_dir().
	 * @param string $token  Token.
	 * @param int    $c_code Set to the status code (0 when the connection failed).
	 * @return bool
	 */
	private function control_is_normal( $up, $token, &$c_code ) {
		$control_url = trailingslashit( (string) $up['baseurl'] ) . 'securelite-probe-' . strtolower( wp_generate_password( 12, false ) ) . '.txt';
		$control     = $this->probe_same_file( $control_url, $token );
		$c_code      = is_wp_error( $control ) ? 0 : (int) wp_remote_retrieve_response_code( $control );
		return ! is_wp_error( $control ) && ( 404 === $c_code || self::reached_wordpress( $control ) );
	}

	/**
	 * Is this PHP source provably inert — nothing but an opening tag, comments
	 * and whitespace, and an optional closing tag at the very end?
	 *
	 * @param string $src File contents.
	 * @return bool
	 */
	public static function is_inert_php( $src ) {
		$src = (string) $src;
		if ( '' === $src || strlen( $src ) > 2048 ) {
			return false;
		}
		if ( 0 === strpos( $src, "\xEF\xBB\xBF" ) ) {
			$src = substr( $src, 3 );
		}
		if ( ! preg_match( '/^\s*<\?php\b/i', $src ) ) {
			return false; // Anything before the tag is output.
		}
		$rest = (string) preg_replace( '/^\s*<\?php\b/i', '', $src, 1 );
		$rest = rtrim( $rest );
		if ( '?>' === substr( $rest, -2 ) ) {
			$rest = substr( $rest, 0, -2 );
		}
		// A closing or second opening tag anywhere else (even inside a // comment,
		// where PHP still honours a closing tag) could switch to output or more code.
		if ( false !== strpos( $rest, '?>' ) || false !== strpos( $rest, '<?' ) ) {
			return false;
		}
		$rest = (string) preg_replace( '#/\*.*?\*/#s', '', $rest );
		$rest = (string) preg_replace( '#(//|\#)[^\n]*#', '', $rest );
		return '' === trim( $rest );
	}

	/**
	 * First provably inert .php file in uploads, preferring index.php. Skips the
	 * year folders WordPress keeps media in and symlinks,
	 * and gives up after a few thousand entries so a huge uploads stays fast.
	 *
	 * @param string $basedir Uploads folder, no trailing slash.
	 * @return string Absolute path, or ''.
	 */
	private static function find_inert_php( $basedir ) {
		$found = '';
		$seen  = 0;
		try {
			$dir = new \RecursiveDirectoryIterator( $basedir, \FilesystemIterator::SKIP_DOTS );
			$flt = new \RecursiveCallbackFilterIterator(
				$dir,
				function ( $f ) use ( $basedir ) {
					if ( $f->isLink() ) {
						return false;
					}
					if ( $f->isDir() ) {
						$name = $f->getFilename();
						$top  = dirname( $f->getPathname() ) === $basedir;
						return ! ( $top && preg_match( '/^\d{4}$/', $name ) );
					}
					return 'php' === strtolower( $f->getExtension() ) && $f->getSize() <= 2048;
				}
			);
			$it = new \RecursiveIteratorIterator( $flt, \RecursiveIteratorIterator::LEAVES_ONLY, \RecursiveIteratorIterator::CATCH_GET_CHILD );
			$it->setMaxDepth( 3 );
			foreach ( $it as $f ) {
				if ( ++$seen > 3000 ) {
					break;
				}
				if ( ! $f->isFile() || ! $f->isReadable() ) {
					continue;
				}
				$path = $f->getPathname();
				if ( ! self::is_inert_php( (string) file_get_contents( $path ) ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file, read only.
					continue;
				}
				if ( 'index.php' === $f->getFilename() ) {
					return $path;
				}
				if ( '' === $found ) {
					$found = $path;
				}
			}
		} catch ( \Exception $e ) {
			return $found;
		}
		return $found;
	}

	/**
	 * GET a file, following redirects only while they point at the same file:
	 * same host give or take "www.", same path, http or https. Anything else —
	 * another site, the home page, a login screen — is returned as-is, because
	 * what answers there says nothing about the file asked for.
	 *
	 * @param string $url   URL.
	 * @param string $token Token.
	 * @return array|\WP_Error Final response.
	 */
	private function probe_same_file( $url, $token ) {
		$res = $this->probe( $url, $token, array( 'method' => 'GET' ) );
		for ( $hop = 0; $hop < 3; $hop++ ) {
			if ( is_wp_error( $res ) || self::reached_wordpress( $res ) ) {
				break;
			}
			$code = (int) wp_remote_retrieve_response_code( $res );
			if ( ! in_array( $code, array( 301, 302, 303, 307, 308 ), true ) ) {
				break;
			}
			$next = self::same_file_redirect( $url, (string) wp_remote_retrieve_header( $res, 'location' ) );
			if ( '' === $next || $next === $url ) {
				break;
			}
			$url = $next;
			$res = $this->probe( $url, $token, array( 'method' => 'GET' ) );
		}
		return $res;
	}

	/**
	 * The redirect target if it is the same file at a canonical address, else ''.
	 *
	 * @param string $from     Requested URL.
	 * @param string $location Location header.
	 * @return string
	 */
	public static function same_file_redirect( $from, $location ) {
		$location = trim( (string) $location );
		if ( '' === $location ) {
			return '';
		}
		$a = wp_parse_url( $from );
		if ( empty( $a['host'] ) ) {
			return '';
		}
		if ( 0 === strpos( $location, '//' ) ) {
			$location = ( isset( $a['scheme'] ) ? $a['scheme'] : 'https' ) . ':' . $location;
		} elseif ( 0 === strpos( $location, '/' ) ) {
			$location = ( isset( $a['scheme'] ) ? $a['scheme'] : 'https' ) . '://' . $a['host'] . ( isset( $a['port'] ) ? ':' . $a['port'] : '' ) . $location;
		}
		$b = wp_parse_url( $location );
		if ( empty( $b['host'] ) || empty( $b['scheme'] ) || ! in_array( strtolower( $b['scheme'] ), array( 'http', 'https' ), true ) ) {
			return '';
		}
		$bare = function ( $h ) {
			return preg_replace( '/^www\./', '', strtolower( (string) $h ) );
		};
		if ( $bare( $a['host'] ) !== $bare( $b['host'] ) ) {
			return '';
		}
		$pa = isset( $a['path'] ) ? $a['path'] : '/';
		$pb = isset( $b['path'] ) ? $b['path'] : '/';
		if ( $pa !== $pb ) {
			return '';
		}
		return $location;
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
	 * End of a run: retire the token and anything a step left behind.
	 *
	 * No step talks to the login over HTTP any more, so there is no lockout on
	 * a real address (the server's, or 127.0.0.1) to lift — and lifting one would
	 * be wrong: behind a misconfigured proxy every visitor can share it.
	 *
	 * @param string $token Token.
	 */
	private function cleanup( $token ) {
		delete_transient( self::TOKEN_KEY );
		self::sweep_leftovers();

		// Usernames only an earlier version's HTTP test could have created.
		State::delete( 'lockout_user_' . md5( strtolower( 'sl_selftest_' . substr( md5( $token ), 0, 6 ) ) ) );
		State::delete( 'selftest_ips' );
	}

	/**
	 * A check that needs a real web server, run in WordPress Playground.
	 *
	 * Playground has no web server, so a request from the site to itself does
	 * not travel anywhere real, and nothing decides whether a file is served
	 * or run. The host wording ("ask your host", "wait a minute") is wrong
	 * there: there is no host, and waiting changes nothing.
	 *
	 * @param string $key   Check key.
	 * @param string $label Check label.
	 * @return array Result row.
	 */
	private function playground_skip( $key, $label ) {
		$why = 'uploads_exec' === $key
			? __( 'Whether a .php file in uploads can run is decided by the web server, and this preview has none.', 'securelite-security' )
			: __( 'This check sends one real request to your site, and this preview has no web server to receive it.', 'securelite-security' );
		return $this->result(
			$key,
			$label,
			'error',
			__( 'Skipped in this preview: WordPress Playground runs WordPress inside your browser.', 'securelite-security' ) . ' ' . $why . ' ' . __( 'On a real website this check runs normally.', 'securelite-security' )
		);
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
