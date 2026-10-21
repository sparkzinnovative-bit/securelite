<?php
/**
 * Notifier — email that a person will still be reading in six months.
 *
 * The design is a direct response to what the category gets wrong. Alert floods
 * are 8.9% of all negative reviews of the major security plugins: "183 emails in
 * 12 hours", "more than 100k notification emails", "I have disabled most mails
 * from them, but one does want security alerts". The last one is the real cost —
 * people who drown in noise switch everything off, including the alert that
 * mattered, and the plugin has made them less safe while appearing to do more.
 *
 * Four rules follow from that, and they are not tunable:
 *
 *  1. NEVER one email per blocked request, per locked IP, or per failed login.
 *     Those are counted, never mailed. A digest reports "blocked 412 login
 *     attempts from 47 addresses"; it does not list 412 of anything.
 *  2. Silence when nothing happened. No "nothing to report" mail, ever — that
 *     is the redundancy that teaches people to filter the sender.
 *  3. Immediate mail for two findings only, deduplicated to once an hour, and
 *     only when the finding is NEW. A condition that is still true tomorrow is
 *     not a new alert.
 *  4. Routine events in routine language. A bot hitting wp-login is "blocked
 *     412 login attempts", never "your site was attacked".
 *
 * This module sends from the site, with wp_mail(), to an address stored in the
 * site's own options. Nothing leaves for anywhere else. Its one structural
 * weakness is honest and worth stating: a site that is down cannot email you.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Notifier {

	/** Cron hook for the daily digest. */
	const CRON_DIGEST = 'securelite_daily_digest';

	/** At most one immediate alert of a given kind per this many seconds. */
	const ALERT_COOLDOWN = HOUR_IN_SECONDS;

	/**
	 * Why the last send() failed, for the caller to show. Empty after a success.
	 *
	 * @var string
	 */
	private $last_error = '';

	public function hooks() {
		add_action( self::CRON_DIGEST, array( $this, 'send_digest' ) );

		// Critical checks ride the existing 5-minute heartbeat rather than
		// adding a schedule of their own.
		add_action( 'securelite_heartbeat', array( $this, 'check_critical' ) );
	}

	/* ------------------------------------------------------------ plumbing */

	/**
	 * Where notifications go. Blank falls back to the site administrator.
	 *
	 * @return string Empty when there is nowhere valid to send.
	 */
	public function recipient() {
		$to = trim( (string) securelite_setting( 'notify_email', '' ) );
		if ( '' === $to ) {
			$to = (string) get_option( 'admin_email' );
		}
		return is_email( $to ) ? $to : '';
	}

	/**
	 * Current mode: digest | critical | off.
	 *
	 * @return string
	 */
	public function mode() {
		$mode = (string) securelite_setting( 'notify_mode', 'digest' );
		return in_array( $mode, array( 'digest', 'critical', 'off' ), true ) ? $mode : 'digest';
	}

	/**
	 * Send, with the site name in the subject so it survives a busy inbox.
	 *
	 * @param string $subject Subject, without the site prefix.
	 * @param string $body    Plain-text body.
	 * @return bool
	 */
	private function send( $subject, $body ) {
		$this->last_error = '';
		$to               = $this->recipient();
		if ( '' === $to ) {
			$this->last_error = __( 'There is no valid address to send to.', 'securelite-security' );
			$this->record_failure( $subject );
			return false;
		}
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );

		// Keep the mailer's own reason. Without it a failed alert is silent: the
		// owner simply stops hearing from the site and cannot tell why.
		$error   = '';
		$capture = function ( $wp_error ) use ( &$error ) {
			if ( is_wp_error( $wp_error ) ) {
				$error = $wp_error->get_error_message();
			}
		};
		add_action( 'wp_mail_failed', $capture );
		$sent = (bool) wp_mail(
			$to,
			sprintf( '[%1$s] %2$s', $site, $subject ),
			$body . "\n\n" . $this->footer()
		);
		remove_action( 'wp_mail_failed', $capture );

		if ( $sent ) {
			State::set( 'mail_last_ok', time() );
		} else {
			$this->last_error = '' !== $error ? $error : __( 'The mailer did not say why.', 'securelite-security' );
			$this->record_failure( $subject );
		}
		return $sent;
	}

	/**
	 * Remember the most recent failed send, so the Notifications screen and the
	 * system report can show it instead of the emails just stopping.
	 *
	 * @param string $subject What was being sent.
	 */
	private function record_failure( $subject ) {
		State::set(
			'mail_last_failure',
			array(
				'at'    => time(),
				'what'  => (string) $subject,
				'error' => substr( (string) $this->last_error, 0, 300 ),
			)
		);
	}

	/**
	 * Record what the daily summary did when it last ran.
	 *
	 * @param string $result sent | quiet | failed.
	 */
	private function record_run( $result ) {
		State::set(
			'digest_last_run',
			array(
				'at'     => time(),
				'result' => $result,
			)
		);
	}

	/**
	 * Plain-language status of the emails: when the summary last ran and what
	 * it did, when it runs next, and the last failure if that was the latest
	 * outcome. Shown on the Notifications screen and in the system report.
	 *
	 * @param callable $fmt Formats a Unix time for display.
	 * @return string[] Lines.
	 */
	public function status_lines( $fmt ) {
		$lines = array();
		$mode  = $this->mode();

		if ( 'digest' === $mode ) {
			$run = State::get( 'digest_last_run', null );
			if ( is_array( $run ) && ! empty( $run['at'] ) ) {
				$what = array(
					'sent'   => __( 'a summary was sent', 'securelite-security' ),
					'quiet'  => __( 'nothing happened, so no email was needed', 'securelite-security' ),
					'failed' => __( 'the summary could not be sent', 'securelite-security' ),
				);
				$res     = isset( $run['result'], $what[ $run['result'] ] ) ? $what[ $run['result'] ] : (string) ( isset( $run['result'] ) ? $run['result'] : '' );
				$lines[] = sprintf(
					/* translators: 1: date and time, 2: what happened */
					__( 'Daily summary last ran %1$s: %2$s.', 'securelite-security' ),
					call_user_func( $fmt, (int) $run['at'] ),
					$res
				);
			} else {
				$lines[] = __( 'Daily summary has not run yet.', 'securelite-security' );
			}

			$next    = wp_next_scheduled( self::CRON_DIGEST );
			$lines[] = $next
				/* translators: %s: date and time */
				? sprintf( __( 'Next daily summary check: %s.', 'securelite-security' ), call_user_func( $fmt, (int) $next ) )
				: __( 'Next daily summary check: not scheduled. SecureLite sets it up again on your next visit to the admin area.', 'securelite-security' );
		} elseif ( 'critical' === $mode ) {
			$lines[] = __( 'Daily summary: off. Only the two immediate alerts are sent.', 'securelite-security' );
		} else {
			$lines[] = __( 'Email is turned off.', 'securelite-security' );
		}

		$fail = State::get( 'mail_last_failure', null );
		$ok   = (int) State::get( 'mail_last_ok', 0 );
		if ( is_array( $fail ) && ! empty( $fail['at'] ) && (int) $fail['at'] >= $ok ) {
			$lines[] = sprintf(
				/* translators: 1: date and time, 2: what was being sent, 3: the mailer's error */
				__( 'The last email failed %1$s (%2$s): %3$s', 'securelite-security' ),
				call_user_func( $fmt, (int) $fail['at'] ),
				isset( $fail['what'] ) ? $fail['what'] : '',
				isset( $fail['error'] ) ? $fail['error'] : ''
			);
		}

		$fixed = State::get( 'schedule_repaired', null );
		if ( is_array( $fixed ) && ! empty( $fixed['at'] ) && time() - (int) $fixed['at'] < 30 * DAY_IN_SECONDS ) {
			$lines[] = sprintf(
				/* translators: %s: date and time */
				__( 'SecureLite\'s scheduled tasks had gone missing and were set up again %s.', 'securelite-security' ),
				call_user_func( $fmt, (int) $fixed['at'] )
			);
		}

		return $lines;
	}

	/**
	 * Every message says how to make it stop. A person who cannot find the off
	 * switch uses their mail client's instead, and then you have lost the
	 * channel permanently.
	 *
	 * @return string
	 */
	private function footer() {
		return sprintf(
			/* translators: %s: settings screen URL */
			__( "—\nSent by SecureLite, from your own site. Change what you receive, or turn this off entirely:\n%s", 'securelite-security' ),
			admin_url( 'admin.php?page=securelite-settings' )
		);
	}

	/**
	 * Send a test message to the configured recipient, so the owner can prove
	 * delivery now instead of waiting a day for a summary that may not come.
	 *
	 * wp_mail() returning true only means the site's mailer accepted the
	 * message, not that it reached the inbox, so the caller says so.
	 *
	 * @return string|\WP_Error The address it was sent to, or why it failed.
	 */
	public function send_test() {
		$to = $this->recipient();
		if ( '' === $to ) {
			return new \WP_Error( 'norecipient', __( 'There is no valid address to send to. Enter one under Notifications, save, and try again.', 'securelite-security' ) );
		}

		$modes = array(
			'digest'   => __( 'a daily summary when something happened, plus an immediate email if malware is found or a watched file changes', 'securelite-security' ),
			'critical' => __( 'an immediate email if malware is found or a watched file changes (no daily summary)', 'securelite-security' ),
			'off'      => __( 'nothing — notifications are turned off. This test was sent anyway because you asked for it', 'securelite-security' ),
		);

		$sent = $this->send(
			__( 'Test email', 'securelite-security' ),
			sprintf(
				/* translators: %s: what the recipient will receive */
				__( "This is a test from SecureLite. If you are reading it, your site can send its security emails to this address.\n\nWith your current settings you will receive: %s.", 'securelite-security' ),
				$modes[ $this->mode() ]
			)
		);

		if ( ! $sent ) {
			return new \WP_Error(
				'mailfail',
				/* translators: %s: error message from the mailer */
				sprintf( __( 'Your site could not send the email: %s', 'securelite-security' ), $this->last_error )
			);
		}
		return $to;
	}

	/* ----------------------------------------------------------- immediate */

	/**
	 * Two findings are worth interrupting someone for. Both are polled from
	 * state rather than pushed by the scanners, so the detection code needs no
	 * knowledge of notification at all, and a condition that is merely STILL
	 * true does not re-alert.
	 */
	public function check_critical() {
		if ( 'off' === $this->mode() ) {
			return;
		}

		$this->check_malware();
		$this->check_integrity();
	}

	/**
	 * A severity-2 malware finding that was not there last time we looked.
	 */
	private function check_malware() {
		$findings = State::get( 'malware_findings', array() );
		if ( ! is_array( $findings ) ) {
			return;
		}

		$critical = array();
		foreach ( $findings as $f ) {
			if ( isset( $f['severity'] ) && 2 === (int) $f['severity'] ) {
				$critical[] = isset( $f['path'] ) ? (string) $f['path'] : '';
			}
		}
		if ( ! $critical ) {
			State::delete( 'notified_malware' );
			return;
		}

		sort( $critical );
		$fingerprint = md5( implode( '|', $critical ) );
		if ( State::get( 'notified_malware' ) === $fingerprint || ! $this->may_alert( 'malware' ) ) {
			return;
		}

		$count = count( $critical );
		$body  = sprintf(
			/* translators: %d: number of files */
			_n(
				"SecureLite's scan found %d file that matches a known malware signature.",
				"SecureLite's scan found %d files that match known malware signatures.",
				$count,
				'securelite-security'
			),
			$count
		);
		$body .= "\n\n" . __( 'Highest-confidence matches:', 'securelite-security' ) . "\n";
		foreach ( array_slice( $critical, 0, 5 ) as $path ) {
			$body .= '  ' . $path . "\n";
		}
		if ( $count > 5 ) {
			$body .= '  ' . sprintf(
				/* translators: %d: number of additional files */
				_n( 'and %d more', 'and %d more', $count - 5, 'securelite-security' ),
				$count - 5
			) . "\n";
		}
		$body .= "\n" . sprintf(
			/* translators: %s: dashboard URL */
			__( 'Review them before deleting anything — the dashboard shows what matched and why: %s', 'securelite-security' ),
			admin_url( 'admin.php?page=securelite' )
		);

		if ( $this->send( __( 'Malware scan found something', 'securelite-security' ), $body ) ) {
			State::set( 'notified_malware', $fingerprint );
			$this->stamp_alert( 'malware' );
		}
	}

	/**
	 * A change to one of the files an attacker edits first.
	 */
	private function check_integrity() {
		$changes = State::get( 'integrity_last_changes', array() );
		if ( ! is_array( $changes ) || ! $changes ) {
			State::delete( 'notified_integrity' );
			return;
		}

		$paths = array();
		foreach ( $changes as $c ) {
			$paths[] = ( isset( $c['path'] ) ? (string) $c['path'] : '' ) . ':' . ( isset( $c['change'] ) ? (string) $c['change'] : '' );
		}
		sort( $paths );
		$fingerprint = md5( implode( '|', $paths ) );

		if ( State::get( 'notified_integrity' ) === $fingerprint || ! $this->may_alert( 'integrity' ) ) {
			return;
		}

		$count = count( $changes );
		$body  = sprintf(
			/* translators: %d: number of files */
			_n(
				'%d watched file changed since the last check.',
				'%d watched files changed since the last check.',
				$count,
				'securelite-security'
			),
			$count
		);
		$body .= "\n\n";
		foreach ( array_slice( $changes, 0, 10 ) as $c ) {
			$body .= '  ' . ( isset( $c['change'] ) ? $c['change'] : '?' ) . '  ' . ( isset( $c['path'] ) ? $c['path'] : '?' ) . "\n";
		}
		$body .= "\n" . __( 'If you or your host just updated the site, this is expected and you can ignore it. If not, it is worth looking at now.', 'securelite-security' );
		$body .= "\n\n" . admin_url( 'admin.php?page=securelite' );

		if ( $this->send( __( 'Watched files changed', 'securelite-security' ), $body ) ) {
			State::set( 'notified_integrity', $fingerprint );
			$this->stamp_alert( 'integrity' );
		}
	}

	/**
	 * Rate limit: at most one alert of a kind per cooldown, whatever happens.
	 *
	 * @param string $kind Alert kind.
	 * @return bool
	 */
	private function may_alert( $kind ) {
		return false === get_transient( 'securelite_alert_' . $kind );
	}

	/**
	 * @param string $kind Alert kind.
	 */
	private function stamp_alert( $kind ) {
		set_transient( 'securelite_alert_' . $kind, 1, self::ALERT_COOLDOWN );
	}

	/* -------------------------------------------------------------- digest */

	/**
	 * Human labels for the event types worth reporting. Anything not listed
	 * here is deliberately absent from the digest — a log is not a report, and
	 * the value of this email is what it leaves out.
	 *
	 * @return array<string,string>
	 */
	private function labels() {
		return array(
			'firewall_blocked'  => __( 'malicious requests blocked', 'securelite-security' ),
			'firewall_alert'    => __( 'suspicious requests seen (monitor mode, not blocked)', 'securelite-security' ),
			'login_blocked'     => __( 'login attempts refused from locked-out addresses', 'securelite-security' ),
			'ip_locked'         => __( 'lockouts triggered', 'securelite-security' ),
			'rate_limited'      => __( 'clients rate limited', 'securelite-security' ),
			'xmlrpc_blocked'    => __( 'XML-RPC password logins refused', 'securelite-security' ),
			'user_enum_blocked' => __( 'username-enumeration attempts blocked', 'securelite-security' ),
			'login_url_blocked' => __( 'hits on the old login address turned away', 'securelite-security' ),
		);
	}

	/**
	 * The daily digest. Sends nothing when there is nothing to say.
	 */
	public function send_digest() {
		if ( 'digest' !== $this->mode() ) {
			return;
		}

		$counts = Queue::counts_since( 24 );
		$labels = $this->labels();

		// Traffic that was only logged — the firewall in Monitor mode, or rate
		// limiting in Monitor mode — is listed apart from what was stopped. Telling
		// someone "no action is needed" about requests that went through would be
		// the plugin reporting a protection that was not switched on.
		$rate_monitor = 'block' !== securelite_setting( 'rate_mode', 'block' );
		if ( $rate_monitor ) {
			$labels['rate_limited'] = __( 'clients over the rate limit (monitor mode, not limited)', 'securelite-security' );
		}
		$logged_only = array( 'firewall_alert' );
		if ( $rate_monitor ) {
			$logged_only[] = 'rate_limited';
		}

		$lines   = array();
		$handled = array();
		$logged  = array();
		$total   = 0;
		foreach ( $labels as $type => $label ) {
			if ( empty( $counts[ $type ] ) ) {
				continue;
			}
			$n      = (int) $counts[ $type ];
			$total += $n;
			$line   = sprintf( '  %s  %s', str_pad( number_format_i18n( $n ), 7, ' ', STR_PAD_LEFT ), $label );

			// One number about scale, never a list of addresses.
			if ( in_array( $type, array( 'firewall_blocked', 'login_blocked', 'ip_locked' ), true ) ) {
				$ips = Queue::distinct_ips( $type, 24 );
				if ( $ips > 1 ) {
					$line .= sprintf(
						/* translators: %d: number of distinct IP addresses */
						' ' . __( '(from %d addresses)', 'securelite-security' ),
						$ips
					);
				}
			}
			$lines[] = $line;
			if ( in_array( $type, $logged_only, true ) ) {
				$logged[ $type ] = $line;
			} else {
				$handled[] = $line;
			}
		}

		// Refused spam comments are counted exactly in State (the log keeps one
		// entry per address per hour, so a flood cannot crowd out other events).
		$extra = array();
		if ( class_exists( __NAMESPACE__ . '\\Comment_Shield' ) ) {
			$extra[ __( 'spam comments refused', 'securelite-security' ) ]            = Comment_Shield::refused_since( 24 );
			$extra[ __( 'pingbacks and trackbacks refused', 'securelite-security' ) ] = Comment_Shield::pings_since( 24 );
		}
		foreach ( $extra as $label => $n ) {
			if ( $n > 0 ) {
				$line      = sprintf( '  %s  %s', str_pad( number_format_i18n( $n ), 7, ' ', STR_PAD_LEFT ), $label );
				$lines[]   = $line;
				$handled[] = $line;
				$total    += $n;
			}
		}

		$held = class_exists( __NAMESPACE__ . '\\Comment_Shield' ) ? Comment_Shield::held_since( 24 ) : 0;
		if ( $held > 0 ) {
			$lines[] = 'held';
		}

		$posture  = (int) State::get( 'posture_score', 0 );
		$previous = (int) State::get( 'digest_last_posture', $posture );
		$moved    = ( $posture !== $previous );

		// Rule 2: silence when nothing happened. A quiet day needs no email,
		// and sending one anyway is how a sender gets filtered.
		if ( ! $lines && ! $moved ) {
			State::set( 'digest_last_sent', time() );
			$this->record_run( 'quiet' );
			return;
		}

		$body = __( 'A summary of the last 24 hours on your site.', 'securelite-security' ) . "\n\n";

		if ( $handled ) {
			$body .= implode( "\n", $handled ) . "\n\n";
			$body .= __( 'These are counts of automated traffic that was stopped. No action is needed — this is the plugin doing its job.', 'securelite-security' ) . "\n\n";
		}

		if ( $logged ) {
			$body .= implode( "\n", $logged ) . "\n\n";
			$body .= __( 'These were only logged, not stopped:', 'securelite-security' ) . "\n";
			if ( isset( $logged['firewall_alert'] ) ) {
				$body .= '  - ' . __( 'The firewall is in Monitor mode. Check the firewall log on the dashboard for anything legitimate; if it looks clean, switch the firewall to Block under Settings to stop these requests.', 'securelite-security' ) . "\n";
			}
			if ( isset( $logged['rate_limited'] ) ) {
				$body .= '  - ' . __( 'Rate limiting is in Monitor mode. Switch it to Block under Settings to refuse clients over the limit.', 'securelite-security' ) . "\n";
			}
			$body .= "\n";
		}

		if ( $held > 0 ) {
			$body .= sprintf( '  %s  %s', str_pad( number_format_i18n( $held ), 7, ' ', STR_PAD_LEFT ), __( 'comments waiting for your approval', 'securelite-security' ) ) . "\n\n";
			$body .= __( 'These were sent from copies of your pages saved before SecureLite protected your comment form (by a cache), so they could be from people or from bots. None were published. Approve or delete them under Comments.', 'securelite-security' ) . "\n" . admin_url( 'edit-comments.php?comment_status=moderated' ) . "\n\n";
		}

		if ( ! $lines ) {
			$body .= __( 'Nothing was blocked in the last 24 hours.', 'securelite-security' ) . "\n\n";
		}

		if ( $moved ) {
			$body .= sprintf(
				/* translators: 1: previous score, 2: current score */
				__( 'Your security score moved from %1$d to %2$d.', 'securelite-security' ),
				$previous,
				$posture
			) . "\n\n";
		}

		$body .= admin_url( 'admin.php?page=securelite' );

		if ( $this->send( __( 'Daily security summary', 'securelite-security' ), $body ) ) {
			State::set( 'digest_last_posture', $posture );
			State::set( 'digest_last_sent', time() );
			$this->record_run( 'sent' );
		} else {
			$this->record_run( 'failed' );
		}
	}
}
