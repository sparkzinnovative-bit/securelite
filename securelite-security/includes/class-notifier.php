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
		// One or several addresses, comma-separated. What is saved is used as
		// saved: a 0.2.31 list of up to 5 keeps working until it is edited.
		return implode( ', ', securelite_email_list( $to, SECURELITE_EMAIL_MAX_SAVED )['valid'] );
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
	 * With $html, the email goes out as HTML with the plain text as its
	 * alternative part, so a text-only client, a screen reader or a spam filter
	 * still gets the whole message. Without it, plain text as before.
	 *
	 * @param string $subject Subject, without the site prefix.
	 * @param string $body    Plain-text body.
	 * @param string $html    Optional HTML version of the same message.
	 * @param string $to      Optional recipient. Default: the configured one.
	 * @param string $footer  Optional plain-text footer. Default: the settings link.
	 * @return bool
	 */
	private function send( $subject, $body, $html = '', $to = '', $footer = null ) {
		$this->last_error = '';
		$to               = '' !== $to ? implode( ', ', securelite_email_list( $to, SECURELITE_EMAIL_MAX_SAVED )['valid'] ) : $this->recipient();
		// One message per address: nobody sees who else gets SecureLite's
		// emails, and one address the mailer refuses does not stop the rest.
		// Until 0.2.32 all of them shared one message.
		$list = '' !== $to ? securelite_email_list( $to, SECURELITE_EMAIL_MAX_SAVED )['valid'] : array();
		if ( ! $list ) {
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
		$text = $body . "\n\n" . ( null === $footer ? $this->footer() : $footer );

		// The text twin rides on PHPMailer's AltBody. The hook is added for this
		// one message and removed straight after, so no other plugin's mail is
		// touched, and it is cleared again in case the mailer object is reused.
		// The images ride in the same message as inline parts, so they show
		// without "display images" and nothing is fetched when it is opened.
		// wp_mail() clears the previous message's attachments before each send.
		$images = '' !== $html ? Email_Layout::embedded( $html ) : array();
		$dir    = defined( 'SECURELITE_DIR' ) ? SECURELITE_DIR . 'assets/email/' : '';
		$alt    = function ( $mailer ) use ( $text, $images, $dir ) {
			if ( ! is_object( $mailer ) ) {
				return;
			}
			$mailer->AltBody = $text; // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
			if ( '' === $dir || ! method_exists( $mailer, 'addEmbeddedImage' ) ) {
				return;
			}
			foreach ( $images as $file => $cid ) {
				$path = $dir . $file;
				if ( is_readable( $path ) ) {
					try {
						$mailer->addEmbeddedImage( $path, $cid, $file, 'base64', 'image/png' );
					} catch ( \Exception $e ) {
						continue; // The alt text stands in for it.
					}
				}
			}
		};
		$headers = array();
		if ( '' !== $html ) {
			$headers[] = 'Content-Type: text/html; charset=UTF-8';
			add_action( 'phpmailer_init', $alt );
		}

		add_action( 'wp_mail_failed', $capture );
		$sent   = false;
		$failed = array();
		foreach ( $list as $addr ) {
			$error = '';
			if ( wp_mail( $addr, sprintf( '[%1$s] %2$s', $site, $subject ), '' !== $html ? $html : $text, $headers ) ) {
				$sent = true;
			} else {
				$why      = '' !== $error ? $error : __( 'The mailer did not say why.', 'securelite-security' );
				$failed[] = count( $list ) > 1 ? $addr . ': ' . $why : $why;
			}
		}
		remove_action( 'wp_mail_failed', $capture );
		if ( '' !== $html ) {
			remove_action( 'phpmailer_init', $alt );
			$clear = function ( $mailer ) {
				if ( is_object( $mailer ) ) {
					$mailer->AltBody = ''; // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
				}
			};
			global $phpmailer;
			if ( isset( $phpmailer ) ) {
				$clear( $phpmailer );
			}
		}

		if ( $sent ) {
			State::set( 'mail_last_ok', time() );
		}
		if ( $failed ) {
			// With several addresses each is named, so the owner knows whose
			// inbox to check.
			$this->last_error = implode( '; ', $failed );
			$this->record_failure( $subject );
		}
		// True when at least one address got it: the alert has gone out and is
		// not repeated to everyone because one inbox refused it. The failure
		// is recorded above, and send_test() reports it.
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
	 * The branded HTML version of a message, with what every email shares.
	 *
	 * @param array $a Email_Layout::render() arguments.
	 * @return string
	 */
	private function layout( array $a ) {
		return Email_Layout::render(
			array_merge(
				array(
					'site'     => wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ),
					'settings' => admin_url( 'admin.php?page=securelite-settings' ),
				),
				$a
			)
		);
	}

	/**
	 * Today's date, short, in the site's time zone.
	 *
	 * @return string
	 */
	private function today() {
		return function_exists( 'wp_date' ) ? (string) wp_date( 'j M' ) : gmdate( 'j M' );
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

		$receive = sprintf(
			/* translators: %s: what the recipient will receive */
			__( 'With your current settings you will receive: %s.', 'securelite-security' ),
			$modes[ $this->mode() ]
		);
		$sent    = $this->send(
			__( 'Test email', 'securelite-security' ),
			__( 'This is a test from SecureLite. If you are reading it, your site can send its security emails to this address.', 'securelite-security' ) . "\n\n" . $receive,
			$this->layout(
				array(
					'date'      => __( 'Test email', 'securelite-security' ),
					'preheader' => __( 'Your site can send its security emails to this address.', 'securelite-security' ),
					'band'      => array(
						'tone'  => 'green',
						'title' => __( 'Your site can send its security emails to this address', 'securelite-security' ),
						'text'  => $receive,
					),
					'button'    => array(
						'label' => __( 'Open settings', 'securelite-security' ),
						'url'   => admin_url( 'admin.php?page=securelite-settings' ),
					),
				)
			)
		);

		if ( ! $sent || '' !== $this->last_error ) {
			return new \WP_Error(
				'mailfail',
				/* translators: %s: error message from the mailer */
				sprintf( __( 'Your site could not send the email: %s', 'securelite-security' ), $this->last_error )
			);
		}
		return $to;
	}

	/* ------------------------------------------------------------ one-time */

	/**
	 * The recovery guide, sent once when a feature that can keep the owner out
	 * is first turned on. Same frame as every other SecureLite email, so it is
	 * recognisable when it is dug out of an inbox months later.
	 *
	 * @param string $to  Recipient (the address being saved, which may not be stored yet).
	 * @param array  $rec      securelite_recovery_instructions() result.
	 * @param array  $features Which of login_protection, two_factor, hide_login
	 *                         are on, so the email names what was turned on.
	 * @return bool
	 */
	public function send_recovery_guide( $to, array $rec, array $features = array( 'login_protection' ) ) {
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$home = home_url( '/' );

		$names = array(
			'login_protection' => __( 'login protection', 'securelite-security' ),
			'two_factor'       => __( 'two-factor login', 'securelite-security' ),
			'hide_login'       => __( 'a custom login address', 'securelite-security' ),
		);
		$on    = array();
		foreach ( $features as $f ) {
			if ( isset( $names[ $f ] ) ) {
				$on[] = $names[ $f ];
			}
		}
		if ( ! $on ) {
			$on[] = $names['login_protection'];
		}
		$what = self::join_list( $on );
		$one  = 1 === count( $on );

		$intro = sprintf(
			$one
				/* translators: 1: features turned on, e.g. "login protection and two-factor login", 2: site name */
				? __( 'You have turned on %1$s for %2$s. It keeps attackers out, and it can occasionally keep you out too — on a new phone, a new network, after losing your authenticator app, or after forgetting a custom login address.', 'securelite-security' )
				/* translators: 1: features turned on, e.g. "login protection and two-factor login", 2: site name */
				: __( 'You have turned on %1$s for %2$s. They keep attackers out, and they can occasionally keep you out too — on a new phone, a new network, after losing your authenticator app, or after forgetting a custom login address.', 'securelite-security' ),
			$what,
			$site
		);
		$any   = __( 'Any ONE of these gets you back in without logging in:', 'securelite-security' );
		$steps = array(
			array(
				'title' => __( 'Add this line to wp-config.php', 'securelite-security' ),
				'code'  => $rec['define'],
				'note'  => __( 'It contains the address you were using when you saved.', 'securelite-security' ),
			),
			array(
				'title' => __( 'Rename the plugin folder with FTP or your host\'s file manager', 'securelite-security' ),
				'code'  => $rec['folder'] . "\n→ " . $rec['folder_off'],
				'note'  => __( 'Rename it back afterwards and activate SecureLite again.', 'securelite-security' ),
			),
			array(
				'title' => __( 'With SSH access, run', 'securelite-security' ),
				'code'  => $rec['cli'],
			),
		);
		$keep = __( 'This email is sent once. Keep it somewhere other than this site.', 'securelite-security' );

		$text = $intro . "\n\n" . $any . "\n\n"
			. '1. ' . __( 'Add this line to wp-config.php (it contains the address you were using when you saved):', 'securelite-security' ) . "\n   " . $rec['define'] . "\n\n"
			. '2. ' . $steps[1]['title'] . ":\n   " . $rec['folder'] . '  ->  ' . $rec['folder_off'] . "\n\n"
			. '3. ' . $steps[2]['title'] . ":\n   " . $rec['cli'] . "\n\n"
			. $keep . "\n\n" . $home;

		$html = $this->layout(
			array(
				'date'      => __( 'Recovery guide', 'securelite-security' ),
				'preheader' => __( 'Three ways back in if you are ever locked out of your own site. Keep this email.', 'securelite-security' ),
				'band'      => array(
					'tone'  => 'green',
					'title' => sprintf(
						/* translators: %s: features turned on */
						$one ? __( '%s is on. Keep this email.', 'securelite-security' ) : __( '%s are on. Keep this email.', 'securelite-security' ),
						self::upper_first( $what )
					),
					'text'  => __( 'It is sent once. Save it somewhere other than this site, so you can still read it if you are locked out.', 'securelite-security' ),
				),
				'notes'     => array( $intro, $any ),
				'steps'     => $steps,
				'button'    => array(
					'label' => __( 'Open your site', 'securelite-security' ),
					'url'   => $home,
				),
				'settings'  => '',
				'footer'    => sprintf(
					$one
						/* translators: 1: site name, 2: features turned on */
						? __( 'Sent once by SecureLite Security from your own site, %1$s, when %2$s was turned on. It will not be sent again.', 'securelite-security' )
						/* translators: 1: site name, 2: features turned on */
						: __( 'Sent once by SecureLite Security from your own site, %1$s, when %2$s were turned on. It will not be sent again.', 'securelite-security' ),
					$site,
					$what
				),
			)
		);

		return $this->send(
			__( 'Keep this: how to get back in if SecureLite locks you out', 'securelite-security' ),
			$text,
			$html,
			$to,
			__( "—\nSent once by SecureLite, from your own site.", 'securelite-security' )
		);
	}

	/**
	 * The new login address, sent when a custom login URL is proved and saved,
	 * so it exists somewhere other than the browser tab it was created in.
	 *
	 * @param string $url    The new login URL.
	 * @param string $folder Plugin folder name, for the escape hatch.
	 * @return bool
	 */
	public function send_login_url( $url, $folder = 'securelite-security' ) {
		$to   = (string) get_option( 'admin_email' );
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );

		$lead   = sprintf(
			/* translators: %s: site name */
			__( 'The login address for %s is now:', 'securelite-security' ),
			$site
		);
		$old    = __( 'The old /wp-login.php address no longer shows a login form. Save this message — you will need this address to sign in.', 'securelite-security' );
		$escape = sprintf(
			/* translators: %s: WP-CLI command */
			__( 'If you are ever locked out, deactivating the SecureLite plugin (rename its folder over FTP, or run: %s) restores the normal login page immediately.', 'securelite-security' ),
			'wp plugin deactivate ' . $folder
		);

		$html = $this->layout(
			array(
				'date'      => __( 'Login address changed', 'securelite-security' ),
				'preheader' => $url,
				'band'      => array(
					'tone'  => 'green',
					'title' => __( 'Your login address has changed', 'securelite-security' ),
					'text'  => $lead,
				),
				'list'      => array( $url ),
				'notes'     => array( $old ),
				'button'    => array(
					'label' => __( 'Sign in at the new address', 'securelite-security' ),
					'url'   => $url,
				),
				'settings'  => '',
				'footer'    => $escape,
			)
		);

		return $this->send(
			__( 'Your login address has changed', 'securelite-security' ),
			$lead . "\n\n" . $url . "\n\n" . $old . "\n\n" . $escape,
			$html,
			$to,
			__( "—\nSent by SecureLite, from your own site.", 'securelite-security' )
		);
	}

	/**
	 * "a, b and c", using WordPress's own localised list format when present.
	 *
	 * @param string[] $items Items.
	 * @return string
	 */
	private static function join_list( array $items ) {
		if ( function_exists( 'wp_sprintf' ) ) {
			return (string) wp_sprintf( '%l', $items );
		}
		$last = array_pop( $items );
		return $items ? implode( ', ', $items ) . ' and ' . $last : (string) $last;
	}

	/**
	 * @param string $s Text.
	 * @return string
	 */
	private static function upper_first( $s ) {
		return function_exists( 'mb_strtoupper' ) ? mb_strtoupper( mb_substr( (string) $s, 0, 1 ) ) . mb_substr( (string) $s, 1 ) : ucfirst( (string) $s );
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

		$list = array_slice( $critical, 0, self::EMAIL_LIST_MAX );
		$title = sprintf(
			/* translators: %d: number of files */
			_n( 'Suspicious code found in %d file', 'Suspicious code found in %d files', $count, 'securelite-security' ),
			$count
		);
		$html  = $this->layout(
			array(
				'date'      => __( 'Security alert', 'securelite-security' ) . ' · ' . $this->today(),
				'preheader' => $title,
				'band'      => array(
					'tone'  => 'red',
					'title' => $title,
					'text'  => __( 'It matches a known malware signature. Review it on the dashboard before deleting anything.', 'securelite-security' ),
				),
				'list'      => $list,
				'list_more' => $this->more_line( $count ),
				'button'    => array(
					'label' => __( 'Review the finding', 'securelite-security' ),
					'url'   => admin_url( 'admin.php?page=securelite' ),
					'tone'  => 'red',
				),
			)
		);

		if ( $this->send( __( 'Malware scan found something', 'securelite-security' ), $body, $html ) ) {
			State::set( 'notified_malware', $fingerprint );
			$this->stamp_alert( 'malware' );
		}
	}

	/**
	 * A change to one of the files an attacker edits first.
	 */
	private function check_integrity() {
		$changes = array();
		foreach ( (array) State::get( 'integrity_last_changes', array() ) as $c ) {
			// Changes 0.2.25 had accepted by itself are back on the dashboard
			// for one review. They are not new, so they are not emailed.
			if ( is_array( $c ) && ! ( isset( $c['note'] ) && 'auto_accepted' === $c['note'] ) ) {
				$changes[] = $c;
			}
		}
		if ( ! $changes ) {
			State::delete( 'notified_integrity' );
			return;
		}
		$updates = self::all_likely_updates( $changes );

		// What has been emailed: one key per change, including the file's
		// contents. Email only when something not yet emailed is listed. Until
		// 0.2.32 a fingerprint of the whole list (paths only) decided, so
		// accepting one of two files re-sent the other as news, and a listed
		// file changed AGAIN sent nothing.
		$paths = array();
		$keys  = array();
		foreach ( $changes as $c ) {
			$pc      = ( isset( $c['path'] ) ? (string) $c['path'] : '' ) . ':' . ( isset( $c['change'] ) ? (string) $c['change'] : '' );
			$paths[] = $pc;
			$keys[]  = $pc . ':' . ( isset( $c['hash'] ) ? (string) $c['hash'] : '' );
		}
		sort( $paths );
		sort( $keys );
		$notified = State::get( 'notified_integrity' );
		if ( is_string( $notified ) ) {
			// A 0.2.31-or-earlier fingerprint. If it matches the list as it is,
			// all of it was emailed: carry it over without sending again.
			$notified = md5( implode( '|', $paths ) ) === $notified ? $keys : array();
			State::set( 'notified_integrity', $notified );
		}
		$notified = array_values( array_intersect( (array) $notified, $keys ) );
		if ( ! array_diff( $keys, $notified ) ) {
			// Nothing new. Forget accepted ones, so the same change coming
			// back later is news again.
			State::set( 'notified_integrity', $notified );
			return;
		}
		if ( ! $this->may_alert( 'integrity' ) ) {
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
		$body .= '  ' . implode( "\n  ", $this->change_lines( $changes ) ) . "\n";
		$list  = array();
		$warn  = false;
		foreach ( array_slice( $changes, 0, self::EMAIL_LIST_MAX ) as $c ) {
			$list[] = array(
				'text'    => ( isset( $c['path'] ) ? $c['path'] : '?' ) . ' — ' . $this->change_phrase( $c ),
				'details' => isset( $c['details'] ) ? (array) $c['details'] : array(),
			);
		}
		foreach ( $changes as $c ) {
			$warn = $warn || ! empty( $c['warn'] );
		}
		if ( $warn ) {
			$body .= "\n" . __( 'wp-config.php now has code that is not a normal setting. Open the file and look at the lines listed above now.', 'securelite-security' ) . "\n";
		}
		$body .= "\n" . ( $updates
			? __( 'The version went up and no malware signature matched, so this is most likely an update. SecureLite cannot confirm who made it: if you or your host expected it, mark it as expected on the dashboard.', 'securelite-security' )
			: __( 'If you, your host or an update made this change, it is expected: mark it as expected on the dashboard. If not, it is worth looking at now.', 'securelite-security' ) );
		$body .= "\n\n" . admin_url( 'admin.php?page=securelite' );

		$title = sprintf(
			/* translators: %d: number of files */
			_n( '%d watched file changed', '%d watched files changed', $count, 'securelite-security' ),
			$count
		);
		$html  = $this->layout(
			array(
				'date'      => __( 'Security alert', 'securelite-security' ) . ' · ' . $this->today(),
				'preheader' => $title,
				'band'      => array(
					'tone'  => $warn ? 'red' : 'amber',
					'title' => $title,
					'text'  => $warn
						? __( 'wp-config.php now has code that is not a normal setting. Open the file and look at the lines listed below now.', 'securelite-security' )
						: ( $updates
						? __( 'Most likely an update: the version went up and no malware signature matched. Not verified, so confirm it on the dashboard.', 'securelite-security' )
						: __( 'If you or your host just updated the site, this is expected. If not, it is worth looking at now.', 'securelite-security' ) ),
				),
				'list'      => $list,
				'list_more' => $this->more_line( $count ),
				'button'    => array(
					'label' => __( 'Open dashboard', 'securelite-security' ),
					'url'   => admin_url( 'admin.php?page=securelite' ),
					'tone'  => $warn ? 'red' : 'brand',
				),
			)
		);

		if ( $this->send( __( 'Watched files changed', 'securelite-security' ), $body, $html ) ) {
			State::set( 'notified_integrity', $keys );
			$this->stamp_alert( 'integrity' );
		}
	}

	/**
	 * Is every change in the list most likely an update (version went up,
	 * no malware signature matched)? Decides only the wording.
	 *
	 * @param array $changes Changes.
	 * @return bool
	 */
	private static function all_likely_updates( array $changes ) {
		foreach ( $changes as $c ) {
			if ( ! is_array( $c ) || ! isset( $c['kind'] ) || 'update' !== $c['kind'] ) {
				return false;
			}
		}
		return (bool) $changes;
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
	 * "modified on 25 Oct, 14:02", in the site's time zone.
	 *
	 * @param array $c A change from integrity_last_changes.
	 * @return string
	 */
	private function change_phrase( array $c ) {
		$what  = array(
			'modified' => __( 'modified', 'securelite-security' ),
			'new'      => __( 'added', 'securelite-security' ),
			'deleted'  => __( 'deleted', 'securelite-security' ),
		);
		$verb  = isset( $c['change'], $what[ $c['change'] ] ) ? $what[ $c['change'] ] : __( 'changed', 'securelite-security' );
		if ( isset( $c['kind'], $c['from'], $c['to'] ) && 'update' === $c['kind'] ) {
			/* translators: 1: old version, 2: new version */
			$verb = sprintf( __( 'updated from version %1$s to %2$s (most likely an update, not verified)', 'securelite-security' ), $c['from'], $c['to'] );
		}
		$stamp = ! empty( $c['mtime'] ) ? (int) $c['mtime'] : ( ! empty( $c['first_seen'] ) ? (int) $c['first_seen'] : 0 );
		if ( $stamp <= 1 ) {
			return $verb;
		}
		$when = function_exists( 'wp_date' ) ? (string) wp_date( 'j M, H:i', $stamp ) : gmdate( 'j M, H:i', $stamp );
		/* translators: 1: modified/added/deleted, 2: date and time */
		return sprintf( __( '%1$s on %2$s', 'securelite-security' ), $verb, $when );
	}

	/**
	 * One line per changed file: "wp-config.php — modified on 25 Oct, 14:02".
	 *
	 * @param array $changes Changes.
	 * @return string[]
	 */
	private function change_lines( array $changes, $max = 10 ) {
		$out = array();
		foreach ( array_slice( $changes, 0, $max ) as $c ) {
			if ( is_array( $c ) ) {
				$line = ( isset( $c['path'] ) ? $c['path'] : '?' ) . ' — ' . $this->change_phrase( $c );
				// What changed inside wp-config.php, one indented line each.
				foreach ( isset( $c['details'] ) ? (array) $c['details'] : array() as $d ) {
					$line .= "\n      - " . $d;
				}
				$out[] = $line;
			}
		}
		if ( $max >= 10 && count( $changes ) > $max ) {
			$out[] = sprintf(
				/* translators: %d: number of additional files */
				_n( 'and %d more', 'and %d more', count( $changes ) - $max, 'securelite-security' ),
				count( $changes ) - $max
			);
		}
		return $out;
	}

	/** How many changed files the HTML email lists before "and N more". */
	const EMAIL_LIST_MAX = 3;

	/**
	 * "and 7 more — the dashboard lists them all", or empty.
	 *
	 * @param int $total Number of items.
	 * @return string
	 */
	private function more_line( $total ) {
		$rest = (int) $total - self::EMAIL_LIST_MAX;
		if ( $rest <= 0 ) {
			return '';
		}
		return sprintf(
			/* translators: %d: number of further files */
			_n( 'and %d more — the dashboard lists them all', 'and %d more — the dashboard lists them all', $rest, 'securelite-security' ),
			$rest
		);
	}

	/**
	 * The icon beside each kind of row in the HTML summary. A row type missing
	 * from this list still gets one: Email_Layout falls back to the shield.
	 *
	 * @return array<string,string>
	 */
	private function icons() {
		return array(
			'firewall_blocked'  => 'wall',
			'firewall_alert'    => 'eye',
			'login_blocked'     => 'lock',
			'ip_locked'         => 'ban',
			'rate_limited'      => 'gauge',
			'xmlrpc_blocked'    => 'plug-x',
			'user_enum_blocked' => 'user-search',
			'login_url_blocked' => 'door-exit',
			'spam'              => 'message-off',
			'pings'             => 'link-off',
			'held'              => 'clock',
		);
	}

	/**
	 * "Up 38% on the day before", or nothing when there is no day before to
	 * compare with. A quiet day counts as zero, so the day after one shows no
	 * percentage at all rather than an infinite one.
	 *
	 * @param int      $now  Today's total stopped.
	 * @param int|null $prev The previous summary's total, null if none.
	 * @return array|null { text, dir }
	 */
	private function trend( $now, $prev ) {
		if ( null === $prev || (int) $prev <= 0 ) {
			return null;
		}
		$pct = (int) round( ( $now - $prev ) * 100 / $prev );
		if ( 0 === $pct ) {
			return array(
				'text' => __( 'About the same as the day before', 'securelite-security' ),
				'dir'  => 'same',
			);
		}
		return array(
			'text' => $pct > 0
				/* translators: %d: percentage */
				? sprintf( __( 'Up %d%% on the day before', 'securelite-security' ), $pct )
				/* translators: %d: percentage */
				: sprintf( __( 'Down %d%% on the day before', 'securelite-security' ), -$pct ),
			'dir'  => $pct > 0 ? 'up' : 'down',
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
		$icons  = $this->icons();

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

		$lines        = array();
		$handled      = array();
		$logged       = array();
		$rows         = array();
		$logged_rows  = array();
		$stopped      = 0;
		$stop_types   = array();
		foreach ( $labels as $type => $label ) {
			if ( empty( $counts[ $type ] ) ) {
				continue;
			}
			$n    = (int) $counts[ $type ];
			$line = sprintf( '  %s  %s', str_pad( number_format_i18n( $n ), 7, ' ', STR_PAD_LEFT ), $label );
			$note = '';

			// One number about scale, never a list of addresses.
			if ( in_array( $type, array( 'firewall_blocked', 'login_blocked', 'ip_locked' ), true ) ) {
				$ips = Queue::distinct_ips( $type, 24 );
				if ( $ips > 1 ) {
					$from  = sprintf(
						/* translators: %d: number of distinct IP addresses */
						__( 'from %d addresses', 'securelite-security' ),
						$ips
					);
					$line .= ' (' . $from . ')';
					$note  = $from;
				}
			}
			$lines[] = $line;
			$row     = array(
				'icon'  => isset( $icons[ $type ] ) ? $icons[ $type ] : 'shield',
				'label' => self::sentence( $label ),
				'note'  => $note,
				'value' => number_format_i18n( $n ),
			);
			if ( in_array( $type, $logged_only, true ) ) {
				$logged[ $type ] = $line;
				$logged_rows[]   = $row;
			} else {
				$handled[]    = $line;
				$rows[]       = $row;
				$stopped     += $n;
				$stop_types[] = $type;
			}
		}

		// Refused spam comments are counted exactly in State (the log keeps one
		// entry per address per hour, so a flood cannot crowd out other events).
		$extra = array();
		if ( class_exists( __NAMESPACE__ . '\\Comment_Shield' ) ) {
			$extra['spam']  = array( __( 'spam comments refused', 'securelite-security' ), Comment_Shield::refused_since( 24 ) );
			$extra['pings'] = array( __( 'pingbacks and trackbacks refused', 'securelite-security' ), Comment_Shield::pings_since( 24 ) );
		}
		foreach ( $extra as $key => $pair ) {
			list( $label, $n ) = $pair;
			if ( $n > 0 ) {
				$line      = sprintf( '  %s  %s', str_pad( number_format_i18n( $n ), 7, ' ', STR_PAD_LEFT ), $label );
				$lines[]   = $line;
				$handled[] = $line;
				$stopped  += $n;
				$rows[]    = array(
					'icon'  => $icons[ $key ],
					'label' => self::sentence( $label ),
					'value' => number_format_i18n( $n ),
				);
			}
		}

		$held = class_exists( __NAMESPACE__ . '\\Comment_Shield' ) ? Comment_Shield::held_since( 24 ) : 0;
		if ( $held > 0 ) {
			$lines[] = 'held';
		}

		$posture  = (int) State::get( 'posture_score', 0 );
		$previous = (int) State::get( 'digest_last_posture', $posture );
		$moved    = ( $posture !== $previous );

		$prev_stopped = State::get( 'digest_last_stopped', null );

		// Rule 2: silence when nothing happened. A quiet day needs no email,
		// and sending one anyway is how a sender gets filtered.
		if ( ! $lines && ! $moved ) {
			State::set( 'digest_last_sent', time() );
			State::set( 'digest_last_stopped', 0 );
			$this->record_run( 'quiet' );
			return;
		}

		// What the scanners currently say. Neither starts a summary on its own —
		// they have their own immediate alerts — but a summary that goes out must
		// not call a day "all clear" while either is open.
		$malware = 0;
		$found   = State::get( 'malware_findings', array() );
		if ( is_array( $found ) ) {
			foreach ( $found as $f ) {
				if ( isset( $f['severity'] ) && 2 === (int) $f['severity'] ) {
					++$malware;
				}
			}
		}
		$scanned_at = (int) State::get( 'malware_scanned_at', 0 );
		// Only file changes first noticed in the last 24 hours are news. One
		// noticed earlier is still on the dashboard until it is marked as
		// expected, but repeating it every day would teach people to skim past
		// the one that matters.
		$changes = array();
		foreach ( (array) State::get( 'integrity_last_changes', array() ) as $c ) {
			if ( is_array( $c ) && ! empty( $c['first_seen'] ) && (int) $c['first_seen'] >= time() - DAY_IN_SECONDS ) {
				$changes[] = $c;
			}
		}
		$changed      = count( $changes );
		$change_lines = $this->change_lines( $changes );

		$updates_only = self::all_likely_updates( $changes );
		$site       = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );

		// The status band: the one part of the email whose colour carries meaning.
		if ( $malware > 0 ) {
			$band = array(
				'tone'  => 'red',
				'title' => sprintf(
					/* translators: %d: number of files */
					_n( 'Suspicious code found in %d file', 'Suspicious code found in %d files', $malware, 'securelite-security' ),
					$malware
				),
				'text'  => __( 'Review it on the dashboard before deleting anything.', 'securelite-security' ),
			);
		} elseif ( $changed > 0 || $logged || $held > 0 || ( $moved && $posture < $previous ) ) {
			if ( $changed > 0 ) {
				// The alert stays one line; which files, and when, go in the list
				// under it.
				$why = $updates_only
					? sprintf(
						/* translators: %d: number of files */
						_n( '%d watched file changed, most likely by an update. Not verified: confirm it on the dashboard.', '%d watched files changed, most likely by updates. Not verified: confirm them on the dashboard.', $changed, 'securelite-security' ),
						$changed
					)
					: sprintf(
						/* translators: %d: number of files */
						_n( '%d watched file changed. If you, your host or an update did this, it is expected.', '%d watched files changed. If you, your host or an update did this, it is expected.', $changed, 'securelite-security' ),
						$changed
					);
			} elseif ( $logged ) {
				$why = __( 'Some requests were only logged, not stopped, because a protection is in watch-only mode.', 'securelite-security' );
			} elseif ( $held > 0 ) {
				$why = sprintf(
					/* translators: %d: number of comments */
					_n( '%d comment is waiting for your approval.', '%d comments are waiting for your approval.', $held, 'securelite-security' ),
					$held
				);
			} else {
				$why = sprintf(
					/* translators: 1: previous score, 2: current score */
					__( 'Your security score dropped from %1$d to %2$d.', 'securelite-security' ),
					$previous,
					$posture
				);
			}
			$band = array(
				'tone'  => 'amber',
				'title' => __( 'Something needs a look', 'securelite-security' ),
				'text'  => $why,
			);
		} else {
			$band = array(
				'tone'  => 'green',
				/* translators: %s: site name */
				'title' => sprintf( __( 'All clear on %s', 'securelite-security' ), $site ),
				'text'  => __( 'Nothing needs your attention.', 'securelite-security' ),
			);
		}

		$trend = $this->trend( $stopped, null === $prev_stopped ? null : (int) $prev_stopped );

		/* ---------------------------------------------------- plain text */

		$body = '';
		$body .= $band['title'] . '. ' . $band['text'] . "\n\n";
		$body .= __( 'A summary of the last 24 hours on your site.', 'securelite-security' ) . "\n\n";

		if ( $handled ) {
			$body .= implode( "\n", $handled ) . "\n\n";
			if ( $trend ) {
				$body .= $trend['text'] . ".\n\n";
			}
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

		$held_note = __( 'These were sent from copies of your pages saved before SecureLite protected your comment form (by a cache), so they could be from people or from bots. None were published. Approve or delete them under Comments.', 'securelite-security' );
		if ( $held > 0 ) {
			$body .= sprintf( '  %s  %s', str_pad( number_format_i18n( $held ), 7, ' ', STR_PAD_LEFT ), __( 'comments waiting for your approval', 'securelite-security' ) ) . "\n\n";
			$body .= $held_note . "\n" . admin_url( 'edit-comments.php?comment_status=moderated' ) . "\n\n";
		}

		if ( $change_lines ) {
			$body .= __( 'Watched files changed:', 'securelite-security' ) . "\n  " . implode( "\n  ", $change_lines ) . "\n\n";
			$body .= __( 'If you, your host or an update made these changes, mark them as expected on the dashboard. If not, open the file and look.', 'securelite-security' ) . "\n\n";
		}

		if ( ! $lines ) {
			$body .= __( 'Nothing was blocked in the last 24 hours.', 'securelite-security' ) . "\n\n";
		}

		$score_line = sprintf(
			/* translators: 1: previous score, 2: current score */
			__( 'Your security score moved from %1$d to %2$d.', 'securelite-security' ),
			$previous,
			$posture
		);
		if ( $moved ) {
			$body .= $score_line . "\n\n";
		}

		$body .= admin_url( 'admin.php?page=securelite' );

		/* ---------------------------------------------------------- HTML */

		$all_rows = array_merge( $rows, $logged_rows );
		if ( $held > 0 ) {
			$all_rows[] = array(
				'icon'  => $icons['held'],
				'label' => self::sentence( __( 'comments waiting for your approval', 'securelite-security' ) ),
				'value' => number_format_i18n( $held ),
			);
		}
		if ( $changed > 0 ) {
			$all_rows[] = array(
				'icon'  => 'file-diff',
				'label' => __( 'Watched files changed', 'securelite-security' ),
				'value' => number_format_i18n( $changed ),
				'tone'  => $updates_only ? '' : 'red',
			);
		}
		if ( $malware > 0 ) {
			$all_rows[] = array(
				'icon'  => 'file-alert',
				'label' => __( 'Malware scan', 'securelite-security' ),
				'value' => sprintf(
					/* translators: %d: number of findings */
					_n( '%d finding', '%d findings', $malware, 'securelite-security' ),
					$malware
				),
				'tone'  => 'red',
			);
		} elseif ( $scanned_at > 0 && time() - $scanned_at < 3 * DAY_IN_SECONDS ) {
			// "Clean" only while the last scan is recent enough to mean it.
			$all_rows[] = array(
				'icon'  => 'file-search',
				'label' => __( 'Malware scan', 'securelite-security' ),
				'value' => __( 'Clean', 'securelite-security' ),
				'tone'  => 'green',
			);
		}
		if ( $moved ) {
			$all_rows[] = array(
				'icon'  => 'chart-line',
				'label' => __( 'Security score', 'securelite-security' ),
				'value' => $previous . ' → ' . $posture,
				'tone'  => $posture < $previous ? 'red' : 'green',
			);
		}

		$hero = null;
		if ( $stopped > 0 ) {
			$sources = method_exists( __NAMESPACE__ . '\\Queue', 'distinct_ips_in' ) ? Queue::distinct_ips_in( $stop_types, 24 ) : 0;
			$hero    = array(
				'label'   => __( 'In the last 24 hours SecureLite stopped', 'securelite-security' ),
				'number'  => number_format_i18n( $stopped ),
				'caption' => $sources > 1
					/* translators: %d: number of distinct sources */
					? sprintf( __( 'harmful requests from %d sources', 'securelite-security' ), $sources )
					: __( 'harmful requests', 'securelite-security' ),
				'trend'   => $trend,
			);
		}

		$notes = array();
		if ( $logged ) {
			if ( isset( $logged['firewall_alert'] ) ) {
				$notes[] = __( 'The firewall is in watch-only mode, so suspicious requests were logged but not stopped. If the firewall log looks clean, switch it to Block under Settings.', 'securelite-security' );
			}
			if ( isset( $logged['rate_limited'] ) ) {
				$notes[] = __( 'Rate limiting is in watch-only mode. Switch it to Block under Settings to refuse clients over the limit.', 'securelite-security' );
			}
		}
		if ( $held > 0 ) {
			$notes[] = $held_note;
		}

		$red  = ( 'red' === $band['tone'] );
		$html = $this->layout(
			array(
				'date'      => __( 'Daily summary', 'securelite-security' ) . ' · ' . $this->today(),
				'preheader' => $band['title'] . '. ' . $band['text'],
				'band'      => $band,
				'hero'      => $hero,
				'rows'      => $all_rows,
				'list'      => $changed > 0 ? $this->change_lines( $changes, self::EMAIL_LIST_MAX ) : array(),
				'list_more' => $this->more_line( $changed ),
				'notes'     => $notes,
				'button'    => array(
					'label' => $red ? __( 'Review the finding', 'securelite-security' ) : __( 'Open dashboard', 'securelite-security' ),
					'url'   => admin_url( 'admin.php?page=securelite' ),
					'tone'  => $red ? 'red' : 'brand',
				),
			)
		);

		// The subject says how the day went before anyone opens it.
		if ( $red ) {
			$subject = __( 'Action needed: suspicious code found', 'securelite-security' );
		} elseif ( 'amber' === $band['tone'] ) {
			$subject = __( 'Daily security summary: something needs a look', 'securelite-security' );
		} elseif ( $stopped > 0 ) {
			$subject = sprintf(
				/* translators: %s: number of requests */
				__( 'All clear, %s harmful requests stopped', 'securelite-security' ),
				number_format_i18n( $stopped )
			);
		} else {
			$subject = __( 'Daily security summary', 'securelite-security' );
		}

		if ( $this->send( $subject, $body, $html ) ) {
			State::set( 'digest_last_posture', $posture );
			State::set( 'digest_last_sent', time() );
			State::set( 'digest_last_stopped', $stopped );
			$this->record_run( 'sent' );
		} else {
			$this->record_run( 'failed' );
		}
	}

	/**
	 * First letter up, for a label that reads mid-sentence in the text part and
	 * stands on its own in the HTML rows.
	 *
	 * @param string $s Label.
	 * @return string
	 */
	private static function sentence( $s ) {
		$s = (string) $s;
		if ( '' === $s ) {
			return $s;
		}
		return function_exists( 'mb_strtoupper' )
			? mb_strtoupper( mb_substr( $s, 0, 1 ) ) . mb_substr( $s, 1 )
			: ucfirst( $s );
	}
}
