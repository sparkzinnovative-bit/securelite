<?php
/**
 * Comment shield: refuse comment spam from bots, from the moment it is installed.
 *
 * Field case (theculturefactorindia.com, Oct 2026): 285,000 spam comments, about
 * one a minute, most published automatically. SecureLite counted none of it.
 *
 * How it tells a bot from a person, with no outside service and nothing a
 * person ever sees:
 *
 *  1. The form's real comment box gets a field name only this site knows, and
 *     an invisible decoy box takes the usual name "comment". A person types
 *     into the visible box; a bot that fills "comment" fills the decoy.
 *  2. A bot that posts straight to wp-comments-post.php without ever loading
 *     the form sends neither the site's field name nor the form's marker.
 *  3. A small per-address limit (default 5 an hour) stops a flood that does
 *     load the form.
 *  4. Trackbacks and pingbacks are switched off: on almost every site they are
 *     only ever spam.
 *
 * Works with page caching: the field name never changes, so a cached form
 * stays valid. Pages cached before SecureLite started changing the form hold
 * the old form for a while, so for the first week after the form is first
 * seen, a comment from an old form is held for moderation rather than refused
 * — a person's comment is never lost, and a bot's is never published.
 * Logged-in users are not checked.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Comment_Shield {

	/** Hidden marker the shielded form sends. */
	const MARKER = 'securelite_cs';

	/** Option: when this site first rendered a shielded form. */
	const SEEN_OPTION = 'securelite_comment_form_seen';

	/** Old cached forms are held, not refused, for this long after first seen. */
	const GRACE = 7 * DAY_IN_SECONDS;

	/** Default comments per address per hour. */
	const DEFAULT_LIMIT = 5;

	/** State key: hourly counts of refused comments, for the daily summary. */
	const COUNT_KEY = 'comment_blocked_hours';

	/**
	 * Hold this comment for moderation (set during an old-form submission).
	 *
	 * @var bool
	 */
	private static $hold = false;

	public function hooks() {
		add_filter( 'comment_form_field_comment', array( $this, 'shield_field' ), 99 );
		add_action( 'init', array( $this, 'check_submission' ), 0 );
		add_filter( 'pre_comment_approved', array( __CLASS__, 'maybe_hold' ), 99, 2 );
		add_filter( 'pings_open', '__return_false', 99 );
	}

	/**
	 * This site's private name for the real comment box. Stable, so cached
	 * pages keep working; derived from the site's own salt, so a bot cannot
	 * know it without loading the form.
	 *
	 * @return string
	 */
	public static function field_name() {
		$salt = function_exists( 'wp_salt' ) ? wp_salt( 'nonce' ) : ( defined( 'NONCE_SALT' ) ? NONCE_SALT : 'securelite' );
		return 'sl_' . substr( md5( $salt . '|securelite-comment' ), 0, 12 );
	}

	/**
	 * Rename the real box, add the decoy and the marker.
	 *
	 * @param string $html The comment field markup from comment_form().
	 * @return string
	 */
	public function shield_field( $html ) {
		$name    = self::field_name();
		$renamed = preg_replace( '/name=(["\'])comment\1/', 'name="' . $name . '"', (string) $html, 1, $count );
		if ( ! $count ) {
			return $html; // Not the standard box: leave the theme's form alone.
		}
		if ( ! get_option( self::SEEN_OPTION ) ) {
			update_option( self::SEEN_OPTION, time(), false );
		}
		$decoy = '<p class="securelite-cs" aria-hidden="true" style="position:absolute !important;left:-9999px !important;width:1px;height:1px;overflow:hidden;">'
			. '<label>' . esc_html__( 'Leave this empty', 'securelite-security' ) . '<textarea name="comment" tabindex="-1" autocomplete="off" rows="1" cols="1"></textarea></label>'
			. '</p>'
			. '<input type="hidden" name="' . esc_attr( self::MARKER ) . '" value="1" />';
		return $renamed . $decoy;
	}

	/**
	 * Decide what to do with a comment submission. Pure, so it can be tested
	 * and run by Attack Simulation without touching the site.
	 *
	 * @param array $post      Submitted fields.
	 * @param int   $seen_at   When the shielded form was first shown (0 = never).
	 * @param int   $now       Current time.
	 * @param int   $recent    Comments from this address in the last hour.
	 * @param int   $limit     Allowed comments per address per hour.
	 * @param bool  $logged_in Whether the visitor is logged in.
	 * @return string allow | hold | refuse:<reason>
	 */
	public static function decide( array $post, $seen_at, $now, $recent, $limit, $logged_in ) {
		if ( $logged_in ) {
			return 'allow';
		}
		if ( (int) $recent >= max( 1, (int) $limit ) ) {
			return 'refuse:limit';
		}
		if ( ! $seen_at ) {
			// This site's theme does not use WordPress's standard comment form,
			// or no form has been shown yet: only the per-address limit applies.
			return 'allow';
		}
		$decoy  = isset( $post['comment'] ) && is_string( $post['comment'] ) ? trim( $post['comment'] ) : '';
		$marker = ! empty( $post[ self::MARKER ] );
		$real   = isset( $post[ self::field_name() ] );

		if ( $marker || $real ) {
			// Sent from the shielded form: a filled decoy means a bot.
			return '' !== $decoy ? 'refuse:decoy' : 'allow';
		}
		// No marker and no real box: a bot posting directly, or a page cached
		// before the form was shielded.
		if ( (int) $now - (int) $seen_at < self::GRACE ) {
			return 'hold';
		}
		return 'refuse:no_form';
	}

	/**
	 * Check a submission to wp-comments-post.php before WordPress reads it.
	 */
	public function check_submission() {
		if ( ! self::is_comment_post() ) {
			return;
		}
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- the comment form has no nonce; this is the spam check that stands in for one.
		$post   = wp_unslash( $_POST );
		$ip     = securelite_client_ip();
		$key    = 'securelite_cs_' . md5( $ip );
		$recent = (int) get_transient( $key );
		$limit  = (int) securelite_setting( 'comment_limit', self::DEFAULT_LIMIT );

		$verdict = self::decide( (array) $post, (int) get_option( self::SEEN_OPTION, 0 ), time(), $recent, $limit, is_user_logged_in() );

		if ( 0 === strpos( $verdict, 'refuse:' ) ) {
			self::count_refusal( $ip, substr( $verdict, 7 ) );
			wp_die(
				esc_html__( 'Your comment could not be posted. If you are a person, please go back and try again in a little while.', 'securelite-security' ),
				esc_html__( 'Comment not posted', 'securelite-security' ),
				array(
					'response'  => 403,
					'back_link' => true,
				)
			);
		}

		if ( ! is_user_logged_in() ) {
			set_transient( $key, $recent + 1, HOUR_IN_SECONDS );
		}

		// Hand WordPress the real comment under the name it expects.
		$name = self::field_name();
		if ( isset( $_POST[ $name ] ) ) {
			$_POST['comment'] = $_POST[ $name ]; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- passed on unchanged; WordPress sanitizes comments itself.
			unset( $_POST[ $name ], $_POST[ self::MARKER ] );
		}
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		if ( 'hold' === $verdict ) {
			self::$hold = true;
		}
	}

	/**
	 * Held submissions go to moderation whatever the site's approval setting.
	 *
	 * @param int|string|\WP_Error $approved Approval status.
	 * @param array                $data     Comment data.
	 * @return int|string|\WP_Error
	 */
	public static function maybe_hold( $approved, $data = array() ) {
		if ( self::$hold && 'spam' !== $approved && 'trash' !== $approved && ! is_wp_error( $approved ) ) {
			return 0;
		}
		return $approved;
	}

	/**
	 * Is this a POST to wp-comments-post.php?
	 *
	 * @return bool
	 */
	public static function is_comment_post() {
		if ( ! isset( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) ) {
			return false;
		}
		$script = isset( $_SERVER['SCRIPT_NAME'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SCRIPT_NAME'] ) ) : '';
		return 'wp-comments-post.php' === basename( $script );
	}

	/**
	 * Count a refused comment: one log entry per address per hour (so a flood
	 * cannot push real events out of the capped log), and an exact hourly
	 * total for the daily summary.
	 *
	 * @param string $ip     Address.
	 * @param string $reason limit | decoy | no_form.
	 */
	public static function count_refusal( $ip, $reason ) {
		$hours = State::get( self::COUNT_KEY, array() );
		$hours = is_array( $hours ) ? $hours : array();
		$hour  = (int) ( floor( time() / HOUR_IN_SECONDS ) * HOUR_IN_SECONDS );
		$hours[ $hour ] = ( isset( $hours[ $hour ] ) ? (int) $hours[ $hour ] : 0 ) + 1;
		foreach ( array_keys( $hours ) as $h ) {
			if ( (int) $h < $hour - 2 * DAY_IN_SECONDS ) {
				unset( $hours[ $h ] );
			}
		}
		State::set( self::COUNT_KEY, $hours );

		$seen = 'securelite_csl_' . md5( (string) $ip );
		if ( false === get_transient( $seen ) ) {
			set_transient( $seen, 1, HOUR_IN_SECONDS );
			Queue::add( 'comment_blocked', array( 'reason' => sanitize_key( $reason ) ), 1 );
		}
	}

	/**
	 * Refused comments in the last N hours, for the daily summary.
	 *
	 * @param int $hours Window.
	 * @return int
	 */
	public static function refused_since( $hours = 24 ) {
		$all   = State::get( self::COUNT_KEY, array() );
		$since = time() - (int) $hours * HOUR_IN_SECONDS;
		$n     = 0;
		foreach ( is_array( $all ) ? $all : array() as $h => $c ) {
			if ( (int) $h + HOUR_IN_SECONDS > $since ) {
				$n += (int) $c;
			}
		}
		return $n;
	}
}
