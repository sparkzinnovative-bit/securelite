<?php
/**
 * Comment shield (0.2.22): bots refused, people never lose a comment.
 *
 * Field case: theculturefactorindia.com received ~285,000 spam comments, about
 * one a minute, most published automatically.
 *
 * Plain PHP, no WordPress. Run: php tests/test-comment-shield.php
 */

namespace {
	define( 'ABSPATH', __DIR__ . '/' );
	define( 'MINUTE_IN_SECONDS', 60 );
	define( 'HOUR_IN_SECONDS', 3600 );
	define( 'DAY_IN_SECONDS', 86400 );
	define( 'NONCE_SALT', 'test-salt-for-this-site' );

	$GLOBALS['opts'] = array(); $GLOBALS['transients'] = array(); $GLOBALS['state'] = array(); $GLOBALS['queued'] = array();
	$GLOBALS['died'] = null; $GLOBALS['logged_in'] = false; $GLOBALS['filters'] = array();
	function get_option( $k, $d = false ) { return $GLOBALS['opts'][ $k ] ?? $d; }
	function update_option( $k, $v, $a = null ) { $GLOBALS['opts'][ $k ] = $v; return true; }
	function get_transient( $k ) { return $GLOBALS['transients'][ $k ] ?? false; }
	function set_transient( $k, $v, $t = 0 ) { $GLOBALS['transients'][ $k ] = $v; return true; }
	function esc_html__( $s, $d = null ) { return $s; }
	function esc_attr( $s ) { return htmlspecialchars( (string) $s, ENT_QUOTES ); }
	function wp_unslash( $v ) { return $v; }
	function sanitize_text_field( $s ) { return trim( (string) $s ); }
	function sanitize_key( $s ) { return strtolower( preg_replace( '/[^a-z0-9_\-]/i', '', (string) $s ) ); }
	function is_user_logged_in() { return $GLOBALS['logged_in']; }
	function is_wp_error( $t ) { return false; }
	function securelite_client_ip() { return $GLOBALS['ip'] ?? '203.0.113.5'; }
	function securelite_setting( $k, $d = null ) { return $GLOBALS['settings'][ $k ] ?? $d; }
	function add_filter( $t, $cb, $p = 10, $a = 1 ) { $GLOBALS['filters'][ $t ][] = $cb; }
	function add_action( $t, $cb, $p = 10, $a = 1 ) { add_filter( $t, $cb, $p, $a ); }
	function home_url( $p = '' ) { return 'https://www.example.org' . $p; }
	function wp_parse_url( $u, $c = -1 ) { return parse_url( $u, $c ); }
	class Died extends Exception {}
	function wp_die( $m, $t = '', $a = array() ) { $GLOBALS['died'] = array( $m, $a ); throw new Died( $m ); }
}

namespace SecureLite {
	class State { public static function get( $k, $d = null ) { return $GLOBALS['state'][ $k ] ?? $d; } public static function set( $k, $v ) { $GLOBALS['state'][ $k ] = $v; } }
	class Queue { public static function add( $t, $p = array(), $s = 0 ) { $GLOBALS['queued'][] = array( $t, $p ); } }
}

namespace {
	require __DIR__ . '/../includes/class-comment-shield.php';
	require __DIR__ . '/../includes/class-stats.php';
	function __( $s, $d = null ) { return $s; }
	use SecureLite\Comment_Shield as CS;

	$pass = 0; $fail = 0;
	function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }

	$F    = CS::field_name();
	$now  = 1800000000;
	$seen = $now - 30 * DAY_IN_SECONDS; // form shielded a month ago
	$D    = function ( $post, $seen_at = null, $recent = 0, $logged = false ) use ( $now, $seen ) { return CS::decide( $post, null === $seen_at ? $seen : $seen_at, $now, $recent, 5, $logged ); };

	echo "\nThe form\n";
	$std  = '<p class="comment-form-comment"><label for="comment">Comment</label><textarea id="comment" name="comment" cols="45" rows="8" required></textarea></p>';
	$html = ( new CS() )->shield_field( $std );
	ok( false !== strpos( $html, 'id="comment" name="' . $F . '"' ), 'the real box keeps its id (themes and labels still work) and gets this site\'s private name' );
	ok( 1 === substr_count( $html, 'name="comment"' ) && false !== strpos( $html, 'tabindex="-1"' ) && false !== strpos( $html, 'aria-hidden="true"' ), 'one invisible decoy named "comment", skipped by keyboard and screen readers' );
	ok( false !== strpos( $html, 'name="securelite_cs"' ), 'the form carries the marker' );
	ok( ! empty( $GLOBALS['opts'][ CS::SEEN_OPTION ] ), 'the site remembers it now shows a shielded form' );
	$custom = '<textarea name="message"></textarea>';
	ok( $custom === ( new CS() )->shield_field( $custom ), 'a non-standard box is left alone' );
	ok( preg_match( '/^sl_[0-9a-f]{12}$/', $F ) && $F === CS::field_name(), 'the private name is stable, so cached pages keep working' );

	echo "\nPeople get through\n";
	ok( 'allow' === $D( array( $F => 'Great article', 'comment' => '', 'securelite_cs' => '1', 'author' => 'Asha' ) ), 'a person using the form: allowed' );
	ok( 'allow' === $D( array( $F => 'Hi', 'comment' => '   ' ) ), 'whitespace in the decoy (some autofill) is not treated as a bot' );
	ok( 'allow' === $D( array( 'comment' => 'spam' ), null, 99, true ), 'logged-in users are never checked' );
	ok( 'allow' === $D( array( 'comment' => 'hello' ), 0 ), 'theme without the standard form: only the hourly limit applies, comments get through' );
	ok( 'hold' === $D( array( 'comment' => 'hello from an old cached page' ), $now - 2 * DAY_IN_SECONDS ), 'old cached form in the first week: held for approval, not lost' );

	$two = $now - 2 * DAY_IN_SECONDS;
	$old = array( 'comment' => 'hello from an old cached page' );
	ok( 'refuse:no_form' === CS::decide( $old, $two, $now, 0, 5, false, 0, false ), 'first week, but not sent from one of the site\'s pages (a bot posting directly): refused, not held' );
	ok( 'hold' === CS::decide( $old, $two, $now, 0, 5, false, 2, true ), 'first week, from the site\'s own page: held (third this hour)' );
	ok( 'refuse:no_form' === CS::decide( $old, $two, $now, 0, 5, false, 3, true ), 'first week, but three already held this hour across the site: refused, so a flood cannot fill the queue' );

	echo "\nBots are refused\n";
	ok( 'refuse:no_form' === $D( array( 'comment' => 'buy pills', 'author' => 'Bob', 'email' => 'b@x.ru' ) ), 'posting straight to wp-comments-post.php without the form: refused' );
	ok( 'refuse:decoy' === $D( array( $F => 'buy pills', 'comment' => 'buy pills', 'securelite_cs' => '1' ) ), 'filling the hidden decoy: refused' );
	ok( 'refuse:decoy' === $D( array( 'comment' => 'x', 'securelite_cs' => '1' ) ), 'marker present but text in the decoy: refused' );
	ok( 'refuse:limit' === $D( array( $F => 'hi', 'securelite_cs' => '1' ), null, 5 ), 'a sixth comment in an hour from one address: refused, even from the real form' );
	ok( 'refuse:limit' === $D( array( 'comment' => 'x' ), 0, 5 ), 'and the limit applies even where the form is not standard' );

	echo "\nA submission, end to end\n";
	$_SERVER['REQUEST_METHOD'] = 'POST'; $_SERVER['SCRIPT_NAME'] = '/wp-comments-post.php';
	$GLOBALS['opts'][ CS::SEEN_OPTION ] = time() - 30 * DAY_IN_SECONDS;
	$_POST = array( $F => 'Lovely post', 'comment' => '', 'securelite_cs' => '1', 'comment_post_ID' => '7' );
	( new CS() )->check_submission();
	ok( 'Lovely post' === $_POST['comment'] && ! isset( $_POST[ $F ] ) && ! isset( $_POST['securelite_cs'] ), 'the real comment is handed to WordPress under the name it expects' );
	ok( 1 === get_transient( 'securelite_cs_' . md5( '203.0.113.5' ) ), 'and counted against the hourly limit' );

	$GLOBALS['ip'] = '178.159.37.104';
	$caught = 0;
	for ( $i = 0; $i < 40; $i++ ) {
		$_POST = array( 'comment' => 'https://pharma.example/ cheap pills', 'author' => 'RobertMeabs', 'comment_post_ID' => '7' );
		try { ( new CS() )->check_submission(); } catch ( Died $e ) { $caught++; }
	}
	ok( 40 === $caught && 403 === $GLOBALS['died'][1]['response'], 'a flood of 40 direct-post spam comments: all 40 refused with 403' );
	ok( 40 === CS::refused_since( 24 ), 'the daily summary counts all 40' );
	ok( 1 === count( array_filter( $GLOBALS['queued'], function ( $q ) { return 'comment_blocked' === $q[0]; } ) ), 'but the log gets one entry per address per hour, so a flood cannot push other events out' );
	ok( false === strpos( $GLOBALS['died'][0], 'spam' ) && false !== strpos( $GLOBALS['died'][0], 'try again' ), 'the refusal message is plain and says nothing about how bots are detected' );

	$_SERVER['REQUEST_METHOD'] = 'GET';
	$_POST = array( 'comment' => 'x' ); $GLOBALS['died'] = null;
	( new CS() )->check_submission();
	ok( null === $GLOBALS['died'], 'only POSTs to wp-comments-post.php are checked' );

	echo "\nFirst week: a flood from old cached pages\n";
	$GLOBALS['opts'][ CS::SEEN_OPTION ] = time() - 2 * DAY_IN_SECONDS;
	$_SERVER['REQUEST_METHOD'] = 'POST'; $_SERVER['SCRIPT_NAME'] = '/wp-comments-post.php';
	$before = CS::refused_since( 24 ); $held = 0; $refused = 0;
	for ( $i = 0; $i < 30; $i++ ) {
		$GLOBALS['ip'] = '198.51.100.' . $i;
		$_SERVER['HTTP_REFERER'] = 0 === $i % 2 ? 'https://example.org/hello-world/' : '';
		$_POST = array( 'comment' => 'buy pills', 'comment_post_ID' => '7' );
		try { ( new CS() )->check_submission(); $held++; } catch ( Died $e ) { $refused++; }
	}
	ok( 3 === $held && 27 === $refused && 3 === CS::held_since( 24 ) && $before + 27 === CS::refused_since( 24 ), '30 old-form comments in the first week: 3 held for approval, 27 refused (no referring page, or over the hourly hold limit)' );
	ok( false === CS::quiet_hold( true, 5 ), 'a held comment sends no moderation email (the daily summary counts them instead)' );
	$_SERVER['HTTP_REFERER'] = 'https://evil.example/';
	ok( false === CS::from_site(), 'a referring page on another site does not count as this site' );
	$_SERVER['HTTP_REFERER'] = 'http://example.org/post/';
	ok( true === CS::from_site(), 'this site, with or without www, http or https, counts' );
	unset( $_SERVER['HTTP_REFERER'] );

	echo "\nHeld comments go to moderation\n";
	$r = new ReflectionProperty( 'SecureLite\\Comment_Shield', 'hold' ); $r->setAccessible( true );
	$r->setValue( null, true );
	ok( 0 === CS::maybe_hold( 1 ) && 'spam' === CS::maybe_hold( 'spam' ), 'a held comment is pending even if the site auto-approves; spam stays spam' );
	$r->setValue( null, false );
	ok( 1 === CS::maybe_hold( 1 ), 'other comments keep the site\'s own approval setting' );
	ok( true === CS::quiet_hold( true, 5 ), 'and other comments keep the site\'s own email setting' );

	echo "\nPingbacks and trackbacks\n";
	( new CS() )->hooks();
	ok( in_array( '__return_false', $GLOBALS['filters']['pings_open'] ?? array(), true ), 'trackbacks and pingbacks are switched off' );

	echo "\nWhat SecureLite stopped: exact daily counts\n";
	ok( 67 === ( SecureLite\Stats::totals( 1 )['comment_blocked'] ?? 0 ), 'every refused comment is in today\'s total (the floods above: 40 + 27)' );
	$rows = SecureLite\Stats::table();
	ok( 1 === count( $rows ) && 'Spam comments refused' === $rows[0]['label'] && 67 === $rows[0]['today'] && 67 === $rows[0]['month'], 'the dashboard shows one plain line for it, with today, 7 and 30 days' );

	echo "\nPingbacks and trackbacks are counted\n";
	$GLOBALS['settings'] = array( 'comment_shield' => 1, 'block_xmlrpc' => 1, 'login_protection' => 1 );
	$_SERVER['REQUEST_METHOD'] = 'POST'; $_SERVER['SCRIPT_NAME'] = '/wp-trackback.php';
	for ( $i = 0; $i < 3; $i++ ) { CS::count_pings(); }
	ok( 3 === ( SecureLite\Stats::totals( 1 )['trackback_blocked'] ?? 0 ) && 3 === CS::pings_since( 24 ), 'three trackbacks to wp-trackback.php: counted 3 times, and in the daily summary' );
	$_SERVER['SCRIPT_NAME'] = '/index.php';
	CS::count_pings();
	ok( 3 === ( SecureLite\Stats::totals( 1 )['trackback_blocked'] ?? 0 ), 'an ordinary POST elsewhere is not counted as a trackback' );
	$GLOBALS['settings']['comment_shield'] = 0;
	$_SERVER['SCRIPT_NAME'] = '/wp-trackback.php';
	CS::count_pings();
	ok( 3 === ( SecureLite\Stats::totals( 1 )['trackback_blocked'] ?? 0 ), 'with the shield off trackbacks are not refused, so they are not counted either' );
	$rows = array_column( SecureLite\Stats::table(), 'today', 'label' );
	ok( 3 === ( $rows['Pingbacks and trackbacks refused'] ?? 0 ), 'the dashboard line for pingbacks and trackbacks shows 3' );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
