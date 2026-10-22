<?php
/**
 * Smart protection (0.2.22): check the browser, not the person.
 *
 * Plain PHP, no WordPress. Run: php tests/test-smart.php
 */

namespace {
	define( 'ABSPATH', __DIR__ . '/' );
	define( 'MINUTE_IN_SECONDS', 60 );
	define( 'HOUR_IN_SECONDS', 3600 );
	define( 'DAY_IN_SECONDS', 86400 );
	define( 'NONCE_SALT', 'test-salt' );

	$GLOBALS['opts'] = array( 'securelite_secret' => 'site-secret-1' ); $GLOBALS['transients'] = array(); $GLOBALS['state'] = array();
	$GLOBALS['settings'] = array(); $GLOBALS['logged_in'] = false; $GLOBALS['ip'] = '203.0.113.5'; $GLOBALS['allowed'] = false;
	function get_option( $k, $d = false ) { return $GLOBALS['opts'][ $k ] ?? $d; }
	function update_option( $k, $v, $a = null ) { $GLOBALS['opts'][ $k ] = $v; return true; }
	function get_transient( $k ) { return $GLOBALS['transients'][ $k ] ?? false; }
	function set_transient( $k, $v, $t = 0 ) { $GLOBALS['transients'][ $k ] = $v; return true; }
	function wp_unslash( $v ) { return $v; }
	function sanitize_text_field( $s ) { return trim( (string) $s ); }
	function sanitize_key( $s ) { return strtolower( preg_replace( '/[^a-z0-9_\-]/i', '', (string) $s ) ); }
	function esc_attr( $s ) { return htmlspecialchars( (string) $s, ENT_QUOTES ); }
	function esc_html__( $s, $d = null ) { return $s; }
	function __( $s, $d = null ) { return $s; }
	function is_user_logged_in() { return $GLOBALS['logged_in']; }
	function did_action( $t ) { return 'init' === $t ? 1 : 0; }
	function doing_action( $t ) { return false; }
	function esc_html( $s ) { return htmlspecialchars( (string) $s, ENT_QUOTES ); }
	function is_wp_error( $t ) { return false; }
	function securelite_setting( $k, $d = null ) { return $GLOBALS['settings'][ $k ] ?? $d; }
	function securelite_client_ip() { return $GLOBALS['ip']; }
	function securelite_ip_allowed() { return $GLOBALS['allowed']; }
	function securelite_simulated_ip( $ip = false ) { return null; }
	function home_url( $p = '' ) { return 'https://example.org' . $p; }
	function wp_parse_url( $u, $c = -1 ) { return parse_url( $u, $c ); }
	function add_filter( $t, $cb, $p = 10, $a = 1 ) { $GLOBALS['filters'][ $t ][] = $cb; }
	function add_action( $t, $cb, $p = 10, $a = 1 ) { add_filter( $t, $cb, $p, $a ); }
	class Died extends Exception {}
	class Checked extends Exception {}
	function wp_die( $m, $t = '', $a = array() ) { throw new Died( $m ); }
}

namespace SecureLite {
	class State { public static function get( $k, $d = null ) { return $GLOBALS['state'][ $k ] ?? $d; } public static function set( $k, $v ) { $GLOBALS['state'][ $k ] = $v; } }
	class Queue { public static function add( $t, $p = array(), $s = 0 ) {} }
}

namespace {
	require_once __DIR__ . '/_ip-bucket.php';
	require __DIR__ . '/../includes/class-stats.php';
	require __DIR__ . '/../includes/class-smart.php';
	require __DIR__ . '/../includes/class-comment-shield.php';
	use SecureLite\Smart;
	use SecureLite\Comment_Shield as CS;

	$pass = 0; $fail = 0;
	function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }
	Smart::$dry = true; // No real cookies from a test.

	echo "\nThe proof\n";
	$c = Smart::challenge();
	ok( (bool) preg_match( '/^\d{10}\.[0-9a-f]{16}\.[0-9a-f]{16}$/', $c ), 'a challenge is time.random.signature' );
	$t = microtime( true ); $p = Smart::solve( $c ); $ms = ( microtime( true ) - $t ) * 1000;
	ok( Smart::verify_proof( $p ), sprintf( 'a solved challenge checks out (solved in PHP in %d ms; a browser takes a fraction of a second)', $ms ) );
	ok( ! Smart::verify_proof( $c . ':0' ) || Smart::verify_proof( $c . ':0' ) === ( Smart::zero_bits( hash( 'sha256', $c . ':0', true ) ) >= Smart::BITS ), 'a guessed nonce fails unless it really has the zero bits' );
	list( $ts, $rand, $sig ) = explode( '.', $c );
	$forged = $ts . '.' . $rand . '.' . str_repeat( '0', 16 );
	ok( ! Smart::verify_proof( Smart::solve( $forged ) ), 'a challenge the site did not sign fails, even when solved' );
	ok( ! Smart::verify_proof( $p, time() + Smart::CHALLENGE_TTL + 5 ), 'a solved challenge more than 10 minutes old fails' );
	ok( ! Smart::verify_proof( Smart::solve( Smart::challenge( time() + 600 ) ) ), 'a challenge from the future fails' );
	ok( ! Smart::verify_proof( 'garbage' ) && ! Smart::verify_proof( '' ) && ! Smart::verify_proof( $c . ':' . str_repeat( '9', 50 ) ), 'malformed proofs fail' );
	$GLOBALS['opts']['securelite_secret'] = 'another-site';
	ok( ! Smart::verify_proof( $p ), 'a proof from another site fails here' );
	$GLOBALS['opts']['securelite_secret'] = 'site-secret-1';
	ok( 16 === Smart::zero_bits( "\x00\x00\xff" ) && 9 === Smart::zero_bits( "\x00\x40" ) && 0 === Smart::zero_bits( "\x80" ), 'zero bits are counted correctly' );

	echo "\nThe pass\n";
	$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 Test';
	$_COOKIE = array();
	Smart::reset();
	ok( ! Smart::passed(), 'no cookie: not passed' );
	$_COOKIE = array( Smart::PROOF_COOKIE => $p );
	Smart::reset();
	ok( Smart::passed(), 'a fresh proof: passed' );
	$m = new ReflectionMethod( 'SecureLite\\Smart', 'pass_value' ); $m->setAccessible( true );
	$pv = $m->invoke( null, time() + 3600 );
	$_COOKIE = array( Smart::PASS_COOKIE => $pv );
	Smart::reset();
	ok( Smart::passed(), 'a signed pass for this browser: passed' );
	$_SERVER['HTTP_USER_AGENT'] = 'curl/8.0';
	Smart::reset();
	ok( ! Smart::passed(), 'the same pass copied to another program: not passed' );
	$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 Test';
	$_COOKIE = array( Smart::PASS_COOKIE => $m->invoke( null, time() - 10 ) );
	Smart::reset();
	ok( ! Smart::passed(), 'an expired pass: not passed' );
	$_COOKIE = array( Smart::PASS_COOKIE => ( time() + 3600 ) . '.' . str_repeat( 'a', 24 ) );
	Smart::reset();
	ok( ! Smart::passed(), 'a made-up pass: not passed' );

	echo "\nClues (only lower the limit for visitors who have not proved themselves)\n";
	$_SERVER['HTTP_ACCEPT_LANGUAGE'] = 'en-IN,en;q=0.9';
	ok( ! Smart::has_clues(), 'a normal browser: no clues' );
	unset( $_SERVER['HTTP_ACCEPT_LANGUAGE'] );
	ok( Smart::has_clues(), 'claims to be a browser but sends no languages: a clue' );
	$_SERVER['HTTP_ACCEPT_LANGUAGE'] = 'en'; $_SERVER['HTTP_USER_AGENT'] = '';
	ok( Smart::has_clues(), 'no user agent at all: a clue' );
	$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 Test';
	Smart::mark_blocked( '203.0.113.5' );
	ok( Smart::has_clues(), 'an address the firewall blocked in the last hour: a clue' );
	$GLOBALS['transients'] = array();

	echo "\nWhich requests get a check page\n";
	$_SERVER['HTTP_ACCEPT'] = 'text/html,application/xhtml+xml'; $_SERVER['REQUEST_URI'] = '/hello-world/';
	ok( Smart::is_navigation(), 'a page a browser navigates to' );
	$_SERVER['REQUEST_URI'] = '/wp-json/wp/v2/posts';
	ok( ! Smart::is_navigation(), 'not the REST API (an app cannot run the check)' );
	$_SERVER['REQUEST_URI'] = '/wp-admin/admin-ajax.php';
	ok( ! Smart::is_navigation(), 'not admin-ajax' );
	$_SERVER['REQUEST_URI'] = '/feed/'; $_SERVER['HTTP_ACCEPT'] = 'application/rss+xml';
	ok( ! Smart::is_navigation(), 'not a feed reader' );

	echo "\nThe check page repeats the visitor's form exactly\n";
	$h = Smart::hidden_fields( array( 'log' => 'admin', 'pwd' => 'p"<w>', 'roles' => array( 'a' => '1', 'b' => array( 'c' ) ), Smart::NOJS_FIELD => '1' ) );
	ok( false !== strpos( $h, 'name="log" value="admin"' ) && false !== strpos( $h, 'value="p&quot;&lt;w&gt;"' ), 'fields are repeated, safely escaped' );
	ok( false !== strpos( $h, 'name="roles[a]"' ) && false !== strpos( $h, 'name="roles[b][0]"' ), 'nested fields keep their names' );
	ok( false === strpos( $h, Smart::NOJS_FIELD ), 'the no-JavaScript button\'s own field is not repeated' );

	echo "\nLogins\n";
	$checks = array();
	Smart::$on_check = function ( $why, $status ) use ( &$checks ) { $checks[] = array( $why, $status ); throw new Checked( $why ); };
	$try = function () { try { Smart::check_login(); return 'through'; } catch ( Checked $e ) { return 'checked'; } };
	$_SERVER['REQUEST_METHOD'] = 'POST'; $_COOKIE = array(); Smart::reset();
	ok( 'checked' === $try(), 'a password POST to wp-login.php without the check: stopped at the check page, before the password is looked at' );
	$_COOKIE = array( Smart::PROOF_COOKIE => Smart::solve( Smart::challenge() ) ); Smart::reset();
	ok( 'through' === $try(), 'a real browser (the login page solved the check in the background): straight through' );
	$_COOKIE = array(); Smart::reset(); $GLOBALS['allowed'] = true;
	ok( 'through' === $try(), 'an address on the owner\'s trusted list: never checked' );
	$GLOBALS['allowed'] = false; $_SERVER['REQUEST_METHOD'] = 'GET';
	ok( 'through' === $try(), 'just opening the login page: never checked' );
	$GLOBALS['settings']['smart_protection'] = 0; $_SERVER['REQUEST_METHOD'] = 'POST';
	ok( 'through' === $try(), 'Smart protection off: logins work as before' );
	$GLOBALS['settings']['smart_protection'] = 1;

	echo "\nComments\n";
	$F = CS::field_name();
	$GLOBALS['opts'][ CS::SEEN_OPTION ] = time() - 30 * DAY_IN_SECONDS;
	$_SERVER['SCRIPT_NAME'] = '/wp-comments-post.php'; $_SERVER['REQUEST_METHOD'] = 'POST';
	$send = function ( $post, $cookies = array(), $ip = '198.51.100.7', $ref = 'https://example.org/post/' ) {
		$GLOBALS['ip'] = $ip; $_COOKIE = $cookies; $_SERVER['HTTP_REFERER'] = $ref; $_POST = $post; Smart::reset();
		$r = new ReflectionProperty( 'SecureLite\\Comment_Shield', 'hold' ); $r->setAccessible( true ); $r->setValue( null, false );
		try { ( new CS() )->check_submission(); return $r->getValue() ? 'held' : 'allowed'; } catch ( Checked $e ) { return 'checked'; } catch ( Died $e ) { return 'refused'; }
	};
	$form = function ( $who ) use ( $F ) { return array( $F => 'Nice post', 'comment' => '', 'securelite_cs' => '1', 'author' => $who, 'email' => $who . '@example.com', 'comment_post_ID' => '7' ); };
	$proof = array( Smart::PROOF_COOKIE => Smart::solve( Smart::challenge() ) );
	ok( 'allowed' === $send( $form( 'asha' ), $proof ), 'a person using the form (check solved in the background): allowed, nothing to see' );
	ok( 'checked' === $send( $form( 'ravi' ) ), 'the form sent before the check finished (or a bot that loads the form): the check page' );
	ok( 'held' === $send( $form( 'meena' ) + array( Smart::NOJS_FIELD => '1' ) ), 'JavaScript off, using the button on the check page: held for the owner, never lost' );
	ok( 'refused' === $send( array( 'comment' => 'buy pills', 'comment_post_ID' => '7' ), $proof ), 'a bot posting without the form: refused, check or no check' );
	ok( 'refused' === $send( array( $F => 'x', 'comment' => 'buy pills', 'securelite_cs' => '1' ), $proof ), 'a bot filling the hidden box: refused, check or no check' );
	$GLOBALS['opts'][ CS::SEEN_OPTION ] = time() - 2 * DAY_IN_SECONDS;
	$GLOBALS['state'][ CS::HELD_KEY ] = array( (int) ( floor( time() / HOUR_IN_SECONDS ) * HOUR_IN_SECONDS ) => 50 );
	ok( 'allowed' === $send( array( 'comment' => 'From an old cached page', 'author' => 'gopal', 'email' => 'g@example.com', 'comment_post_ID' => '7' ), $proof ), 'first week, an old cached page, a real browser: allowed — no holding, no hourly cap' );
	ok( 'checked' === $send( array( 'comment' => 'From an old cached page', 'author' => 'gopal2', 'email' => 'g2@example.com', 'comment_post_ID' => '7' ) ), 'the same without the check yet: the check page (which then sends it on)' );
	ok( 'refused' === $send( array( 'comment' => 'From an old cached page', 'author' => 'x', 'comment_post_ID' => '7', Smart::NOJS_FIELD => '1' ) ), 'JavaScript off while 10+ were held this hour: refused, so a bot cannot fill the queue with the button' );
	ok( 'refused' === $send( array( 'comment' => 'spam', 'comment_post_ID' => '7' ), $proof, '198.51.100.9', '' ), 'first week, posted from nowhere (no page it came from): refused' );
	$GLOBALS['logged_in'] = true;
	ok( 'allowed' === $send( $form( 'admin' ) ), 'logged-in users: never checked' );
	$GLOBALS['logged_in'] = false;
	$GLOBALS['settings']['smart_protection'] = 0;
	$GLOBALS['opts'][ CS::SEEN_OPTION ] = time() - 30 * DAY_IN_SECONDS;
	ok( 'allowed' === $send( $form( 'neha' ) ), 'Smart protection off: the comment shield works as before' );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
