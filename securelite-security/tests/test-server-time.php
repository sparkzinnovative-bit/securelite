<?php
/**
 * Where the server time goes (D67 P4 part 1): sampled totals by request kind and sender, kept on the site.
 *
 * Plain PHP, no WordPress. Run: php tests/test-server-time.php
 */

namespace {
	define( 'ABSPATH', __DIR__ . '/' );
	define( 'DAY_IN_SECONDS', 86400 );
	define( 'SECURELITE_TESTING', true );
	$GLOBALS['state'] = array();
	$GLOBALS['sim']   = null;
	function sanitize_key( $s ) { return strtolower( preg_replace( '/[^a-z0-9_\-]/i', '', (string) $s ) ); }
	function securelite_simulated_ip( $ip = false ) { return $GLOBALS['sim']; }
}

namespace SecureLite {
	class State { public static function get( $k, $d = null ) { return $GLOBALS['state'][ $k ] ?? $d; } public static function set( $k, $v ) { $GLOBALS['state'][ $k ] = $v; } }
	class Stats { public static $b = array(); public static function bump( $k, $n = 1 ) { self::$b[ $k ] = ( self::$b[ $k ] ?? 0 ) + $n; } }
}

namespace {
	require __DIR__ . '/../includes/class-server-time.php';
	use SecureLite\Server_Time as T;

	$pass = 0; $fail = 0;
	function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }

	echo "\nWho sent it\n";
	ok( 'ai_bot' === T::sender_from( 'mozilla/5.0 (compatible; gptbot/1.2; +https://openai.com/gptbot)', false, 200 ), 'GPTBot is an AI scraper' );
	ok( 'ai_bot' === T::sender_from( 'mozilla/5.0 applewebkit/537.36 (khtml, like gecko; compatible; claudebot/1.0)', false, 200 ), 'ClaudeBot is an AI scraper' );
	ok( 'search_bot' === T::sender_from( 'mozilla/5.0 (compatible; googlebot/2.1; +http://www.google.com/bot.html)', false, 200 ), 'Googlebot is a search crawler' );
	ok( 'other_bot' === T::sender_from( 'python-requests/2.31', false, 200 ) && 'other_bot' === T::sender_from( '', false, 200 ), 'scripts and an empty user agent are other bots' );
	ok( 'person' === T::sender_from( 'mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 chrome/131.0 safari/537.36', false, 200 ), 'a browser is a person' );
	ok( 'logged_in' === T::sender_from( 'mozilla/5.0 chrome/131', true, 200 ), 'signed in counts as logged in' );
	ok( 'turned_away' === T::sender_from( 'mozilla/5.0 chrome/131', false, 429 ) && 'turned_away' === T::sender_from( 'python-requests/2.31', false, 403 ), 'a 403 or 429 answer is a request turned away' );

	echo "\nWhat kind of request\n";
	ok( 'login' === T::kind_from( '/wp-login.php', false, false, false, false ), 'login page' );
	ok( 'comment' === T::kind_from( '/wp-comments-post.php', false, false, false, false ), 'comment post' );
	ok( '404' === T::kind_from( '/no-such-page/', false, true, false, false ) && 'search' === T::kind_from( '/', false, false, true, false ), '404s and searches' );
	ok( 'admin' === T::kind_from( '/wp-admin/edit.php', true, false, false, false ) && 'page' === T::kind_from( '/shop/', false, false, false, false ), 'admin screens and ordinary pages' );

	echo "\nTotals\n";
	T::record( 'page', 'person', 400, 30, 48 );
	T::record( 'page', 'ai_bot', 900, 60, 52 );
	T::record( 'page', 'ai_bot', 1100, 70, 50 );
	T::record( 'comment', 'other_bot', 200, 10, 40 );
	$s = T::summary( 1 );
	ok( 4 === $s['samples'] && 2600 === $s['ms'], 'samples and total time add up' );
	ok( 2000 === $s['by_sender']['ai_bot'] && 400 === $s['by_sender']['person'], 'time by sender' );
	ok( 'page' === array_key_first( $s['by_kind'] ) && 3 === $s['by_kind']['page']['n'] && 52 === $s['by_kind']['page']['mem'], 'kinds sorted by time; peak memory is the largest seen' );
	ok( ! preg_match( '/\d+\.\d+\.\d+\.\d+|\//', json_encode( $GLOBALS['state'] ) ), 'no addresses or URLs are stored' );

	echo "\nKept small\n";
	for ( $i = 30; $i >= 1; $i-- ) { $GLOBALS['state'][ T::KEY ][ gmdate( 'Y-m-d', time() - $i * DAY_IN_SECONDS ) ] = array( 'page|person' => array( 1, 1, 1, 1 ) ); }
	T::record( 'page', 'person', 1, 1, 1 );
	ok( T::KEEP === count( $GLOBALS['state'][ T::KEY ] ), 'only the last 14 days are kept' );

	echo "\nCheckout requests\n";
	ok( T::is_checkout( '/checkout/', '' ) && T::is_checkout( '/', 'wc-ajax=checkout' ) && T::is_checkout( '/wp-json/wc/store/v1/checkout', '' ), 'checkout page, AJAX and Store API' );
	ok( ! T::is_checkout( '/shop/', '' ), 'other pages are not checkout' );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
