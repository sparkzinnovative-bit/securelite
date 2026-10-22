<?php
/**
 * Settings layout (0.2.23): a short page, "Show all settings", and nothing
 * changed on purpose is ever hidden.
 *
 * Plain PHP, no WordPress. Run: php tests/test-settings-layout.php
 */
namespace {
	define( 'ABSPATH', __DIR__ . '/' );
	function __( $s, $d = null ) { return $s; }
}
namespace {
	require __DIR__ . '/../includes/class-admin.php';
	use SecureLite\Admin;

	$pass = 0; $fail = 0;
	function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }

	echo "\nWhat counts as \"differs from recommended\"\n";
	$defaults = array( 'enabled' => 1, 'firewall' => 1, 'firewall_mode' => 'block', 'login_protection' => 1, 'smart_protection' => 1, 'comment_shield' => 1, 'block_xmlrpc' => 1, 'disable_user_enum' => 1, 'rate_limit' => 1, 'rate_mode' => 'block', 'malware_scan' => 1, 'file_integrity' => 1, 'allow_file_edit' => 0, 'two_factor' => 0, 'hide_login' => 0, 'password_policy' => 0 );
	$w = Admin::weaker_than_recommended( $defaults );
	ok( array() === $w['visible'] && array() === $w['advanced'], 'a fresh install: recommended, nothing listed, section closed' );
	ok( array() === Admin::weaker_than_recommended( array() )['advanced'], 'settings not saved yet read as the defaults' );
	$w = Admin::weaker_than_recommended( array( 'firewall_mode' => 'monitor', 'rate_mode' => 'monitor' ) + $defaults );
	ok( isset( $w['advanced']['sl-row-firewall_mode'], $w['advanced']['sl-row-rate_mode'] ) && 2 === count( $w['advanced'] ), 'firewall and rate limiting set to watch-only: both named (theculturefactor\'s case)' );
	$w = Admin::weaker_than_recommended( array( 'firewall' => 0, 'firewall_mode' => 'monitor' ) + $defaults );
	ok( array( 'sl-row-firewall' ) === array_keys( $w['advanced'] ), 'firewall off: said once, not also "watch-only"' );
	$w = Admin::weaker_than_recommended( array( 'smart_protection' => 0 ) + $defaults );
	ok( isset( $w['visible']['sl-row-smart_protection'] ) && array() === $w['advanced'], 'Smart protection off: named, but it is on the short page so the section stays closed' );
	$w = Admin::weaker_than_recommended( array( 'allow_file_edit' => 1, 'comment_shield' => 0, 'malware_scan' => 0 ) + $defaults );
	ok( 3 === count( $w['advanced'] ), 'file editor allowed, comment spam off, scanner off: all three named' );
	$w = Admin::weaker_than_recommended( array( 'two_factor' => 1, 'hide_login' => 1, 'password_policy' => 1 ) + $defaults );
	ok( array() === $w['advanced'] && array() === $w['visible'], 'turning on extra protection is never flagged' );

	echo "\nThe page\n";
	$now = file_get_contents( __DIR__ . '/../admin/views/settings.php' );
	$was = shell_exec( 'git -C ' . escapeshellarg( __DIR__ . '/..' ) . ' show 8fc8368:securelite-security/admin/views/settings.php 2>/dev/null' );
	preg_match_all( '/name="securelite_settings\[([a-z_]+)\]"/', $now, $a );
	if ( $was ) {
		preg_match_all( '/name="securelite_settings\[([a-z_]+)\]"/', $was, $b );
		$x = array_unique( $a[1] ); $y = array_unique( $b[1] ); sort( $x ); sort( $y );
		ok( $x === $y, 'every setting from 0.2.22 is still on the page, none added or removed (' . count( $x ) . ' settings)' );
	} else {
		echo "  SKIP  0.2.22 comparison (git history not available)\n";
	}
	$adv  = strpos( $now, 'id="securelite-advanced"' );
	$end  = strpos( $now, '</details>', strpos( $now, 'class="sl-advanced-body"' ) );
	$pos  = function ( $k ) use ( $now ) { return strpos( $now, 'name="securelite_settings[' . $k . ']"' ); };
	ok( $pos( 'smart_protection' ) < $adv && $pos( 'two_factor' ) < $adv && $pos( 'notify_email' ) < $adv, 'on the short page: Smart protection, two-factor, notifications' );
	ok( false !== strpos( substr( $now, 0, $adv ), 'If you ever get locked out: 3 ways back in' ), 'and the 3 ways back in' );
	$inside = true;
	foreach ( array( 'enabled', 'behind_proxy', 'login_protection', 'max_attempts', 'allowlist_ips', 'hide_login', 'firewall_mode', 'comment_limit', 'rate_mode', 'support_name' ) as $k ) {
		$inside = $inside && $pos( $k ) > $adv && $pos( $k ) < $end;
	}
	ok( $inside, 'under "Show all settings": general, login limits, trusted IPs, login URL, firewall, comment and traffic limits, support contact' );
	ok( false !== strpos( $now, "\$sl_adv_open ? ' open data-sl-forced=\"1\"' : ''" ), 'the section is rendered open when anything inside differs from recommended' );
	preg_match_all( '/id="(sl-row-[a-z_]+)"/', $now, $ids );
	$w = Admin::weaker_than_recommended( array( 'enabled' => 0, 'firewall' => 0, 'login_protection' => 0, 'block_xmlrpc' => 0, 'disable_user_enum' => 0, 'comment_shield' => 0, 'rate_limit' => 0, 'malware_scan' => 0, 'file_integrity' => 0, 'allow_file_edit' => 1, 'smart_protection' => 0 ) );
	$w2 = Admin::weaker_than_recommended( array( 'firewall_mode' => 'monitor', 'rate_mode' => 'monitor' ) );
	$anchors = array_keys( $w['advanced'] + $w['visible'] + $w2['advanced'] );
	ok( array() === array_diff( $anchors, $ids[1] ), 'every item in the status line links to a row that exists on the page' );
	ok( false !== strpos( $now, 'esc_html_e( \'Stops spam bots, password-guessing bots and traffic floods. When SecureLite' ), 'the Smart protection text makes no absolute promise (promo check)' );

	echo "\nThe script\n";
	$js = file_get_contents( __DIR__ . '/../admin/js/admin.js' );
	ok( false !== strpos( $js, "addEventListener( 'invalid'" ) && false !== strpos( $js, 'adv.open = true' ), 'a setting the browser refuses opens the section, so saving never fails silently' );
	ok( false !== strpos( $js, "'hashchange'" ) && false !== strpos( $js, 'window.localStorage' ) && false !== strpos( $js, 'catch ( e )' ), 'links open it; the choice is remembered in this browser, safely' );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
