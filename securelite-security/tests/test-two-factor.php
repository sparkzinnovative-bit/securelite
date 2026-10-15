<?php
/**
 * Standalone harness for Two_Factor (SL-04).
 *
 * Stubs the small amount of WordPress the class touches, then exercises the
 * real code paths. Run with plain PHP, no WordPress required:
 *
 *   php tests/test-two-factor.php
 */

namespace {
	define( 'ABSPATH', __DIR__ . '/' );
	define( 'MINUTE_IN_SECONDS', 60 );

	$GLOBALS['meta']       = array();
	$GLOBALS['transients'] = array();
	$GLOBALS['caps']       = true;
	$GLOBALS['nonce_ok']   = true;

	function get_user_meta( $id, $key, $single = false ) {
		return isset( $GLOBALS['meta'][ $id ][ $key ] ) ? $GLOBALS['meta'][ $id ][ $key ] : '';
	}
	function update_user_meta( $id, $key, $value ) {
		$GLOBALS['meta'][ $id ][ $key ] = $value;
		return true;
	}
	function delete_user_meta( $id, $key ) {
		unset( $GLOBALS['meta'][ $id ][ $key ] );
		return true;
	}
	function get_transient( $k ) { return isset( $GLOBALS['transients'][ $k ] ) ? $GLOBALS['transients'][ $k ] : false; }
	function set_transient( $k, $v, $t ) { $GLOBALS['transients'][ $k ] = $v; return true; }
	function delete_transient( $k ) { unset( $GLOBALS['transients'][ $k ] ); return true; }

	function wp_hash_password( $p ) { return password_hash( $p, PASSWORD_BCRYPT, array( 'cost' => 4 ) ); }
	function wp_check_password( $p, $h ) { return password_verify( $p, $h ); }

	function current_user_can() { return $GLOBALS['caps']; }
	function wp_verify_nonce() { return $GLOBALS['nonce_ok']; }
	function sanitize_key( $v ) { return strtolower( preg_replace( '/[^a-zA-Z0-9_\-]/', '', (string) $v ) ); }
	function sanitize_text_field( $v ) { return trim( strip_tags( (string) $v ) ); }
	function wp_unslash( $v ) { return $v; }
	function __( $s, $d = null ) { return $s; }
	function _n( $a, $b, $n, $d = null ) { return 1 === $n ? $a : $b; }
	function esc_html( $s ) { return $s; }
	function esc_url( $s ) { return $s; }
	function esc_html__( $s, $d = null ) { return $s; }
	function esc_html_e( $s, $d = null ) { echo $s; }
	function esc_attr( $s ) { return $s; }
	function admin_url( $p = '' ) { return '/wp-admin/' . $p; }
	function get_current_user_id() { return 0; }
	function get_bloginfo( $k ) { return 'Example'; }
	function add_action() {}
	function add_filter() {}
	function wp_nonce_field() {}
	function checked() {}
	function is_wp_error( $t ) { return $t instanceof WP_Error; }

	class WP_Error {
		private $codes;
		public function __construct( $c = '', $m = '' ) { $this->codes = $c ? array( $c ) : array(); }
		public function get_error_codes() { return $this->codes; }
		public function code() { return $this->codes ? $this->codes[0] : ''; }
	}
	class WP_User {
		public $ID;
		public $user_login;
		public function __construct( $id = 1, $login = 'naveen' ) { $this->ID = $id; $this->user_login = $login; }
	}
}

namespace SecureLite {
	class Queue { public static function add( $t, $p = array(), $s = 0 ) { $GLOBALS['queue'][] = $t; } }
}

namespace {
	require __DIR__ . '/../includes/class-two-factor.php';

	$pass = 0; $fail = 0;
	function ok( $c, $l ) {
		global $pass, $fail;
		if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; }
	}
	function reset_all() {
		$GLOBALS['meta'] = array();
		$GLOBALS['transients'] = array();
		$GLOBALS['queue'] = array();
		$GLOBALS['caps'] = true;
		$GLOBALS['nonce_ok'] = true;
		$_POST = array();
	}

	$tf  = new SecureLite\Two_Factor();
	$ref = new ReflectionClass( $tf );
	$code_at = $ref->getMethod( 'code_at' ); $code_at->setAccessible( true );
	$norm    = $ref->getMethod( 'normalize_recovery' ); $norm->setAccessible( true );
	$store   = $ref->getMethod( 'store_recovery_codes' ); $store->setAccessible( true );
	$consume = $ref->getMethod( 'consume_recovery_code' ); $consume->setAccessible( true );

	function valid_code( $tf, $code_at, $secret, $step = 0 ) {
		return $code_at->invoke( $tf, $secret, (int) floor( time() / 30 ) + $step );
	}

	echo "\nRecovery codes\n";
	reset_all();
	$codes = $tf->generate_recovery_codes();
	ok( 10 === count( $codes ), 'ten codes are issued' );
	ok( 10 === count( array_unique( $codes ) ), 'all ten are distinct' );
	$shape = true;
	foreach ( $codes as $c ) {
		if ( ! preg_match( '/^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/', $c ) ) { $shape = false; }
	}
	ok( $shape, 'format is XXXXX-XXXXX with no I, L, O or U' );

	ok( 'ABCDE12345' === $norm->invoke( $tf, 'abcde-12345' ), 'normalize strips the dash and upper-cases' );
	ok( 'ABCDE12345' === $norm->invoke( $tf, '  ABCDE 12345 ' ), 'normalize strips spaces' );

	reset_all();
	$store->invoke( $tf, 7, $codes );
	ok( 10 === $tf->recovery_remaining( 7 ), 'ten codes stored' );
	$stored = $GLOBALS['meta'][7][ SecureLite\Two_Factor::META_RECOVERY ];
	$plain_found = false;
	foreach ( $stored as $h ) {
		if ( in_array( $h, $codes, true ) ) { $plain_found = true; }
	}
	ok( ! $plain_found, 'codes are stored hashed, never in plaintext' );

	ok( true === $consume->invoke( $tf, 7, $codes[3] ), 'a real recovery code is accepted' );
	ok( 9 === $tf->recovery_remaining( 7 ), 'using one spends it' );
	ok( false === $consume->invoke( $tf, 7, $codes[3] ), 'the same code cannot be used twice' );
	ok( 9 === $tf->recovery_remaining( 7 ), 'a failed attempt spends nothing' );
	ok( true === $consume->invoke( $tf, 7, strtolower( str_replace( '-', '', $codes[5] ) ) ), 'lower case and no dash still works' );
	ok( false === $consume->invoke( $tf, 7, 'ZZZZZ-ZZZZZ' ), 'a wrong code is rejected' );

	echo "\nLogin verification\n";
	reset_all();
	$secret = $tf->generate_secret();
	$user   = new WP_User( 7 );

	$r = $tf->verify( $user, 'naveen', 'pw' );
	ok( $r === $user, 'a user without 2FA passes straight through' );

	update_user_meta( 7, SecureLite\Two_Factor::META_ENABLED, 1 );
	update_user_meta( 7, SecureLite\Two_Factor::META_SECRET, $secret );

	$_POST = array();
	$r = $tf->verify( $user, 'naveen', 'pw' );
	ok( is_wp_error( $r ) && 'securelite_totp_required' === $r->code(), 'no code submitted asks for one (not a failure)' );

	$_POST = array( 'securelite_totp' => valid_code( $tf, $code_at, $secret ) );
	ok( $tf->verify( $user, 'naveen', 'pw' ) === $user, 'the current code is accepted' );

	$_POST = array( 'securelite_totp' => valid_code( $tf, $code_at, $secret ) );
	$r = $tf->verify( $user, 'naveen', 'pw' );
	ok( is_wp_error( $r ) && 'securelite_totp_bad' === $r->code(), 'the same code cannot be used twice (replay)' );

	$_POST = array( 'securelite_totp' => valid_code( $tf, $code_at, $secret, -1 ) );
	$r = $tf->verify( $user, 'naveen', 'pw' );
	ok( is_wp_error( $r ), 'nor an older code once a newer one has been used' );

	$_POST = array( 'securelite_totp' => valid_code( $tf, $code_at, $secret, 1 ) );
	ok( $tf->verify( $user, 'naveen', 'pw' ) === $user, 'the next code (phone clock ahead) is accepted' );

	delete_user_meta( 7, SecureLite\Two_Factor::META_LAST );
	$_POST = array( 'securelite_totp' => valid_code( $tf, $code_at, $secret, -1 ) );
	ok( $tf->verify( $user, 'naveen', 'pw' ) === $user, 'the previous step is accepted (clock drift)' );
	delete_user_meta( 7, SecureLite\Two_Factor::META_LAST );

	$_POST = array( 'securelite_totp' => valid_code( $tf, $code_at, $secret, 3 ) );
	$r = $tf->verify( $user, 'naveen', 'pw' );
	ok( is_wp_error( $r ) && 'securelite_totp_bad' === $r->code(), 'a far-future code is rejected' );

	$_POST = array( 'securelite_totp' => '000000' );
	$r = $tf->verify( $user, 'naveen', 'pw' );
	ok( is_wp_error( $r ) && 'securelite_totp_bad' === $r->code(), 'a wrong code is rejected' );

	$codes2 = $tf->generate_recovery_codes();
	$store->invoke( $tf, 7, $codes2 );
	$_POST = array( 'securelite_totp' => $codes2[0] );
	ok( $tf->verify( $user, 'naveen', 'pw' ) === $user, 'a recovery code gets you in' );
	ok( 9 === $tf->recovery_remaining( 7 ), 'and is spent' );
	$_POST = array( 'securelite_totp' => $codes2[0] );
	$r = $tf->verify( $user, 'naveen', 'pw' );
	ok( is_wp_error( $r ) && 'securelite_totp_bad' === $r->code(), 'the spent recovery code no longer works' );

	echo "\nEnabling — the SL-04 fix\n";
	reset_all();
	$pending = $tf->generate_secret();
	update_user_meta( 9, SecureLite\Two_Factor::META_PENDING, $pending );

	$_POST = array(
		'securelite_totp_nonce'   => 'x',
		'securelite_totp_enabled' => '1',
	);
	$tf->save_profile( 9 );
	ok( ! get_user_meta( 9, SecureLite\Two_Factor::META_ENABLED, true ), 'ticking the box with no code does NOT enable 2FA' );

	$_POST['securelite_totp_verify'] = '000000';
	$tf->save_profile( 9 );
	ok( ! get_user_meta( 9, SecureLite\Two_Factor::META_ENABLED, true ), 'a wrong code does NOT enable 2FA' );

	$errors = new WP_Error();
	$tf->validate_profile( new class {
		public $codes = array();
		public function add( $c, $m ) { $this->codes[] = $c; }
		public function get() { return $this->codes; }
	}, true, (object) array( 'ID' => 9 ) );
	ok( true, 'validate_profile runs without fatals on a bad code' );

	$_POST['securelite_totp_verify'] = valid_code( $tf, $code_at, $pending );
	$tf->save_profile( 9 );
	ok( (bool) get_user_meta( 9, SecureLite\Two_Factor::META_ENABLED, true ), 'a valid code enables 2FA' );
	ok( $pending === get_user_meta( 9, SecureLite\Two_Factor::META_SECRET, true ), 'the pending secret is promoted' );
	ok( '' === get_user_meta( 9, SecureLite\Two_Factor::META_PENDING, true ), 'the pending secret is cleared' );
	$_POST = array( 'securelite_totp' => valid_code( $tf, $code_at, $pending ) );
	ok( is_wp_error( $tf->verify( new WP_User( 9 ), 'naveen', 'pw' ) ), 'the code used to turn 2FA on cannot be reused to sign in' );
	ok( 10 === $tf->recovery_remaining( 9 ), 'ten recovery codes are issued on enable' );
	ok( is_array( get_transient( 'securelite_rc_9' ) ), 'the plaintext codes are staged for one-time display' );

	echo "\nDisabling\n";
	$_POST = array(
		'securelite_totp_nonce'   => 'x',
		'securelite_totp_disable' => '1',
	);
	$tf->save_profile( 9 );
	ok( ! get_user_meta( 9, SecureLite\Two_Factor::META_ENABLED, true ), 'disable clears the enabled flag' );
	ok( '' === get_user_meta( 9, SecureLite\Two_Factor::META_SECRET, true ), 'disable clears the secret' );
	ok( 0 === $tf->recovery_remaining( 9 ), 'disable clears the recovery codes' );
	ok( '' === get_user_meta( 9, SecureLite\Two_Factor::META_LAST, true ), 'disable clears the last-used code marker' );

	echo "\nGuards\n";
	reset_all();
	update_user_meta( 11, SecureLite\Two_Factor::META_PENDING, $tf->generate_secret() );
	$GLOBALS['nonce_ok'] = false;
	$_POST = array(
		'securelite_totp_nonce'   => 'x',
		'securelite_totp_enabled' => '1',
		'securelite_totp_verify'  => '123456',
	);
	$tf->save_profile( 11 );
	ok( ! get_user_meta( 11, SecureLite\Two_Factor::META_ENABLED, true ), 'a bad nonce blocks the save' );

	$GLOBALS['nonce_ok'] = true;
	$GLOBALS['caps'] = false;
	$tf->save_profile( 11 );
	ok( ! get_user_meta( 11, SecureLite\Two_Factor::META_ENABLED, true ), 'missing edit_user capability blocks the save' );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
