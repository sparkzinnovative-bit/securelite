<?php
/**
 * After a background update, migrations run before the integrity sweep (0.2.32).
 *
 * Field report (Oct 2026): "1 watched file changed" for a child theme's
 * functions.php that nobody had touched (same contents, same date). SecureLite
 * updated itself to 0.2.27+ in the background; the next cron sweep ran the new
 * code, which watches the child theme's functions.php, before anyone opened
 * wp-admin, where the migration that takes its snapshot ran (admin_init only).
 * The sweep reported it as new, and the migration then left it on the list,
 * because adopt() never accepts a listed file.
 *
 * The fix: maybe_upgrade() runs on init (cron and WP-CLI requests too), under
 * an atomic lock, and the sweep waits while an upgrade is pending.
 *
 * Plain PHP, no WordPress. Run: php tests/test-upgrade-order.php
 */

namespace {
	$tmp = sys_get_temp_dir() . '/sl-upgrade-' . getmypid();
	foreach ( array( 'themes/parent', 'themes/child', 'wp-admin/includes' ) as $d ) { @mkdir( "$tmp/$d", 0777, true ); }
	file_put_contents( "$tmp/wp-admin/includes/upgrade.php", '<?php function dbDelta( $q ) { if ( ! empty( $GLOBALS["fail_dbdelta"] ) ) { throw new Exception( "Table creation failed" ); } return array(); }' );
	define( 'ABSPATH', $tmp . '/' );
	define( 'SECURELITE_VERSION', '0.2.32' );
	$GLOBALS['tmp']    = $tmp;
	$GLOBALS['state']  = array();
	$GLOBALS['queue']  = array();
	$GLOBALS['wpopts'] = array();
	function add_action() {}
	function add_filter() {}
	function __( $s ) { return $s; }
	function wp_normalize_path( $p ) { return str_replace( '\\', '/', $p ); }
	function wp_parse_args( $a, $d ) { return array_merge( $d, (array) $a ); }
	function wp_cache_delete() { return true; }
	function get_option( $k, $d = false ) { return $GLOBALS['wpopts'][ $k ] ?? $d; }
	function update_option( $k, $v, $a = null ) { $GLOBALS['wpopts'][ $k ] = $v; return true; }
	function delete_option( $k ) { unset( $GLOBALS['wpopts'][ $k ] ); return true; }
	function get_template() { return 'parent'; }
	function get_stylesheet() { return 'child'; }
	function get_template_directory() { return $GLOBALS['tmp'] . '/themes/parent'; }
	function get_stylesheet_directory() { return $GLOBALS['tmp'] . '/themes/child'; }

	/** Just enough of $wpdb: the options table, with INSERT IGNORE semantics. */
	class Fake_WPDB {
		public $options = 'wp_options';
		public $prefix  = 'wp_';
		public function get_charset_collate() { return ''; }
		public function prepare( $sql, ...$args ) { return array( $sql, $args ); }
		public function query( $q ) {
			list( $sql, $args ) = $q;
			if ( false !== strpos( $sql, '%i' ) ) { array_shift( $args ); } // Table name passed as %i (0.2.36).
			if ( 0 === strpos( $sql, 'INSERT IGNORE' ) ) {
				if ( isset( $GLOBALS['wpopts'][ $args[0] ] ) ) { return 0; }
				$GLOBALS['wpopts'][ $args[0] ] = $args[1];
				return 1;
			}
			return false;
		}
		public function get_var( $q ) { return $GLOBALS['wpopts'][ $q[1][0] ] ?? null; }
	}
	$GLOBALS['wpdb'] = new Fake_WPDB();
}

namespace SecureLite {
	function securelite_table_ready( $t, $reset = false ) { return true; }
	class State {
		public static function get( $k, $d = null ) { return $GLOBALS['state'][ $k ] ?? $d; }
		public static function set( $k, $v ) { $GLOBALS['state'][ $k ] = $v; }
		public static function delete( $k ) { unset( $GLOBALS['state'][ $k ] ); }
	}
	class Queue {
		public static function add( $type, $data, $sev ) { $GLOBALS['queue'][] = $data; }
	}
	class Paths {
		public static function relative( $p ) { return ltrim( str_replace( $GLOBALS['tmp'], '', $p ), '/' ); }
	}
}

namespace {
	require __DIR__ . '/../includes/class-file-integrity.php';
	require __DIR__ . '/../includes/class-activator.php';

	class Test_Upgrade_FI extends SecureLite\File_Integrity {
		public function watch_paths() { return array_values( $this->theme_functions() ); }
	}

	$pass = 0; $fail = 0;
	function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }
	function listed() { return array_map( function ( $c ) { return $c['path']; }, $GLOBALS['state']['integrity_last_changes'] ?? array() ); }

	$parent = "$tmp/themes/parent/functions.php";
	$child  = "$tmp/themes/child/functions.php";
	file_put_contents( $parent, '<?php // parent theme' );
	file_put_contents( $child, '<?php // child theme, untouched' );
	$fi = new Test_Upgrade_FI();

	// A site on 0.2.26: only the parent theme's functions.php has a snapshot.
	$setup = function ( $stored ) use ( $parent, $child ) {
		$GLOBALS['state']  = array( 'integrity_baseline' => array( $parent => array( 'hash' => md5_file( $parent ), 'size' => 1, 'version' => '' ) ) );
		$GLOBALS['queue']  = array();
		$GLOBALS['wpopts'] = array( 'securelite_version' => $stored );
	};

	echo "\nThe field case: the cron sweep runs on the new code before anyone opens wp-admin\n";
	$setup( '0.2.26' );
	ok( SecureLite\Activator::upgrade_pending(), 'an upgrade is pending while the stored version is older than the code' );
	$fi->sweep();
	ok( array() === listed() && array() === $GLOBALS['queue'], 'the sweep waits: the untouched child theme file is not reported, no alert queued' );
	SecureLite\Activator::maybe_upgrade();
	ok( '0.2.32' === get_option( 'securelite_version' ) && ! SecureLite\Activator::upgrade_pending(), 'the upgrade runs (on init, so on that same cron request) and records the version' );
	ok( isset( $GLOBALS['state']['integrity_baseline'][ $child ] ), 'the 0.2.27 migration took the child theme\'s snapshot' );
	ok( ! isset( $GLOBALS['wpopts']['securelite_upgrade_lock'] ), 'the upgrade lock is released' );
	$fi->sweep();
	ok( array() === listed() && array() === $GLOBALS['queue'], 'the next sweep finds nothing changed' );
	file_put_contents( $child, '<?php // child theme, edited' );
	$fi->sweep();
	ok( array( 'themes/child/functions.php' ) === listed() && 1 === count( $GLOBALS['queue'] ), 'a real edit to the child theme file is still reported' );
	file_put_contents( $child, '<?php // child theme, untouched' );

	echo "\nWhat happened before the fix (sweep first, migration second)\n";
	$setup( '0.2.32' ); // pretend the version was already current, as the sweep's guard did not exist
	$fi->sweep();
	ok( array( 'themes/child/functions.php' ) === listed(), 'the untouched child theme file was reported as changed' );
	ok( 0 === $fi->adopt_missing_theme_files( 'SecureLite 0.2.27 update' ), 'and the migration could not clear it: adopt() leaves listed files for the owner' );

	echo "\nOnly one request runs the migrations\n";
	$setup( '0.2.26' );
	$GLOBALS['wpopts']['securelite_upgrade_lock'] = (string) time();
	SecureLite\Activator::maybe_upgrade();
	ok( '0.2.26' === get_option( 'securelite_version' ) && ! isset( $GLOBALS['state']['integrity_baseline'][ $child ] ), 'while another request holds the lock, this one does nothing' );
	$fi->sweep();
	ok( array() === listed(), 'and the sweep keeps waiting meanwhile' );
	$GLOBALS['wpopts']['securelite_upgrade_lock'] = (string) ( time() - 601 );
	SecureLite\Activator::maybe_upgrade();
	ok( ! isset( $GLOBALS['wpopts']['securelite_upgrade_lock'] ) && '0.2.26' === get_option( 'securelite_version' ), 'a lock left by a request that died (over 10 minutes) is cleared' );
	SecureLite\Activator::maybe_upgrade();
	ok( '0.2.32' === get_option( 'securelite_version' ) && isset( $GLOBALS['state']['integrity_baseline'][ $child ] ), 'and the next request runs the upgrade' );

	echo "\nA failed update step never breaks the site, and is not retried on every request\n";
	$setup( '0.2.26' );
	$GLOBALS['fail_dbdelta'] = true;
	$threw = false;
	try { SecureLite\Activator::maybe_upgrade(); } catch ( Throwable $e ) { $threw = true; }
	ok( ! $threw, 'the error does not reach the visitor\'s page' );
	$err = get_option( 'securelite_upgrade_error' );
	ok( is_array( $err ) && 'Table creation failed' === $err['error'] && '0.2.26' === $err['from'], 'the error is recorded for the owner (shown in wp-admin)' );
	ok( '0.2.26' === get_option( 'securelite_version' ) && SecureLite\Activator::upgrade_pending(), 'the version is not marked as done' );
	$fi->sweep();
	ok( array() === listed(), 'the file check keeps waiting, so nothing is falsely reported' );
	ok( isset( $GLOBALS['wpopts']['securelite_upgrade_lock'] ), 'the lock is kept, so it is not retried on every request' );
	$GLOBALS['fail_dbdelta'] = false;
	SecureLite\Activator::maybe_upgrade();
	ok( '0.2.26' === get_option( 'securelite_version' ), 'not retried within 10 minutes' );
	$GLOBALS['wpopts']['securelite_upgrade_lock'] = (string) ( time() - 601 );
	SecureLite\Activator::maybe_upgrade(); // clears the stale lock
	SecureLite\Activator::maybe_upgrade(); // and the next request retries
	ok( '0.2.32' === get_option( 'securelite_version' ) && false === get_option( 'securelite_upgrade_error' ), 'retried after 10 minutes: done, and the error notice goes away' );

	echo "\nActivated without an admin visit (WP-CLI): the first snapshot is taken, not every file reported\n";
	$GLOBALS['state']  = array();
	$GLOBALS['queue']  = array();
	$GLOBALS['wpopts'] = array( 'securelite_version' => '0.2.32', 'securelite_needs_baseline' => 1 );
	$fi->sweep();
	ok( array() === listed() && array() === $GLOBALS['queue'], 'the first sweep reports nothing' );
	ok( isset( $GLOBALS['state']['integrity_baseline'][ $parent ], $GLOBALS['state']['integrity_baseline'][ $child ] ) && false === get_option( 'securelite_needs_baseline' ), 'it takes the snapshot of every watched file' );
	file_put_contents( $parent, '<?php // parent theme, edited' );
	$fi->sweep();
	ok( array( 'themes/parent/functions.php' ) === listed(), 'and the next sweep reports a real edit' );
	file_put_contents( $parent, '<?php // parent theme' );

	echo "\nWired to every request, not only admin visits\n";
	$boot = file_get_contents( __DIR__ . '/../securelite-security.php' );
	ok( false !== strpos( $boot, "add_action( 'init', array( 'SecureLite\\\\Activator', 'maybe_upgrade' ), 1 );" ), 'maybe_upgrade runs on init' );
	ok( false === strpos( $boot, "add_action( 'admin_init', array( 'SecureLite\\\\Activator', 'maybe_upgrade' )" ), 'and no longer only on admin_init' );

	exec( 'rm -rf ' . escapeshellarg( $tmp ) );
	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
