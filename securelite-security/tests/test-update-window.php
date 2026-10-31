<?php
/**
 * Watched files and WordPress updates.
 *
 * 0.2.27: updates no longer absorb watched-file changes (FI-1); a child
 * theme's functions.php is watched (FI-2).
 * 0.2.28: a theme update's functions.php is accepted only when the installed
 * file is exactly what the update package intended (hashed at
 * upgrader_source_selection) AND the file was at its approved state when the
 * update began (FI-8). Time only expires the run; it is never evidence.
 *
 * The helper below drives the hooks in WordPress's real order (verified on
 * 7.1.3): pre_download → pre_install → source_selection → move → post_install
 * → process_complete. During an update $hook_extra has 'theme' and no 'type'.
 *
 * Plain PHP, no WordPress. Run: php tests/test-update-window.php
 */

namespace {
	$tmp = sys_get_temp_dir() . '/sl-window-' . getmypid();
	foreach ( array( 'themes/parent', 'themes/child', 'themes/other', 'mu-plugins', 'upgrade' ) as $d ) { @mkdir( "$tmp/$d", 0777, true ); }
	define( 'ABSPATH', $tmp . '/' );
	$GLOBALS['tmp']        = $tmp;
	$GLOBALS['state']      = array();
	$GLOBALS['queue']      = array();
	$GLOBALS['template']   = 'parent';
	$GLOBALS['stylesheet'] = 'child';
	$GLOBALS['transient']  = false;
	function add_action() {}
	function add_filter() {}
	function get_option( $k, $d = false ) { return $GLOBALS['wpopts'][ $k ] ?? $d; }
	function delete_option( $k ) { unset( $GLOBALS['wpopts'][ $k ] ); return true; }
	function __( $s ) { return $s; }
	function wp_normalize_path( $p ) { return str_replace( '\\', '/', $p ); }
	function wp_parse_url( $u, $c = -1 ) { return parse_url( $u, $c ); }
	function get_site_transient( $k ) { return $GLOBALS['transient']; }
	class WP_Error {}
	function is_wp_error( $t ) { return $t instanceof WP_Error; }
	function get_template() { return $GLOBALS['template']; }
	function get_stylesheet() { return $GLOBALS['stylesheet']; }
	function get_template_directory() { return $GLOBALS['tmp'] . '/themes/' . $GLOBALS['template']; }
	function get_stylesheet_directory() { return $GLOBALS['tmp'] . '/themes/' . $GLOBALS['stylesheet']; }
}

namespace SecureLite {
	class State {
		public static function get( $k, $d = null ) { return $GLOBALS['state'][ $k ] ?? $d; }
		public static function set( $k, $v ) { $GLOBALS['state'][ $k ] = $v; }
		public static function delete( $k ) { unset( $GLOBALS['state'][ $k ] ); }
	}
	class Queue {
		public static function add( $type, $data, $sev ) { $GLOBALS['queue'][] = $data; }
	}
	class Malware_Scanner {
		public function scan_file( $p, &$read = null ) { $read = true; return false; }
	}
	class Paths {
		public static function relative( $p ) { return ltrim( str_replace( $GLOBALS['tmp'], '', $p ), '/' ); }
	}
}

namespace {
	require __DIR__ . '/../includes/class-config-shape.php';
	require __DIR__ . '/../includes/class-file-integrity.php';

	class Test_Window extends SecureLite\File_Integrity {
		public function watch_paths() {
			return array_merge( array( $GLOBALS['tmp'] . '/wp-config.php', $GLOBALS['tmp'] . '/mu-plugins/host.php' ), array_values( $this->theme_functions() ) );
		}
	}

	$pass = 0; $fail = 0;
	function ok( $c, $l ) {
		global $pass, $fail;
		if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; }
	}
	function listed() { return array_map( function ( $c ) { return $c['path']; }, $GLOBALS['state']['integrity_last_changes'] ?? array() ); }
	function last_decision() { return $GLOBALS['state']['integrity_update_log'][0] ?? array(); }
	function last_accept() { return $GLOBALS['state']['integrity_accepted'][0] ?? array(); }
	function wporg( $slugs ) {
		$t = new stdClass(); $t->response = array(); $t->no_update = array();
		foreach ( $slugs as $s ) { $t->no_update[ $s ] = array( 'theme' => $s, 'url' => "https://wordpress.org/themes/$s/", 'package' => "https://downloads.wordpress.org/theme/$s.zip" ); }
		$GLOBALS['transient'] = $t;
	}

	/**
	 * One theme update, hooks in WordPress's order.
	 * $o: host, before_move (callable), during (callable, after move, before
	 * completion), failed (bool: rolled back), action ('update'|'install').
	 */
	function update_theme( $fi, $slug, $content, $o = array() ) {
		$extra = array( 'theme' => $slug, 'temp_backup' => array( 'slug' => $slug, 'dir' => 'themes' ) ); // no 'type': real update shape
		$host  = $o['host'] ?? 'downloads.wordpress.org';
		$fi->note_download( false, "https://$host/theme/$slug.9.zip", null, $extra );
		$fi->before_update( true, $extra );
		$src = $GLOBALS['tmp'] . "/upgrade/$slug-" . mt_rand() . "/$slug";
		@mkdir( $src, 0777, true );
		file_put_contents( "$src/functions.php", $content );
		file_put_contents( "$src/style.css", "/*\nTheme Name: $slug\nVersion: 9.0\n*/" );
		$fi->note_package( $src . '/', '', null, $extra );
		if ( isset( $o['before_move'] ) ) { $o['before_move'](); }
		$dest = $GLOBALS['tmp'] . "/themes/$slug/functions.php";
		$old  = file_get_contents( $dest );
		file_put_contents( $dest, $content ); // WordPress moves the package into place
		if ( isset( $o['during'] ) ) { $o['during'](); }
		if ( isset( $o['after_selection'] ) ) { $o['after_selection'](); }
		$up = new stdClass();
		$up->result = array();
		if ( ! empty( $o['failed'] ) ) { $up->result = new WP_Error(); }
		$fi->after_update( $up, array( 'type' => 'theme', 'action' => $o['action'] ?? 'update', 'themes' => array( $slug ) ) );
		// WordPress restores the temp backup at SHUTDOWN, after process_complete
		// (class-wp-upgrader.php: add_action( 'shutdown', 'restore_temp_backup' )).
		if ( ! empty( $o['failed'] ) ) { file_put_contents( $dest, $old ); }
	}

	$cfg    = $tmp . '/wp-config.php';
	$mu     = $tmp . '/mu-plugins/host.php';
	$parent = $tmp . '/themes/parent/functions.php';
	$child  = $tmp . '/themes/child/functions.php';
	$other  = $tmp . '/themes/other/functions.php';
	file_put_contents( $cfg, '<?php // config' );
	file_put_contents( $mu, '<?php // host tools' );
	file_put_contents( $parent, '<?php // parent 1.0' );
	file_put_contents( $child, '<?php // child 1.0' );
	file_put_contents( $other, '<?php // other theme' );
	wporg( array( 'parent', 'other' ) );

	$fi = new Test_Window();

	echo "Child theme (FI-2)\n";
	$tf = $fi->theme_functions();
	ok( isset( $tf['parent'], $tf['child'] ) && 2 === count( $tf ), 'both the parent and the child theme\'s functions.php are watched' );
	$GLOBALS['stylesheet'] = 'parent';
	ok( 1 === count( $fi->theme_functions() ), 'a site without a child theme watches one file, not the same file twice' );
	$GLOBALS['stylesheet'] = 'child';
	$fi->capture_baseline();
	file_put_contents( $child, '<?php // child, backdoor added' );
	$fi->sweep();
	ok( array( 'themes/child/functions.php' ) === listed(), 'an edit to the CHILD theme\'s functions.php is reported' );
	$fi->accept_changes( null, 'naveen' );

	echo "\nFI-1: plugin and core updates absorb nothing\n";
	$GLOBALS['queue'] = array();
	file_put_contents( $cfg, '<?php // config, edited by an attacker' );
	$fi->before_update( true, array( 'plugin' => 'akismet/akismet.php' ) );
	ok( array( 'wp-config.php' ) === listed(), 'the sweep at the start of the update lists the edit' );
	$fi->after_update( null, array( 'type' => 'plugin', 'action' => 'update', 'plugins' => array( 'akismet/akismet.php' ) ) );
	ok( array( 'wp-config.php' ) === listed(), 'and it is still listed after a plugin update' );
	ok( ! isset( $GLOBALS['state']['integrity_update_run'] ), 'the update run is closed' );
	$fi->accept_changes( null, 'naveen' );
	file_put_contents( $cfg, '<?php // edited again' );
	$fi->before_update( true, array() );
	$fi->after_update( null, array( 'type' => 'core', 'action' => 'update' ) );
	ok( array( 'wp-config.php' ) === listed(), 'a WordPress core update does not absorb it either' );
	$fi->accept_changes( null, 'naveen' );
	$fi->before_update( true, array( 'plugin' => 'x/x.php' ) );
	file_put_contents( $parent, '<?php // parent, edited while a plugin updated' );
	$fi->after_update( null, array( 'type' => 'plugin', 'action' => 'update', 'plugins' => array( 'x/x.php' ) ) );
	ok( array( 'themes/parent/functions.php' ) === listed(), 'a plugin update owns no theme file, so a theme edit during it is reported' );
	$fi->accept_changes( null, 'naveen' );

	echo "\nT1 + T4 + T10: a legitimate theme update is accepted, labelled package-matched\n";
	$GLOBALS['state']['integrity_accepted'] = array();
	update_theme( $fi, 'parent', '<?php // parent 9.0 from the package' );
	ok( array() === listed(), 'T1: the installed file matches the package, so nothing is listed' );
	$a = last_accept();
	ok( 'themes/parent/functions.php' === ( $a['path'] ?? '' ) && 'package_matched' === ( $a['trust'] ?? '' ), 'T4: recorded with trust "package_matched"' );
	ok( false === stripos( json_encode( $a ), 'verified' ), 'T4: nothing in the record calls it verified' );
	ok( md5_file( $parent ) === $a['installed_hash'] && $a['installed_hash'] === $a['expected_hash'] && '' !== $a['start_hash'], 'the record has the starting, expected and installed hashes' );
	ok( 'downloads.wordpress.org' === $a['requested_host'] && 'parent 9.0' === $a['package'] && 32 === strlen( $a['event_id'] ), 'and the download host, package version and an event ID' );
	ok( 'accepted' === ( last_decision()['decision'] ?? '' ), 'the decision is logged' );
	ok( '' !== ( $GLOBALS['state']['integrity_update_log'][0]['expected_hash'] ?? '' ), 'T10: the package hash was captured from an update hook_extra with no "type" key' );

	echo "\nDownload interception is recorded (Hostinger-style mirrors)\n";
	$GLOBALS['wp_filter']['pre_http_request'] = (object) array( 'callbacks' => array( 10 => array(
		'a' => array( 'function' => 'hostinger_use_proxy_services' ),
		'b' => array( 'function' => array( 'SecureLite\\Signal_Collector', 'on_outbound_http' ) ),
		'c' => array( 'function' => function () {} ),
	) ) );
	update_theme( $fi, 'parent', '<?php // parent 9.05 via a mirror' );
	$a = last_accept();
	ok( 'package_matched' === ( $a['trust'] ?? '' ) && 'downloads.wordpress.org' === $a['requested_host'], 'a mirror that keeps the requested address is accepted as package-matched (Hostinger verified 29 Oct)' );
	ok( array( 'hostinger_use_proxy_services', 'closure' ) === $a['intercepted_by'], 'and the record names the code that intercepts downloads, leaving out SecureLite\'s own' );
	unset( $GLOBALS['wp_filter'] );

	echo "\nT2: written after the package was moved in, before the update completed\n";
	update_theme( $fi, 'parent', '<?php // parent 9.1', array( 'during' => function () use ( $parent ) { file_put_contents( $parent, "\n// backdoor written during the update\n", FILE_APPEND ); } ) );
	ok( array( 'themes/parent/functions.php' ) === listed(), 'the file is listed (0.2.27 accepted this)' );
	ok( 'installed_file_differs_from_package' === ( last_decision()['decision'] ?? '' ), 'logged as: installed file differs from the package' );
	$fi->accept_changes( null, 'naveen' );

	echo "\nT3: the theme file was already changed before the update started\n";
	file_put_contents( $parent, '<?php // parent, edited after the last sweep' );
	update_theme( $fi, 'parent', '<?php // parent 9.2' );
	ok( array( 'themes/parent/functions.php' ) === listed(), 'it stays listed: the update cannot absorb a change that was already there' );
	ok( in_array( last_decision()['decision'] ?? '', array( 'not_at_approved_state_before_update', 'listed_for_review' ), true ), 'logged as not at its approved state before the update' );
	$fi->accept_changes( null, 'naveen' );

	echo "\nT3b: starting state differs but the list entry is gone (second layer)\n";
	file_put_contents( $parent, '<?php // parent, edited; listed, then the list entry disappears' );
	update_theme( $fi, 'parent', '<?php // parent 9.25', array( 'after_selection' => function () { $GLOBALS['state']['integrity_last_changes'] = array(); } ) );
	ok( 'not_at_approved_state_before_update' === ( last_decision()['decision'] ?? '' ), 'refused because the file was not at its approved state when the update began' );
	ok( array( 'themes/parent/functions.php' ) === listed(), 'and listed again by the sweep' );
	$fi->accept_changes( null, 'naveen' );

	echo "\nT5: an install is never accepted\n";
	update_theme( $fi, 'parent', '<?php // parent replaced by an uploaded zip', array( 'action' => 'install' ) );
	ok( array( 'themes/parent/functions.php' ) === listed(), 'uploading a theme over the active one is listed, even though it matches its own package' );
	$fi->accept_changes( null, 'naveen' );

	echo "\nT6: an unrelated mu-plugin changing during a theme update\n";
	update_theme( $fi, 'parent', '<?php // parent 9.3', array( 'during' => function () use ( $mu ) { file_put_contents( $mu, '<?php // host tools, edited during the theme update' ); } ) );
	ok( array( 'mu-plugins/host.php' ) === listed(), 'the theme file is accepted; the mu-plugin stays listed' );
	$fi->accept_changes( null, 'naveen' );

	echo "\nT7: a change right after acceptance\n";
	update_theme( $fi, 'parent', '<?php // parent 9.4' );
	ok( array() === listed(), 'accepted' );
	file_put_contents( $parent, '<?php // parent 9.4, then edited' );
	$fi->sweep();
	ok( array( 'themes/parent/functions.php' ) === listed(), 'the next sweep lists it: the saved hash is the one that was verified, not re-read later' );
	$fi->accept_changes( null, 'naveen' );

	echo "\nT8: an update that fails and is rolled back\n";
	$GLOBALS['queue'] = array();
	$base_before = $GLOBALS['state']['integrity_baseline'][ $parent ]['hash'];
	update_theme( $fi, 'parent', '<?php // parent 9.5, half installed', array( 'failed' => true ) );
	ok( $base_before === $GLOBALS['state']['integrity_baseline'][ $parent ]['hash'], 'nothing is accepted and the snapshot is untouched' );
	ok( array() === $GLOBALS['queue'] && array() === listed(), 'no sweep runs before the rollback, so the half-installed file is not reported' );
	$fi->sweep();
	ok( array() === listed(), 'after the rollback the file matches its snapshot: nothing to review' );

	echo "\nT9: a wordpress.org theme whose package came from somewhere else\n";
	update_theme( $fi, 'parent', '<?php // parent from an unexpected host', array( 'host' => 'evil.example' ) );
	ok( array( 'themes/parent/functions.php' ) === listed(), 'not accepted, listed' );
	ok( 'wordpress_org_theme_from_other_host' === ( last_decision()['decision'] ?? '' ) && 'evil.example' === last_decision()['requested_host'], 'logged with the host it came from' );
	$fi->accept_changes( null, 'naveen' );
	wporg( array( 'other' ) ); // 'parent' is now a premium theme
	update_theme( $fi, 'parent', '<?php // premium parent 10.0', array( 'host' => 'vendor.example' ) );
	ok( array() === listed() && 'package_matched' === last_accept()['trust'] && 'vendor.example' === last_accept()['requested_host'], 'a premium theme from its vendor is accepted as package-matched, with the vendor host recorded' );
	wporg( array( 'parent', 'other' ) );

	echo "\nThe other theme's file, and expired runs\n";
	update_theme( $fi, 'parent', '<?php // parent 10.1', array( 'during' => function () use ( $child ) { file_put_contents( $child, '<?php // child, edited during the parent update' ); } ) );
	ok( array( 'themes/child/functions.php' ) === listed(), 'updating the parent accepts only the parent\'s file; the child edit is reported' );
	$fi->accept_changes( null, 'naveen' );
	$fi->before_update( true, array( 'theme' => 'parent' ) );
	$run = $GLOBALS['state']['integrity_update_run'];
	$run['started'] = time() - 2 * 3600;
	$run['packages']['parent'] = array( 'hash' => md5( '<?php // stale' ), 'version' => '1' );
	$run['hosts']['parent']    = 'downloads.wordpress.org'; // everything valid except the age
	$run['swept']              = true;
	$GLOBALS['state']['integrity_update_run'] = $run;
	file_put_contents( $parent, '<?php // stale' );
	$GLOBALS['state']['integrity_update_log'] = array();
	$fi->after_update( null, array( 'type' => 'theme', 'action' => 'update', 'themes' => array( 'parent' ) ) );
	ok( array( 'themes/parent/functions.php' ) === listed() && 'accepted' !== ( last_decision()['decision'] ?? '' ), 'an expired run (started hours ago) accepts nothing, even with a matching package hash and host' );
	$fi->accept_changes( null, 'naveen' );
	file_put_contents( $parent, '<?php // no run at all' );
	$fi->after_update( null, array( 'type' => 'theme', 'action' => 'update', 'themes' => array( 'parent' ) ) );
	ok( array( 'themes/parent/functions.php' ) === listed(), 'completion with no recorded run accepts nothing' );
	$fi->accept_changes( null, 'naveen' );

	echo "\nBulk updates\n";
	$GLOBALS['queue'] = array();
	file_put_contents( $cfg, '<?php // bulk test' );
	$fi->before_update( true, array( 'plugin' => 'a' ) );
	$q = count( $GLOBALS['queue'] );
	$fi->before_update( true, array( 'plugin' => 'b' ) );
	$fi->before_update( true, array( 'plugin' => 'c' ) );
	ok( 1 === $q && 1 === count( $GLOBALS['queue'] ), 'three items in one bulk update: one sweep, the change logged once' );
	$fi->after_update( null, array( 'type' => 'plugin', 'action' => 'update', 'bulk' => true, 'plugins' => array( 'a', 'b', 'c' ) ) );
	ok( array( 'wp-config.php' ) === listed(), 'and the edit is still listed after the bulk update' );
	$fi->accept_changes( null, 'naveen' );

	echo "\nTheme switch\n";
	$GLOBALS['state']['integrity_accepted'] = array();
	$GLOBALS['template'] = 'other'; $GLOBALS['stylesheet'] = 'other';
	$fi->after_theme_switch();
	ok( array() === listed(), 'the newly active theme\'s functions.php is taken as it is, not reported as new' );
	ok( 'themes/other/functions.php' === ( last_accept()['path'] ?? '' ) && 'theme switch' === last_accept()['by'] && 'first_use' === last_accept()['trust'], 'recorded as accepted by the theme switch, trust "first_use"' );
	file_put_contents( $other, '<?php // other theme, edited' );
	$fi->sweep();
	ok( array( 'themes/other/functions.php' ) === listed(), 'later edits to it are reported' );
	$fi->accept_changes( null, 'naveen' );
	ok( 'owner_accepted' === last_accept()['trust'], 'an owner\'s acceptance is recorded with trust "owner_accepted"' );
	$GLOBALS['template'] = 'parent'; $GLOBALS['stylesheet'] = 'child';

	echo "\nUpgrade to 0.2.27: the child theme is adopted, not reported\n";
	$base = $GLOBALS['state']['integrity_baseline'];
	unset( $base[ $child ] );
	$GLOBALS['state']['integrity_baseline'] = $base;
	$n = $fi->adopt_missing_theme_files( 'SecureLite 0.2.27 update (child theme now watched)' );
	$fi->sweep();
	ok( 1 === $n && ! in_array( 'themes/child/functions.php', listed(), true ), 'a child theme with no snapshot yet is taken as it is (same trust as on install)' );
	ok( 0 === $fi->adopt_missing_theme_files( 'again' ), 'running it again does nothing' );

	exec( 'rm -rf ' . escapeshellarg( $tmp ) );
	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
