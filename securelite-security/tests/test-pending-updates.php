<?php
/**
 * "Updates waiting" advisory (0.2.24): counts what WordPress's own update
 * check offers, only for what is still installed and still older.
 *
 * Plain PHP, no WordPress. Run: php tests/test-pending-updates.php
 */

namespace {
	define( 'ABSPATH', __DIR__ . '/' );
	function _n( $a, $b, $n, $d = null ) { return 1 === $n ? $a : $b; }
	function __( $s, $d = null ) { return $s; }
}

namespace SecureLite {
	class State {
		public static function get( $k, $d = null ) { return $d; }
		public static function set( $k, $v ) {}
	}
}

namespace {
	require __DIR__ . '/../includes/class-posture.php';
	use SecureLite\Posture;

	$pass = 0; $fail = 0;
	function ok( $c, $l ) {
		global $pass, $fail;
		if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; }
	}
	function offer( $v ) { $o = new stdClass(); $o->new_version = $v; return $o; }
	function tx( array $response ) { $t = new stdClass(); $t->response = $response; return $t; }
	function core( $current, $response = 'upgrade' ) { $u = new stdClass(); $u->response = $response; $u->current = $current; $t = new stdClass(); $t->updates = array( $u ); return $t; }

	$plugins = array(
		'elementor/elementor.php'       => array( 'Name' => 'Elementor', 'Version' => '3.20.0' ),
		'woocommerce/woocommerce.php'   => array( 'Name' => 'WooCommerce', 'Version' => '9.1.0' ),
		'wordpress-seo/wp-seo.php'      => array( 'Name' => 'Yoast SEO', 'Version' => '23.0' ),
		'akismet/akismet.php'           => array( 'Name' => 'Akismet', 'Version' => '5.3' ),
		'contact-form-7/wp-contact.php' => array( 'Name' => 'Contact Form 7', 'Version' => '5.9' ),
	);
	$themes = array(
		'astra'           => array( 'Name' => 'Astra', 'Version' => '4.6.0' ),
		'twentytwentyfour' => array( 'Name' => 'Twenty Twenty-Four', 'Version' => '1.2' ),
	);

	echo "\nPlugins\n";
	$r = Posture::pending_updates(
		$plugins,
		tx( array(
			'elementor/elementor.php'     => offer( '3.21.0' ),
			'woocommerce/woocommerce.php' => offer( '9.2.0' ),
			'deleted-plugin/x.php'        => offer( '2.0' ),
			'akismet/akismet.php'         => offer( '5.3' ),
		) ),
		$themes, false, false, '6.9'
	);
	ok( array( 'Elementor', 'WooCommerce' ) === $r['plugins'], 'counts installed plugins with a newer version offered, by name' );
	ok( ! in_array( 'deleted-plugin/x.php', $r['plugins'], true ), 'a plugin deleted since WordPress checked is not counted' );
	ok( ! in_array( 'Akismet', $r['plugins'], true ), 'a plugin already at the offered version (updated by FTP) is not counted' );

	$r = Posture::pending_updates( $plugins, false, $themes, false, false, '6.9' );
	ok( array() === $r['plugins'] && array() === $r['themes'] && '' === $r['core'], 'before WordPress has ever checked, nothing is reported' );

	$r = Posture::pending_updates( $plugins, tx( array( 'elementor/elementor.php' => array( 'new_version' => '3.21.0' ) ) ), $themes, false, false, '6.9' );
	ok( array( 'Elementor' ) === $r['plugins'], 'an offer stored as an array is read too' );

	echo "\nThemes\n";
	$r = Posture::pending_updates( $plugins, false, $themes, tx( array( 'astra' => array( 'new_version' => '4.7.0' ), 'gone' => array( 'new_version' => '1.0' ) ) ), false, '6.9' );
	ok( array( 'Astra' ) === $r['themes'], 'counts installed themes with an update, by name' );

	echo "\nWordPress core\n";
	$r = Posture::pending_updates( $plugins, false, $themes, false, core( '7.1' ), '7.0' );
	ok( '7.1' === $r['core'], 'a newer WordPress is reported with its version' );
	$r = Posture::pending_updates( $plugins, false, $themes, false, core( '7.1', 'latest' ), '7.1' );
	ok( '' === $r['core'], 'an up-to-date WordPress reports nothing' );
	$r = Posture::pending_updates( $plugins, false, $themes, false, core( '7.1' ), '7.1' );
	ok( '' === $r['core'], 'a stale offer for the version already running is ignored' );

	echo "\nNames\n";
	ok( 'Elementor, WooCommerce' === Posture::name_list( array( 'Elementor', 'WooCommerce' ) ), 'two names are listed' );
	ok( 'A, B, C and 2 more' === Posture::name_list( array( 'A', 'B', 'C', 'D', 'E' ) ), 'a long list is shortened to three and a count' );

	echo "\n$pass passed, $fail failed\n";
	exit( $fail ? 1 : 0 );
}
