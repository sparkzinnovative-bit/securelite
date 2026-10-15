<?php
/**
 * Static guard for the two WordPress.org review findings of 12 Oct 2026
 * (review R securelite-security/naveenfriendly/29Sep26/T4):
 *
 *  1. Locations come from WordPress functions (via SecureLite\Paths), never from
 *     ABSPATH / WP_CONTENT_DIR / WP_PLUGIN_DIR / WPMU_PLUGIN_DIR / *_URL.
 *     ABSPATH is allowed only to include WordPress's own core files.
 *  2. Nothing writes files except Hardening::write_config() (wp-config.php, on
 *     an explicit admin action). No .htaccess or other server configuration.
 *
 * Reads the shipped source with PHP's tokenizer, so comments and strings do
 * not count:
 *   php tests/test-wporg-guidelines.php
 */

$root    = dirname( __DIR__ );
$skip    = array( 'tests', 'dist', 'build.php', 'securelite-test.php', 'includes/class-rest-client.php' );
$pass    = 0;
$fail    = 0;
$files   = array();
$it      = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $root, FilesystemIterator::SKIP_DOTS ) );
foreach ( $it as $f ) {
	$rel = ltrim( str_replace( '\\', '/', substr( $f->getPathname(), strlen( $root ) ) ), '/' );
	if ( 'php' !== strtolower( $f->getExtension() ) || 0 === strpos( $rel, '.git/' ) ) {
		continue;
	}
	foreach ( $skip as $s ) {
		if ( $rel === $s || 0 === strpos( $rel, $s . '/' ) ) {
			continue 2;
		}
	}
	$files[ $rel ] = (string) file_get_contents( $f->getPathname() );
}
ksort( $files );

function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }

/** Meaningful tokens only (no whitespace or comments), as [id|null, text, line]. */
function code_tokens( $src ) {
	$out = array();
	foreach ( token_get_all( $src ) as $t ) {
		if ( is_array( $t ) ) {
			if ( in_array( $t[0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ), true ) ) {
				continue;
			}
			$out[] = array( $t[0], $t[1], $t[2] );
		} else {
			$out[] = array( null, $t, 0 );
		}
	}
	return $out;
}

$constants = array( 'WP_CONTENT_DIR', 'WP_CONTENT_URL', 'WP_PLUGIN_DIR', 'WP_PLUGIN_URL', 'WPMU_PLUGIN_DIR', 'WPMU_PLUGIN_URL', 'UPLOADS', 'WPINC' );
$writers   = array( 'file_put_contents', 'fopen', 'fwrite', 'fputs', 'copy', 'rename', 'touch', 'symlink', 'link', 'tempnam', 'insert_with_markers', 'save_mod_rewrite_rules', 'wp_mkdir_p', 'mkdir', 'put_contents', 'WP_Filesystem' );

$abs_bad   = array();
$const_bad = array();
$write_bad = array();
$writes_ok = 0;

foreach ( $files as $rel => $src ) {
	$tok = code_tokens( $src );
	$n   = count( $tok );
	for ( $i = 0; $i < $n; $i++ ) {
		list( $id, $text, $line ) = $tok[ $i ];
		if ( T_STRING !== $id && ( ! defined( 'T_NAME_FULLY_QUALIFIED' ) || T_NAME_FULLY_QUALIFIED !== $id ) ) {
			continue;
		}
		$name = ltrim( $text, '\\' );
		$prev = $i > 0 ? $tok[ $i - 1 ][1] : '';
		$next = $i + 1 < $n ? $tok[ $i + 1 ][1] : '';

		if ( in_array( $name, $constants, true ) && '->' !== $prev && '::' !== $prev ) {
			$const_bad[] = "$rel:$line $name";
		}

		if ( 'ABSPATH' === $name ) {
			// Allowed: defined( 'ABSPATH' ) is a string, not this token. So the only
			// legal shape is  require(_once) ABSPATH . 'wp-admin/includes/x.php'  or
			// 'wp-login.php' — including WordPress's own files.
			$req  = $i > 0 && in_array( $tok[ $i - 1 ][0], array( T_REQUIRE, T_REQUIRE_ONCE, T_INCLUDE, T_INCLUDE_ONCE ), true );
			$path = ( '.' === $next && isset( $tok[ $i + 2 ] ) && T_CONSTANT_ENCAPSED_STRING === $tok[ $i + 2 ][0] ) ? trim( $tok[ $i + 2 ][1], '\'"' ) : '';
			$core = (bool) preg_match( '#^(wp-admin/includes/[a-z0-9-]+\.php|wp-login\.php)$#', $path );
			if ( ! $req || ! $core ) {
				$abs_bad[] = "$rel:$line";
			}
		}

		if ( in_array( $name, $writers, true ) && '(' === $next && 'function' !== $prev ) {
			if ( 'includes/class-hardening.php' === $rel && 'file_put_contents' === $name ) {
				++$writes_ok; // write_config(): wp-config.php, and putting it back on failure.
				continue;
			}
			$write_bad[] = "$rel:$line $name()";
		}
	}
}

echo "\nLocations are resolved through WordPress functions\n";
ok( count( $files ) > 20, 'scanned ' . count( $files ) . ' shipped PHP files' );
ok( empty( $const_bad ), 'no WP_CONTENT_DIR / WP_PLUGIN_DIR / WPMU_PLUGIN_DIR / *_URL constants' . ( $const_bad ? ': ' . implode( ', ', $const_bad ) : '' ) );
ok( empty( $abs_bad ), 'ABSPATH only to include WordPress core files' . ( $abs_bad ? ': ' . implode( ', ', $abs_bad ) : '' ) );
ok( ! preg_match( "#'wp-content/(plugins|uploads|themes|mu-plugins)#", implode( "\n", array_diff_key( $files, array( 'includes/class-core-integrity.php' => 1 ) ) ) ), 'no hard-coded wp-content/... folder strings' );

echo "\nNo files are written except wp-config.php\n";
ok( empty( $write_bad ), 'no other file-writing calls' . ( $write_bad ? ': ' . implode( ', ', $write_bad ) : '' ) );
ok( 2 === $writes_ok, 'exactly the two writes in Hardening::write_config() (write, restore on failure)' );
ok( false === stripos( implode( "\n", $files ), 'insert_with_markers' ), 'insert_with_markers() is not used anywhere' );

echo "\n$pass passed, $fail failed\n";
exit( $fail ? 1 : 0 );
