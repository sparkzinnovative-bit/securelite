<?php
/**
 * QR encoder. The expected fingerprints below are of symbols that were
 * checked, when this test was written, to be identical module-for-module to
 * the python-qrcode reference encoder and to decode with ZXing:
 *   php tests/test-qr.php
 */

define( 'ABSPATH', __DIR__ . '/' );
require __DIR__ . '/../includes/class-qr.php';

use SecureLite\QR;

$pass = 0;
$fail = 0;
function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }

echo "\nSymbols match the verified reference output\n";
$known = array(
	array( 'f', 21, '80812556cfceff7ef73e528710942f7f' ),
	array( 'https://example.test/', 25, '47e7ebb93431f75150b11b10ee2b6b34' ),
	array( 'otpauth://totp/Riverside%20Studio:admin?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Riverside%20Studio', 41, 'b373985c47770ee81364290a0f2ef5ae' ),
	array( str_repeat( 'x', 200 ), 57, '50d03255ee49f014cbc8b0b57938b6fb' ),
	array( str_repeat( 'y', 412 ), 77, 'ecdc5e04bd91bc28d3090c17cf9486bd' ),
);
foreach ( $known as $k ) {
	$m = QR::matrix( $k[0] );
	ok( is_array( $m ) && $k[1] === count( $m ) && $k[2] === md5( json_encode( $m ) ), strlen( $k[0] ) . ' bytes -> ' . $k[1] . 'x' . $k[1] . ', as verified' );
}

echo "\nLimits and output\n";
ok( null === QR::matrix( str_repeat( 'z', 413 ) ), 'text too long for version 15 returns null rather than a broken code' );
ok( '' === QR::svg( str_repeat( 'z', 413 ) ), 'and svg() returns an empty string' );
$svg = QR::svg( 'otpauth://totp/x?secret=ABC', 4 );
ok( 0 === strpos( $svg, '<svg xmlns="http://www.w3.org/2000/svg"' ), 'svg() returns an SVG document' );
$n   = count( QR::matrix( 'otpauth://totp/x?secret=ABC' ) );
ok( false !== strpos( $svg, 'width="' . ( ( $n + 8 ) * 4 ) . '"' ) && false !== strpos( $svg, 'viewBox="0 0 ' . ( $n + 8 ) ), 'with a four-module quiet zone at the requested scale' );
ok( false === strpos( $svg, '<script' ) && false === strpos( $svg, 'href' ), 'and nothing but shapes in it' );
$m = QR::matrix( 'otpauth://totp/x?secret=ABC' );
ok( $m[0][0] && $m[0][6] && ! $m[1][1] && $m[3][3], 'finder pattern in the top-left corner' );

echo "\n$pass passed, $fail failed\n";
exit( $fail ? 1 : 0 );
