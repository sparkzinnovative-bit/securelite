<?php
/**
 * PHP security-fix check (0.2.23): PHP2Shell, CVE-2026-109618 / 109619.
 *
 * Plain PHP, no WordPress. Run: php tests/test-php-advisory.php
 */
define( 'ABSPATH', __DIR__ . '/' );
function __( $s, $d = null ) { return $s; }
function sanitize_key( $s ) { return strtolower( preg_replace( '/[^a-z0-9_\-]/i', '', (string) $s ) ); }
require __DIR__ . '/../includes/class-posture.php';
use SecureLite\Posture;

$pass = 0; $fail = 0;
function ok( $c, $l ) { global $pass, $fail; if ( $c ) { $pass++; echo "  PASS  $l\n"; } else { $fail++; echo "  FAIL  $l\n"; } }
$f = function ( $v ) { return Posture::php_advisory_findings( $v ); };

echo "\nMissing the fix\n";
$r = $f( '8.3.35' );
ok( 1 === count( $r ) && false !== strpos( $r[0]['message'], 'PHP2Shell' ) && false !== strpos( $r[0]['fix'], '8.3.36' ), '8.3.35 (theculturefactorindia.com on 22 Oct): flagged, asks for 8.3.36' );
ok( 1 === count( $f( '8.2.34' ) ) && 1 === count( $f( '8.4.26' ) ) && 1 === count( $f( '8.5.11' ) ), '8.2.34, 8.4.26, 8.5.11: flagged' );
ok( false !== strpos( $r[0]['message'], 'may be missing' ) && false !== strpos( $r[0]['fix'], 'confirm' ), 'worded as "may be missing" and "ask your host to confirm" — hosts backport fixes without changing the number' );
ok( false !== strpos( $r[0]['message'], 'No WordPress plugin can block it' ), 'says plainly that no plugin, SecureLite included, can block it' );

echo "\nHas the fix\n";
ok( array() === $f( '8.3.36' ) && array() === $f( '8.2.35' ) && array() === $f( '8.4.27' ) && array() === $f( '8.5.12' ) && array() === $f( '8.4.30' ), 'the fixed versions and later: nothing' );
ok( array() === $f( '8.6.0' ), 'a newer line than the list: nothing' );
ok( array() === $f( '8.3.36-1ubuntu1' ) && 1 === count( $f( '8.3.35-1+deb12u1' ) ), 'distribution suffixes are read correctly' );

echo "\nOlder than any fixed line\n";
$r = $f( '8.1.30' );
ok( 1 === count( $r ) && false !== strpos( $r[0]['message'], 'no longer gets security fixes' ) && false !== strpos( $r[0]['message'], '8.2' ), '8.1: says PHP itself fixed only 8.2 and newer, ask the host' );
ok( 1 === count( $f( '7.4.33' ) ), '7.4: the same' );

echo "\nNothing to read\n";
ok( array() === $f( 'garbage' ) && array() === $f( '' ), 'an unreadable version: nothing' );

echo "\nOn the security score page\n";
$src = file_get_contents( __DIR__ . '/../includes/class-posture.php' );
ok( false !== strpos( $src, "\$this->finding( \$f['id'], 2, \$f['message'], \$f['fix'], false )" ) && false !== strpos( $src, "\$row['urgent'] = true;" ), 'shown as critical and first, but not taken off the score (the host may already have patched it)' );
$dash = file_get_contents( __DIR__ . '/../admin/views/dashboard.php' );
ok( false !== strpos( $dash, "Needs your host" ) && strpos( $dash, "sl_urgent ) :" ) < strpos( $dash, "'Posture findings'" ), 'the dashboard shows it in its own "Needs your host" card, above everything else' );
ok( false !== strpos( $src, "! \$php_fix && version_compare( PHP_VERSION, self::PHP_RECOMMENDED" ), 'replaces, rather than repeats, the general "behind the recommended version" note' );

echo "\n$pass passed, $fail failed\n";
exit( $fail ? 1 : 0 );
