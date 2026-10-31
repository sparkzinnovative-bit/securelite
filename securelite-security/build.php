<?php
/**
 * SecureLite release builder.
 *
 *   php build.php            build dist/securelite-security-<version>.zip
 *   php build.php --keep     also leave the staging folder for inspection
 *
 * Why this exists rather than `zip -r`:
 *
 * The repository contains three things that must never reach a user, and two
 * of them would fail wordpress.org review on sight —
 *
 *   securelite-test.php          a working attack harness (--url= any target)
 *   tests/                       harnesses that stub WordPress
 *   includes/class-rest-client.php   the retired cloud transport, in a plugin
 *                                whose readme says "External Services: None"
 *
 * `.distignore` only excludes them if the build tool reads it. A hand-made zip
 * does not, and the mistake is silent. So this script builds from .distignore
 * AND THEN RE-OPENS THE FINISHED ZIP and fails loudly if anything on the
 * denylist is inside it. The check runs against the artefact, not against what
 * we intended to put in the artefact — that distinction is the whole point.
 *
 * It also refuses to build when the three places the version number lives have
 * drifted apart, which is the other classic release bug.
 *
 * Exit code 0 = shippable. Anything else = do not upload.
 *
 * @package SecureLite
 */

const SLUG = 'securelite-security';

/**
 * Paths that must NEVER appear in a release, whatever .distignore happens to
 * say today. Checked against the built zip. Matched as a path prefix or an
 * exact path, relative to the plugin folder.
 */
const NEVER_SHIP = array(
	'securelite-test.php',
	'tests/',
	'includes/class-rest-client.php',
	'build.php',
	'.git',
	'.github',
	'.distignore',
	'.env',
	'node_modules/',
);

/** Files without which the plugin is not a plugin. */
const MUST_SHIP = array(
	'securelite-security.php',
	'readme.txt',
	'uninstall.php',
	'includes/helpers.php',
	'admin/css/admin.css',
);

/** Functions that should not survive into a release build. */
const DEBUG_CALLS = array( 'var_dump', 'print_r', 'error_log', 'phpinfo', 'eval' );

/* ------------------------------------------------------------------ setup */

$root  = __DIR__;
$keep  = in_array( '--keep', $argv, true );
$fail  = array();
$warn  = array();

function line( $s = '' ) {
	echo $s . PHP_EOL;
}

function step( $s ) {
	line();
	line( '── ' . $s );
}

if ( ! class_exists( 'ZipArchive' ) ) {
	line( 'FATAL: the zip extension is not enabled in this PHP build.' );
	line( 'Enable extension=zip in php.ini (XAMPP ships it, usually commented out).' );
	exit( 2 );
}

/* ---------------------------------------------------------------- version */

step( 'Version' );

$main_src   = (string) file_get_contents( $root . '/' . SLUG . '.php' );
$readme_src = (string) file_get_contents( $root . '/readme.txt' );

preg_match( '/^\s*\*\s*Version:\s*(.+)$/mi', $main_src, $m1 );
preg_match( "/define\(\s*'SECURELITE_VERSION'\s*,\s*'([^']+)'/", $main_src, $m2 );
preg_match( '/^Stable tag:\s*(.+)$/mi', $readme_src, $m3 );

$header   = isset( $m1[1] ) ? trim( $m1[1] ) : '';
$constant = isset( $m2[1] ) ? trim( $m2[1] ) : '';
$stable   = isset( $m3[1] ) ? trim( $m3[1] ) : '';

line( '  plugin header   ' . ( '' === $header ? '(not found)' : $header ) );
line( '  SECURELITE_VERSION  ' . ( '' === $constant ? '(not found)' : $constant ) );
line( '  readme Stable tag   ' . ( '' === $stable ? '(not found)' : $stable ) );

if ( '' === $header || $header !== $constant || $header !== $stable ) {
	$fail[] = 'Version mismatch between the plugin header, SECURELITE_VERSION and readme.txt Stable tag.';
	$version = $header ? $header : '0.0.0';
} else {
	$version = $header;
	line( '  OK — all three agree on ' . $version );
}

// The changelog must mention the version being shipped, or users updating see
// nothing about what changed.
if ( false === strpos( $readme_src, '= ' . $version . ' =' ) ) {
	$fail[] = 'readme.txt has no changelog entry for ' . $version . '.';
}

// WordPress.org shows at most 5,000 words of the Changelog section and cuts
// off the rest (warning on the 0.2.31 import, 30 Oct 2026). Keep the readme to
// the recent versions and move older entries to changelog.txt.
if ( preg_match( '/==\s*Changelog\s*==(.*?)(?:==\s*Upgrade Notice\s*==|\z)/s', $readme_src, $mc ) ) {
	$cl_words = count( preg_split( '/\s+/', trim( $mc[1] ), -1, PREG_SPLIT_NO_EMPTY ) );
	line( '  changelog words      ' . $cl_words . ' (wordpress.org limit 5000)' );
	if ( $cl_words > 5000 ) {
		$fail[] = 'The readme.txt Changelog is ' . $cl_words . ' words; wordpress.org truncates at 5,000. Move the oldest versions to changelog.txt.';
	} elseif ( $cl_words > 4500 ) {
		$warn[] = 'The readme.txt Changelog is ' . $cl_words . ' words, close to the 5,000-word limit. Move the oldest versions to changelog.txt soon.';
	}
}

/* ------------------------------------------------------- readme sanity */

step( 'readme.txt' );

preg_match( '/^Tags:\s*(.+)$/mi', $readme_src, $mt );
$tags = isset( $mt[1] ) ? array_filter( array_map( 'trim', explode( ',', $mt[1] ) ) ) : array();
line( '  tags: ' . count( $tags ) . ' (' . implode( ', ', $tags ) . ')' );
if ( count( $tags ) > 5 ) {
	$fail[] = 'readme.txt lists ' . count( $tags ) . ' tags; wordpress.org uses only the first 5 and flags more.';
}

foreach ( array( 'Contributors', 'Requires at least', 'Tested up to', 'Requires PHP', 'License' ) as $field ) {
	if ( ! preg_match( '/^' . preg_quote( $field, '/' ) . ':\s*\S/mi', $readme_src ) ) {
		$fail[] = 'readme.txt is missing the "' . $field . '" header.';
	}
}

// A short description over 150 characters is silently truncated in the directory.
if ( preg_match( '/^License URI:.*$\s*\n\s*\n(.+)$/mi', $readme_src, $ms ) ) {
	$len = strlen( trim( $ms[1] ) );
	line( '  short description: ' . $len . ' chars' );
	if ( $len > 150 ) {
		$warn[] = 'The short description is ' . $len . ' characters; wordpress.org truncates at 150.';
	}
}

/* --------------------------------------------------------- .distignore */

step( 'Reading .distignore' );

$patterns = array();
foreach ( file( $root . '/.distignore', FILE_IGNORE_NEW_LINES ) as $raw ) {
	$p = trim( $raw );
	if ( '' === $p || 0 === strpos( $p, '#' ) ) {
		continue;
	}
	$patterns[] = $p;
}
line( '  ' . count( $patterns ) . ' patterns' );

/**
 * Does this repo-relative path match a .distignore pattern?
 *
 * Supports the subset wp dist-archive actually uses: a leading slash anchors to
 * the plugin root, a trailing slash or a bare directory name excludes the whole
 * subtree, and * globs are matched against the basename.
 *
 * @param string $rel      Path relative to the plugin root, forward slashes.
 * @param array  $patterns Patterns.
 * @return bool
 */
function excluded( $rel, array $patterns ) {
	$base = basename( $rel );

	foreach ( $patterns as $p ) {
		$anchored = ( '/' === $p[0] );
		$clean    = trim( $p, '/' );

		if ( '' === $clean ) {
			continue;
		}

		if ( false !== strpos( $clean, '*' ) ) {
			if ( fnmatch( $clean, $base ) || fnmatch( $clean, $rel ) ) {
				return true;
			}
			continue;
		}

		if ( $anchored ) {
			if ( $rel === $clean || 0 === strpos( $rel, $clean . '/' ) ) {
				return true;
			}
			continue;
		}

		// Unanchored: match the whole path, any path segment, or a subtree.
		if ( $rel === $clean || $base === $clean || false !== strpos( '/' . $rel, '/' . $clean . '/' ) ) {
			return true;
		}
	}

	return false;
}

/* ------------------------------------------------------------- staging */

step( 'Staging' );

$dist  = $root . '/dist';
$stage = $dist . '/.stage';

if ( is_dir( $stage ) ) {
	rrmdir( $stage );
}
@mkdir( $stage . '/' . SLUG, 0777, true );

$included = array();
$skipped  = 0;

$it = new RecursiveIteratorIterator(
	new RecursiveDirectoryIterator( $root, FilesystemIterator::SKIP_DOTS ),
	RecursiveIteratorIterator::SELF_FIRST
);

foreach ( $it as $path => $info ) {
	$rel = str_replace( '\\', '/', substr( $path, strlen( $root ) + 1 ) );

	// Never walk into our own output, and never ship the builder — belt and
	// braces alongside the .distignore entry, because this one must not depend
	// on a config file being right.
	if ( 'dist' === $rel || 0 === strpos( $rel, 'dist/' ) || 'build.php' === $rel ) {
		continue;
	}

	if ( excluded( $rel, $patterns ) ) {
		$skipped++;
		continue;
	}

	$dest = $stage . '/' . SLUG . '/' . $rel;

	if ( $info->isDir() ) {
		@mkdir( $dest, 0777, true );
		continue;
	}

	@mkdir( dirname( $dest ), 0777, true );
	copy( $path, $dest );
	$included[] = $rel;
}

sort( $included );
line( '  ' . count( $included ) . ' files staged, ' . $skipped . ' excluded' );

/* ------------------------------------------------------------- linting */

step( 'Linting shipped PHP' );

$php      = PHP_BINARY;
$lint_bad = 0;
$phpcount = 0;

foreach ( $included as $rel ) {
	if ( 'php' !== strtolower( pathinfo( $rel, PATHINFO_EXTENSION ) ) ) {
		continue;
	}
	$phpcount++;
	$file = $stage . '/' . SLUG . '/' . $rel;
	exec( escapeshellarg( $php ) . ' -l ' . escapeshellarg( $file ) . ' 2>&1', $out, $code );
	if ( 0 !== $code ) {
		$fail[] = 'Syntax error in ' . $rel . ': ' . trim( implode( ' ', $out ) );
		$lint_bad++;
	}
	$out = array();

	$src = (string) file_get_contents( $file );

	// A UTF-8 BOM before <?php sends bytes to the browser and breaks headers.
	if ( "\xEF\xBB\xBF" === substr( $src, 0, 3 ) ) {
		$fail[] = $rel . ' starts with a UTF-8 BOM.';
	}

	foreach ( risky_calls( $src ) as $fn ) {
		if ( 'eval' === $fn ) {
			$fail[] = $rel . ' calls eval() — wordpress.org rejects this.';
		} else {
			$warn[] = $rel . ' calls ' . $fn . '().';
		}
	}
}

line( '  ' . $phpcount . ' PHP files checked, ' . $lint_bad . ' with syntax errors' );

/* ------------------------------------------------------------ the zip */

step( 'Building the zip' );

@mkdir( $dist, 0777, true );
$zip_path = $dist . '/' . SLUG . '-' . $version . '.zip';
@unlink( $zip_path );

$zip = new ZipArchive();
if ( true !== $zip->open( $zip_path, ZipArchive::CREATE ) ) {
	line( 'FATAL: could not create ' . $zip_path );
	exit( 2 );
}

foreach ( $included as $rel ) {
	$zip->addFile( $stage . '/' . SLUG . '/' . $rel, SLUG . '/' . $rel );
}
$zip->close();

line( '  ' . $zip_path );
line( '  ' . number_format( filesize( $zip_path ) / 1024, 1 ) . ' KB' );

/* ------------------------------------------- verify the ARTEFACT itself */

step( 'Verifying the built zip' );

$zip = new ZipArchive();
if ( true !== $zip->open( $zip_path ) ) {
	line( 'FATAL: could not reopen the zip to verify it.' );
	exit( 2 );
}

$inside = array();
for ( $i = 0; $i < $zip->numFiles; $i++ ) {
	$name = $zip->getNameIndex( $i );
	// Strip the SLUG/ wrapper so paths compare against the lists above.
	$inside[] = ( 0 === strpos( $name, SLUG . '/' ) ) ? substr( $name, strlen( SLUG ) + 1 ) : $name;
}
$zip->close();

line( '  ' . count( $inside ) . ' entries' );

foreach ( NEVER_SHIP as $bad ) {
	$hit = array();
	foreach ( $inside as $rel ) {
		if ( '/' === substr( $bad, -1 ) ) {
			if ( 0 === strpos( $rel, $bad ) ) {
				$hit[] = $rel;
			}
		} elseif ( $rel === $bad || 0 === strpos( $rel, $bad . '/' ) ) {
			$hit[] = $rel;
		}
	}
	if ( $hit ) {
		$fail[] = 'SHIPPED SOMETHING IT MUST NOT: ' . implode( ', ', array_slice( $hit, 0, 5 ) )
			. ( count( $hit ) > 5 ? ' (+' . ( count( $hit ) - 5 ) . ' more)' : '' );
	}
}

foreach ( MUST_SHIP as $need ) {
	if ( ! in_array( $need, $inside, true ) ) {
		$fail[] = 'Missing from the build: ' . $need;
	}
}

// Nothing in the zip should reference the test harness or the retired client.
$zip = new ZipArchive();
$zip->open( $zip_path );
for ( $i = 0; $i < $zip->numFiles; $i++ ) {
	$name = $zip->getNameIndex( $i );
	if ( 'php' !== strtolower( pathinfo( $name, PATHINFO_EXTENSION ) ) ) {
		continue;
	}
	$body = (string) $zip->getFromIndex( $i );
	if ( preg_match( '/\bRest_Client\b/', $body ) ) {
		$fail[] = $name . ' references Rest_Client, but class-rest-client.php is not shipped.';
	}
}
$zip->close();

if ( ! $keep ) {
	rrmdir( $stage );
}

/* ------------------------------------------------------------- verdict */

line();
line( str_repeat( '=', 60 ) );

foreach ( $warn as $w ) {
	line( 'WARN  ' . $w );
}

if ( $fail ) {
	foreach ( $fail as $f ) {
		line( 'FAIL  ' . $f );
	}
	line();
	line( 'DO NOT UPLOAD. ' . count( $fail ) . ' problem(s).' );
	exit( 1 );
}

line( 'PASS — ' . SLUG . ' ' . $version . ' is shippable.' );
line();
line( 'Next: install ' . basename( $zip_path ) . ' on a CLEAN WordPress with no other' );
line( 'security plugin, activate it, and run Attack Simulation. A zip that builds' );
line( 'is not a plugin that works.' );
exit( 0 );

/* ----------------------------------------------------------------- util */

/**
 * Which risky functions does this file actually CALL?
 *
 * Done with PHP's own tokenizer rather than a regex, because a security plugin
 * is full of the string "eval(" without ever calling it — the malware scanner
 * carries it as a signature and Attack Simulation plants it inside a decoy. A
 * regex flags all of those, and a check that cries wolf is a check people learn
 * to skip. The tokenizer knows a language construct from a string literal.
 *
 * @param string $src PHP source.
 * @return string[] Unique function names actually invoked.
 */
function risky_calls( $src ) {
	$tokens = @token_get_all( $src );
	$found  = array();
	$count  = count( $tokens );

	for ( $i = 0; $i < $count; $i++ ) {
		$t = $tokens[ $i ];

		if ( ! is_array( $t ) ) {
			continue;
		}

		// eval is a language construct with its own token — unambiguous.
		if ( T_EVAL === $t[0] ) {
			$found['eval'] = true;
			continue;
		}

		if ( T_STRING !== $t[0] ) {
			continue;
		}

		$name = strtolower( $t[1] );
		if ( ! in_array( $name, DEBUG_CALLS, true ) || 'eval' === $name ) {
			continue;
		}

		// Must be followed by "(" to be a call.
		$j = $i + 1;
		while ( $j < $count && is_array( $tokens[ $j ] ) && T_WHITESPACE === $tokens[ $j ][0] ) {
			$j++;
		}
		if ( $j >= $count || '(' !== $tokens[ $j ] ) {
			continue;
		}

		// Not a method call, static call, or a function being declared.
		$k = $i - 1;
		while ( $k >= 0 && is_array( $tokens[ $k ] ) && T_WHITESPACE === $tokens[ $k ][0] ) {
			$k--;
		}
		if ( $k >= 0 && is_array( $tokens[ $k ] )
			&& in_array( $tokens[ $k ][0], array( T_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION ), true ) ) {
			continue;
		}

		$found[ $name ] = true;
	}

	return array_keys( $found );
}

function rrmdir( $dir ) {
	if ( ! is_dir( $dir ) ) {
		return;
	}
	$items = new RecursiveIteratorIterator(
		new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ),
		RecursiveIteratorIterator::CHILD_FIRST
	);
	foreach ( $items as $item ) {
		$item->isDir() ? @rmdir( $item->getPathname() ) : @unlink( $item->getPathname() );
	}
	@rmdir( $dir );
}
