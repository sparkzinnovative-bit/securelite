<?php
/**
 * Config_Shape — what a change to wp-config.php actually changed, without
 * keeping a copy of the file.
 *
 * Until 0.2.31 the watched-file alert could only say "wp-config.php modified
 * on 30 Oct, 03:21". The owner then had to open the file and guess. SecureLite
 * cannot keep a copy to compare with: the file holds the database password and
 * the security keys, and WordPress.org rightly refused copies of it (review
 * round 2, 0.2.10).
 *
 * So it keeps the file's shape instead: the NAME of every define(), every
 * include/require target, every variable assigned, and a count of calls that
 * normal wp-config files never make (eval, base64_decode, shell functions).
 * Values are kept only as a short keyed fingerprint (HMAC with a random key
 * held by this site, 8 hex characters), enough to say "the value of WP_DEBUG
 * changed" and useless for recovering a password. Include targets are kept as
 * written, because they are paths, not secrets, and they are exactly what an
 * attacker adds ("@include __DIR__ . '/wp-content/uploads/favicon.ico';").
 *
 * The summary is a hint for where to look, never a verdict: the alert still
 * stands until the owner reviews the file.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Config_Shape {

	/** Format version of a stored shape. */
	const VERSION = 1;

	/** Calls a normal wp-config.php does not make. */
	const RISKY_CALLS = array(
		'base64_decode', 'gzinflate', 'gzuncompress', 'gzdecode', 'str_rot13', 'hex2bin', 'assert',
		'system', 'exec', 'shell_exec', 'passthru', 'popen', 'proc_open', 'pcntl_exec',
		'create_function', 'call_user_func', 'call_user_func_array',
		'file_get_contents', 'file_put_contents', 'fopen', 'fwrite', 'curl_exec', 'fsockopen',
		'preg_replace', 'unserialize', 'move_uploaded_file',
	);

	/** Names listed per line before "and N more". */
	const NAMES_MAX = 6;

	/**
	 * Shape of a wp-config.php source.
	 *
	 * @param string $code PHP source.
	 * @return array|null Null when the tokenizer is unavailable.
	 */
	public static function of( $code ) {
		if ( ! function_exists( 'token_get_all' ) ) {
			return null;
		}
		$t = array();
		foreach ( @token_get_all( (string) $code ) as $tok ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors -- a broken file still gets a shape.
			if ( is_array( $tok ) ) {
				if ( in_array( $tok[0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ), true ) ) {
					continue;
				}
				$t[] = array( $tok[0], $tok[1] );
			} else {
				$t[] = array( 0, $tok );
			}
		}

		$items = array();
		$calls = array();
		$tags  = 0;
		$code  = '';
		$n     = count( $t );
		$put   = function ( $key, $fp ) use ( &$items ) {
			$k = $key;
			for ( $i = 2; isset( $items[ $k ] ); $i++ ) {
				$k = $key . '#' . $i;
			}
			$items[ $k ] = $fp;
		};

		for ( $i = 0; $i < $n; $i++ ) {
			list( $id, $text ) = $t[ $i ];
			$code             .= $text . ' ';
			$next              = isset( $t[ $i + 1 ] ) ? $t[ $i + 1 ][1] : '';
			$lower             = strtolower( $text );

			if ( T_OPEN_TAG === $id || ( defined( 'T_OPEN_TAG_WITH_ECHO' ) && T_OPEN_TAG_WITH_ECHO === $id ) ) {
				++$tags;
			} elseif ( T_INLINE_HTML === $id && '' !== trim( $text ) ) {
				$put( 'html', self::fp( $text ) );
			} elseif ( T_STRING === $id && 'define' === $lower && '(' === $next ) {
				$close = self::close( $t, $i + 1 );
				$args  = array_slice( $t, $i + 2, max( 0, $close - $i - 2 ) );
				$name  = ( isset( $args[0] ) && T_CONSTANT_ENCAPSED_STRING === $args[0][0] ) ? trim( $args[0][1], '\'"' ) : '(computed name)';
				$value = '';
				$depth = 0;
				$after = false;
				foreach ( $args as $a ) {
					if ( $after ) {
						$value .= $a[1] . ' ';
					} elseif ( '(' === $a[1] || '[' === $a[1] ) {
						++$depth;
					} elseif ( ')' === $a[1] || ']' === $a[1] ) {
						--$depth;
					} elseif ( ',' === $a[1] && 0 === $depth ) {
						$after = true;
					}
				}
				$put( 'define:' . $name, self::fp( $value ) );
			} elseif ( in_array( $id, array( T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE ), true ) ) {
				$target = '';
				for ( $j = $i + 1; $j < $n && ';' !== $t[ $j ][1] && T_CLOSE_TAG !== $t[ $j ][0]; $j++ ) {
					$target .= $t[ $j ][1] . ' ';
				}
				$put( 'include:' . $lower . ' ' . self::squash( $target ), '' );
			} elseif ( T_EVAL === $id ) {
				$calls['eval'] = ( isset( $calls['eval'] ) ? $calls['eval'] : 0 ) + 1;
			} elseif ( T_STRING === $id && '(' === $next && in_array( $lower, self::RISKY_CALLS, true ) ) {
				$calls[ $lower ] = ( isset( $calls[ $lower ] ) ? $calls[ $lower ] : 0 ) + 1;
			} elseif ( T_VARIABLE === $id && '(' === $next ) {
				$calls['$variable()'] = ( isset( $calls['$variable()'] ) ? $calls['$variable()'] : 0 ) + 1;
			} elseif ( '`' === $text ) {
				$calls['`shell`'] = ( isset( $calls['`shell`'] ) ? $calls['`shell`'] : 0 ) + 1;
				++$i; // Count a backtick pair once.
				while ( $i < $n && '`' !== $t[ $i ][1] ) {
					++$i;
				}
			} elseif ( T_VARIABLE === $id && '=' === $next ) {
				$value = '';
				for ( $j = $i + 2; $j < $n && ';' !== $t[ $j ][1]; $j++ ) {
					$value .= $t[ $j ][1] . ' ';
				}
				$put( 'var:' . $text, self::fp( $value ) );
			}
		}
		if ( $tags > 1 ) {
			$items['php_tags'] = (string) $tags;
		}

		return array(
			'v'     => self::VERSION,
			'items' => $items,
			'calls' => $calls,
			// Whole-file code fingerprint without comments and spacing: md5 of
			// the full code is safe to keep (the file hash is already kept).
			'code'  => md5( $code ),
		);
	}

	/**
	 * What changed between two shapes, in plain language.
	 *
	 * @param array|null $old Shape at the last approved state.
	 * @param array|null $new Shape now.
	 * @return array{lines:string[], warn:bool} Empty lines when unknown.
	 */
	public static function diff( $old, $new ) {
		$none = array(
			'lines' => array(),
			'warn'  => false,
		);
		if ( ! is_array( $old ) || ! is_array( $new ) || empty( $old['v'] ) || (int) $old['v'] !== (int) $new['v'] ) {
			return $none;
		}
		$a = (array) $old['items'];
		$b = (array) $new['items'];

		$added   = array( 'define' => array(), 'include' => array(), 'var' => array(), 'other' => array() );
		$removed = $added;
		$changed = $added;
		foreach ( $b as $k => $fp ) {
			$kind = self::kind( $k );
			if ( ! array_key_exists( $k, $a ) ) {
				$added[ $kind ][] = self::label( $k );
			} elseif ( (string) $a[ $k ] !== (string) $fp ) {
				$changed[ $kind ][] = self::label( $k );
			}
		}
		foreach ( $a as $k => $fp ) {
			if ( ! array_key_exists( $k, $b ) ) {
				$removed[ self::kind( $k ) ][] = self::label( $k );
			}
		}

		$lines = array();
		$warn  = false;
		if ( $added['define'] ) {
			/* translators: %s: setting names */
			$lines[] = sprintf( __( 'Added: %s', 'securelite-security' ), self::names( $added['define'] ) );
		}
		if ( $removed['define'] ) {
			/* translators: %s: setting names */
			$lines[] = sprintf( __( 'Removed: %s', 'securelite-security' ), self::names( $removed['define'] ) );
		}
		if ( $changed['define'] ) {
			/* translators: %s: setting names */
			$lines[] = sprintf( __( 'Value changed: %s', 'securelite-security' ), self::names( $changed['define'] ) );
		}
		foreach ( $added['include'] as $inc ) {
			/* translators: %s: the include line, e.g. include __DIR__ . '/x.php' */
			$lines[] = sprintf( __( 'Added a line that loads another file: %s', 'securelite-security' ), $inc );
			$warn    = true;
		}
		foreach ( $removed['include'] as $inc ) {
			/* translators: %s: the include line */
			$lines[] = sprintf( __( 'Removed a line that loaded another file: %s', 'securelite-security' ), $inc );
		}
		if ( $added['var'] ) {
			/* translators: %s: variable names */
			$lines[] = sprintf( __( 'Added code that sets: %s', 'securelite-security' ), self::names( $added['var'] ) );
			$warn    = true;
		}
		if ( $changed['var'] || $removed['var'] ) {
			/* translators: %s: variable names */
			$lines[] = sprintf( __( 'Changed or removed: %s', 'securelite-security' ), self::names( array_merge( $changed['var'], $removed['var'] ) ) );
		}
		if ( $added['other'] || $changed['other'] ) {
			$lines[] = __( 'Added text or an extra PHP block outside the normal settings', 'securelite-security' );
			$warn    = true;
		}

		$more = array();
		foreach ( (array) $new['calls'] as $fn => $count ) {
			$was = isset( $old['calls'][ $fn ] ) ? (int) $old['calls'][ $fn ] : 0;
			if ( (int) $count > $was ) {
				$more[] = $fn;
			}
		}
		if ( $more ) {
			/* translators: %s: function names such as eval, base64_decode */
			$lines[] = sprintf( __( 'Added code that a normal wp-config.php never runs: %s', 'securelite-security' ), self::names( $more ) );
			$warn    = true;
		}

		if ( ! $lines ) {
			if ( isset( $old['code'], $new['code'] ) && (string) $old['code'] === (string) $new['code'] ) {
				$lines[] = __( 'Only comments or spacing changed', 'securelite-security' );
			} else {
				$lines[] = __( 'Other code changed (not a setting or a line that loads a file)', 'securelite-security' );
				$warn    = true;
			}
		}

		return array(
			'lines' => $lines,
			'warn'  => $warn,
		);
	}

	/**
	 * Keyed short fingerprint of a value. The key is random per site, so a
	 * fingerprint of DB_PASSWORD cannot be looked up in a table.
	 *
	 * @param string $value Source text.
	 * @return string
	 */
	private static function fp( $value ) {
		$key = State::get( 'config_shape_key', '' );
		if ( ! is_string( $key ) || strlen( $key ) < 32 ) {
			$key = bin2hex( random_bytes( 32 ) );
			State::set( 'config_shape_key', $key );
		}
		return substr( hash_hmac( 'sha256', self::squash( $value ), $key ), 0, 8 );
	}

	/**
	 * Index of the ')' that closes the '(' at $open.
	 *
	 * @param array $t    Tokens.
	 * @param int   $open Index of '('.
	 * @return int
	 */
	private static function close( array $t, $open ) {
		$depth = 0;
		$n     = count( $t );
		for ( $i = $open; $i < $n; $i++ ) {
			if ( '(' === $t[ $i ][1] ) {
				++$depth;
			} elseif ( ')' === $t[ $i ][1] && 0 === --$depth ) {
				return $i;
			}
		}
		return $n;
	}

	/**
	 * Collapse spacing and cap the length of a source fragment.
	 *
	 * @param string $s Text.
	 * @return string
	 */
	private static function squash( $s ) {
		$s = trim( preg_replace( '/\s+/', ' ', (string) $s ) );
		$s = preg_replace( array( '/([(\[]) /', '/ ([)\],])/' ), '$1', $s );
		return strlen( $s ) > 160 ? substr( $s, 0, 157 ) . '...' : $s;
	}

	/**
	 * @param string $key Item key.
	 * @return string define | include | var | other
	 */
	private static function kind( $key ) {
		$p = strstr( (string) $key, ':', true );
		return in_array( $p, array( 'define', 'include', 'var' ), true ) ? $p : 'other';
	}

	/**
	 * Display text of an item key.
	 *
	 * @param string $key Item key.
	 * @return string
	 */
	private static function label( $key ) {
		$key = preg_replace( '/#\d+$/', '', (string) $key );
		$pos = strpos( $key, ':' );
		return false === $pos ? $key : substr( $key, $pos + 1 );
	}

	/**
	 * "A, B, C and 2 more".
	 *
	 * @param string[] $names Names.
	 * @return string
	 */
	private static function names( array $names ) {
		$names = array_values( array_unique( $names ) );
		$shown = implode( ', ', array_slice( $names, 0, self::NAMES_MAX ) );
		if ( count( $names ) > self::NAMES_MAX ) {
			/* translators: 1: names, 2: how many more */
			$shown = sprintf( __( '%1$s and %2$d more', 'securelite-security' ), $shown, count( $names ) - self::NAMES_MAX );
		}
		return $shown;
	}
}
