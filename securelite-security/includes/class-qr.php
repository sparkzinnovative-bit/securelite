<?php
/**
 * QR — draws a QR code as SVG, entirely on this server.
 *
 * Used for the two-factor setup screen. The text being encoded is the
 * account's TOTP secret, so it must never be sent to an outside QR image
 * service: anyone holding it can generate the account's codes. This class
 * implements the parts of ISO/IEC 18004 that are needed for that job — byte
 * mode, error correction level M, versions 1 to 15 (up to 412 bytes) — and
 * nothing else.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class QR {

	/**
	 * Level M block layout per version:
	 * array( EC codewords per block, blocks in group 1, data codewords each, blocks in group 2, data codewords each ).
	 */
	const BLOCKS = array(
		1  => array( 10, 1, 16, 0, 0 ),
		2  => array( 16, 1, 28, 0, 0 ),
		3  => array( 26, 1, 44, 0, 0 ),
		4  => array( 18, 2, 32, 0, 0 ),
		5  => array( 24, 2, 43, 0, 0 ),
		6  => array( 16, 4, 27, 0, 0 ),
		7  => array( 18, 4, 31, 0, 0 ),
		8  => array( 22, 2, 38, 2, 39 ),
		9  => array( 22, 3, 36, 2, 37 ),
		10 => array( 26, 4, 43, 1, 44 ),
		11 => array( 30, 1, 50, 4, 51 ),
		12 => array( 22, 6, 36, 2, 37 ),
		13 => array( 22, 8, 37, 1, 38 ),
		14 => array( 24, 4, 40, 5, 41 ),
		15 => array( 24, 5, 41, 5, 42 ),
	);

	/** Alignment pattern centres per version. */
	const ALIGN = array(
		1  => array(),
		2  => array( 6, 18 ),
		3  => array( 6, 22 ),
		4  => array( 6, 26 ),
		5  => array( 6, 30 ),
		6  => array( 6, 34 ),
		7  => array( 6, 22, 38 ),
		8  => array( 6, 24, 42 ),
		9  => array( 6, 26, 46 ),
		10 => array( 6, 28, 50 ),
		11 => array( 6, 30, 54 ),
		12 => array( 6, 32, 58 ),
		13 => array( 6, 34, 62 ),
		14 => array( 6, 26, 46, 66 ),
		15 => array( 6, 26, 48, 70 ),
	);

	/** @var int */
	private $size;

	/** @var array<int,array<int,bool>> [row][col] dark? */
	private $dark = array();

	/** @var array<int,array<int,bool>> [row][col] part of a fixed pattern? */
	private $fixed = array();

	/**
	 * The QR code for $text as an SVG document.
	 *
	 * @param string $text   Text to encode (UTF-8, up to 412 bytes).
	 * @param int    $module Size of one square in pixels.
	 * @return string SVG markup, or '' when the text is too long.
	 */
	public static function svg( $text, $module = 5 ) {
		$m = self::matrix( $text );
		if ( ! $m ) {
			return '';
		}
		$quiet = 4;
		$n     = count( $m );
		$full  = $n + 2 * $quiet;
		$path  = '';
		foreach ( $m as $y => $row ) {
			foreach ( $row as $x => $on ) {
				if ( $on ) {
					$path .= 'M' . ( $x + $quiet ) . ' ' . ( $y + $quiet ) . 'h1v1h-1z';
				}
			}
		}
		$px = $full * (int) $module;
		return '<svg xmlns="http://www.w3.org/2000/svg" width="' . $px . '" height="' . $px . '" viewBox="0 0 ' . $full . ' ' . $full . '" shape-rendering="crispEdges">' .
			'<rect width="' . $full . '" height="' . $full . '" fill="#fff"/><path fill="#000" d="' . $path . '"/></svg>';
	}

	/**
	 * The QR code for $text as rows of booleans (true = dark), without the
	 * quiet zone.
	 *
	 * @param string $text Text to encode.
	 * @return array<int,array<int,bool>>|null Null when the text is too long.
	 */
	public static function matrix( $text ) {
		$bytes   = array_values( unpack( 'C*', (string) $text ) ?: array() );
		$version = 0;
		foreach ( self::BLOCKS as $v => $b ) {
			$capacity = $b[1] * $b[2] + $b[3] * $b[4];
			$header   = 4 + ( $v < 10 ? 8 : 16 );
			if ( $header + 8 * count( $bytes ) <= 8 * $capacity ) {
				$version = $v;
				break;
			}
		}
		if ( ! $version ) {
			return null;
		}

		$qr = new self();
		return $qr->build( $version, $qr->codewords( $version, $bytes ) );
	}

	/**
	 * Data plus error correction codewords, interleaved, for $version.
	 *
	 * @param int   $version Version.
	 * @param int[] $bytes   Data bytes.
	 * @return int[]
	 */
	private function codewords( $version, $bytes ) {
		list( $ec, $g1, $d1, $g2, $d2 ) = self::BLOCKS[ $version ];
		$capacity                       = $g1 * $d1 + $g2 * $d2;

		// Byte mode indicator, character count, the bytes, then a terminator.
		$bits = '0100' . str_pad( decbin( count( $bytes ) ), $version < 10 ? 8 : 16, '0', STR_PAD_LEFT );
		foreach ( $bytes as $b ) {
			$bits .= str_pad( decbin( $b ), 8, '0', STR_PAD_LEFT );
		}
		$bits .= str_repeat( '0', min( 4, 8 * $capacity - strlen( $bits ) ) );
		$bits .= str_repeat( '0', ( 8 - strlen( $bits ) % 8 ) % 8 );

		$data = array();
		foreach ( str_split( $bits, 8 ) as $chunk ) {
			$data[] = bindec( $chunk );
		}
		for ( $pad = 0; count( $data ) < $capacity; $pad ^= 1 ) {
			$data[] = $pad ? 0x11 : 0xEC;
		}

		// Split into blocks and add Reed-Solomon codewords to each.
		$divisor = self::rs_divisor( $ec );
		$blocks  = array();
		$offset  = 0;
		for ( $i = 0; $i < $g1 + $g2; $i++ ) {
			$len      = $i < $g1 ? $d1 : $d2;
			$chunk    = array_slice( $data, $offset, $len );
			$offset  += $len;
			$blocks[] = array( $chunk, self::rs_remainder( $chunk, $divisor ) );
		}

		$out = array();
		for ( $i = 0; $i < max( $d1, $d2 ); $i++ ) {
			foreach ( $blocks as $b ) {
				if ( $i < count( $b[0] ) ) {
					$out[] = $b[0][ $i ];
				}
			}
		}
		for ( $i = 0; $i < $ec; $i++ ) {
			foreach ( $blocks as $b ) {
				$out[] = $b[1][ $i ];
			}
		}
		return $out;
	}

	/**
	 * Lay out the symbol and pick the mask with the lowest penalty.
	 *
	 * @param int   $version   Version.
	 * @param int[] $codewords Interleaved codewords.
	 * @return array<int,array<int,bool>>
	 */
	private function build( $version, $codewords ) {
		$this->size  = 17 + 4 * $version;
		$row         = array_fill( 0, $this->size, false );
		$this->dark  = array_fill( 0, $this->size, $row );
		$this->fixed = $this->dark;

		$this->draw_patterns( $version );
		$this->draw_format( 0 ); // Reserve the format areas; redrawn per mask.
		$this->draw_codewords( $codewords );

		$best    = null;
		$best_at = 0;
		$base    = $this->dark;
		for ( $mask = 0; $mask < 8; $mask++ ) {
			$this->dark = $base;
			$this->apply_mask( $mask );
			$this->draw_format( $mask );
			$score = $this->penalty();
			if ( null === $best || $score < $best ) {
				$best    = $score;
				$best_at = $mask;
			}
		}
		$this->dark = $base;
		$this->apply_mask( $best_at );
		$this->draw_format( $best_at );
		return $this->dark;
	}

	/**
	 * Mark a module as part of a fixed pattern.
	 *
	 * @param int  $x  Column.
	 * @param int  $y  Row.
	 * @param bool $on Dark?
	 */
	private function set( $x, $y, $on ) {
		$this->dark[ $y ][ $x ]  = (bool) $on;
		$this->fixed[ $y ][ $x ] = true;
	}

	/**
	 * Timing, finder and alignment patterns, the dark module and version info.
	 *
	 * @param int $version Version.
	 */
	private function draw_patterns( $version ) {
		$n = $this->size;
		for ( $i = 0; $i < $n; $i++ ) {
			$this->set( 6, $i, 0 === $i % 2 );
			$this->set( $i, 6, 0 === $i % 2 );
		}

		foreach ( array( array( 3, 3 ), array( $n - 4, 3 ), array( 3, $n - 4 ) ) as $c ) {
			for ( $dy = -4; $dy <= 4; $dy++ ) {
				for ( $dx = -4; $dx <= 4; $dx++ ) {
					$x = $c[0] + $dx;
					$y = $c[1] + $dy;
					if ( $x >= 0 && $x < $n && $y >= 0 && $y < $n ) {
						$d = max( abs( $dx ), abs( $dy ) );
						$this->set( $x, $y, 2 !== $d && 4 !== $d );
					}
				}
			}
		}

		$pos  = self::ALIGN[ $version ];
		$last = count( $pos ) - 1;
		foreach ( $pos as $i => $cx ) {
			foreach ( $pos as $j => $cy ) {
				if ( ( 0 === $i && 0 === $j ) || ( 0 === $i && $last === $j ) || ( $last === $i && 0 === $j ) ) {
					continue; // These would sit on a finder pattern.
				}
				for ( $dy = -2; $dy <= 2; $dy++ ) {
					for ( $dx = -2; $dx <= 2; $dx++ ) {
						$this->set( $cx + $dx, $cy + $dy, 1 !== max( abs( $dx ), abs( $dy ) ) );
					}
				}
			}
		}

		if ( $version >= 7 ) {
			$rem = $version;
			for ( $i = 0; $i < 12; $i++ ) {
				$rem = ( $rem << 1 ) ^ ( ( $rem >> 11 ) * 0x1F25 );
			}
			$bits = ( $version << 12 ) | $rem;
			for ( $i = 0; $i < 18; $i++ ) {
				$on = 1 === ( ( $bits >> $i ) & 1 );
				$a  = $n - 11 + $i % 3;
				$b  = intdiv( $i, 3 );
				$this->set( $a, $b, $on );
				$this->set( $b, $a, $on );
			}
		}
	}

	/**
	 * Format information (level M and the mask), both copies, plus the dark module.
	 *
	 * @param int $mask Mask number.
	 */
	private function draw_format( $mask ) {
		$data = ( 0 << 3 ) | $mask; // Level M is 00.
		$rem  = $data;
		for ( $i = 0; $i < 10; $i++ ) {
			$rem = ( $rem << 1 ) ^ ( ( $rem >> 9 ) * 0x537 );
		}
		$bits = ( ( $data << 10 ) | $rem ) ^ 0x5412;
		$bit  = function ( $i ) use ( $bits ) {
			return 1 === ( ( $bits >> $i ) & 1 );
		};
		$n = $this->size;

		for ( $i = 0; $i <= 5; $i++ ) {
			$this->set( 8, $i, $bit( $i ) );
		}
		$this->set( 8, 7, $bit( 6 ) );
		$this->set( 8, 8, $bit( 7 ) );
		$this->set( 7, 8, $bit( 8 ) );
		for ( $i = 9; $i < 15; $i++ ) {
			$this->set( 14 - $i, 8, $bit( $i ) );
		}

		for ( $i = 0; $i < 8; $i++ ) {
			$this->set( $n - 1 - $i, 8, $bit( $i ) );
		}
		for ( $i = 8; $i < 15; $i++ ) {
			$this->set( 8, $n - 15 + $i, $bit( $i ) );
		}
		$this->set( 8, $n - 8, true );
	}

	/**
	 * Place the codewords in the zig-zag order, skipping fixed patterns.
	 *
	 * @param int[] $codewords Codewords.
	 */
	private function draw_codewords( $codewords ) {
		$n     = $this->size;
		$total = 8 * count( $codewords );
		$i     = 0;
		for ( $right = $n - 1; $right >= 1; $right -= 2 ) {
			if ( 6 === $right ) {
				$right = 5;
			}
			for ( $vert = 0; $vert < $n; $vert++ ) {
				for ( $j = 0; $j < 2; $j++ ) {
					$x  = $right - $j;
					$up = 0 === ( ( $right + 1 ) & 2 );
					$y  = $up ? $n - 1 - $vert : $vert;
					if ( ! $this->fixed[ $y ][ $x ] && $i < $total ) {
						$this->dark[ $y ][ $x ] = 1 === ( ( $codewords[ $i >> 3 ] >> ( 7 - ( $i & 7 ) ) ) & 1 );
						++$i;
					}
				}
			}
		}
	}

	/**
	 * Flip the data modules selected by mask $mask.
	 *
	 * @param int $mask Mask number.
	 */
	private function apply_mask( $mask ) {
		$n = $this->size;
		for ( $y = 0; $y < $n; $y++ ) {
			for ( $x = 0; $x < $n; $x++ ) {
				if ( $this->fixed[ $y ][ $x ] ) {
					continue;
				}
				switch ( $mask ) {
					case 0:
						$flip = 0 === ( $x + $y ) % 2;
						break;
					case 1:
						$flip = 0 === $y % 2;
						break;
					case 2:
						$flip = 0 === $x % 3;
						break;
					case 3:
						$flip = 0 === ( $x + $y ) % 3;
						break;
					case 4:
						$flip = 0 === ( intdiv( $x, 3 ) + intdiv( $y, 2 ) ) % 2;
						break;
					case 5:
						$flip = 0 === ( $x * $y % 2 + $x * $y % 3 );
						break;
					case 6:
						$flip = 0 === ( $x * $y % 2 + $x * $y % 3 ) % 2;
						break;
					default:
						$flip = 0 === ( ( $x + $y ) % 2 + $x * $y % 3 ) % 2;
				}
				if ( $flip ) {
					$this->dark[ $y ][ $x ] = ! $this->dark[ $y ][ $x ];
				}
			}
		}
	}

	/**
	 * The standard penalty score; lower reads more reliably.
	 *
	 * @return int
	 */
	private function penalty() {
		$n     = $this->size;
		$score = 0;
		$dark  = 0;

		for ( $pass = 0; $pass < 2; $pass++ ) {
			for ( $a = 0; $a < $n; $a++ ) {
				$line = '';
				for ( $b = 0; $b < $n; $b++ ) {
					$line .= ( 0 === $pass ? $this->dark[ $a ][ $b ] : $this->dark[ $b ][ $a ] ) ? '1' : '0';
				}
				// Runs of five or more of one colour.
				if ( preg_match_all( '/0{5,}|1{5,}/', $line, $m ) ) {
					foreach ( $m[0] as $run ) {
						$score += strlen( $run ) - 2;
					}
				}
				// Patterns that look like a finder.
				$padded = '0000' . $line . '0000';
				$score += 40 * ( preg_match_all( '/(?=00001011101)/', $padded ) + preg_match_all( '/(?=10111010000)/', $padded ) );
				if ( 0 === $pass ) {
					$dark += substr_count( $line, '1' );
				}
			}
		}

		for ( $y = 0; $y < $n - 1; $y++ ) {
			for ( $x = 0; $x < $n - 1; $x++ ) {
				$c = $this->dark[ $y ][ $x ];
				if ( $c === $this->dark[ $y ][ $x + 1 ] && $c === $this->dark[ $y + 1 ][ $x ] && $c === $this->dark[ $y + 1 ][ $x + 1 ] ) {
					$score += 3;
				}
			}
		}

		$score += 10 * intdiv( abs( 20 * $dark - 10 * $n * $n ), $n * $n );
		return $score;
	}

	/**
	 * Generator polynomial for $degree error correction codewords.
	 *
	 * @param int $degree Degree.
	 * @return int[]
	 */
	private static function rs_divisor( $degree ) {
		$result                = array_fill( 0, $degree, 0 );
		$result[ $degree - 1 ] = 1;
		$root                  = 1;
		for ( $i = 0; $i < $degree; $i++ ) {
			for ( $j = 0; $j < $degree; $j++ ) {
				$result[ $j ] = self::gf_mul( $result[ $j ], $root );
				if ( $j + 1 < $degree ) {
					$result[ $j ] ^= $result[ $j + 1 ];
				}
			}
			$root = self::gf_mul( $root, 2 );
		}
		return $result;
	}

	/**
	 * Reed-Solomon remainder of $data by $divisor.
	 *
	 * @param int[] $data    Data codewords.
	 * @param int[] $divisor Generator.
	 * @return int[]
	 */
	private static function rs_remainder( $data, $divisor ) {
		$result = array_fill( 0, count( $divisor ), 0 );
		foreach ( $data as $b ) {
			$factor   = $b ^ array_shift( $result );
			$result[] = 0;
			foreach ( $divisor as $i => $coef ) {
				$result[ $i ] ^= self::gf_mul( $coef, $factor );
			}
		}
		return $result;
	}

	/**
	 * Multiply in GF(256) with the QR polynomial 0x11D.
	 *
	 * @param int $x Factor.
	 * @param int $y Factor.
	 * @return int
	 */
	private static function gf_mul( $x, $y ) {
		$z = 0;
		for ( $i = 7; $i >= 0; $i-- ) {
			$z  = ( $z << 1 ) ^ ( ( $z >> 7 ) * 0x11D );
			$z ^= ( ( $y >> $i ) & 1 ) * $x;
		}
		return $z;
	}
}
