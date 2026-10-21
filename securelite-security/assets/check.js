/**
 * SecureLite Smart protection: prove this is a real browser.
 *
 * Finds a number whose SHA-256 with a challenge signed by the site starts with
 * enough zero bits (about 16,000 tries, a fraction of a second), and leaves
 * the answer in a cookie the site checks. Nothing is sent anywhere else.
 *
 * Two modes:
 *  - background (comment forms, login page): fetches a challenge and solves it
 *    while the page is open; a form sent before it finishes waits for it.
 *  - page (the "checking your browser" page): solves the challenge it was
 *    given, then sends the visitor's form again or reloads the page.
 */
( function () {
	'use strict';

	var me = document.currentScript;
	var data = ( me && me.dataset ) || {};
	var cfg = window.securelite_check || {};
	var bits = parseInt( data.bits || cfg.bits || 14, 10 );

	/* SHA-256 of a short ASCII string, first word only is needed in full. */
	var K = [
		0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
		0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
		0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
		0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
		0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
		0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
		0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
		0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
	];
	var W = new Array( 64 );

	function rotr( x, n ) {
		return ( x >>> n ) | ( x << ( 32 - n ) );
	}

	function sha256first( s ) {
		var len = s.length, blocks = ( ( len + 8 ) >> 6 ) + 1, words = new Array( blocks * 16 ), i;
		for ( i = 0; i < words.length; i++ ) {
			words[ i ] = 0;
		}
		for ( i = 0; i < len; i++ ) {
			words[ i >> 2 ] |= ( s.charCodeAt( i ) & 0xff ) << ( 24 - ( i % 4 ) * 8 );
		}
		words[ len >> 2 ] |= 0x80 << ( 24 - ( len % 4 ) * 8 );
		words[ words.length - 1 ] = len * 8;
		var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a,
			h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
		for ( var b = 0; b < words.length; b += 16 ) {
			var a = h0, c1 = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7, t;
			for ( t = 0; t < 64; t++ ) {
				if ( t < 16 ) {
					W[ t ] = words[ b + t ];
				} else {
					var w15 = W[ t - 15 ], w2 = W[ t - 2 ];
					W[ t ] = ( ( rotr( w2, 17 ) ^ rotr( w2, 19 ) ^ ( w2 >>> 10 ) ) + W[ t - 7 ] + ( rotr( w15, 7 ) ^ rotr( w15, 18 ) ^ ( w15 >>> 3 ) ) + W[ t - 16 ] ) | 0;
				}
				var t1 = ( h + ( rotr( e, 6 ) ^ rotr( e, 11 ) ^ rotr( e, 25 ) ) + ( ( e & f ) ^ ( ~e & g ) ) + K[ t ] + W[ t ] ) | 0;
				var t2 = ( ( rotr( a, 2 ) ^ rotr( a, 13 ) ^ rotr( a, 22 ) ) + ( ( a & c1 ) ^ ( a & c ) ^ ( c1 & c ) ) ) | 0;
				h = g; g = f; f = e; e = ( d + t1 ) | 0; d = c; c = c1; c1 = a; a = ( t1 + t2 ) | 0;
			}
			h0 = ( h0 + a ) | 0; h1 = ( h1 + c1 ) | 0; h2 = ( h2 + c ) | 0; h3 = ( h3 + d ) | 0;
			h4 = ( h4 + e ) | 0; h5 = ( h5 + f ) | 0; h6 = ( h6 + g ) | 0; h7 = ( h7 + h ) | 0;
		}
		return h0 >>> 0;
	}

	function solve( challenge, done ) {
		var n = 0, limit = Math.pow( 2, 32 - bits );
		( function step() {
			for ( var i = 0; i < 4000; i++, n++ ) {
				if ( sha256first( challenge + ':' + n ) < limit ) {
					return done( challenge + ':' + n );
				}
			}
			setTimeout( step, 0 );
		} )();
	}

	function keep( proof ) {
		document.cookie = 'securelite_proof=' + proof + '; path=/; max-age=600; SameSite=Lax' + ( location.protocol === 'https:' ? '; Secure' : '' );
	}

	if ( 'page' === data.mode ) {
		var msg = document.getElementById( 'securelite-msg' );
		if ( msg ) {
			msg.hidden = false;
		}
		solve( data.challenge, function ( proof ) {
			keep( proof );
			var form = document.getElementById( 'securelite-check' );
			if ( form ) {
				HTMLFormElement.prototype.submit.call( form );
			} else {
				location.reload();
			}
		} );
		return;
	}

	/* Background: only when this browser has not proved itself yet. */
	if ( /(?:^|;\s*)securelite_passed=1/.test( document.cookie ) || ! cfg.rest || ! window.fetch ) {
		return;
	}
	var ready = false, waiting = [];
	fetch( cfg.rest, { credentials: 'same-origin', cache: 'no-store' } )
		.then( function ( r ) { return r.json(); } )
		.then( function ( j ) {
			solve( j.c, function ( proof ) {
				keep( proof );
				ready = true;
				waiting.forEach( function ( f ) { HTMLFormElement.prototype.submit.call( f ); } );
				waiting = [];
			} );
		} )
		.catch( function () { ready = true; } ); // The site's own check page takes over.

	document.addEventListener( 'submit', function ( ev ) {
		var f = ev.target, act = ( f && f.getAttribute( 'action' ) ) || '';
		if ( ready || ! /wp-comments-post\.php|wp-login\.php/.test( act ) ) {
			return;
		}
		ev.preventDefault();
		if ( waiting.indexOf( f ) < 0 ) {
			waiting.push( f );
		}
	}, true );
} )();
