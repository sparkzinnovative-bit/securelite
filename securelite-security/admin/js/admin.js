/**
 * SecureLite admin behaviour.
 *
 * Deliberately dependency-free and tiny — the admin screens are server
 * rendered, so this only handles the few things that genuinely need the client.
 *
 * @package SecureLite
 */
( function () {
	'use strict';

	/**
	 * PixelGravitas help links: open the request form (printed by
	 * Support::help_dialog()) filled in with what this screen is showing.
	 * Without the form, or without <dialog> support, the link opens the
	 * PixelGravitas page as before.
	 */
	( function () {
		var dlg = document.getElementById( 'sl-help-dialog' );
		if ( ! dlg || 'function' !== typeof dlg.showModal ) {
			return;
		}
		var form = dlg.querySelector( 'form' ),
			sent = dlg.querySelector( '.sl-help-sent' ),
			msgs = {};
		try {
			msgs = JSON.parse( dlg.getAttribute( 'data-messages' ) || '{}' );
		} catch ( e ) {}

		document.addEventListener( 'click', function ( ev ) {
			var a = ev.target.closest ? ev.target.closest( 'a[data-sl-help]' ) : null;
			if ( ! a ) {
				return;
			}
			ev.preventDefault();
			var where = a.getAttribute( 'data-sl-help' ).split( ':' )[ 0 ],
				text = msgs[ where ] || '';

			// A check that just ran on this page: describe that row, which is
			// newer than anything saved.
			var row = a.closest( '.sl-sim-row' );
			if ( row ) {
				var label = row.querySelector( '.sl-sim-label' ),
					detail = row.querySelector( '.sl-sim-detail' ),
					tail = text.split( '\n' ).pop();
				text = 'Attack Simulation check that failed:\n- ' + ( label ? label.textContent.trim() : '' ) +
					( detail ? ': ' + detail.textContent.trim() : '' ) + '\n\n' + tail;
			}

			form.elements.message.value = text;
			// Tell PixelGravitas which help link was used (no site details).
			var u = a.href.split( '#' )[ 0 ];
			form.elements.src.value = u;
			form.hidden = false;
			sent.hidden = true;
			dlg.showModal();
			form.elements.email.focus();
		} );

		form.addEventListener( 'submit', function () {
			// The browser posts the form to the new tab; this page stays put.
			window.setTimeout( function () {
				form.hidden = true;
				sent.hidden = false;
			}, 50 );
		} );

		dlg.addEventListener( 'click', function ( ev ) {
			if ( ev.target.hasAttribute( 'data-sl-help-close' ) || ev.target === dlg ) {
				dlg.close();
			}
		} );
	}() );

	/**
	 * Add or remove the admin's own address in the trusted-IP textarea.
	 *
	 * The button flips function rather than disappearing once the address is on
	 * the list: a control that vanishes reads as a bug, and it leaves no
	 * one-click way back out of a change you just made.
	 *
	 * It only edits the field. Saving stays an explicit act, so nothing about
	 * the site's security posture changes on a stray click.
	 */
	function toggleMyIp( button ) {
		var ip       = button.getAttribute( 'data-sl-ip' ) || '';
		var targetId = button.getAttribute( 'data-sl-target' ) || '';
		var mode     = button.getAttribute( 'data-sl-mode' ) || 'add';
		var field    = targetId ? document.getElementById( targetId ) : null;

		if ( ! ip || ! field ) {
			return;
		}

		var entries = field.value.split( /[\s,]+/ ).filter( function ( entry ) {
			return '' !== entry;
		} );

		if ( 'remove' === mode ) {
			entries = entries.filter( function ( entry ) {
				return entry.toLowerCase() !== ip.toLowerCase();
			} );
		} else if ( -1 === entries.indexOf( ip ) ) {
			entries.push( ip );
		}

		field.value = entries.join( '\n' );
		field.focus();

		button.disabled    = true;
		button.textContent = button.getAttribute( 'data-sl-done' ) || 'Done — remember to save';
	}

	/**
	 * Copy a field's contents to the clipboard.
	 *
	 * navigator.clipboard needs a secure context, which a great many WordPress
	 * admins are not — plenty of sites still run wp-admin over plain http. So
	 * select-and-execCommand is the fallback, not an afterthought, and the
	 * button tells the truth when neither works instead of silently doing
	 * nothing and looking broken.
	 */
	function copyField( button ) {
		var sourceId = button.getAttribute( 'data-sl-copy' ) || '';
		var field    = sourceId ? document.getElementById( sourceId ) : null;

		if ( ! field ) {
			return;
		}

		function done( ok ) {
			var label = ok
				? ( button.getAttribute( 'data-sl-done' ) || 'Copied' )
				: 'Press Ctrl+C to copy';
			var original = button.textContent;
			button.textContent = label;
			setTimeout( function () {
				button.textContent = original;
			}, 2500 );
		}

		function fallback() {
			try {
				field.focus();
				field.select();
				done( document.execCommand( 'copy' ) );
			} catch ( e ) {
				field.focus();
				field.select();
				done( false );
			}
		}

		if ( navigator.clipboard && window.isSecureContext ) {
			navigator.clipboard.writeText( field.value ).then(
				function () { done( true ); },
				fallback
			);
			return;
		}

		fallback();
	}

	/* ------------------------------------------------ live attack simulation */

	/**
	 * Run Attack Simulation one check at a time, so the owner watches each
	 * attack go out and each protection answer, instead of staring at a
	 * spinning browser tab for thirty seconds.
	 *
	 * Every check is its own request. A row stays on "running" for at least a
	 * moment even when the server answers instantly, because a result that
	 * appears before the eye has read the label reads as fake. The form post
	 * remains the fallback when this script cannot run.
	 */
	var Sim = window.SecureLiteSim || null;

	var ICONS = {
		passed: '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M5 10.5l3.2 3.2L15 7"/></svg>',
		failed: '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M6.5 6.5l7 7M13.5 6.5l-7 7"/></svg>',
		off: '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M10 5.5v5.5"/><circle cx="10" cy="14.3" r=".6"/></svg>',
		error: '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M6 10h8"/></svg>'
	};

	function fmt( str ) {
		var args = Array.prototype.slice.call( arguments, 1 );
		return String( str ).replace( /%(\d)\$[ds]/g, function ( m, n ) { return args[ n - 1 ]; } );
	}

	function esc( str ) {
		var d = document.createElement( 'div' );
		d.textContent = String( str == null ? '' : str );
		return d.innerHTML;
	}

	function wait( ms ) {
		return new Promise( function ( resolve ) { setTimeout( resolve, ms ); } );
	}

	function post( action, extra ) {
		var body = new URLSearchParams();
		body.append( 'action', action );
		body.append( 'nonce', Sim.nonce );
		Object.keys( extra || {} ).forEach( function ( k ) { body.append( k, extra[ k ] ); } );
		return fetch( Sim.ajax, { method: 'POST', credentials: 'same-origin', body: body } )
			.then( function ( r ) {
				return r.text().then( function ( text ) {
					try {
						return JSON.parse( text );
					} catch ( e ) {
						// Not our answer: a firewall or host block page, a PHP error page,
						// a gateway timeout or a login screen. Say what came back.
						var m     = /<title[^>]*>([^<]*)<\/title>/i.exec( text );
						var title = m ? m[ 1 ].replace( /\s+/g, ' ' ).trim() : '';
						var err   = new Error( fmt( Sim.i18n.notJson, String( r.status ), title ? ' — ' + title : '' ) );
						err.notJson = true;
						throw err;
					}
				} );
			} )
			.then( function ( json ) {
				if ( ! json || ! json.success ) {
					throw new Error( json && json.data && json.data.message ? json.data.message : 'Request failed' );
				}
				return json.data;
			} );
	}

	function statusClass( status ) {
		return 'not_enabled' === status ? 'off' : status;
	}

	function buildPanel( live, checks ) {
		var t = Sim.i18n;
		var rows = checks.map( function ( c, i ) {
			return '<li class="sl-sim-row is-queued" data-key="' + esc( c.key ) + '" style="--i:' + i + '">' +
				'<span class="sl-sim-icon"></span>' +
				'<span class="sl-sim-text"><span class="sl-sim-label">' + esc( c.label ) + '</span>' +
				'<span class="sl-sim-detail">' + esc( c.doing ) + '</span></span>' +
				'<span class="sl-sim-chip">' + esc( t.queued ) + '</span>' +
			'</li>';
		} ).join( '' );

		live.innerHTML =
			'<div class="sl-sim" role="status" aria-live="polite">' +
				'<div class="sl-sim-head">' +
					'<div class="sl-sim-radar" aria-hidden="true"><svg viewBox="0 0 48 48"><path d="M24 5l15 6v11c0 10-6.5 18-15 21-8.5-3-15-11-15-21V11z"/></svg></div>' +
					'<div class="sl-sim-heading"><div class="sl-sim-title">' + esc( t.title ) + '</div>' +
					'<div class="sl-sim-sub">' + esc( t.sub ) + '</div></div>' +
					'<div class="sl-sim-count">' + esc( fmt( t.progress, 0, checks.length ) ) + '</div>' +
				'</div>' +
				'<div class="sl-sim-bar"><span></span></div>' +
				'<ol class="sl-sim-list">' + rows + '</ol>' +
			'</div>';
	}

	function setRow( row, state, chip, detail ) {
		row.className = 'sl-sim-row is-' + state;
		row.querySelector( '.sl-sim-icon' ).innerHTML = ICONS[ state ] || '';
		row.querySelector( '.sl-sim-chip' ).textContent = chip;
		if ( detail != null ) {
			row.querySelector( '.sl-sim-detail' ).textContent = detail;
		}
	}

	function keepInView( row ) {
		var r = row.getBoundingClientRect();
		if ( r.bottom > window.innerHeight - 24 || r.top < 40 ) {
			row.scrollIntoView( { block: 'nearest', behavior: reduceMotion() ? 'auto' : 'smooth' } );
		}
	}

	function reduceMotion() {
		return window.matchMedia && window.matchMedia( '(prefers-reduced-motion: reduce)' ).matches;
	}

	function runSimulation( form, only ) {
		var live   = document.getElementById( 'sl-sim-live' );
		var report = document.getElementById( 'sl-sim-report' );
		var button = form.querySelector( 'button[type="submit"]' );
		var t      = Sim.i18n;
		var minRow = reduceMotion() ? 0 : 550;

		if ( ! live ) {
			return false;
		}
		if ( button ) {
			button.disabled = true;
		}

		return post( 'securelite_sim_start', only ? { only: only } : {} ).then( function ( data ) {
			var checks  = data.checks;
			var partial = data.only && data.only.length ? data.only : null;
			var earlier = data.earlier || {};
			var queue   = partial ? checks.filter( function ( c ) { return partial.indexOf( c.key ) !== -1; } ) : checks;
			var done   = 0;
			var held   = 0;
			var counted = 0;

			buildPanel( live, checks );
			if ( partial ) {
				// Re-test after "Enable & re-test": show the earlier result for every
				// check that is not affected, and run only the ones that are.
				live.querySelector( '.sl-sim-title' ).textContent = t.retestTitle;
				live.querySelector( '.sl-sim-sub' ).textContent = t.retestSub;
				live.querySelector( '.sl-sim-count' ).textContent = fmt( t.progress, 0, queue.length );
				Object.keys( earlier ).forEach( function ( key ) {
					var r = live.querySelector( '.sl-sim-row[data-key="' + key + '"]' );
					if ( r ) {
						var st = statusClass( earlier[ key ].status );
						setRow( r, st, t[ st ] || t.error, earlier[ key ].detail );
					}
				} );
			}
			live.hidden = false;
			if ( report ) {
				report.hidden = true;
			}
			var panel = live.querySelector( '.sl-sim' );
			var bar   = live.querySelector( '.sl-sim-bar span' );
			var count = live.querySelector( '.sl-sim-count' );
			panel.classList.add( 'is-running' );

			return queue.reduce( function ( chain, c ) {
				return chain.then( function () {
					var row = live.querySelector( '.sl-sim-row[data-key="' + c.key + '"]' );
					setRow( row, 'running', '', c.doing );
					keepInView( row );

					return Promise.all( [
						post( 'securelite_sim_step', { check: c.key } ).catch( function () {
							return { status: 'error', detail: t.lost };
						} ),
						wait( minRow )
					] ).then( function ( out ) {
						var res   = out[ 0 ];
						var state = statusClass( res.status );
						setRow( row, state, t[ state ] || t.error, res.detail );
						done++;
						if ( 'error' !== res.status ) {
							counted++;
						}
						if ( 'passed' === res.status ) {
							held++;
						}
						bar.style.width = Math.round( ( done / queue.length ) * 100 ) + '%';
						count.textContent = fmt( t.progress, done, queue.length );
					} );
				} );
			}, Promise.resolve() ).then( function () {
				live.querySelector( '.sl-sim-sub' ).textContent = t.cleaning;
				return post( 'securelite_sim_finish' ).then( function ( sum ) {
					var all = sum.total > 0 && sum.passed === sum.total;
					panel.classList.remove( 'is-running' );
					panel.classList.add( all ? 'is-pass' : 'is-attention' );
					live.querySelector( '.sl-sim-title' ).textContent = all ? t.doneAll : fmt( t.done, sum.passed, sum.total );
					live.querySelector( '.sl-sim-sub' ).textContent = all ? t.subAll : t.subFix;
					count.textContent = sum.passed + ' / ' + sum.total;

					// The finished run IS the report: same rows, now with a one-click
					// fix on anything that can be fixed, and print. No page swap.
					( sum.fixable || [] ).forEach( function ( key ) {
						var row = live.querySelector( '.sl-sim-row[data-key="' + key + '"] .sl-sim-text' );
						if ( ! row ) {
							return;
						}
						var f = document.createElement( 'form' );
						f.method = 'post';
						f.action = Sim.post;
						f.className = 'sl-sim-fix sl-no-print';
						f.innerHTML =
							'<input type="hidden" name="action" value="securelite_verify_fix" />' +
							'<input type="hidden" name="check" value="' + esc( key ) + '" />' +
							'<input type="hidden" name="_wpnonce" value="' + esc( Sim.fixNonce ) + '" />' +
							'<button type="submit" class="button sl-enable">' + esc( t.fix ) + '</button>';
						row.appendChild( f );
					} );

					// A failed check the plugin cannot fix itself: point to the rule
					// and, in one line, to someone who can make the change.
					var up = live.querySelector( '.sl-sim-row.is-failed[data-key="uploads_exec"] .sl-sim-text' );
					if ( up ) {
						var rule = document.createElement( 'a' );
						rule.className = 'button sl-no-print';
						rule.href = Sim.ruleUrl;
						rule.textContent = t.rule;
						up.appendChild( rule );
						if ( Sim.help ) {
							var help = document.createElement( 'span' );
							help.className = 'sl-help-line sl-no-print';
							help.innerHTML = Sim.help; // Built and escaped by the plugin (wp_kses, links only).
							up.appendChild( help );
						}
					}

					if ( partial ) {
						queue.forEach( function ( c ) {
							var txt = live.querySelector( '.sl-sim-row[data-key="' + c.key + '"] .sl-sim-text' );
							if ( txt ) {
								var tag = document.createElement( 'span' );
								tag.className = 'sl-sim-retested';
								tag.textContent = t.retested;
								txt.querySelector( '.sl-sim-label' ).appendChild( tag );
							}
						} );
					}

					// More than one thing to turn on: one button for all of them.
					if ( ( sum.fixable || [] ).length > 1 ) {
						var fixAllForm = document.createElement( 'form' );
						fixAllForm.method = 'post';
						fixAllForm.action = Sim.post;
						fixAllForm.className = 'sl-sim-fixall sl-no-print';
						fixAllForm.innerHTML =
							'<input type="hidden" name="action" value="securelite_verify_fix" />' +
							'<input type="hidden" name="check" value="all" />' +
							'<input type="hidden" name="_wpnonce" value="' + esc( Sim.fixNonce ) + '" />' +
							'<span>' + esc( fmt( t.fixAllNote, sum.fixable.length ) ) + '</span> ' +
							'<button type="submit" class="button button-primary">' + esc( t.fixAll ) + '</button>';
						var barEl = panel.querySelector( '.sl-sim-bar' );
						barEl.parentNode.insertBefore( fixAllForm, barEl.nextSibling );
					}

					// One quiet review request, only after a run where every attack was
					// blocked, and only if this person has not answered it before.
					if ( Sim.review && all ) {
						var ask = document.createElement( 'p' );
						ask.className = 'sl-help-line sl-review-ask sl-no-print';
						ask.innerHTML = esc( t.reviewAsk ) + ' ' +
							'<a href="' + esc( Sim.review.leave ) + '" target="_blank" rel="noopener noreferrer" data-sl-review-answer>' + esc( t.reviewLeave ) + '</a> &middot; ' +
							'<a href="' + esc( Sim.review.dismiss ) + '">' + esc( t.reviewLater ) + '</a>';
						live.appendChild( ask );
					}

					var actions = document.createElement( 'div' );
					actions.className = 'sl-sim-actions sl-no-print';
					actions.innerHTML = '<button type="button" class="button">' + esc( t.print ) + '</button>';
					actions.querySelector( 'button' ).addEventListener( 'click', function () { window.print(); } );
					panel.appendChild( actions );

					if ( t.scope ) {
						var scope = document.createElement( 'p' );
						scope.className = 'description sl-sim-scope';
						scope.textContent = t.scope;
						live.appendChild( scope );
					}

					// The old report underneath is now out of date; the live panel
					// replaces it for good.
					if ( report ) {
						report.parentNode.removeChild( report );
					}
					if ( button ) {
						button.disabled = false;
						button.textContent = t.again;
					}
				} );
			} );
		} ).catch( function ( err ) {
			if ( button ) {
				button.disabled = false;
			}
			live.hidden = false;
			live.innerHTML = '<div class="notice notice-error inline"><p>' + esc( t.start ) + ' ' + esc( err.message ) + '</p></div>';
			if ( err.notJson ) {
				// The live view needs admin-ajax.php. The classic run posts the form
				// and reloads the page, so it still works when that is blocked.
				var p = document.createElement( 'p' );
				var b = document.createElement( 'button' );
				b.type = 'button';
				b.className = 'button';
				b.textContent = t.classic;
				b.addEventListener( 'click', function () {
					b.disabled = true;
					form.submit(); // Does not fire the submit event, so the live view is skipped.
				} );
				p.appendChild( b );
				live.querySelector( '.notice' ).appendChild( p );
			}
			if ( report ) {
				report.hidden = false;
			}
		} );
	}

	document.addEventListener( 'click', function ( event ) {
		var a = event.target && event.target.closest ? event.target.closest( '[data-sl-review-answer]' ) : null;
		if ( a ) {
			var line = a.closest( '.sl-review-ask' );
			if ( line ) {
				setTimeout( function () { line.hidden = true; }, 0 );
			}
		}
	} );

	if ( Sim && window.fetch && window.Promise ) {
		document.addEventListener( 'submit', function ( event ) {
			var form = event.target;
			if ( form && form.hasAttribute && form.hasAttribute( 'data-sl-sim' ) ) {
				event.preventDefault();
				runSimulation( form );
			}
		} );

		// wp_localize_script turns every value into a string, so "0" must not count.
		if ( '1' === String( Sim.autorun ) ) {
			var auto = document.querySelector( 'form[data-sl-sim]' );
			if ( auto ) {
				// Drop the flag from the address so a reload does not re-run.
				if ( window.history && window.history.replaceState ) {
					window.history.replaceState( null, '', window.location.href.replace( /([?&])sl_autorun=1(&?)/, function ( m, a, b ) { return b ? a : ''; } ).replace( /([?&])sl_retest=[^&#]*(&?)/, function ( m, a, b ) { return b ? a : ''; } ) );
				}
				runSimulation( auto, Sim.only ? String( Sim.only ) : '' );
			}
		}
	}

	/**
	 * "Scan now" is a plain form post that returns when the scan is finished,
	 * which can take tens of seconds. Show that something is happening, with a
	 * running clock, and stop a second click from starting a second scan.
	 */
	document.addEventListener( 'submit', function ( event ) {
		var form = event.target;
		if ( ! form || ! form.hasAttribute || ! form.hasAttribute( 'data-sl-scan' ) ) {
			return;
		}
		if ( form.getAttribute( 'data-sl-running' ) ) {
			event.preventDefault();
			return;
		}
		form.setAttribute( 'data-sl-running', '1' );

		var button  = form.querySelector( 'button[type="submit"]' );
		var status  = form.parentNode ? form.parentNode.querySelector( '.sl-scan-status' ) : null;
		var started = Date.now();
		var elapsed = form.getAttribute( 'data-sl-elapsed' ) || '%d s';

		if ( button ) {
			button.textContent = form.getAttribute( 'data-sl-busy' ) || button.textContent;
			button.setAttribute( 'aria-disabled', 'true' );
			button.classList.add( 'disabled' );
			var spinner = document.createElement( 'span' );
			spinner.className = 'spinner is-active';
			spinner.style.cssText = 'float:none;margin:0 4px 0 8px;vertical-align:middle;';
			button.parentNode.insertBefore( spinner, button.nextSibling );
		}
		if ( status ) {
			var base = form.getAttribute( 'data-sl-status' ) || '';
			status.textContent = base;
			window.setInterval( function () {
				status.textContent = base + ' ' + elapsed.replace( '%d', String( Math.round( ( Date.now() - started ) / 1000 ) ) );
			}, 1000 );
		}
	} );

	document.addEventListener( 'click', function ( event ) {
		var target = event.target;

		if ( ! target || ! target.closest ) {
			return;
		}

		var button = target.closest( '.sl-allow-my-ip' );
		if ( button ) {
			toggleMyIp( button );
			return;
		}

		var copy = target.closest( '.sl-copy' );
		if ( copy ) {
			copyField( copy );
		}
	} );
}() );

/**
 * Settings: "Show all settings" (0.2.23). Opens by itself when a link, the
 * address bar or the browser's own form check points at something inside it;
 * otherwise remembers the visitor's choice in this browser.
 */
( function () {
	var adv = document.getElementById( 'securelite-advanced' );
	if ( ! adv ) {
		return;
	}
	var KEY    = 'securelite_settings_advanced';
	var forced = adv.hasAttribute( 'data-sl-forced' );
	function remembered() {
		try {
			return window.localStorage.getItem( KEY );
		} catch ( e ) {
			return null;
		}
	}
	function remember( v ) {
		try {
			window.localStorage.setItem( KEY, v );
		} catch ( e ) {}
	}
	if ( ! forced && '1' === remembered() ) {
		adv.open = true;
	}
	adv.addEventListener( 'toggle', function () {
		if ( ! forced ) {
			remember( adv.open ? '1' : '0' );
		}
	} );
	function reveal( id ) {
		var el = id ? document.getElementById( id ) : null;
		if ( ! el ) {
			return;
		}
		if ( adv.contains( el ) ) {
			adv.open = true;
		}
		el.scrollIntoView( { block: 'center' } );
		if ( 'TR' === el.tagName ) {
			el.classList.add( 'sl-flash' );
			setTimeout( function () {
				el.classList.remove( 'sl-flash' );
			}, 2200 );
		}
	}
	function fromHash() {
		var id = '';
		try {
			id = decodeURIComponent( ( window.location.hash || '' ).slice( 1 ) );
		} catch ( e ) {}
		reveal( id );
	}
	window.addEventListener( 'hashchange', fromHash );
	fromHash();
	document.addEventListener( 'click', function ( ev ) {
		var a = ev.target.closest ? ev.target.closest( '.sl-settings-status a[href^="#"]' ) : null;
		if ( a ) {
			ev.preventDefault();
			reveal( a.getAttribute( 'href' ).slice( 1 ) );
		}
	} );
	// A setting with a value the browser refuses cannot be focused while the
	// section is closed, and the form would silently not save.
	document.addEventListener( 'invalid', function ( ev ) {
		if ( adv.contains( ev.target ) ) {
			adv.open = true;
		}
	}, true );
}() );
