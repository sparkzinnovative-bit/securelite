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
