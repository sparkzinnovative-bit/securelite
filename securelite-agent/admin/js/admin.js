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

	document.addEventListener( 'click', function ( event ) {
		var target = event.target;

		if ( ! target || ! target.closest ) {
			return;
		}

		var button = target.closest( '.sl-allow-my-ip' );
		if ( button ) {
			toggleMyIp( button );
		}
	} );
}() );
