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
	 * "Add my current IP" — appends the address to the trusted-IP textarea.
	 *
	 * It only edits the field. Saving is still an explicit act by the admin, so
	 * nothing about the site's security posture changes on a stray click.
	 */
	function addMyIp( button ) {
		var ip       = button.getAttribute( 'data-sl-ip' ) || '';
		var targetId = button.getAttribute( 'data-sl-target' ) || '';
		var field    = targetId ? document.getElementById( targetId ) : null;

		if ( ! ip || ! field ) {
			return;
		}

		var entries = field.value.split( /[\s,]+/ ).filter( function ( entry ) {
			return '' !== entry;
		} );

		if ( -1 === entries.indexOf( ip ) ) {
			entries.push( ip );
		}

		field.value = entries.join( '\n' );
		field.focus();

		button.disabled    = true;
		button.textContent = button.getAttribute( 'data-sl-added' ) || 'Added — remember to save';
	}

	document.addEventListener( 'click', function ( event ) {
		var target = event.target;

		if ( ! target || ! target.closest ) {
			return;
		}

		var button = target.closest( '.sl-allow-my-ip' );
		if ( button ) {
			addMyIp( button );
		}
	} );
}() );
