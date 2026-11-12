/**
 * SecureLite — optional exit feedback on the Plugins screen.
 *
 * Makes no request. "Send feedback" opens securelite.app in a new tab with the
 * reason code and plugin version only, then follows WordPress's own deactivate
 * link. "Skip" follows the link straight away. Without this script (or a
 * browser without <dialog>), the deactivate link works exactly as normal.
 */
( function () {
	'use strict';

	// WordPress prints footer scripts before the admin_footer-plugins.php hook
	// that prints the dialog, so wait for the whole page.
	if ( 'loading' === document.readyState ) {
		document.addEventListener( 'DOMContentLoaded', init );
	} else {
		init();
	}

	function init() {
	var data = window.secureliteExit;
	var dialog = document.getElementById( 'securelite-exit' );
	if ( ! data || ! dialog || 'function' !== typeof dialog.showModal ) {
		return;
	}

	var row = document.querySelector( 'tr[data-plugin="' + data.plugin + '"]' );
	var link = row ? row.querySelector( '.deactivate a' ) : null;
	if ( ! link ) {
		return;
	}

	var send = dialog.querySelector( '[data-exit="send"]' );
	var skip = dialog.querySelector( '[data-exit="skip"]' );
	var cancel = dialog.querySelector( '[data-exit="cancel"]' );
	var temporary = dialog.querySelector( '.securelite-exit-temporary' );
	var radios = dialog.querySelectorAll( 'input[name="securelite_exit_reason"]' );

	function chosen() {
		var picked = dialog.querySelector( 'input[name="securelite_exit_reason"]:checked' );
		return picked ? picked.value : '';
	}

	function deactivate() {
		window.location.href = link.href;
	}

	link.addEventListener( 'click', function ( e ) {
		// Ctrl/Cmd/middle click: leave the browser's own behaviour alone.
		if ( e.ctrlKey || e.metaKey || e.shiftKey || 1 === e.button ) {
			return;
		}
		e.preventDefault();
		dialog.showModal();
		skip.focus();
	} );

	Array.prototype.forEach.call( radios, function ( r ) {
		r.addEventListener( 'change', function () {
			var reason = chosen();
			// A short pause needs no feedback form: just reassure and deactivate.
			send.disabled = '' === reason || 'temporary' === reason;
			temporary.hidden = 'temporary' !== reason;
		} );
	} );

	send.addEventListener( 'click', function () {
		var url = data.urls[ chosen() ] || data.urls.other;
		// Opened inside the click so pop-up blockers allow it; noopener keeps
		// the new tab from reaching back into wp-admin.
		window.open( url, '_blank', 'noopener' );
		deactivate();
	} );

	skip.addEventListener( 'click', deactivate );

	cancel.addEventListener( 'click', function () {
		dialog.close();
		link.focus();
	} );
	}
}() );
