/**
 * Progressive enhancement for Users -> Breached Password Check settings.
 *
 * Keeps the automatic reset-email sub-option disabled unless the
 * "Require password reset via Bulk Password Reset" policy is available and selected.
 */
( function () {
	'use strict';

	var form = document.querySelector( '.bpc-app form' );
	if ( ! form ) {
		return;
	}

	var requireRadio = form.querySelector( 'input[name="login_action"][value="require"]' );
	var emailToggle = form.querySelector( 'input[name="send_login_reset_email"]' );
	var subtoggleLabel = form.querySelector( '.bpc-subtoggle' );
	if ( ! requireRadio || ! emailToggle ) {
		return;
	}

	function syncSubtoggle() {
		var active = ! requireRadio.disabled && requireRadio.checked;
		emailToggle.disabled = ! active;
		if ( subtoggleLabel ) {
			subtoggleLabel.classList.toggle( 'is-disabled', ! active );
		}
	}

	var radios = form.querySelectorAll( 'input[name="login_action"]' );
	for ( var i = 0; i < radios.length; i++ ) {
		radios[ i ].addEventListener( 'change', syncSubtoggle );
	}

	syncSubtoggle();
}() );
