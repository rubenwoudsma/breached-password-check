/**
 * Live debounced Have I Been Pwned k-anonymity range check for WordPress password fields.
 *
 * Hashes the candidate password locally via Web Crypto (SHA-1) and queries only the
 * 5-character prefix over HTTPS with Add-Padding: true. Fails open on network errors.
 */
( function () {
	'use strict';

	const cfg = window.woudloperBpcPasswordCheck || null;
	if ( ! cfg || ! window.crypto || ! window.crypto.subtle || typeof window.fetch !== 'function' ) {
		return;
	}

	const rangeCache = new Map();
	let debounceTimer = null;
	let activeController = null;
	let requestSeq = 0;
	let breachedValue = null;
	let breachedLabel = '';

	function getPassInput() {
		return document.getElementById( 'pass1' );
	}

	function getMeter() {
		return document.getElementById( 'pass-strength-result' );
	}

	function getSubmitButtons() {
		return document.querySelectorAll( '#submit, #createusersub, #wp-submit' );
	}

	function setSubmitDisabled( disabled ) {
		getSubmitButtons().forEach( function ( btn ) {
			btn.disabled = disabled;
		} );
	}

	function applyBreachedState() {
		const passInput = getPassInput();
		const meter = getMeter();
		if ( ! passInput || ! meter || null === breachedValue || passInput.value !== breachedValue ) {
			return;
		}

		meter.classList.remove( 'good', 'strong', 'bad', 'empty', 'hide-if-no-js' );
		meter.classList.add( 'short', 'bpc-is-breached' );
		meter.textContent = breachedLabel;

		const weakRow = document.querySelector( '.pw-weak' );
		const weakBox = document.querySelector( '.pw-checkbox' );
		if ( weakBox && weakBox.checked ) {
			weakBox.checked = false;
		}
		if ( weakRow ) {
			weakRow.style.display = 'none';
		}

		setSubmitDisabled( true );
	}

	function clearBreachedState( restoreOptionalSubmit ) {
		breachedValue = null;
		breachedLabel = '';
		const meter = getMeter();
		if ( meter ) {
			meter.classList.remove( 'bpc-is-breached' );
		}
		if ( restoreOptionalSubmit && cfg.optionalPassword ) {
			setSubmitDisabled( false );
		}
	}

	async function sha1UpperHex( value ) {
		const bytes = new TextEncoder().encode( value );
		const digest = await window.crypto.subtle.digest( 'SHA-1', bytes );
		const view = new Uint8Array( digest );
		let hex = '';
		for ( let i = 0; i < view.length; i++ ) {
			hex += view[ i ].toString( 16 ).padStart( 2, '0' );
		}
		return hex.toUpperCase();
	}

	async function fetchRange( prefix, signal ) {
		if ( cfg.simulateOutage ) {
			throw new Error( 'Simulated outage' );
		}
		if ( rangeCache.has( prefix ) ) {
			return rangeCache.get( prefix );
		}
		const response = await window.fetch( String( cfg.apiBase ) + prefix, {
			method: 'GET',
			headers: {
				'Add-Padding': 'true',
				Accept: 'text/plain',
			},
			signal: signal,
		} );
		if ( ! response.ok ) {
			throw new Error( 'HTTP ' + response.status );
		}
		const text = await response.text();
		if ( ! text ) {
			throw new Error( 'Empty range response' );
		}
		rangeCache.set( prefix, text );
		return text;
	}

	function matchSuffixCount( body, suffix ) {
		const lines = body.split( /\r?\n/ );
		let validEntries = 0;
		for ( let i = 0; i < lines.length; i++ ) {
			const line = lines[ i ].trim();
			if ( ! line ) {
				continue;
			}
			const colon = line.indexOf( ':' );
			if ( 35 !== colon ) {
				continue;
			}
			const lineSuffix = line.slice( 0, 35 ).toUpperCase();
			const countText = line.slice( 36 ).trim();
			if ( ! /^[0-9]+$/.test( countText ) ) {
				continue;
			}
			validEntries++;
			const count = parseInt( countText, 10 );
			if ( count > 0 && lineSuffix === suffix ) {
				return { valid: true, count: count };
			}
		}
		return { valid: validEntries > 0, count: 0 };
	}

	async function inspectValue( value, seq ) {
		if ( activeController ) {
			activeController.abort();
		}
		const controller = new AbortController();
		activeController = controller;
		const timeoutId = window.setTimeout( function () {
			controller.abort();
		}, 3000 );

		try {
			const hash = await sha1UpperHex( value );
			const prefix = hash.slice( 0, 5 );
			const suffix = hash.slice( 5 );
			const body = await fetchRange( prefix, controller.signal );

			const passInput = getPassInput();
			if ( seq !== requestSeq || ! passInput || passInput.value !== value ) {
				return;
			}

			const parsed = matchSuffixCount( body, suffix );
			if ( ! parsed.valid ) {
				return;
			}

			const threshold = Math.max( 1, parseInt( String( cfg.threshold || 1 ), 10 ) );
			if ( parsed.count >= threshold ) {
				const formatted = parsed.count.toLocaleString();
				breachedValue = value;
				breachedLabel = String( cfg.breachedTemplate || 'Breached password (%s)' ).replace( '%s', formatted );
				applyBreachedState();
			} else if ( null !== breachedValue ) {
				clearBreachedState( false );
			}
		} catch ( _err ) {
			// Fail open on network timeouts, offline mode, or aborted keystrokes.
		} finally {
			window.clearTimeout( timeoutId );
		}
	}

	function scheduleCheck( delayMs ) {
		const passInput = getPassInput();
		if ( ! passInput ) {
			return;
		}
		const value = passInput.value;
		if ( null !== breachedValue && value !== breachedValue ) {
			clearBreachedState( '' === value );
		}
		if ( debounceTimer ) {
			window.clearTimeout( debounceTimer );
			debounceTimer = null;
		}
		if ( ! value ) {
			if ( activeController ) {
				activeController.abort();
			}
			clearBreachedState( true );
			return;
		}
		if ( value === breachedValue ) {
			applyBreachedState();
			return;
		}
		const seq = ++requestSeq;
		debounceTimer = window.setTimeout( function () {
			inspectValue( value, seq );
		}, delayMs );
	}

	function bindEvents() {
		document.addEventListener( 'input', function ( event ) {
			if ( event.target && 'pass1' === event.target.id ) {
				scheduleCheck( 350 );
			}
		} );

		document.addEventListener( 'keyup', function ( event ) {
			if ( event.target && 'pass1' === event.target.id && null !== breachedValue ) {
				window.setTimeout( applyBreachedState, 0 );
			}
		} );

		document.addEventListener( 'change', function ( event ) {
			if ( event.target && event.target.classList && event.target.classList.contains( 'pw-checkbox' ) && null !== breachedValue ) {
				window.setTimeout( applyBreachedState, 0 );
			}
		} );

		document.addEventListener( 'click', function ( event ) {
			const target = event.target;
			if ( ! target || ! target.closest ) {
				return;
			}
			if ( target.closest( '.wp-cancel-pw' ) ) {
				if ( debounceTimer ) {
					window.clearTimeout( debounceTimer );
				}
				clearBreachedState( true );
			} else if ( target.closest( '.wp-generate-pw' ) ) {
				window.setTimeout( function () {
					scheduleCheck( 150 );
				}, 80 );
			}
		} );

		const initial = getPassInput();
		if ( initial && initial.value ) {
			scheduleCheck( 200 );
		}
	}

	if ( 'loading' === document.readyState ) {
		document.addEventListener( 'DOMContentLoaded', bindEvents );
	} else {
		bindEvents();
	}
} )();
