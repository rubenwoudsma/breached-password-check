<?php
/**
 * Privacy-preserving Have I Been Pwned k-anonymity range client.
 *
 * @package WoudloperBreachedPasswordCheck
 */

namespace WoudloperBreachedPasswordCheck;

defined( 'ABSPATH' ) || exit;

/**
 * Queries the Pwned Passwords range API using only a 5-character SHA-1 prefix.
 *
 * Plaintext passwords, full SHA-1 hashes, usernames, and email addresses are
 * never transmitted, cached in the database, or written to debug logs.
 */
final class Hibp_Client {

	/** Official Pwned Passwords v3 range endpoint. */
	public const API_BASE = 'https://api.pwnedpasswords.com/range/';

	/** Fixed public SHA-1 prefix for connectivity self-tests (never derived from user data). */
	public const PROBE_PREFIX = '5BAA6';

	/**
	 * Per-request in-memory cache of raw range bodies keyed by 5-char uppercase hex prefix.
	 *
	 * @var array<string, string>
	 */
	private $range_cache = array();

	/**
	 * Check whether a candidate password appears in known breaches at or above threshold.
	 *
	 * Fails open whenever the remote service is unreachable, times out, or returns an
	 * unexpected payload so external outages never block legitimate user access.
	 *
	 * @param string $password  Candidate password in memory.
	 * @param int    $threshold Minimum breach count required to flag the password.
	 * @return array{breached: bool, count: int, error: bool}
	 */
	public function check_password( $password, $threshold = 1 ) {
		if ( ! is_string( $password ) || '' === $password ) {
			return array(
				'breached' => false,
				'count'    => 0,
				'error'    => false,
			);
		}

		$hash     = strtoupper( sha1( $password ) );
		$password = '';
		$prefix   = substr( $hash, 0, 5 );
		$suffix   = substr( $hash, 5 );
		$body     = $this->fetch_range( $prefix, true );

		if ( null === $body ) {
			return array(
				'breached' => false,
				'count'    => 0,
				'error'    => true,
			);
		}

		$parsed = $this->parse_range_body( $body, $suffix );
		if ( ! $parsed['valid'] ) {
			return array(
				'breached' => false,
				'count'    => 0,
				'error'    => true,
			);
		}

		$effective_threshold = (int) apply_filters( 'woudloper_breached_password_check_threshold', max( 1, (int) $threshold ) );
		$effective_threshold = max( Settings::MIN_THRESHOLD, min( Settings::MAX_THRESHOLD, $effective_threshold ) );

		return array(
			'breached' => $parsed['count'] >= $effective_threshold,
			'count'    => $parsed['count'],
			'error'    => false,
		);
	}

	/**
	 * Run a live connectivity self-test using the fixed public 5BAA6 range prefix.
	 *
	 * @return array{ok: bool, status: int, entries: int}
	 */
	public function probe_connection() {
		$response = $this->request_prefix( self::PROBE_PREFIX );
		if ( is_wp_error( $response ) ) {
			return array(
				'ok'      => false,
				'status'  => 0,
				'entries' => 0,
			);
		}

		$status = (int) wp_remote_retrieve_response_code( $response );
		$body   = (string) wp_remote_retrieve_body( $response );
		if ( 200 !== $status || '' === $body ) {
			return array(
				'ok'      => false,
				'status'  => $status,
				'entries' => 0,
			);
		}

		$parsed = $this->parse_range_body( $body, str_repeat( '0', 35 ) );
		return array(
			'ok'      => $parsed['valid'],
			'status'  => $status,
			'entries' => $parsed['entries'],
		);
	}

	/**
	 * Clear the in-memory range cache (used by tests between scenarios).
	 *
	 * @return void
	 */
	public function reset_cache() {
		$this->range_cache = array();
	}

	/**
	 * Retrieve a 5-character range response, optionally reusing the request cache.
	 *
	 * @param string $prefix    Uppercase 5-character hexadecimal SHA-1 prefix.
	 * @param bool   $use_cache Whether to reuse an earlier response from this request.
	 * @return string|null
	 */
	private function fetch_range( $prefix, $use_cache ) {
		if ( 1 !== preg_match( '/^[0-9A-F]{5}$/', $prefix ) ) {
			return null;
		}
		if ( $use_cache && isset( $this->range_cache[ $prefix ] ) ) {
			return $this->range_cache[ $prefix ];
		}

		$response = $this->request_prefix( $prefix );
		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return null;
		}

		$body = (string) wp_remote_retrieve_body( $response );
		if ( '' === $body ) {
			return null;
		}

		if ( $use_cache ) {
			$this->range_cache[ $prefix ] = $body;
		}
		return $body;
	}

	/**
	 * Perform the HTTPS GET against the Pwned Passwords range endpoint.
	 *
	 * @param string $prefix Uppercase 5-character hexadecimal SHA-1 prefix.
	 * @return array<string, mixed>|\WP_Error
	 */
	private function request_prefix( $prefix ) {
		$default_args = array(
			'timeout'     => 3,
			'redirection' => 0,
			'sslverify'   => true,
			'headers'     => array(
				'Add-Padding' => 'true',
				'Accept'      => 'text/plain',
			),
			'user-agent'  => 'WordPress-WoudloperBreachedPasswordCheck/' . WOUDLOPER_BREACHED_PASSWORD_CHECK_VERSION,
		);
		$args         = apply_filters( 'woudloper_breached_password_check_http_args', $default_args );
		if ( ! is_array( $args ) ) {
			$args = $default_args;
		}
		$args['sslverify']   = true;
		$args['redirection'] = 0;

		return wp_remote_get( self::API_BASE . $prefix, $args );
	}

	/**
	 * Parse a Pwned Passwords range response and match a 35-character SHA-1 suffix.
	 *
	 * Padded responses include synthetic entries with a count of 0; those are counted
	 * toward structural validity but ignored for breach matches.
	 *
	 * @param string $body   Raw plaintext response body.
	 * @param string $suffix Uppercase 35-character hexadecimal SHA-1 suffix.
	 * @return array{valid: bool, count: int, entries: int}
	 */
	private function parse_range_body( $body, $suffix ) {
		$lines   = preg_split( '/\r\n|\n|\r/', trim( $body ) );
		$entries = 0;
		$matched = 0;

		if ( ! is_array( $lines ) || empty( $lines ) ) {
			return array(
				'valid'   => false,
				'count'   => 0,
				'entries' => 0,
			);
		}

		foreach ( $lines as $line ) {
			$trimmed = trim( $line );
			if ( '' === $trimmed ) {
				continue;
			}
			$parts = explode( ':', $trimmed, 2 );
			if ( 2 !== count( $parts ) ) {
				continue;
			}
			$line_suffix = strtoupper( trim( $parts[0] ) );
			$line_count  = trim( $parts[1] );
			if ( 35 !== strlen( $line_suffix ) || ! ctype_xdigit( $line_suffix ) || ! ctype_digit( $line_count ) ) {
				continue;
			}
			++$entries;
			$count_value = (int) $line_count;
			if ( 0 < $count_value && hash_equals( $suffix, $line_suffix ) ) {
				$matched = $count_value;
			}
		}

		return array(
			'valid'   => 0 < $entries,
			'count'   => $matched,
			'entries' => $entries,
		);
	}
}
