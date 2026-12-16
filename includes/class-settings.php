<?php
/**
 * Normalized site settings for breached-password screening.
 *
 * @package BreachedPasswordCheck
 */

namespace BreachedPasswordCheck;

defined( 'ABSPATH' ) || exit;

/** Stores and validates plugin settings without autoloading unused options. */
final class Settings {

	/** Option key storing normalized per-site settings. */
	public const OPTION_NAME = 'breached_password_check_settings';

	/** User meta key flagging a non-blocking sign-in breach warning. */
	public const NOTICE_META_KEY = '_breached_password_check_notice';

	/** Supported actions when an existing password matches a breach at sign-in. */
	public const LOGIN_ACTIONS = array( 'none', 'warn', 'require' );

	/** Minimum configurable breach-appearance threshold. */
	public const MIN_THRESHOLD = 1;

	/** Maximum configurable breach-appearance threshold. */
	public const MAX_THRESHOLD = 1000000;

	/**
	 * Default plugin settings for a fresh installation.
	 *
	 * @return array<string, bool|int|string>
	 */
	public static function defaults() {
		return array(
			'enabled'                => true,
			'threshold'              => 1,
			'check_reset'            => true,
			'check_profile'          => true,
			'check_registration'     => true,
			'login_action'           => 'none',
			'send_login_reset_email' => false,
		);
	}

	/**
	 * Read the current site's normalized settings.
	 *
	 * @return array<string, bool|int|string>
	 */
	public static function get() {
		$stored = get_option( self::OPTION_NAME, array() );
		if ( ! is_array( $stored ) ) {
			return self::defaults();
		}
		return self::normalize_stored( $stored );
	}

	/**
	 * Normalize raw form input where unchecked checkboxes are omitted.
	 *
	 * @param array<string, mixed> $input Raw form fields.
	 * @return array<string, bool|int|string>
	 */
	public static function sanitize_form( $input ) {
		$raw_threshold = isset( $input['threshold'] ) && is_scalar( $input['threshold'] )
			? absint( (string) $input['threshold'] )
			: 1;
		$threshold     = max( self::MIN_THRESHOLD, min( self::MAX_THRESHOLD, $raw_threshold ) );
		$raw_login     = isset( $input['login_action'] ) && is_string( $input['login_action'] )
			? sanitize_key( $input['login_action'] )
			: 'none';
		$login_action  = in_array( $raw_login, self::LOGIN_ACTIONS, true ) ? $raw_login : 'none';

		return array(
			'enabled'                => ! empty( $input['enabled'] ),
			'threshold'              => $threshold,
			'check_reset'            => ! empty( $input['check_reset'] ),
			'check_profile'          => ! empty( $input['check_profile'] ),
			'check_registration'     => ! empty( $input['check_registration'] ),
			'login_action'           => $login_action,
			'send_login_reset_email' => ! empty( $input['send_login_reset_email'] ),
		);
	}

	/**
	 * Persist normalized settings without autoloading on public requests.
	 *
	 * @param array<string, mixed> $settings Settings array to normalize and save.
	 * @return void
	 */
	public static function save( $settings ) {
		$normalized = self::normalize_stored( $settings );
		update_option( self::OPTION_NAME, $normalized, false );
	}

	/**
	 * Check whether Bulk Password Reset 2.2.0+ login-policy enforcement is active.
	 *
	 * @return bool
	 */
	public static function has_enforcement_companion() {
		return class_exists( '\BulkPasswordReset\Requirements' )
			&& method_exists( '\BulkPasswordReset\Requirements', 'require_for_login_policy' );
	}

	/**
	 * Merge stored option keys against safe defaults.
	 *
	 * @param array<string, mixed> $stored Stored option payload.
	 * @return array<string, bool|int|string>
	 */
	private static function normalize_stored( $stored ) {
		$defaults  = self::defaults();
		$threshold = isset( $stored['threshold'] ) && is_numeric( $stored['threshold'] )
			? (int) $stored['threshold']
			: $defaults['threshold'];
		$threshold = max( self::MIN_THRESHOLD, min( self::MAX_THRESHOLD, $threshold ) );
		$login     = isset( $stored['login_action'] ) && is_string( $stored['login_action'] )
			? $stored['login_action']
			: $defaults['login_action'];

		return array(
			'enabled'                => array_key_exists( 'enabled', $stored ) ? (bool) $stored['enabled'] : $defaults['enabled'],
			'threshold'              => $threshold,
			'check_reset'            => array_key_exists( 'check_reset', $stored ) ? (bool) $stored['check_reset'] : $defaults['check_reset'],
			'check_profile'          => array_key_exists( 'check_profile', $stored ) ? (bool) $stored['check_profile'] : $defaults['check_profile'],
			'check_registration'     => array_key_exists( 'check_registration', $stored ) ? (bool) $stored['check_registration'] : $defaults['check_registration'],
			'login_action'           => in_array( $login, self::LOGIN_ACTIONS, true ) ? $login : $defaults['login_action'],
			'send_login_reset_email' => array_key_exists( 'send_login_reset_email', $stored ) ? (bool) $stored['send_login_reset_email'] : $defaults['send_login_reset_email'],
		);
	}
}
