<?php
/**
 * Password-screening hooks across reset, profile, registration, REST, and sign-in flows.
 *
 * @package WoudloperBreachedPasswordCheck
 */

namespace WoudloperBreachedPasswordCheck;

defined( 'ABSPATH' ) || exit;

/** Intercepts password submissions and optional sign-in checks without storing credentials. */
final class Guard {

	/** Error code returned when a candidate password appears in known breaches. */
	public const ERROR_CODE = 'woudloper_breached_password_check_breached';

	/**
	 * Shared Have I Been Pwned range client.
	 *
	 * @var Hibp_Client
	 */
	private $client;

	/**
	 * User ID authenticated via an Application Password during the active authenticate call.
	 *
	 * @var int
	 */
	private $app_password_user_id = 0;

	/**
	 * Create the password guard.
	 *
	 * @param Hibp_Client $client Shared range client.
	 */
	public function __construct( Hibp_Client $client ) {
		$this->client = $client;
	}

	/**
	 * Register WordPress and WooCommerce validation and sign-in hooks.
	 *
	 * @return void
	 */
	public function register() {
		add_action( 'validate_password_reset', array( $this, 'validate_password_reset' ), 10, 2 );
		add_action( 'user_profile_update_errors', array( $this, 'validate_profile_password' ), 10, 3 );
		add_action( 'woocommerce_save_account_details_errors', array( $this, 'validate_woocommerce_account' ), 10, 2 );
		add_filter( 'rest_pre_insert_user', array( $this, 'validate_rest_user' ), 10, 2 );
		add_filter( 'registration_errors', array( $this, 'validate_registration' ), 10, 3 );
		add_filter( 'woocommerce_registration_errors', array( $this, 'validate_woocommerce_registration' ), 10, 3 );

		add_filter( 'authenticate', array( $this, 'reset_application_password_context' ), 19, 1 );
		add_action( 'application_password_did_authenticate', array( $this, 'record_application_password_user' ), 10, 1 );
		add_filter( 'authenticate', array( $this, 'inspect_authenticated_login' ), 22, 3 );

		add_action( 'after_password_reset', array( $this, 'clear_user_notice' ), 10, 1 );
		add_action( 'password_reset', array( $this, 'clear_user_notice' ), 10, 1 );
		add_action( 'profile_update', array( $this, 'clear_notice_after_profile_password_change' ), 10, 2 );
	}

	/**
	 * Screen new passwords submitted through Core or WooCommerce lost-password forms.
	 *
	 * @param \WP_Error          $errors WP_Error accumulator.
	 * @param \WP_User|\WP_Error $user   Target user or validation error.
	 * @return void
	 */
	public function validate_password_reset( $errors, $user ) {
		if ( ! ( $errors instanceof \WP_Error ) || ! ( $user instanceof \WP_User ) ) {
			return;
		}
		$settings = Settings::get();
		if ( ! $settings['enabled'] || ! $settings['check_reset'] ) {
			return;
		}

		$candidate = $this->posted_password( array( 'pass1', 'password_1' ) );
		if ( '' === $candidate ) {
			return;
		}

		$result    = $this->client->check_password( $candidate, (int) $settings['threshold'] );
		$candidate = '';
		if ( $result['breached'] ) {
			$errors->add( self::ERROR_CODE, $this->error_message( $result['count'] ) );
			do_action( 'woudloper_breached_password_check_detected', (int) $user->ID, 'reset', (int) $result['count'] );
		}
	}

	/**
	 * Screen passwords set during profile updates or admin account creation.
	 *
	 * @param \WP_Error $errors WP_Error accumulator.
	 * @param bool      $update True when updating an existing account, false when creating one.
	 * @param \stdClass $user   Mutable user payload prepared by edit_user().
	 * @return void
	 */
	public function validate_profile_password( $errors, $update, $user ) {
		if ( ! ( $errors instanceof \WP_Error ) || ! is_object( $user ) ) {
			return;
		}
		$settings = Settings::get();
		$allowed  = $update ? (bool) $settings['check_profile'] : (bool) $settings['check_registration'];
		if ( ! $settings['enabled'] || ! $allowed ) {
			return;
		}
		if ( ! isset( $user->user_pass ) || ! is_string( $user->user_pass ) || '' === $user->user_pass ) {
			return;
		}

		$result = $this->client->check_password( $user->user_pass, (int) $settings['threshold'] );
		if ( $result['breached'] ) {
			$errors->add( self::ERROR_CODE, $this->error_message( $result['count'] ) );
			$user_id = isset( $user->ID ) ? (int) $user->ID : 0;
			do_action( 'woudloper_breached_password_check_detected', $user_id, $update ? 'profile' : 'registration', (int) $result['count'] );
		}
	}

	/**
	 * Screen passwords submitted through WooCommerce's Edit Account screen.
	 *
	 * @param \WP_Error $errors WP_Error accumulator.
	 * @param \stdClass $user   Mutable user object prepared by WooCommerce.
	 * @return void
	 */
	public function validate_woocommerce_account( $errors, $user ) {
		if ( ! ( $errors instanceof \WP_Error ) ) {
			return;
		}
		$settings = Settings::get();
		if ( ! $settings['enabled'] || ! $settings['check_profile'] ) {
			return;
		}

		$candidate = '';
		if ( is_object( $user ) && isset( $user->user_pass ) && is_string( $user->user_pass ) ) {
			$candidate = $user->user_pass;
		}
		if ( '' === $candidate ) {
			$candidate = $this->posted_password( array( 'password_1' ) );
		}
		if ( '' === $candidate ) {
			return;
		}

		$result    = $this->client->check_password( $candidate, (int) $settings['threshold'] );
		$candidate = '';
		if ( $result['breached'] ) {
			$errors->add( self::ERROR_CODE, $this->error_message( $result['count'] ) );
			$user_id = is_object( $user ) && isset( $user->ID ) ? (int) $user->ID : 0;
			do_action( 'woudloper_breached_password_check_detected', $user_id, 'woocommerce_profile', (int) $result['count'] );
		}
	}

	/**
	 * Screen passwords submitted through the WordPress REST Users endpoint.
	 *
	 * @param \stdClass        $prepared_user Prepared user object.
	 * @param \WP_REST_Request $request       Current REST request.
	 * @return \stdClass|\WP_Error
	 */
	public function validate_rest_user( $prepared_user, $request ) {
		if ( is_wp_error( $prepared_user ) || ! ( $request instanceof \WP_REST_Request ) ) {
			return $prepared_user;
		}

		$password = $request->get_param( 'password' );
		if ( ! is_string( $password ) || '' === $password ) {
			return $prepared_user;
		}

		$settings    = Settings::get();
		$is_existing = is_object( $prepared_user ) && ! empty( $prepared_user->ID );
		$allowed     = $is_existing ? (bool) $settings['check_profile'] : (bool) $settings['check_registration'];
		if ( ! $settings['enabled'] || ! $allowed ) {
			return $prepared_user;
		}

		$result   = $this->client->check_password( $password, (int) $settings['threshold'] );
		$password = '';
		if ( ! $result['breached'] ) {
			return $prepared_user;
		}

		$user_id = $is_existing ? (int) $prepared_user->ID : 0;
		do_action( 'woudloper_breached_password_check_detected', $user_id, 'rest', (int) $result['count'] );

		return new \WP_Error(
			self::ERROR_CODE,
			wp_strip_all_tags( $this->error_message( $result['count'] ) ),
			array( 'status' => 400 )
		);
	}

	/**
	 * Screen custom registration forms that accept a password during sign-up.
	 *
	 * @param \WP_Error $errors               WP_Error accumulator.
	 * @param string    $sanitized_user_login Sanitized username.
	 * @param string    $user_email           Registrant email address.
	 * @return \WP_Error
	 */
	public function validate_registration( $errors, $sanitized_user_login, $user_email ) {
		unset( $sanitized_user_login, $user_email );
		return $this->check_posted_registration( $errors, array( 'user_pass', 'pass1' ) );
	}

	/**
	 * Screen WooCommerce customer registration forms when direct password entry is enabled.
	 *
	 * @param \WP_Error $errors   WP_Error accumulator.
	 * @param string    $username Sanitized username.
	 * @param string    $email    Registrant email address.
	 * @return \WP_Error
	 */
	public function validate_woocommerce_registration( $errors, $username, $email ) {
		unset( $username, $email );
		return $this->check_posted_registration( $errors, array( 'password', 'account_password' ) );
	}

	/**
	 * Reset per-call Application Password state before priority-20 authentication handlers run.
	 *
	 * @param null|\WP_User|\WP_Error $user Current authentication result.
	 * @return null|\WP_User|\WP_Error
	 */
	public function reset_application_password_context( $user ) {
		$this->app_password_user_id = 0;
		return $user;
	}

	/**
	 * Record that the active authenticate call succeeded through an Application Password.
	 *
	 * @param \WP_User $user Authenticated user.
	 * @return void
	 */
	public function record_application_password_user( $user ) {
		$this->app_password_user_id = $user instanceof \WP_User ? (int) $user->ID : 0;
	}

	/**
	 * Optionally warn or require a password reset after WordPress verifies the user's password.
	 *
	 * Runs at priority 22: after Core priority-20 password verification (so invalid credentials
	 * never trigger range queries) and before Bulk Password Reset's priority-25 login gate.
	 *
	 * @param null|\WP_User|\WP_Error $user     Authenticated user or error.
	 * @param string                  $username Submitted username or email.
	 * @param string                  $password Verified plaintext password.
	 * @return null|\WP_User|\WP_Error
	 */
	public function inspect_authenticated_login( $user, $username, $password ) {
		unset( $username );
		if ( ! ( $user instanceof \WP_User ) ) {
			return $user;
		}
		if ( (int) $user->ID === $this->app_password_user_id ) {
			return $user;
		}
		if ( ! is_string( $password ) || '' === $password ) {
			return $user;
		}

		$settings = Settings::get();
		if ( ! $settings['enabled'] || 'none' === $settings['login_action'] ) {
			return $user;
		}

		$result   = $this->client->check_password( $password, (int) $settings['threshold'] );
		$password = '';
		if ( ! $result['breached'] ) {
			return $user;
		}

		$user_id    = (int) $user->ID;
		$send_email = ! empty( $settings['send_login_reset_email'] );
		do_action( 'woudloper_breached_password_check_detected', $user_id, 'login', (int) $result['count'] );

		if ( 'require' === $settings['login_action'] && $this->delegate_login_requirement( $user, $send_email ) ) {
			delete_user_meta( $user_id, Settings::NOTICE_META_KEY );
			if ( ! $send_email ) {
				return new \WP_Error(
					'bpr_password_change_required',
					sprintf(
						/* translators: %s: URL to the WordPress Lost Password screen. */
						__( '<strong>Security notice:</strong> Your password has appeared in a known public data breach and must be changed before signing in. Use <a href="%s">Lost your password?</a> to request a reset link.', 'woudloper-breached-password-check' ),
						esc_url( wp_lostpassword_url() )
					)
				);
			}
			return $user;
		}

		update_user_meta( $user_id, Settings::NOTICE_META_KEY, time() );
		return $user;
	}

	/**
	 * Clear any stored sign-in warning once the user completes a password reset.
	 *
	 * @param \WP_User $user User whose password was reset.
	 * @return void
	 */
	public function clear_user_notice( $user ) {
		if ( $user instanceof \WP_User ) {
			delete_user_meta( (int) $user->ID, Settings::NOTICE_META_KEY );
		}
	}

	/**
	 * Clear any stored sign-in warning when a profile edit changes the user's password hash.
	 *
	 * @param int      $user_id       Updated user ID.
	 * @param \WP_User $old_user_data Previous user record prior to saving.
	 * @return void
	 */
	public function clear_notice_after_profile_password_change( $user_id, $old_user_data ) {
		if ( ! ( $old_user_data instanceof \WP_User ) ) {
			return;
		}
		$updated = get_userdata( (int) $user_id );
		if ( $updated instanceof \WP_User && $updated->user_pass !== $old_user_data->user_pass ) {
			delete_user_meta( (int) $user_id, Settings::NOTICE_META_KEY );
		}
	}

	/**
	 * Delegate login-time reset enforcement to Bulk Password Reset 2.2.0+ when available.
	 *
	 * When $send_email is true, sends a standard single-use WordPress reset link before
	 * recording a new pending requirement (falling back to a warning if email delivery fails).
	 * When $send_email is false, records the requirement without sending automatic mail so
	 * the user requests their own reset link via Lost your password.
	 *
	 * @param \WP_User $user       Authenticated user.
	 * @param bool     $send_email Whether to automatically email a single-use reset link.
	 * @return bool True when sign-in enforcement is active for this user.
	 */
	private function delegate_login_requirement( \WP_User $user, $send_email ) {
		if ( ! Settings::has_enforcement_companion() || $this->is_protected_account( $user ) ) {
			return false;
		}

		$user_id = (int) $user->ID;
		if ( method_exists( '\BulkPasswordReset\Requirements', 'is_pending' )
			&& \BulkPasswordReset\Requirements::is_pending( $user_id ) ) {
			return true;
		}

		$allowed = wp_is_password_reset_allowed_for_user( $user );
		if ( is_wp_error( $allowed ) || ! $allowed ) {
			return false;
		}

		if ( $send_email ) {
			$mail_sent = retrieve_password( $user->user_login );
			if ( true !== $mail_sent ) {
				return false;
			}
		}

		$recorded = \BulkPasswordReset\Requirements::require_for_login_policy( $user_id, 'woudloper-breached-password-check' );
		return ! is_wp_error( $recorded ) && ! empty( $recorded );
	}

	/**
	 * Protect administrator and user-management accounts from automatic login lockouts.
	 *
	 * @param \WP_User $user Candidate account.
	 * @return bool
	 */
	private function is_protected_account( \WP_User $user ) {
		return is_super_admin( (int) $user->ID )
			|| user_can( $user, 'manage_options' )
			|| user_can( $user, 'edit_users' )
			|| in_array( 'administrator', (array) $user->roles, true );
	}

	/**
	 * Validate a posted password on registration hooks when one was supplied.
	 *
	 * @param \WP_Error          $errors WP_Error accumulator.
	 * @param array<int, string> $fields Candidate POST field names.
	 * @return \WP_Error
	 */
	private function check_posted_registration( $errors, $fields ) {
		if ( ! ( $errors instanceof \WP_Error ) ) {
			return $errors;
		}
		$settings = Settings::get();
		if ( ! $settings['enabled'] || ! $settings['check_registration'] ) {
			return $errors;
		}

		$candidate = $this->posted_password( $fields );
		if ( '' === $candidate ) {
			return $errors;
		}

		$result    = $this->client->check_password( $candidate, (int) $settings['threshold'] );
		$candidate = '';
		if ( $result['breached'] ) {
			$errors->add( self::ERROR_CODE, $this->error_message( $result['count'] ) );
			do_action( 'woudloper_breached_password_check_detected', 0, 'registration', (int) $result['count'] );
		}
		return $errors;
	}

	/**
	 * Read a raw candidate password from $_POST without stripping valid password characters.
	 *
	 * @param array<int, string> $fields Ordered POST keys to inspect.
	 * @return string
	 */
	private function posted_password( $fields ) {
		foreach ( $fields as $field ) {
			// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Invoked inside Core/WooCommerce password hooks after upstream nonce validation; passwords must be hashed verbatim.
			if ( isset( $_POST[ $field ] ) && is_string( $_POST[ $field ] ) ) {
				$value = wp_unslash( $_POST[ $field ] );
				if ( '' !== $value ) {
					return $value;
				}
			}
			// phpcs:enable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		}
		return '';
	}

	/**
	 * Build a localized, user-helpful explanation when a breached password is rejected.
	 *
	 * @param int $count Number of breach appearances reported by Pwned Passwords.
	 * @return string
	 */
	private function error_message( $count ) {
		$formatted = number_format_i18n( max( 1, (int) $count ) );
		return sprintf(
			/* translators: %s: formatted number of times this password appeared in known data breaches. */
			__( '<strong>Error:</strong> This password has appeared in known data breaches (%s times) and is not safe to use. Please choose a different, unique password.', 'woudloper-breached-password-check' ),
			esc_html( $formatted )
		);
	}
}
