<?php
/**
 * Administration menu, settings persistence, connectivity self-test, and user warnings.
 *
 * @package BreachedPasswordCheck
 */

namespace BreachedPasswordCheck;

defined( 'ABSPATH' ) || exit;

/** Handles authorized admin requests and user-facing breach notices. */
final class Admin {

	/** Menu slug under Users. */
	public const PAGE_SLUG = 'breached-password-check';

	/**
	 * Shared Have I Been Pwned range client.
	 *
	 * @var Hibp_Client
	 */
	private $client;

	/**
	 * Create the administration controller.
	 *
	 * @param Hibp_Client $client Shared range client.
	 */
	public function __construct( Hibp_Client $client ) {
		$this->client = $client;
	}

	/**
	 * Register menu, asset, action-link, POST, and notice hooks.
	 *
	 * @return void
	 */
	public function register() {
		add_action( 'admin_menu', array( $this, 'register_menu' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_styles' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( BREACHED_PASSWORD_CHECK_FILE ), array( $this, 'action_links' ) );

		add_action( 'admin_post_breached_password_check_save', array( $this, 'handle_save' ) );
		add_action( 'admin_post_breached_password_check_test', array( $this, 'handle_probe' ) );
		add_action( 'admin_post_breached_password_check_dismiss', array( $this, 'handle_dismiss_notice' ) );

		add_action( 'admin_notices', array( $this, 'render_breach_notice' ) );
		add_action( 'user_admin_notices', array( $this, 'render_breach_notice' ) );
	}

	/**
	 * Return the canonical URL for Users -> Breached Password Check.
	 *
	 * @return string
	 */
	public static function url() {
		return admin_url( 'users.php?page=' . self::PAGE_SLUG );
	}

	/**
	 * Check whether the current user may configure this plugin on the active site.
	 *
	 * @return bool
	 */
	public static function current_user_can_manage() {
		if ( is_multisite() && ! is_super_admin() ) {
			return false;
		}
		return current_user_can( 'manage_options' );
	}

	/**
	 * Register Users -> Breached Password Check for authorized administrators.
	 *
	 * @return void
	 */
	public function register_menu() {
		if ( ! self::current_user_can_manage() ) {
			return;
		}
		add_users_page(
			__( 'Breached Password Check', 'breached-password-check' ),
			__( 'Breached Password Check', 'breached-password-check' ),
			'manage_options',
			self::PAGE_SLUG,
			array( $this, 'render_page' )
		);
	}

	/**
	 * Enqueue scoped styles exclusively on this plugin's own administration screen.
	 *
	 * @param string $hook_suffix Current admin screen hook suffix.
	 * @return void
	 */
	public function enqueue_styles( $hook_suffix ) {
		if ( 'users_page_' . self::PAGE_SLUG !== $hook_suffix ) {
			return;
		}
		wp_enqueue_style(
			'breached-password-check-admin',
			plugins_url( 'assets/admin.css', BREACHED_PASSWORD_CHECK_FILE ),
			array( 'dashicons' ),
			BREACHED_PASSWORD_CHECK_VERSION
		);
	}

	/**
	 * Add a direct Settings link on the Plugins screen for authorized administrators.
	 *
	 * @param array<int|string, string> $links Existing action links.
	 * @return array<int|string, string>
	 */
	public function action_links( $links ) {
		if ( ! self::current_user_can_manage() ) {
			return $links;
		}
		$settings_link = sprintf(
			'<a href="%s">%s</a>',
			esc_url( self::url() ),
			esc_html__( 'Settings', 'breached-password-check' )
		);
		array_unshift( $links, $settings_link );
		return $links;
	}

	/**
	 * Render the plugin settings page.
	 *
	 * @return void
	 */
	public function render_page() {
		if ( ! self::current_user_can_manage() ) {
			wp_die( esc_html__( 'You do not have permission to manage breached-password settings.', 'breached-password-check' ), 403 );
		}

		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Read-only redirect notice codes; no state changes occur here.
		$status  = isset( $_GET['bpc_status'] ) && is_string( $_GET['bpc_status'] )
			? sanitize_key( wp_unslash( $_GET['bpc_status'] ) )
			: '';
		$entries = isset( $_GET['bpc_entries'] ) && is_scalar( $_GET['bpc_entries'] )
			? absint( wp_unslash( (string) $_GET['bpc_entries'] ) )
			: 0;
		$http    = isset( $_GET['bpc_http'] ) && is_scalar( $_GET['bpc_http'] )
			? absint( wp_unslash( (string) $_GET['bpc_http'] ) )
			: 0;
		// phpcs:enable WordPress.Security.NonceVerification.Recommended

		$view = new View( Settings::get(), $status, $entries, $http );
		$view->render();
	}

	/**
	 * Save updated plugin settings over an authenticated POST request.
	 *
	 * @return void
	 */
	public function handle_save() {
		$this->require_post_and_operator( 'breached_password_check_save' );

		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Verified in require_post_and_operator().
		$raw_settings = array(
			'enabled'            => ! empty( $_POST['enabled'] ),
			'threshold'          => isset( $_POST['threshold'] ) && is_scalar( $_POST['threshold'] )
				? absint( wp_unslash( (string) $_POST['threshold'] ) )
				: 1,
			'check_reset'        => ! empty( $_POST['check_reset'] ),
			'check_profile'      => ! empty( $_POST['check_profile'] ),
			'check_registration' => ! empty( $_POST['check_registration'] ),
			'login_action'       => isset( $_POST['login_action'] ) && is_string( $_POST['login_action'] )
				? sanitize_key( wp_unslash( $_POST['login_action'] ) )
				: 'none',
		);
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		Settings::save( Settings::sanitize_form( $raw_settings ) );

		wp_safe_redirect( add_query_arg( 'bpc_status', 'saved', self::url() ) );
		exit;
	}

	/**
	 * Run the fixed 5BAA6 range connectivity test over an authenticated POST request.
	 *
	 * @return void
	 */
	public function handle_probe() {
		$this->require_post_and_operator( 'breached_password_check_test' );

		$probe = $this->client->probe_connection();
		$args  = $probe['ok']
			? array(
				'bpc_status'  => 'probe-ok',
				'bpc_entries' => (int) $probe['entries'],
			)
			: array(
				'bpc_status' => 'probe-failed',
				'bpc_http'   => (int) $probe['status'],
			);

		wp_safe_redirect( add_query_arg( $args, self::url() ) );
		exit;
	}

	/**
	 * Allow a signed-in user to dismiss their own sign-in breach warning notice.
	 *
	 * @return void
	 */
	public function handle_dismiss_notice() {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
		if ( 'POST' !== strtoupper( $method ) || ! is_user_logged_in() ) {
			wp_die( esc_html__( 'Invalid request.', 'breached-password-check' ), 403 );
		}
		check_admin_referer( 'breached_password_check_dismiss' );

		delete_user_meta( get_current_user_id(), Settings::NOTICE_META_KEY );

		$redirect = wp_get_referer();
		wp_safe_redirect( $redirect ? $redirect : admin_url( 'profile.php' ) );
		exit;
	}

	/**
	 * Show a non-blocking password warning banner only to the affected signed-in user.
	 *
	 * @return void
	 */
	public function render_breach_notice() {
		if ( ! is_user_logged_in() ) {
			return;
		}
		$user_id = get_current_user_id();
		$flagged = get_user_meta( $user_id, Settings::NOTICE_META_KEY, true );
		if ( empty( $flagged ) ) {
			return;
		}
		?>
		<div class="notice notice-warning">
			<p>
				<strong><?php esc_html_e( 'Security recommendation:', 'breached-password-check' ); ?></strong>
				<?php esc_html_e( 'Your current password has appeared in a known public data breach. Please choose a new, unique password on your profile page.', 'breached-password-check' ); ?>
			</p>
			<p>
				<a class="button button-primary" href="<?php echo esc_url( self_admin_url( 'profile.php#password' ) ); ?>"><?php esc_html_e( 'Update password', 'breached-password-check' ); ?></a>
			</p>
			<form action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" method="post">
				<input type="hidden" name="action" value="breached_password_check_dismiss">
				<?php wp_nonce_field( 'breached_password_check_dismiss' ); ?>
				<button type="submit" class="button-link"><?php esc_html_e( 'Dismiss this reminder', 'breached-password-check' ); ?></button>
			</form>
		</div>
		<?php
	}

	/**
	 * Enforce POST method, operator capability, and nonce validity before state changes.
	 *
	 * @param string $nonce_action Expected nonce action name.
	 * @return void
	 */
	private function require_post_and_operator( $nonce_action ) {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
		if ( 'POST' !== strtoupper( $method ) ) {
			wp_die( esc_html__( 'POST request required.', 'breached-password-check' ), 405 );
		}
		if ( ! self::current_user_can_manage() ) {
			wp_die( esc_html__( 'You do not have permission to manage breached-password settings.', 'breached-password-check' ), 403 );
		}
		check_admin_referer( $nonce_action );
	}
}
