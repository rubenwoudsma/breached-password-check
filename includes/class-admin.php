<?php
/**
 * Administration menu, live password-meter assets, settings persistence, and user warnings.
 *
 * @package WoudloperBreachedPasswordCheck
 */

namespace WoudloperBreachedPasswordCheck;

defined( 'ABSPATH' ) || exit;

/** Handles authorized admin requests, live password-field scripts, and breach notices. */
final class Admin {

	/** Menu slug under Users. */
	public const PAGE_SLUG = 'woudloper-breached-password-check';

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
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_admin_assets' ) );
		add_action( 'login_enqueue_scripts', array( $this, 'enqueue_login_assets' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( WOUDLOPER_BREACHED_PASSWORD_CHECK_FILE ), array( $this, 'action_links' ) );

		add_action( 'admin_post_woudloper_breached_password_check_save', array( $this, 'handle_save' ) );
		add_action( 'admin_post_woudloper_breached_password_check_test', array( $this, 'handle_probe' ) );
		add_action( 'admin_post_woudloper_breached_password_check_dismiss', array( $this, 'handle_dismiss_notice' ) );

		add_action( 'admin_notices', array( $this, 'render_breach_notice' ) );
		add_action( 'user_admin_notices', array( $this, 'render_breach_notice' ) );
	}

	/**
	 * Return the canonical URL for Users -> Breached Passwords.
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
	 * Register Users -> Breached Passwords for authorized administrators.
	 *
	 * Uses a compact menu label so it fits on a single line in WordPress's 160px sidebar.
	 *
	 * @return void
	 */
	public function register_menu() {
		if ( ! self::current_user_can_manage() ) {
			return;
		}
		add_users_page(
			__( 'Woudloper Breached Password Check', 'woudloper-breached-password-check' ),
			__( 'Breached Passwords', 'woudloper-breached-password-check' ),
			'manage_options',
			self::PAGE_SLUG,
			array( $this, 'render_page' )
		);
	}

	/**
	 * Enqueue scoped admin styles on the settings screen and live meter script on user forms.
	 *
	 * @param string $hook_suffix Current admin screen hook suffix.
	 * @return void
	 */
	public function enqueue_admin_assets( $hook_suffix ) {
		if ( 'users_page_' . self::PAGE_SLUG === $hook_suffix ) {
			wp_enqueue_style(
				'woudloper-breached-password-check-admin',
				plugins_url( 'assets/admin.css', WOUDLOPER_BREACHED_PASSWORD_CHECK_FILE ),
				array( 'dashicons' ),
				WOUDLOPER_BREACHED_PASSWORD_CHECK_VERSION
			);
			wp_enqueue_script(
				'woudloper-breached-password-check-settings',
				plugins_url( 'assets/admin-settings.js', WOUDLOPER_BREACHED_PASSWORD_CHECK_FILE ),
				array(),
				WOUDLOPER_BREACHED_PASSWORD_CHECK_VERSION,
				true
			);
			return;
		}

		$settings = Settings::get();
		if ( ! $settings['enabled'] ) {
			return;
		}

		$is_profile = in_array( $hook_suffix, array( 'profile.php', 'user-edit.php' ), true ) && ! empty( $settings['check_profile'] );
		$is_new     = 'user-new.php' === $hook_suffix && ! empty( $settings['check_registration'] );
		if ( $is_profile || $is_new ) {
			$this->enqueue_password_meter_script( $settings, $is_profile );
		}
	}

	/**
	 * Enqueue the live password-meter script on WordPress lost-password reset screens.
	 *
	 * @return void
	 */
	public function enqueue_login_assets() {
		$settings = Settings::get();
		if ( ! $settings['enabled'] || empty( $settings['check_reset'] ) ) {
			return;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only routing check on wp-login.php.
		$action = isset( $_REQUEST['action'] ) && is_string( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : '';
		if ( in_array( $action, array( 'rp', 'resetpass' ), true ) ) {
			$this->enqueue_password_meter_script( $settings, false );
		}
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
			esc_html__( 'Settings', 'woudloper-breached-password-check' )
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
			wp_die( esc_html__( 'You do not have permission to manage breached-password settings.', 'woudloper-breached-password-check' ), 403 );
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
		$this->require_post_and_operator( 'woudloper_breached_password_check_save' );

		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Verified in require_post_and_operator().
		$raw_settings = array(
			'enabled'                => ! empty( $_POST['enabled'] ),
			'threshold'              => isset( $_POST['threshold'] ) && is_scalar( $_POST['threshold'] )
				? absint( wp_unslash( (string) $_POST['threshold'] ) )
				: 1,
			'check_reset'            => ! empty( $_POST['check_reset'] ),
			'check_profile'          => ! empty( $_POST['check_profile'] ),
			'check_registration'     => ! empty( $_POST['check_registration'] ),
			'login_action'           => isset( $_POST['login_action'] ) && is_string( $_POST['login_action'] )
				? sanitize_key( wp_unslash( $_POST['login_action'] ) )
				: 'none',
			'send_login_reset_email' => ! empty( $_POST['send_login_reset_email'] ),
		);
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		Settings::save( Settings::sanitize_form( $raw_settings, Settings::has_enforcement_companion() ) );

		wp_safe_redirect( add_query_arg( 'bpc_status', 'saved', self::url() ) );
		exit;
	}

	/**
	 * Run the fixed 5BAA6 range connectivity test over an authenticated POST request.
	 *
	 * @return void
	 */
	public function handle_probe() {
		$this->require_post_and_operator( 'woudloper_breached_password_check_test' );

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
			wp_die( esc_html__( 'Invalid request.', 'woudloper-breached-password-check' ), 403 );
		}
		check_admin_referer( 'woudloper_breached_password_check_dismiss' );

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
				<strong><?php esc_html_e( 'Security recommendation:', 'woudloper-breached-password-check' ); ?></strong>
				<?php esc_html_e( 'Your current password has appeared in a known public data breach. Please choose a new, unique password on your profile page.', 'woudloper-breached-password-check' ); ?>
			</p>
			<p>
				<a class="button button-primary" href="<?php echo esc_url( self_admin_url( 'profile.php#password' ) ); ?>"><?php esc_html_e( 'Update password', 'woudloper-breached-password-check' ); ?></a>
			</p>
			<form action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" method="post">
				<input type="hidden" name="action" value="woudloper_breached_password_check_dismiss">
				<?php wp_nonce_field( 'woudloper_breached_password_check_dismiss' ); ?>
				<button type="submit" class="button-link"><?php esc_html_e( 'Dismiss this reminder', 'woudloper-breached-password-check' ); ?></button>
			</form>
		</div>
		<?php
	}

	/**
	 * Enqueue the debounced client-side range checker alongside Core's user-profile meter.
	 *
	 * @param array<string, bool|int|string> $settings        Active plugin settings.
	 * @param bool                           $optional_change True when empty password leaves existing account unchanged.
	 * @return void
	 */
	private function enqueue_password_meter_script( $settings, $optional_change ) {
		wp_enqueue_script(
			'woudloper-breached-password-check-meter',
			plugins_url( 'assets/password-check.js', WOUDLOPER_BREACHED_PASSWORD_CHECK_FILE ),
			array( 'user-profile' ),
			WOUDLOPER_BREACHED_PASSWORD_CHECK_VERSION,
			true
		);

		$default_config = array(
			'apiBase'          => Hibp_Client::API_BASE,
			'threshold'        => (int) $settings['threshold'],
			'optionalPassword' => (bool) $optional_change,
			'checkingText'     => __( 'Checking breach database…', 'woudloper-breached-password-check' ),
			/* translators: %s: formatted count of times the password appeared in public data breaches. */
			'breachedTemplate' => __( 'Breached password — seen %s times in data breaches', 'woudloper-breached-password-check' ),
		);
		$config         = apply_filters( 'woudloper_breached_password_check_js_config', $default_config );
		if ( ! is_array( $config ) ) {
			$config = $default_config;
		}

		wp_add_inline_script(
			'woudloper-breached-password-check-meter',
			'window.woudloperBpcPasswordCheck = ' . wp_json_encode( $config ) . ';',
			'before'
		);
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
			wp_die( esc_html__( 'POST request required.', 'woudloper-breached-password-check' ), 405 );
		}
		if ( ! self::current_user_can_manage() ) {
			wp_die( esc_html__( 'You do not have permission to manage breached-password settings.', 'woudloper-breached-password-check' ), 403 );
		}
		check_admin_referer( $nonce_action );
	}
}
