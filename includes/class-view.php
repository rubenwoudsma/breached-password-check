<?php
/**
 * Presentation for the Woudloper Breached Password Check administration page.
 *
 * @package WoudloperBreachedPasswordCheck
 */

namespace WoudloperBreachedPasswordCheck;

defined( 'ABSPATH' ) || exit;

/** Renders the settings and companion-integration overview without mutating state. */
final class View {

	/**
	 * Current normalized site settings.
	 *
	 * @var array<string, bool|int|string>
	 */
	private $settings;

	/**
	 * Optional status banner slug from a completed POST action.
	 *
	 * @var string
	 */
	private $status;

	/**
	 * Range entries returned by a connectivity self-test.
	 *
	 * @var int
	 */
	private $probe_entries;

	/**
	 * HTTP status returned when a connectivity self-test failed.
	 *
	 * @var int
	 */
	private $probe_http;

	/**
	 * Create the administration view.
	 *
	 * @param array<string, bool|int|string> $settings      Normalized settings.
	 * @param string                         $status        Redirect status code.
	 * @param int                            $probe_entries Range entries from self-test.
	 * @param int                            $probe_http    HTTP status from failed self-test.
	 */
	public function __construct( $settings, $status = '', $probe_entries = 0, $probe_http = 0 ) {
		$this->settings      = $settings;
		$this->status        = $status;
		$this->probe_entries = $probe_entries;
		$this->probe_http    = $probe_http;
	}

	/**
	 * Render the complete plugin page.
	 *
	 * @return void
	 */
	public function render() {
		$icon      = plugins_url( 'assets/plugin-icon.png', WOUDLOPER_BREACHED_PASSWORD_CHECK_FILE );
		$logo      = plugins_url( 'assets/ruben-woudsma-logo.png', WOUDLOPER_BREACHED_PASSWORD_CHECK_FILE );
		$companion = Settings::companion_status();
		?>
		<div class="wrap">
			<hr class="wp-header-end">
			<div class="bpc-app">
				<header class="bpc-header">
					<div class="bpc-brand">
						<img class="bpc-plugin-icon" src="<?php echo esc_url( $icon ); ?>" width="64" height="64" alt="">
						<div>
							<p class="bpc-eyebrow"><?php esc_html_e( 'A WordPress tool by Ruben Woudsma', 'woudloper-breached-password-check' ); ?></p>
							<h1><?php esc_html_e( 'Woudloper Breached Password Check', 'woudloper-breached-password-check' ); ?></h1>
							<p class="bpc-intro"><?php esc_html_e( 'Stop known compromised passwords before they put accounts at risk.', 'woudloper-breached-password-check' ); ?></p>
						</div>
					</div>
					<span class="bpc-free-badge"><span class="dashicons dashicons-heart" aria-hidden="true"></span><?php esc_html_e( 'Free. Every feature.', 'woudloper-breached-password-check' ); ?></span>
				</header>

				<?php $this->render_feedback(); ?>

				<?php if ( is_multisite() ) : ?>
					<div class="bpc-callout bpc-callout--warning">
						<span class="dashicons dashicons-networking" aria-hidden="true"></span>
						<p><?php esc_html_e( 'Multisite: only super administrators can configure this page. Settings apply to forms and sign-ins handled on this site.', 'woudloper-breached-password-check' ); ?></p>
					</div>
				<?php endif; ?>

				<div class="bpc-layout">
					<main class="bpc-main" aria-label="<?php esc_attr_e( 'Breached password protection settings', 'woudloper-breached-password-check' ); ?>">
						<?php $this->render_settings_form( $companion ); ?>
						<?php $this->render_probe_card(); ?>
					</main>

					<aside class="bpc-sidebar" aria-label="<?php esc_attr_e( 'Privacy details, companion integration, and author', 'woudloper-breached-password-check' ); ?>">
						<section class="bpc-card bpc-card-body">
							<span class="bpc-aside-icon dashicons dashicons-shield-alt" aria-hidden="true"></span>
							<h2><?php esc_html_e( 'Privacy by design', 'woudloper-breached-password-check' ); ?></h2>
							<p><?php esc_html_e( 'Passwords never leave your WordPress server.', 'woudloper-breached-password-check' ); ?></p>
							<ul class="bpc-check-list">
								<li><?php esc_html_e( 'Only the first 5 characters of a SHA-1 hash are sent to Have I Been Pwned.', 'woudloper-breached-password-check' ); ?></li>
								<li><?php esc_html_e( 'Response padding prevents observers from inferring match sizes.', 'woudloper-breached-password-check' ); ?></li>
								<li><?php esc_html_e( 'If the external API is slow or unreachable, checks fail open so nobody is locked out.', 'woudloper-breached-password-check' ); ?></li>
							</ul>
							<details class="bpc-details">
								<summary><?php esc_html_e( 'What data is stored locally?', 'woudloper-breached-password-check' ); ?></summary>
								<p><?php esc_html_e( 'Only your plugin settings and, when sign-in warnings are enabled, a timestamp flag on affected accounts. No passwords or hashes are logged or cached in the database.', 'woudloper-breached-password-check' ); ?></p>
							</details>
						</section>

						<?php $this->render_companion_card( $companion ); ?>

						<section class="bpc-card bpc-card-body bpc-author">
							<div class="bpc-author-heading">
								<img class="bpc-author-logo" src="<?php echo esc_url( $logo ); ?>" width="56" height="56" alt="">
								<div><p class="bpc-eyebrow"><?php esc_html_e( 'Made by', 'woudloper-breached-password-check' ); ?></p><h2>Ruben Woudsma</h2></div>
							</div>
							<p><?php esc_html_e( 'Useful tools, shared freely. This plugin is open source, with no paid tier or total user limit.', 'woudloper-breached-password-check' ); ?></p>
							<a class="bpc-author-link" href="https://rubenwoudsma.nl/" target="_blank" rel="noopener noreferrer">rubenwoudsma.nl <span class="dashicons dashicons-external" aria-hidden="true"></span><span class="screen-reader-text"><?php esc_html_e( '(opens in a new tab)', 'woudloper-breached-password-check' ); ?></span></a>
						</section>
					</aside>
				</div>

				<footer class="bpc-footer"><?php echo esc_html( 'Woudloper Breached Password Check ' . WOUDLOPER_BREACHED_PASSWORD_CHECK_VERSION ); ?><span aria-hidden="true"> · </span><?php esc_html_e( 'Open source. No tracking.', 'woudloper-breached-password-check' ); ?></footer>
			</div>
		</div>
		<?php
	}

	/**
	 * Render post-redirect feedback banners inside the plugin layout.
	 *
	 * @return void
	 */
	private function render_feedback() {
		if ( 'saved' === $this->status ) {
			?>
			<div class="bpc-callout bpc-callout--success" role="status">
				<span class="dashicons dashicons-yes-alt" aria-hidden="true"></span>
				<p><?php esc_html_e( 'Settings saved.', 'woudloper-breached-password-check' ); ?></p>
			</div>
			<?php
		} elseif ( 'probe-ok' === $this->status ) {
			$message = sprintf(
				/* translators: %s: formatted count of hash suffixes returned in the test range. */
				__( 'Have I Been Pwned range API connection verified (%s range entries received for test prefix 5BAA6).', 'woudloper-breached-password-check' ),
				number_format_i18n( $this->probe_entries )
			);
			?>
			<div class="bpc-callout bpc-callout--success" role="status">
				<span class="dashicons dashicons-yes-alt" aria-hidden="true"></span>
				<p><?php echo esc_html( $message ); ?></p>
			</div>
			<?php
		} elseif ( 'probe-failed' === $this->status ) {
			$message = 0 < $this->probe_http
				? sprintf(
					/* translators: %d: HTTP status code returned by the remote API. */
					__( 'Could not verify the Have I Been Pwned range API (HTTP %d). Live password checks remain fail-open until connectivity recovers.', 'woudloper-breached-password-check' ),
					$this->probe_http
				)
				: __( 'Could not reach api.pwnedpasswords.com over HTTPS. Live password checks remain fail-open until connectivity recovers.', 'woudloper-breached-password-check' );
			?>
			<div class="bpc-callout bpc-callout--warning" role="alert">
				<span class="dashicons dashicons-warning" aria-hidden="true"></span>
				<p><?php echo esc_html( $message ); ?></p>
			</div>
			<?php
		}
	}

	/**
	 * Render the sidebar companion card reflecting Bulk Password Reset's installation state.
	 *
	 * @param array{state: string, plugin_file: string, version: string} $companion Companion status.
	 * @return void
	 */
	private function render_companion_card( $companion ) {
		$state       = $companion['state'];
		$plugin_file = $companion['plugin_file'];
		$version     = $companion['version'];
		?>
		<section class="bpc-card bpc-card-body">
			<div class="bpc-companion-header">
				<h2><?php esc_html_e( 'Bulk Password Reset', 'woudloper-breached-password-check' ); ?></h2>
				<?php if ( 'active' === $state ) : ?>
					<span class="bpc-pill bpc-pill--active"><?php esc_html_e( 'Active', 'woudloper-breached-password-check' ); ?></span>
				<?php elseif ( 'inactive' === $state ) : ?>
					<span class="bpc-pill bpc-pill--warning"><?php esc_html_e( 'Installed · Inactive', 'woudloper-breached-password-check' ); ?></span>
				<?php elseif ( 'outdated' === $state ) : ?>
					<span class="bpc-pill bpc-pill--warning"><?php esc_html_e( 'Update needed', 'woudloper-breached-password-check' ); ?></span>
				<?php else : ?>
					<span class="bpc-pill"><?php esc_html_e( 'Optional', 'woudloper-breached-password-check' ); ?></span>
				<?php endif; ?>
			</div>
			<?php if ( 'active' === $state ) : ?>
				<p><?php esc_html_e( 'Bulk Password Reset 2.2.0+ is active. Sign-in enforcement can block compromised sign-ins and track completion under Bulk Password Reset.', 'woudloper-breached-password-check' ); ?></p>
				<?php
				if ( current_user_can( 'edit_users' ) ) :
					$companion_url = method_exists( '\BulkPasswordReset\Admin', 'url' )
						? \BulkPasswordReset\Admin::url()
						: admin_url( 'users.php?page=bulk_password_reset' );
					?>
					<a class="bpc-author-link" href="<?php echo esc_url( $companion_url ); ?>"><?php esc_html_e( 'Open Bulk Password Reset', 'woudloper-breached-password-check' ); ?></a>
				<?php endif; ?>
			<?php elseif ( 'inactive' === $state ) : ?>
				<p><?php esc_html_e( 'Bulk Password Reset is installed on this site, but currently deactivated. Activate it to unlock mandatory password resets at sign-in.', 'woudloper-breached-password-check' ); ?></p>
				<?php
				if ( '' !== $plugin_file && current_user_can( 'activate_plugin', $plugin_file ) ) :
					$activate_url = wp_nonce_url(
						admin_url( 'plugins.php?action=activate&plugin=' . rawurlencode( $plugin_file ) ),
						'activate-plugin_' . $plugin_file
					);
					?>
					<a class="bpc-author-link" href="<?php echo esc_url( $activate_url ); ?>"><?php esc_html_e( 'Activate Bulk Password Reset', 'woudloper-breached-password-check' ); ?></a>
					<?php
				elseif ( current_user_can( 'activate_plugins' ) || is_super_admin() ) :
					$plugins_url = is_multisite()
						? network_admin_url( 'plugins.php?s=' . rawurlencode( 'Bulk Password Reset' ) )
						: admin_url( 'plugins.php?s=' . rawurlencode( 'Bulk Password Reset' ) );
					?>
					<a class="bpc-author-link" href="<?php echo esc_url( $plugins_url ); ?>"><?php esc_html_e( 'Manage on Plugins screen', 'woudloper-breached-password-check' ); ?></a>
				<?php endif; ?>
			<?php elseif ( 'outdated' === $state ) : ?>
				<p>
					<?php
					echo esc_html(
						sprintf(
							/* translators: %s: currently installed Bulk Password Reset version. */
							__( 'Bulk Password Reset %s is installed. Update to version 2.2.0 or newer to unlock sign-in reset enforcement.', 'woudloper-breached-password-check' ),
							'' !== $version ? $version : '< 2.2.0'
						)
					);
					?>
				</p>
				<?php
				if ( current_user_can( 'update_plugins' ) || current_user_can( 'activate_plugins' ) || is_super_admin() ) :
					$update_url = is_multisite()
						? network_admin_url( 'plugins.php?s=' . rawurlencode( 'Bulk Password Reset' ) )
						: admin_url( 'plugins.php?s=' . rawurlencode( 'Bulk Password Reset' ) );
					?>
					<a class="bpc-author-link" href="<?php echo esc_url( $update_url ); ?>"><?php esc_html_e( 'Update Bulk Password Reset', 'woudloper-breached-password-check' ); ?></a>
				<?php endif; ?>
			<?php else : ?>
				<p><?php esc_html_e( 'Pair with the free Bulk Password Reset plugin (2.2.0+) to enforce mandatory password changes at sign-in or reset roles in batches.', 'woudloper-breached-password-check' ); ?></p>
				<a class="bpc-author-link" href="https://wordpress.org/plugins/bulk-password-reset/" target="_blank" rel="noopener noreferrer">wordpress.org/plugins/bulk-password-reset <span class="dashicons dashicons-external" aria-hidden="true"></span><span class="screen-reader-text"><?php esc_html_e( '(opens in a new tab)', 'woudloper-breached-password-check' ); ?></span></a>
			<?php endif; ?>
		</section>
		<?php
	}

	/**
	 * Render the three-section settings form.
	 *
	 * @param array{state: string, plugin_file: string, version: string} $companion Companion status.
	 * @return void
	 */
	private function render_settings_form( $companion ) {
		$settings           = $this->settings;
		$companion_state    = $companion['state'];
		$has_companion      = 'active' === $companion_state;
		$paused_enforcement = ! $has_companion && 'require' === $settings['login_action'];
		$selected_login     = $paused_enforcement ? 'warn' : (string) $settings['login_action'];
		?>
		<form class="bpc-card" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" method="post">
			<input type="hidden" name="action" value="woudloper_breached_password_check_save">
			<?php wp_nonce_field( 'woudloper_breached_password_check_save' ); ?>

			<section class="bpc-form-section">
				<div class="bpc-section-heading"><span class="bpc-section-number" aria-hidden="true">01</span><h2><?php esc_html_e( 'Active protection & threshold', 'woudloper-breached-password-check' ); ?></h2></div>
				<p class="bpc-section-description"><?php esc_html_e( 'Reject passwords that appear in Have I Been Pwned’s public breach corpus using k-anonymity range lookups, with live feedback on password fields.', 'woudloper-breached-password-check' ); ?></p>

				<label class="bpc-toggle">
					<input type="checkbox" name="enabled" value="1" <?php checked( ! empty( $settings['enabled'] ) ); ?>>
					<span class="bpc-mode-content">
						<span class="bpc-mode-title"><?php esc_html_e( 'Enable Pwned Passwords range checks', 'woudloper-breached-password-check' ); ?> <span class="bpc-recommended"><?php esc_html_e( 'Recommended', 'woudloper-breached-password-check' ); ?></span></span>
						<span class="bpc-mode-description"><?php esc_html_e( 'Queries https://api.pwnedpasswords.com/range/{5-char-prefix} over HTTPS with response padding enabled.', 'woudloper-breached-password-check' ); ?></span>
					</span>
				</label>

				<div class="bpc-field-row">
					<label for="bpc-threshold" class="bpc-field-label"><?php esc_html_e( 'Minimum breach count', 'woudloper-breached-password-check' ); ?></label>
					<input id="bpc-threshold" class="bpc-number" type="number" name="threshold" min="1" max="1000000" step="1" value="<?php echo esc_attr( (string) $settings['threshold'] ); ?>" aria-describedby="bpc-threshold-help">
					<p id="bpc-threshold-help" class="bpc-help"><?php esc_html_e( 'NIST SP 800-63B recommends blocking any password seen even once (1). Raise this number only if you want to block solely widespread passwords.', 'woudloper-breached-password-check' ); ?></p>
				</div>
			</section>

			<section class="bpc-form-section">
				<div class="bpc-section-heading"><span class="bpc-section-number" aria-hidden="true">02</span><h2><?php esc_html_e( 'Where new passwords are checked', 'woudloper-breached-password-check' ); ?></h2></div>
				<p class="bpc-section-description"><?php esc_html_e( 'Choose which password-change and account-creation surfaces must reject breached passwords.', 'woudloper-breached-password-check' ); ?></p>

				<fieldset class="bpc-surfaces">
					<legend class="screen-reader-text"><?php esc_html_e( 'Protected password surfaces', 'woudloper-breached-password-check' ); ?></legend>
					<label class="bpc-surface">
						<input type="checkbox" name="check_reset" value="1" <?php checked( ! empty( $settings['check_reset'] ) ); ?>>
						<span><?php esc_html_e( 'Password resets (WordPress & WooCommerce)', 'woudloper-breached-password-check' ); ?></span>
					</label>
					<label class="bpc-surface">
						<input type="checkbox" name="check_profile" value="1" <?php checked( ! empty( $settings['check_profile'] ) ); ?>>
						<span><?php esc_html_e( 'Profile, admin user edits, REST API & WooCommerce account details', 'woudloper-breached-password-check' ); ?></span>
					</label>
					<label class="bpc-surface">
						<input type="checkbox" name="check_registration" value="1" <?php checked( ! empty( $settings['check_registration'] ) ); ?>>
						<span><?php esc_html_e( 'New account creation & custom registration forms', 'woudloper-breached-password-check' ); ?></span>
					</label>
				</fieldset>
			</section>

			<section class="bpc-form-section">
				<div class="bpc-section-heading"><span class="bpc-section-number" aria-hidden="true">03</span><h2><?php esc_html_e( 'Existing passwords at sign-in', 'woudloper-breached-password-check' ); ?></h2></div>
				<p class="bpc-section-description"><?php esc_html_e( 'WordPress stores irreversible password hashes, so existing passwords can only be checked at the moment a user signs in.', 'woudloper-breached-password-check' ); ?></p>

				<?php if ( $paused_enforcement ) : ?>
					<div class="bpc-callout bpc-callout--inline" role="status">
						<span class="dashicons dashicons-warning" aria-hidden="true"></span>
						<p><?php esc_html_e( 'Sign-in reset enforcement is paused because Bulk Password Reset 2.2.0+ is not currently active. Affected sign-ins safely receive the dashboard warning until Bulk Password Reset is active again.', 'woudloper-breached-password-check' ); ?></p>
					</div>
				<?php endif; ?>

				<fieldset class="bpc-modes">
					<legend class="screen-reader-text"><?php esc_html_e( 'Sign-in action', 'woudloper-breached-password-check' ); ?></legend>
					<label class="bpc-mode">
						<input type="radio" name="login_action" value="none" <?php checked( 'none', $selected_login ); ?>>
						<span class="bpc-mode-content">
							<span class="bpc-mode-title"><?php esc_html_e( 'Do not check during sign-in', 'woudloper-breached-password-check' ); ?> <span class="bpc-recommended"><?php esc_html_e( 'Default', 'woudloper-breached-password-check' ); ?></span></span>
							<span class="bpc-mode-description"><?php esc_html_e( 'Only screen new and changed passwords. Sign-in requests make zero external API calls.', 'woudloper-breached-password-check' ); ?></span>
						</span>
					</label>

					<label class="bpc-mode">
						<input type="radio" name="login_action" value="warn" <?php checked( 'warn', $selected_login ); ?>>
						<span class="bpc-mode-content">
							<span class="bpc-mode-title"><?php esc_html_e( 'Allow sign-in and show a dashboard warning', 'woudloper-breached-password-check' ); ?></span>
							<span class="bpc-mode-description"><?php esc_html_e( 'Checks verified passwords at sign-in and displays a reminder with a direct profile link until the user updates their password.', 'woudloper-breached-password-check' ); ?></span>
						</span>
					</label>

					<div class="bpc-mode-group<?php echo $has_companion ? '' : ' bpc-mode-group--disabled'; ?>">
						<label class="bpc-mode bpc-mode--enforce">
							<input type="radio" name="login_action" value="require" <?php checked( 'require', $selected_login ); ?> <?php disabled( ! $has_companion ); ?>>
							<span class="bpc-mode-content">
								<span class="bpc-mode-title">
									<?php esc_html_e( 'Require password reset via Bulk Password Reset', 'woudloper-breached-password-check' ); ?>
									<?php if ( 'inactive' === $companion_state ) : ?>
										<span class="bpc-optional bpc-optional--warning"><?php esc_html_e( 'Bulk Password Reset is deactivated', 'woudloper-breached-password-check' ); ?></span>
									<?php elseif ( 'outdated' === $companion_state ) : ?>
										<span class="bpc-optional bpc-optional--warning"><?php esc_html_e( 'Update Bulk Password Reset to 2.2.0+', 'woudloper-breached-password-check' ); ?></span>
									<?php elseif ( ! $has_companion ) : ?>
										<span class="bpc-optional"><?php esc_html_e( 'Requires Bulk Password Reset 2.2.0+', 'woudloper-breached-password-check' ); ?></span>
									<?php endif; ?>
								</span>
								<span class="bpc-mode-description">
									<?php
									if ( $has_companion ) {
										esc_html_e( 'Blocks sign-in for non-privileged accounts until they set a new unbreached password. Privileged accounts receive a warning instead.', 'woudloper-breached-password-check' );
									} elseif ( 'inactive' === $companion_state ) {
										esc_html_e( 'Locked while Bulk Password Reset is deactivated. Activate Bulk Password Reset to enable mandatory sign-in resets and automatic reset-email controls.', 'woudloper-breached-password-check' );
									} elseif ( 'outdated' === $companion_state ) {
										esc_html_e( 'Locked because the installed Bulk Password Reset version predates 2.2.0. Update Bulk Password Reset to enable mandatory sign-in resets.', 'woudloper-breached-password-check' );
									} else {
										esc_html_e( 'Locked until the free Bulk Password Reset plugin (2.2.0+) is installed and active.', 'woudloper-breached-password-check' );
									}
									?>
								</span>
							</span>
						</label>

						<label class="bpc-subtoggle">
							<input type="checkbox" name="send_login_reset_email" value="1" <?php checked( $has_companion && ! empty( $settings['send_login_reset_email'] ) ); ?> <?php disabled( ! $has_companion ); ?>>
							<span class="bpc-mode-content">
								<span class="bpc-subtoggle-title"><?php esc_html_e( 'Automatically send a password-reset email when blocking sign-in', 'woudloper-breached-password-check' ); ?></span>
								<span class="bpc-subtoggle-description"><?php esc_html_e( 'Leave unchecked (recommended) so users request their own link via “Lost your password?” without automated bots triggering reset emails.', 'woudloper-breached-password-check' ); ?></span>
							</span>
						</label>
					</div>
				</fieldset>
			</section>

			<div class="bpc-form-actions">
				<p><?php esc_html_e( 'Application Passwords are never sent to Have I Been Pwned.', 'woudloper-breached-password-check' ); ?></p>
				<?php submit_button( __( 'Save settings', 'woudloper-breached-password-check' ), 'primary bpc-button', 'submit', false ); ?>
			</div>
		</form>
		<?php
	}

	/**
	 * Render the non-destructive API connection test card.
	 *
	 * @return void
	 */
	private function render_probe_card() {
		?>
		<section class="bpc-card bpc-probe-card">
			<div class="bpc-probe-body">
				<div>
					<h2><?php esc_html_e( 'Verify API connectivity', 'woudloper-breached-password-check' ); ?></h2>
					<p><?php esc_html_e( 'Sends one padded range request using the public documentation prefix 5BAA6 (no user data) to confirm outbound HTTPS works from this server.', 'woudloper-breached-password-check' ); ?></p>
				</div>
				<form action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" method="post">
					<input type="hidden" name="action" value="woudloper_breached_password_check_test">
					<?php wp_nonce_field( 'woudloper_breached_password_check_test' ); ?>
					<button type="submit" class="button bpc-button-secondary"><?php esc_html_e( 'Test API connection', 'woudloper-breached-password-check' ); ?></button>
				</form>
			</div>
		</section>
		<?php
	}
}
