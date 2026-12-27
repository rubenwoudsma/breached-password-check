<?php
/**
 * Integration tests for Woudloper Breached Password Check on a disposable WordPress installation.
 *
 * @package WoudloperBreachedPasswordCheck
 */

declare(strict_types=1);

use WoudloperBreachedPasswordCheck\Admin;
use WoudloperBreachedPasswordCheck\Guard;
use WoudloperBreachedPasswordCheck\Hibp_Client;
use WoudloperBreachedPasswordCheck\Settings;
use WoudloperBreachedPasswordCheck\View;
use PHPUnit\Framework\TestCase;

final class BreachedPasswordCheckTest extends TestCase {
    private const BREACHED_PASSWORD = 'PwnedCandidate!2026';
    private const SAFE_PASSWORD = 'UnseenCorrectHorseBatteryStaple!987654';

    /** @var list<array{url: string, args: array<string, mixed>}> */
    private array $http_calls = [];

    /** @var list<array<string, mixed>> */
    private array $mails = [];

    private bool $fail_mail = false;

    /** @var callable|null */
    private $http_responder = null;

    /** @var list<int> */
    private array $created_users = [];

    /** @var list<int> */
    private array $created_blogs = [];

    protected function setUp(): void {
        parent::setUp();
        $this->http_calls = [];
        $this->mails = [];
        $this->fail_mail = false;
        $this->http_responder = null;
        $_POST = [];
        $_GET = [];
        $_REQUEST = [];
        $_SERVER['REMOTE_ADDR'] = '127.0.0.1';
        $_SERVER['REQUEST_METHOD'] = 'POST';

        delete_option(Settings::OPTION_NAME);
        delete_metadata('user', 0, Settings::NOTICE_META_KEY, '', true);
        wp_set_current_user(0);
        wp_dequeue_script('woudloper-breached-password-check-meter');
        wp_dequeue_script('woudloper-breached-password-check-settings');
        wp_dequeue_style('woudloper-breached-password-check-admin');
        wp_cache_delete('plugins', 'plugins');

        add_filter('pre_http_request', [$this, 'intercept_http'], 10, 3);
        add_filter('pre_wp_mail', [$this, 'intercept_mail'], 10, 2);
    }

    protected function tearDown(): void {
        remove_filter('pre_http_request', [$this, 'intercept_http'], 10);
        remove_filter('pre_wp_mail', [$this, 'intercept_mail'], 10);

        $_POST = [];
        $_GET = [];
        $_REQUEST = [];
        wp_set_current_user(0);
        wp_dequeue_script('woudloper-breached-password-check-meter');
        wp_dequeue_script('woudloper-breached-password-check-settings');
        wp_dequeue_style('woudloper-breached-password-check-admin');
        wp_cache_delete('plugins', 'plugins');

        foreach ($this->created_blogs as $blog_id) {
            if (function_exists('wp_delete_site')) {
                wp_delete_site($blog_id);
            }
        }
        $this->created_blogs = [];

        foreach ($this->created_users as $user_id) {
            if (is_multisite() && function_exists('wpmu_delete_user')) {
                wpmu_delete_user($user_id);
            } else {
                wp_delete_user($user_id);
            }
        }
        $this->created_users = [];

        delete_option(Settings::OPTION_NAME);
        delete_metadata('user', 0, Settings::NOTICE_META_KEY, '', true);
        parent::tearDown();
    }

    /**
     * Deterministic mock for Have I Been Pwned range requests; blocks stray external calls.
     *
     * @param false|array<string, mixed>|\WP_Error $preempt Existing preempt value.
     * @param array<string, mixed>                 $args    Request arguments.
     * @param string                               $url     Target URL.
     * @return array<string, mixed>|\WP_Error
     */
    public function intercept_http($preempt, array $args, string $url) {
        unset($preempt);
        $this->http_calls[] = ['url' => $url, 'args' => $args];

        if ($this->http_responder !== null) {
            return ($this->http_responder)($url, $args);
        }

        if (!str_starts_with($url, Hibp_Client::API_BASE)) {
            return new WP_Error('unexpected_external_http', 'Blocked unexpected outbound URL in tests: ' . $url);
        }

        $prefix = substr($url, strlen(Hibp_Client::API_BASE));
        $breached_hash = strtoupper(sha1(self::BREACHED_PASSWORD));
        $breached_prefix = substr($breached_hash, 0, 5);
        $breached_suffix = substr($breached_hash, 5);

        $lines = [
            '00000000000000000000000000000000000:0',
            '11111111111111111111111111111111111:12',
            'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0',
        ];
        if ($prefix === $breached_prefix) {
            $lines[] = $breached_suffix . ':42';
        }

        return $this->http_response(200, implode("\r\n", $lines));
    }

    /**
     * Capture outgoing WordPress emails in memory.
     *
     * @param null|bool            $return Short-circuit value.
     * @param array<string, mixed> $atts   wp_mail attributes.
     */
    public function intercept_mail($return, array $atts): bool {
        unset($return);
        if ($this->fail_mail) {
            return false;
        }
        $this->mails[] = $atts;
        return true;
    }

    private function http_response(int $code, string $body): array {
        return [
            'headers' => [],
            'body' => $body,
            'response' => ['code' => $code, 'message' => $code === 200 ? 'OK' : 'Error'],
            'cookies' => [],
            'filename' => null,
        ];
    }

    private function create_user(string $role = 'subscriber', string $password = self::SAFE_PASSWORD): WP_User {
        $unique = uniqid('bpc_' . $role . '_', false);
        $user_id = wp_insert_user([
            'user_login' => $unique,
            'user_email' => $unique . '@example.test',
            'user_pass' => $password,
            'role' => $role,
        ]);
        self::assertIsInt($user_id);
        $this->created_users[] = $user_id;
        $user = get_user_by('id', $user_id);
        self::assertInstanceOf(WP_User::class, $user);
        return $user;
    }

    public function test_k_anonymity_sends_only_five_char_prefix_with_padding_and_caches_per_request(): void {
        global $wpdb;
        $client = new Hibp_Client();
        $expected_hash = strtoupper(sha1(self::BREACHED_PASSWORD));
        $expected_prefix = substr($expected_hash, 0, 5);
        $expected_suffix = substr($expected_hash, 5);

        $first = $client->check_password(self::BREACHED_PASSWORD, 1);
        $second = $client->check_password(self::BREACHED_PASSWORD, 1);

        self::assertSame(['breached' => true, 'count' => 42, 'error' => false], $first);
        self::assertSame($first, $second);
        self::assertCount(1, $this->http_calls, 'Repeated check in the same request should reuse in-memory range cache.');

        $call = $this->http_calls[0];
        self::assertSame('https://api.pwnedpasswords.com/range/' . $expected_prefix, $call['url']);
        self::assertStringNotContainsString(self::BREACHED_PASSWORD, json_encode($call));
        self::assertStringNotContainsString($expected_suffix, json_encode($call));
        self::assertSame('true', $call['args']['headers']['Add-Padding'] ?? null);
        self::assertTrue($call['args']['sslverify']);
        self::assertSame(0, $call['args']['redirection']);

        $like = '%' . $wpdb->esc_like($expected_prefix) . '%';
        $stored = (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE %s OR option_value LIKE %s", $like, $like));
        self::assertSame(0, $stored, 'No SHA-1 prefixes or range payloads may be cached in database options/transients.');
    }

    public function test_zero_count_padding_entries_and_higher_thresholds_are_not_flagged(): void {
        $client = new Hibp_Client();
        $safe_hash = strtoupper(sha1(self::SAFE_PASSWORD));
        $safe_suffix = substr($safe_hash, 5);

        $this->http_responder = fn(): array => $this->http_response(200, $safe_suffix . ":0\r\n11111111111111111111111111111111111:9");
        $padded = $client->check_password(self::SAFE_PASSWORD, 1);
        self::assertSame(['breached' => false, 'count' => 0, 'error' => false], $padded);

        $this->http_responder = null;
        $client->reset_cache();
        $below_threshold = $client->check_password(self::BREACHED_PASSWORD, 100);
        self::assertSame(['breached' => false, 'count' => 42, 'error' => false], $below_threshold);

        $at_threshold = $client->check_password(self::BREACHED_PASSWORD, 42);
        self::assertSame(['breached' => true, 'count' => 42, 'error' => false], $at_threshold);
    }

    public function test_network_errors_http_500_and_malformed_bodies_fail_open(): void {
        $client = new Hibp_Client();
        $scenarios = [
            fn(): WP_Error => new WP_Error('http_request_failed', 'Connection timed out'),
            fn(): array => $this->http_response(503, 'Service Unavailable'),
            fn(): array => $this->http_response(200, ''),
            fn(): array => $this->http_response(200, "not-a-valid-hibp-payload\n<html>oops</html>"),
        ];

        foreach ($scenarios as $index => $responder) {
            $client->reset_cache();
            $this->http_responder = $responder;
            $result = $client->check_password(self::BREACHED_PASSWORD, 1);
            self::assertSame(['breached' => false, 'count' => 0, 'error' => true], $result, "Scenario #$index must fail open.");
        }
    }

    public function test_password_reset_blocks_breached_passwords_and_allows_safe_passwords(): void {
        $user = $this->create_user();
        $guard = new Guard(new Hibp_Client());

        $_POST = ['pass1' => self::BREACHED_PASSWORD];
        $errors = new WP_Error();
        $guard->validate_password_reset($errors, $user);
        self::assertSame([Guard::ERROR_CODE], $errors->get_error_codes());
        self::assertStringContainsString('42', $errors->get_error_message(Guard::ERROR_CODE));

        $_POST = ['password_1' => self::BREACHED_PASSWORD];
        $wc_errors = new WP_Error();
        $guard->validate_password_reset($wc_errors, $user);
        self::assertSame([Guard::ERROR_CODE], $wc_errors->get_error_codes());

        $_POST = ['pass1' => self::SAFE_PASSWORD];
        $safe_errors = new WP_Error();
        $guard->validate_password_reset($safe_errors, $user);
        self::assertSame([], $safe_errors->get_error_codes());

        Settings::save(array_merge(Settings::defaults(), ['check_reset' => false]));
        $_POST = ['pass1' => self::BREACHED_PASSWORD];
        $disabled_errors = new WP_Error();
        $guard->validate_password_reset($disabled_errors, $user);
        self::assertSame([], $disabled_errors->get_error_codes());
    }

    public function test_profile_and_woocommerce_account_updates_screen_passwords(): void {
        $user = $this->create_user();
        $guard = new Guard(new Hibp_Client());

        $payload = (object) ['ID' => $user->ID, 'user_pass' => self::BREACHED_PASSWORD];
        $errors = new WP_Error();
        $guard->validate_profile_password($errors, true, $payload);
        self::assertSame([Guard::ERROR_CODE], $errors->get_error_codes());

        $wc_errors = new WP_Error();
        $guard->validate_woocommerce_account($wc_errors, $payload);
        self::assertSame([Guard::ERROR_CODE], $wc_errors->get_error_codes());

        $safe_payload = (object) ['ID' => $user->ID, 'user_pass' => self::SAFE_PASSWORD];
        $safe_errors = new WP_Error();
        $guard->validate_profile_password($safe_errors, true, $safe_payload);
        self::assertSame([], $safe_errors->get_error_codes());
    }

    public function test_rest_api_user_create_and_update_reject_breached_passwords(): void {
        $user = $this->create_user();
        $guard = new Guard(new Hibp_Client());

        $request = new WP_REST_Request('POST', '/wp/v2/users/' . $user->ID);
        $request->set_param('password', self::BREACHED_PASSWORD);
        $result = $guard->validate_rest_user((object) ['ID' => $user->ID], $request);
        self::assertInstanceOf(WP_Error::class, $result);
        self::assertSame(Guard::ERROR_CODE, $result->get_error_code());
        self::assertSame(['status' => 400], $result->get_error_data(Guard::ERROR_CODE));

        $safe_request = new WP_REST_Request('POST', '/wp/v2/users');
        $safe_request->set_param('password', self::SAFE_PASSWORD);
        $prepared = (object) ['user_login' => 'rest_new_user'];
        self::assertSame($prepared, $guard->validate_rest_user($prepared, $safe_request));
    }

    public function test_custom_and_woocommerce_registration_hooks_screen_posted_passwords(): void {
        $guard = new Guard(new Hibp_Client());

        $_POST = ['user_pass' => self::BREACHED_PASSWORD];
        $reg_errors = $guard->validate_registration(new WP_Error(), 'newuser', 'newuser@example.test');
        self::assertSame([Guard::ERROR_CODE], $reg_errors->get_error_codes());

        $_POST = ['password' => self::BREACHED_PASSWORD];
        $wc_errors = $guard->validate_woocommerce_registration(new WP_Error(), 'newcustomer', 'newcustomer@example.test');
        self::assertSame([Guard::ERROR_CODE], $wc_errors->get_error_codes());

        $_POST = [];
        $default_core_errors = $guard->validate_registration(new WP_Error(), 'linkonly', 'linkonly@example.test');
        self::assertSame([], $default_core_errors->get_error_codes());
    }

    public function test_live_password_meter_script_enqueues_only_on_enabled_password_screens(): void {
        $admin = new Admin(new Hibp_Client());

        $admin->enqueue_admin_assets('index.php');
        self::assertFalse(wp_script_is('woudloper-breached-password-check-meter', 'enqueued'));
        self::assertFalse(wp_script_is('woudloper-breached-password-check-settings', 'enqueued'));

        $admin->enqueue_admin_assets('users_page_' . Admin::PAGE_SLUG);
        self::assertTrue(wp_script_is('woudloper-breached-password-check-settings', 'enqueued'));
        self::assertFalse(wp_script_is('woudloper-breached-password-check-meter', 'enqueued'));
        wp_dequeue_script('woudloper-breached-password-check-settings');

        $admin->enqueue_admin_assets('profile.php');
        self::assertTrue(wp_script_is('woudloper-breached-password-check-meter', 'enqueued'));
        wp_dequeue_script('woudloper-breached-password-check-meter');

        $admin->enqueue_admin_assets('user-new.php');
        self::assertTrue(wp_script_is('woudloper-breached-password-check-meter', 'enqueued'));
        wp_dequeue_script('woudloper-breached-password-check-meter');

        $_REQUEST['action'] = 'rp';
        $admin->enqueue_login_assets();
        self::assertTrue(wp_script_is('woudloper-breached-password-check-meter', 'enqueued'));
        wp_dequeue_script('woudloper-breached-password-check-meter');

        Settings::save(array_merge(Settings::defaults(), ['check_profile' => false, 'check_reset' => false]));
        $admin->enqueue_admin_assets('profile.php');
        self::assertFalse(wp_script_is('woudloper-breached-password-check-meter', 'enqueued'));
        $admin->enqueue_login_assets();
        self::assertFalse(wp_script_is('woudloper-breached-password-check-meter', 'enqueued'));
    }

    public function test_signin_skips_invalid_passwords_and_application_passwords(): void {
        $user = $this->create_user('subscriber', self::BREACHED_PASSWORD);
        Settings::save(array_merge(Settings::defaults(), ['login_action' => 'warn']));
        $this->http_calls = [];

        $failed = wp_authenticate($user->user_login, 'wrong-password-attempt');
        self::assertInstanceOf(WP_Error::class, $failed);
        self::assertCount(0, $this->http_calls, 'Wrong passwords must never trigger outbound range requests.');

        $app_guard_filter = function ($authenticated) use ($user) {
            do_action('application_password_did_authenticate', $user);
            return $authenticated;
        };
        add_filter('authenticate', $app_guard_filter, 20, 1);
        try {
            $app_result = wp_authenticate($user->user_login, self::BREACHED_PASSWORD);
            self::assertInstanceOf(WP_User::class, $app_result);
            self::assertCount(0, $this->http_calls, 'Application Password authentication must bypass HIBP screening.');
        } finally {
            remove_filter('authenticate', $app_guard_filter, 20);
        }

        // Subsequent interactive login must reset Application Password state cleanly.
        $interactive = wp_authenticate($user->user_login, self::BREACHED_PASSWORD);
        self::assertInstanceOf(WP_User::class, $interactive);
        self::assertNotEmpty(get_user_meta($user->ID, Settings::NOTICE_META_KEY, true));
    }

    public function test_signin_warn_policy_sets_notice_and_password_change_clears_it(): void {
        $user = $this->create_user('subscriber', self::BREACHED_PASSWORD);
        Settings::save(array_merge(Settings::defaults(), ['login_action' => 'warn']));

        $authenticated = wp_authenticate($user->user_login, self::BREACHED_PASSWORD);
        self::assertInstanceOf(WP_User::class, $authenticated);
        self::assertNotEmpty(get_user_meta($user->ID, Settings::NOTICE_META_KEY, true));

        wp_set_current_user($user->ID);
        ob_start();
        (new Admin(new Hibp_Client()))->render_breach_notice();
        $notice_html = (string) ob_get_clean();
        self::assertStringContainsString('Security recommendation:', $notice_html);
        self::assertStringContainsString('profile.php#password', $notice_html);

        wp_update_user(['ID' => $user->ID, 'user_pass' => self::SAFE_PASSWORD]);
        self::assertSame('', (string) get_user_meta($user->ID, Settings::NOTICE_META_KEY, true));
    }

    public function test_admin_permissions_probe_notice_anchor_settings_and_uninstall(): void {
        global $wpdb;
        $subscriber = $this->create_user('subscriber');
        $admin = $this->create_user('administrator');
        if (is_multisite()) {
            grant_super_admin($admin->ID);
        }

        wp_set_current_user($subscriber->ID);
        self::assertFalse(Admin::current_user_can_manage());

        wp_set_current_user($admin->ID);
        self::assertTrue(Admin::current_user_can_manage());

        if (!function_exists('add_users_page')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        (new Admin(new Hibp_Client()))->register_menu();
        $users_submenu = $GLOBALS['submenu']['users.php'] ?? [];
        $matched_menu = array_values(array_filter(
            $users_submenu,
            static fn(array $item): bool => ($item[2] ?? '') === Admin::PAGE_SLUG
        ));
        self::assertNotEmpty($matched_menu);
        self::assertSame('Breached Passwords', $matched_menu[0][0]);
        self::assertSame('Woudloper Breached Password Check', $matched_menu[0][3]);

        if (is_multisite()) {
            $site_admin = $this->create_user('administrator');
            wp_set_current_user($site_admin->ID);
            self::assertFalse(Admin::current_user_can_manage(), 'Non-super-admin must not manage plugin on multisite.');
            wp_set_current_user($admin->ID);
        }

        $sanitized = Settings::sanitize_form([
            'enabled' => '1',
            'threshold' => '5',
            'check_reset' => '1',
            'login_action' => 'require',
            'send_login_reset_email' => '1',
        ]);
        Settings::save($sanitized);
        $loaded = Settings::get();
        self::assertSame([
            'enabled' => true,
            'threshold' => 5,
            'check_reset' => true,
            'check_profile' => false,
            'check_registration' => false,
            'login_action' => 'require',
            'send_login_reset_email' => true,
        ], $loaded);

        $autoload = (string) $wpdb->get_var($wpdb->prepare("SELECT autoload FROM {$wpdb->options} WHERE option_name = %s", Settings::OPTION_NAME));
        self::assertContains($autoload, ['off', 'no', 'false']);

        $this->http_calls = [];
        $probe = (new Hibp_Client())->probe_connection();
        self::assertTrue($probe['ok']);
        self::assertSame(200, $probe['status']);
        self::assertGreaterThan(0, $probe['entries']);
        self::assertSame('https://api.pwnedpasswords.com/range/5BAA6', $this->http_calls[0]['url']);

        ob_start();
        (new View(Settings::get(), 'probe-ok', $probe['entries'], 200))->render();
        $page_html = (string) ob_get_clean();
        self::assertStringContainsString('Woudloper Breached Password Check', $page_html);
        self::assertStringContainsString('Free. Every feature.', $page_html);
        self::assertStringContainsString('send_login_reset_email', $page_html);
        $anchor_pos = strpos($page_html, 'class="wp-header-end"');
        $app_pos = strpos($page_html, 'class="bpc-app"');
        self::assertIsInt($anchor_pos);
        self::assertIsInt($app_pos);
        self::assertLessThan($app_pos, $anchor_pos, 'wp-header-end must precede .bpc-app so notices render above the card.');

        update_user_meta($subscriber->ID, Settings::NOTICE_META_KEY, time());
        if (is_multisite()) {
            $subsite_id = wp_insert_site([
                'domain' => 'bpc.test',
                'path' => '/subsite-' . uniqid('', false) . '/',
                'title' => 'Subsite',
                'user_id' => $admin->ID,
            ]);
            self::assertIsInt($subsite_id);
            $this->created_blogs[] = $subsite_id;
            update_blog_option($subsite_id, Settings::OPTION_NAME, Settings::defaults());
        }

        if (!defined('WP_UNINSTALL_PLUGIN')) {
            define('WP_UNINSTALL_PLUGIN', true);
        }
        require dirname(__DIR__) . '/uninstall.php';

        self::assertFalse(get_option(Settings::OPTION_NAME, false));
        self::assertSame('', (string) get_user_meta($subscriber->ID, Settings::NOTICE_META_KEY, true));
    }

    public function test_companion_status_detects_missing_inactive_and_outdated_installations_and_locks_controls(): void {
        $admin = $this->create_user('administrator');
        if (is_multisite()) {
            grant_super_admin($admin->ID);
        }
        wp_set_current_user($admin->ID);

        // 1. Missing companion: sanitize_form(..., false) downgrades require -> warn and clears email toggle.
        wp_cache_set('plugins', ['' => []], 'plugins');
        self::assertSame(['state' => 'missing', 'plugin_file' => '', 'version' => ''], Settings::companion_status());

        $downgraded = Settings::sanitize_form([
            'enabled' => '1',
            'threshold' => '1',
            'login_action' => 'require',
            'send_login_reset_email' => '1',
        ], false);
        self::assertSame('warn', $downgraded['login_action']);
        self::assertFalse($downgraded['send_login_reset_email']);

        $warn_with_mail = Settings::sanitize_form([
            'enabled' => '1',
            'threshold' => '1',
            'login_action' => 'warn',
            'send_login_reset_email' => '1',
        ], true);
        self::assertFalse($warn_with_mail['send_login_reset_email']);

        // 2. Installed but deactivated Bulk Password Reset 2.2.0: detected as 'inactive' and locks controls.
        wp_cache_set('plugins', [
            '' => [
                'bulk-password-reset/bulk_password_reset.php' => [
                    'Name' => 'Bulk Password Reset',
                    'Version' => '2.2.0',
                    'TextDomain' => 'bulk-password-reset',
                ],
            ],
        ], 'plugins');
        $inactive = Settings::companion_status();
        self::assertSame('inactive', $inactive['state']);
        self::assertSame('bulk-password-reset/bulk_password_reset.php', $inactive['plugin_file']);
        self::assertSame('2.2.0', $inactive['version']);

        Settings::save(array_merge(Settings::defaults(), ['login_action' => 'require']));
        ob_start();
        (new View(Settings::get()))->render();
        $inactive_html = (string) ob_get_clean();
        self::assertStringContainsString('Installed · Inactive', $inactive_html);
        self::assertStringContainsString('Bulk Password Reset is deactivated', $inactive_html);
        self::assertStringContainsString('Sign-in reset enforcement is paused', $inactive_html);
        self::assertStringContainsString('bpc-mode-group--disabled', $inactive_html);
        self::assertMatchesRegularExpression('/name="login_action"\s+value="require"[^>]*disabled/', $inactive_html);
        self::assertMatchesRegularExpression('/name="send_login_reset_email"[^>]*disabled/', $inactive_html);

        // 3. Installed Bulk Password Reset < 2.2.0: detected as 'outdated'.
        wp_cache_set('plugins', [
            '' => [
                'bulk-password-reset/bulk_password_reset.php' => [
                    'Name' => 'Bulk Password Reset',
                    'Version' => '2.1.0',
                    'TextDomain' => 'bulk-password-reset',
                ],
            ],
        ], 'plugins');
        $outdated = Settings::companion_status();
        self::assertSame('outdated', $outdated['state']);
        self::assertSame('2.1.0', $outdated['version']);
        ob_start();
        (new View(Settings::defaults()))->render();
        $outdated_html = (string) ob_get_clean();
        self::assertStringContainsString('Update needed', $outdated_html);
        self::assertStringContainsString('Update Bulk Password Reset to 2.2.0+', $outdated_html);
    }

    public function test_companion_bulk_password_reset_login_enforcement_and_email_toggle(): void {
        $subscriber = $this->create_user('subscriber', self::BREACHED_PASSWORD);
        $subscriber_mail = $this->create_user('subscriber', self::BREACHED_PASSWORD);
        $admin = $this->create_user('administrator', self::BREACHED_PASSWORD);
        if (is_multisite()) {
            grant_super_admin($admin->ID);
        }

        Settings::save(array_merge(Settings::defaults(), [
            'login_action' => 'require',
            'send_login_reset_email' => false,
        ]));

        // Without Bulk Password Reset 2.2.0+, 'require' gracefully falls back to a warning notice.
        self::assertFalse(Settings::has_enforcement_companion());
        $standalone = wp_authenticate($subscriber->user_login, self::BREACHED_PASSWORD);
        self::assertInstanceOf(WP_User::class, $standalone);
        self::assertNotEmpty(get_user_meta($subscriber->ID, Settings::NOTICE_META_KEY, true));
        delete_user_meta($subscriber->ID, Settings::NOTICE_META_KEY);

        // Register a test double matching Bulk Password Reset 2.2.0's public contract and priority-25 gate.
        eval(<<<'PHP'
namespace BulkPasswordReset;
final class Requirements {
    /** @var array<int, string> */
    public static array $pending = [];
    public static bool $fail_write = false;
    public static function is_pending(int $user_id): bool {
        return isset(self::$pending[$user_id]);
    }
    /** @return array<string, mixed>|\WP_Error */
    public static function require_for_login_policy(int $user_id, string $source = '') {
        if (self::$fail_write) {
            return new \WP_Error('storage', 'Simulated storage failure.');
        }
        self::$pending[$user_id] = $source;
        return ['status' => 'pending', 'job_id' => 'ext:' . $source];
    }
}
PHP);

        $companion_gate = static function ($user) {
            if ($user instanceof \WP_User && \BulkPasswordReset\Requirements::is_pending((int) $user->ID)) {
                return new \WP_Error('bpr_password_change_required', 'Password change required.');
            }
            return $user;
        };
        add_filter('authenticate', $companion_gate, 25, 1);

        try {
            self::assertTrue(Settings::has_enforcement_companion());
            self::assertSame('active', Settings::companion_status()['state']);
            $this->mails = [];

            // 1. Default send_login_reset_email = false: blocks login with Lost Password link and sends 0 emails.
            $blocked_no_mail = wp_authenticate($subscriber->user_login, self::BREACHED_PASSWORD);
            self::assertInstanceOf(WP_Error::class, $blocked_no_mail);
            self::assertSame('bpr_password_change_required', $blocked_no_mail->get_error_code());
            self::assertStringContainsString('Lost your password?', $blocked_no_mail->get_error_message());
            self::assertSame('woudloper-breached-password-check', \BulkPasswordReset\Requirements::$pending[$subscriber->ID] ?? null);
            self::assertCount(0, $this->mails, 'No automatic reset email may be sent when send_login_reset_email is false.');

            // 2. Enable send_login_reset_email = true: mail failure falls back to warning without locking out.
            Settings::save(array_merge(Settings::defaults(), [
                'login_action' => 'require',
                'send_login_reset_email' => true,
            ]));
            $this->fail_mail = true;
            $mail_failed = wp_authenticate($subscriber_mail->user_login, self::BREACHED_PASSWORD);
            self::assertInstanceOf(WP_User::class, $mail_failed);
            self::assertFalse(\BulkPasswordReset\Requirements::is_pending($subscriber_mail->ID));
            self::assertNotEmpty(get_user_meta($subscriber_mail->ID, Settings::NOTICE_META_KEY, true));

            // 3. Companion WP_Error return (e.g. storage failure) must also fall back to warning, not lock out.
            $this->fail_mail = false;
            \BulkPasswordReset\Requirements::$fail_write = true;
            $storage_failed = wp_authenticate($subscriber_mail->user_login, self::BREACHED_PASSWORD);
            self::assertInstanceOf(WP_User::class, $storage_failed);
            self::assertFalse(\BulkPasswordReset\Requirements::is_pending($subscriber_mail->ID));
            \BulkPasswordReset\Requirements::$fail_write = false;
            $this->mails = [];

            // 4. Working mail + send_login_reset_email = true sends reset link, records requirement, and blocks sign-in.
            $blocked_with_mail = wp_authenticate($subscriber_mail->user_login, self::BREACHED_PASSWORD);
            self::assertInstanceOf(WP_Error::class, $blocked_with_mail);
            self::assertSame('bpr_password_change_required', $blocked_with_mail->get_error_code());
            self::assertCount(1, $this->mails);
            self::assertSame('', (string) get_user_meta($subscriber_mail->ID, Settings::NOTICE_META_KEY, true));

            // 5. Repeat sign-in while pending stays blocked without sending duplicate reset emails.
            $repeat = wp_authenticate($subscriber_mail->user_login, self::BREACHED_PASSWORD);
            self::assertInstanceOf(WP_Error::class, $repeat);
            self::assertCount(1, $this->mails);

            // 6. Privileged accounts are never locked out; they receive the dashboard warning instead.
            $admin_login = wp_authenticate($admin->user_login, self::BREACHED_PASSWORD);
            self::assertInstanceOf(WP_User::class, $admin_login);
            self::assertFalse(\BulkPasswordReset\Requirements::is_pending($admin->ID));
            self::assertNotEmpty(get_user_meta($admin->ID, Settings::NOTICE_META_KEY, true));
        } finally {
            remove_filter('authenticate', $companion_gate, 25);
        }
    }
}
