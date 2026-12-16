<?php
/**
 * Plugin Name: Breached Password Check – Block Compromised & Pwned Passwords
 * Plugin URI: https://github.com/rubenwoudsma/breached-password-check
 * Description: Block breached and pwned passwords in WordPress using privacy-preserving Have I Been Pwned k-anonymity range checks. Free, with no user cap or telemetry.
 * Version: 1.0.0
 * Requires at least: 6.8
 * Requires PHP: 8.2
 * Author: Ruben Woudsma
 * Author URI: https://rubenwoudsma.nl/
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: breached-password-check
 * Domain Path: /languages
 *
 * @package BreachedPasswordCheck
 */

namespace BreachedPasswordCheck;

defined( 'ABSPATH' ) || exit;

define( 'BREACHED_PASSWORD_CHECK_VERSION', '1.0.0' );
define( 'BREACHED_PASSWORD_CHECK_FILE', __FILE__ );

require_once __DIR__ . '/includes/class-settings.php';
require_once __DIR__ . '/includes/class-hibp-client.php';
require_once __DIR__ . '/includes/class-guard.php';
require_once __DIR__ . '/includes/class-view.php';
require_once __DIR__ . '/includes/class-admin.php';

/**
 * Boot the runtime hooks using a shared in-memory range client.
 *
 * @return void
 */
function bootstrap() {
	$client = new Hibp_Client();
	( new Guard( $client ) )->register();
	( new Admin( $client ) )->register();
}

bootstrap();
