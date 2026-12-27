<?php
/**
 * Remove plugin options and user notices when the plugin is uninstalled.
 *
 * @package WoudloperBreachedPasswordCheck
 */

namespace WoudloperBreachedPasswordCheck;

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

/**
 * Delete all stored plugin options and user meta across single-site or multisite installs.
 *
 * @return void
 */
function uninstall_cleanup() {
	if ( is_multisite() ) {
		$site_ids = get_sites(
			array(
				'fields' => 'ids',
				'number' => 0,
			)
		);
		foreach ( $site_ids as $site_id ) {
			delete_blog_option( (int) $site_id, 'woudloper_breached_password_check_settings' );
		}
	} else {
		delete_option( 'woudloper_breached_password_check_settings' );
	}

	delete_metadata( 'user', 0, '_woudloper_breached_password_check_notice', '', true );
}

uninstall_cleanup();
