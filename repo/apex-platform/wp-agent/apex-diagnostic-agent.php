<?php
/**
 * Plugin Name: APEX Diagnostic Agent
 * Description: Read-only diagnostic endpoint for authorized WordPress assessments. Reports versions and non-secret configuration flags. Never executes code, never modifies data, never returns secrets.
 * Version: 0.1.0
 * Requires PHP: 7.4
 * License: MIT
 *
 * NOT LINT-TESTED OR RUN: the APEX development environment had no PHP interpreter, so this file has
 * only been reviewed by reading. Test it on a staging site before installing on anything important.
 *
 * Endpoint:  GET /wp-json/apex-agent/v1/diagnostics   (requires an authenticated user with manage_options)
 * Schema:    apex-wp-diagnostic/1
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Collect the inventory. Only whitelisted, non-secret values are returned.
 *
 * @return array<string,mixed>
 */
function apex_agent_collect() {
	global $wp_version, $wpdb;

	if ( ! function_exists( 'get_plugins' ) ) {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
	}
	if ( ! function_exists( 'wp_get_themes' ) ) {
		require_once ABSPATH . 'wp-includes/theme.php';
	}

	$active   = (array) get_option( 'active_plugins', array() );
	$plugins  = array();
	foreach ( get_plugins() as $file => $data ) {
		$plugins[] = array(
			'slug'    => dirname( $file ) === '.' ? basename( $file, '.php' ) : dirname( $file ),
			'name'    => $data['Name'],
			'version' => $data['Version'],
			'active'  => in_array( $file, $active, true ),
		);
	}

	$themes        = array();
	$active_theme  = get_stylesheet();
	foreach ( wp_get_themes() as $slug => $theme ) {
		$themes[] = array(
			'slug'    => $slug,
			'name'    => $theme->get( 'Name' ),
			'version' => $theme->get( 'Version' ),
			'active'  => ( $slug === $active_theme ),
			'parent'  => $theme->parent() ? $theme->parent()->get_stylesheet() : null,
		);
	}

	// Boolean/flag configuration only. Values of keys, salts and credentials are never read or returned.
	$config = array(
		'wp_debug'              => defined( 'WP_DEBUG' ) ? (bool) WP_DEBUG : false,
		'wp_debug_log'          => defined( 'WP_DEBUG_LOG' ) ? (bool) WP_DEBUG_LOG : false,
		'wp_debug_display'      => defined( 'WP_DEBUG_DISPLAY' ) ? (bool) WP_DEBUG_DISPLAY : true,
		'disallow_file_edit'    => defined( 'DISALLOW_FILE_EDIT' ) ? (bool) DISALLOW_FILE_EDIT : false,
		'disallow_file_mods'    => defined( 'DISALLOW_FILE_MODS' ) ? (bool) DISALLOW_FILE_MODS : false,
		'force_ssl_admin'       => defined( 'FORCE_SSL_ADMIN' ) ? (bool) FORCE_SSL_ADMIN : false,
		'is_multisite'          => is_multisite(),
		'table_prefix_default'  => ( $wpdb->prefix === 'wp_' ),
		'users_can_register'    => (bool) get_option( 'users_can_register' ),
		'xmlrpc_filter_present' => has_filter( 'xmlrpc_enabled' ) ? true : false,
	);

	// Additive, optional fields (counts and capability names only; never user names, e-mails or credentials).
	$roles = array();
	foreach ( wp_roles()->roles as $slug => $role ) {
		$roles[] = array(
			'slug' => $slug,
			'caps' => array_keys( array_filter( (array) $role['capabilities'] ) ),
		);
	}
	$counts = count_users();
	$users_by_role = isset( $counts['avail_roles'] ) ? $counts['avail_roles'] : array();
	$app_credentials = array(
		'available'  => function_exists( 'wp_is_application_passwords_available' ) ? (bool) wp_is_application_passwords_available() : false,
		'site_https' => is_ssl() || ( strpos( home_url(), 'https://' ) === 0 ),
	);
	$multisite_details = array( 'is_multisite' => is_multisite() );
	if ( is_multisite() ) {
		$multisite_details['super_admin_count'] = count( get_super_admins() );
		$multisite_details['registration']      = get_site_option( 'registration', 'none' );
		$multisite_details['upload_plugins_menu'] = (bool) get_site_option( 'menu_items' ) && isset( get_site_option( 'menu_items' )['plugins'] );
	}

	return array(
		'schema'       => 'apex-wp-diagnostic/1',
		'roles'             => $roles,
		'users_by_role'     => $users_by_role,
		'default_role'      => get_option( 'default_role' ),
		'users_can_register' => (bool) get_option( 'users_can_register' ),
		'app_credentials'   => $app_credentials,
		'multisite_details' => $multisite_details,
		'generated_at' => gmdate( 'c' ),
		'core'         => array(
			'version' => $wp_version,
		),
		'php'          => array(
			'version' => PHP_VERSION,
		),
		'plugins'      => $plugins,
		'themes'       => $themes,
		'config'       => $config,
	);
}

/**
 * Register the single read-only REST route.
 */
function apex_agent_register_routes() {
	register_rest_route(
		'apex-agent/v1',
		'/diagnostics',
		array(
			'methods'             => 'GET',
			'callback'            => 'apex_agent_handle',
			'permission_callback' => 'apex_agent_permission',
		)
	);
}
add_action( 'rest_api_init', 'apex_agent_register_routes' );

/**
 * Only administrators may read the inventory.
 *
 * @return bool
 */
function apex_agent_permission() {
	return current_user_can( 'manage_options' );
}

/**
 * @param WP_REST_Request $request Request (unused; the endpoint takes no parameters).
 * @return WP_REST_Response
 */
function apex_agent_handle( $request ) {
	unset( $request );
	return new WP_REST_Response( apex_agent_collect(), 200 );
}
