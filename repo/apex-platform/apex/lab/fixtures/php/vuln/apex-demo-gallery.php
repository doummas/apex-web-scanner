<?php
/**
 * Plugin Name: APEX Demo Gallery (INTENTIONALLY VULNERABLE LAB FIXTURE)
 * Version: 1.2.0
 * Synthetic code for scanner validation. Never deploy.
 */

add_action( 'wp_ajax_nopriv_apex_gallery_delete', 'apex_gallery_delete' );
add_action( 'wp_ajax_apex_gallery_save', 'apex_gallery_save' );
add_action( 'wp_ajax_apex_gallery_search', 'apex_gallery_search' );
add_shortcode( 'apex_gallery', 'apex_gallery_shortcode' );
add_action( 'rest_api_init', 'apex_gallery_register_routes' );

// Unauthenticated, state-changing, no capability, no nonce.
function apex_gallery_delete() {
	global $wpdb;
	$id = $_POST['id'];
	$wpdb->query( "DELETE FROM {$wpdb->prefix}apex_gallery WHERE id = $id" );
	wp_send_json_success();
}

// Nonce present but no capability check.
function apex_gallery_save() {
	check_ajax_referer( 'apex_gallery' );
	update_option( 'apex_gallery_title', $_POST['title'] );
	wp_send_json_success();
}

// Reflected output, concatenated SQL.
function apex_gallery_search() {
	global $wpdb;
	$term = $_GET['q'];
	$rows = $wpdb->get_results( "SELECT * FROM {$wpdb->prefix}apex_gallery WHERE title LIKE '%" . $term . "%'" );
	echo '<h2>Results for ' . $term . '</h2>';
	foreach ( $rows as $r ) {
		echo esc_html( $r->title );
	}
	wp_die();
}

function apex_gallery_shortcode( $atts ) {
	return '<div class="gallery">' . $atts['caption'] . '</div>';
}

function apex_gallery_register_routes() {
	register_rest_route( 'apex-gallery/v1', '/items', array(
		'methods'  => 'POST',
		'callback' => 'apex_gallery_rest_create',
		'permission_callback' => '__return_true',
	) );
	register_rest_route( 'apex-gallery/v1', '/export', array(
		'methods'  => 'GET',
		'callback' => 'apex_gallery_rest_export',
	) );
}

function apex_gallery_load_template() {
	$tpl = $_GET['tpl'];
	include( plugin_dir_path( __FILE__ ) . 'templates/' . $tpl . '.php' );
}

function apex_gallery_import() {
	$data = unserialize( $_POST['payload'] );
	return $data;
}

function apex_gallery_upload() {
	move_uploaded_file( $_FILES['f']['tmp_name'], WP_CONTENT_DIR . '/uploads/' . $_FILES['f']['name'] );
}

define( 'APEX_GALLERY_API_KEY', 'lab_fixture_Kq81ZzTt90ab12cd' );
