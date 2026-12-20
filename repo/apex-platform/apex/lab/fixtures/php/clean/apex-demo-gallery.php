<?php
/**
 * Plugin Name: APEX Demo Gallery (PATCHED LAB FIXTURE)
 * Version: 2.0.0
 */

add_action( 'wp_ajax_apex_gallery_delete', 'apex_gallery_delete' );
add_action( 'wp_ajax_apex_gallery_save', 'apex_gallery_save' );
add_action( 'wp_ajax_apex_gallery_search', 'apex_gallery_search' );
add_shortcode( 'apex_gallery', 'apex_gallery_shortcode' );
add_action( 'rest_api_init', 'apex_gallery_register_routes' );

function apex_gallery_delete() {
	check_ajax_referer( 'apex_gallery' );
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_send_json_error( null, 403 );
	}
	global $wpdb;
	$id = absint( $_POST['id'] );
	$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->prefix}apex_gallery WHERE id = %d", $id ) );
	wp_send_json_success();
}

function apex_gallery_save() {
	check_ajax_referer( 'apex_gallery' );
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_send_json_error( null, 403 );
	}
	update_option( 'apex_gallery_title', sanitize_text_field( wp_unslash( $_POST['title'] ) ) );
	wp_send_json_success();
}

function apex_gallery_search() {
	global $wpdb;
	$term = sanitize_text_field( wp_unslash( $_GET['q'] ) );
	$like = '%' . $wpdb->esc_like( $term ) . '%';
	$rows = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}apex_gallery WHERE title LIKE %s", $like ) );
	echo '<h2>Results for ' . esc_html( $term ) . '</h2>';
	foreach ( $rows as $r ) {
		echo esc_html( $r->title );
	}
	wp_die();
}

function apex_gallery_shortcode( $atts ) {
	$caption = isset( $atts['caption'] ) ? $atts['caption'] : '';
	return '<div class="gallery">' . esc_html( $caption ) . '</div>';
}

function apex_gallery_register_routes() {
	register_rest_route( 'apex-gallery/v1', '/items', array(
		'methods'  => 'POST',
		'callback' => 'apex_gallery_rest_create',
		'permission_callback' => function () {
			return current_user_can( 'edit_posts' );
		},
	) );
}

function apex_gallery_load_template() {
	$allowed = array( 'grid', 'list' );
	$tpl     = in_array( $_GET['tpl'], $allowed, true ) ? $_GET['tpl'] : 'grid';
	include( plugin_dir_path( __FILE__ ) . 'templates/' . $tpl . '.php' );
}
