<?php
register_rest_route('shop/v1', '/orders', array('methods' => 'GET', 'callback' => 'get_orders'));
add_action('wp_ajax_nopriv_get_order_details', 'x');
function show_order() {
  $o = wc_get_order($_GET['order_id']);
  echo $o->get_total();
}
