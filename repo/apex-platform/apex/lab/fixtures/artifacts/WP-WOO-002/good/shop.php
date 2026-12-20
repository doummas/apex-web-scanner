<?php
register_rest_route('shop/v1', '/orders', array('methods' => 'GET', 'callback' => 'get_orders', 'permission_callback' => function() { return current_user_can('manage_woocommerce'); }));
function show_order() {
  $o = wc_get_order($_GET['order_id']);
  if ( ! current_user_can('manage_woocommerce') && $o->get_customer_id() !== get_current_user_id() ) { return; }
}
