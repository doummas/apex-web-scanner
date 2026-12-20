<?php
// Clean counterpart of the vulnerable research fixture.
function apex_search_clean() {
    global $wpdb;
    $term = sanitize_text_field($_GET['q']);
    $rows = $wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->prefix}items WHERE name = %s", $term));
    echo "<ul><li>" . esc_html($term) . "</li></ul>";
    return $rows;
}
