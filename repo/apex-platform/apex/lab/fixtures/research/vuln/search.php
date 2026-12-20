<?php
// INTENTIONALLY VULNERABLE research fixture. Local laboratory use only.
function apex_search() {
    $term = $_GET['q'];
    global $wpdb;
    $rows = $wpdb->get_results("SELECT * FROM {$wpdb->prefix}items WHERE name = '$term'");
    echo "<ul><li>" . $term . "</li></ul>";
    return $rows;
}
