<?php
/**
 * CVE-2026-150387 - the pool's search results page: the route that gives the store entry's `q=`
 * parameter a reason to exist. lab/php-129496's rule is that a request shape has to come from the
 * application and not from the PoC author, and the entry's answer to "why q and x" is this file and
 * src/index.php.
 */

declare(strict_types=1);

require __DIR__ . '/labapp.php';

$fields = lab_respond('search');

$term = isset($_GET['q']) && !is_array($_GET['q']) ? (string) $_GET['q'] : null;
$extra = $term === null
    ? "<p>No search term was given, so this page has nothing to show.</p>\n"
    : sprintf("<h2>search results for %s</h2>\n<p>0 results.</p>\n",
        sprintf('<code>%s</code>', htmlspecialchars($term, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')));

echo lab_page($fields, 'Lab app - search.php', $extra);
