<?php
/**
 * CVE-2026-150387 - the pool's front controller.
 *
 * The app itself is not vulnerable and does not need to be: the CVE is in the FPM status endpoint
 * and its sample page, and any request that reaches *any* script in the pool is remembered in the
 * scoreboard where the page reads it. So this file's job is to be a normal, innocent PHP page that
 * (a) answers the two query parameters the app really has - the search field `q` and the debug
 * field `x`, which is why the store entry names exactly those two and not "any parameter" - and
 * (b) reports the exact request the pool received, which is what the PoC compares against
 * probes/fixtures.json.
 *
 * It escapes everything it echoes (htmlspecialchars). That is deliberate and is the point of
 * contrast with web/vuln/status.html, which does not: the fix to this CVE is exactly this line of
 * PHP applied to the status page, and the lab contains both the answer (this file) and the bug
 * (that one).
 */

declare(strict_types=1);

require __DIR__ . '/labapp.php';

$fields = lab_respond('index');

$hits = [];
foreach (['q', 'x'] as $param) {
    if (isset($_GET[$param]) && !is_array($_GET[$param])) {
        $hits[] = sprintf('  <dt>$_GET[%s]</dt><dd>%s</dd>', $param,
            htmlspecialchars((string) $_GET[$param], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'));
    }
}
$extra = $hits ? "<h2>what this page was asked for</h2>\n<dl>\n" . implode("\n", $hits) . "\n</dl>\n" : '';

echo lab_page($fields, 'Lab app - index.php', $extra);
