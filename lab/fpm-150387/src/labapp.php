<?php
/**
 * CVE-2026-150387 - the shared responder behind every page this victim serves.
 *
 * Why a shared file instead of three pages with duplicated code (which is what lab/php-150185
 * carries): this lane's evidence is a *pair* of responses - the pool script's answer to the plant
 * request and the status page's answer to the same state - and the header set is what the PoC and
 * the A/B parse. Duplicated header code across three files is how one page ends up answering with
 * a field the others dropped, which is the lab/php-129496 "the store said the image served a page
 * the image did not contain" class, one level down.
 *
 * Every field exists because something in the lane reads it:
 *
 *   X-Lab-App          which CVE lane this response came from (proves the front routed to *this* pool)
 *   X-Lab-PHP          PHP_VERSION + PHP_SAPI, the version attestation the manifest quotes for step 1
 *                      ("confirm the affected version is in range") taken from the engine, not a doc.
 *                      On this victim it answers `8.4.26-fpm` / `8.4.29-fpm`, so the SAPI the CVE
 *                      needs is visible in the response rather than asserted by a Containerfile.
 *   X-Lab-Script       SCRIPT_NAME, i.e. which pool script answered.
 *   X-Lab-Request-Uri  REQUEST_URI - the exact string FPM writes into the status scoreboard's
 *                      `request uri` field, so the PoC can show what the pool memorised without
 *                      parsing the status page to get it (the page is parsed too, in poc.py).
 *   X-Lab-Query        QUERY_STRING, printable-safe rendering.
 *   X-Lab-Query-Hex    the same bytes in hex, so a payload full of `%3c` and `<` is compared
 *                      exactly and survives any header folding a proxy might do (lab/php-150185
 *                      learned this the way it always is: the body was right and the headers were gone).
 *   X-Lab-Pid          which worker served it - the field that ties a plant request to the worker
 *                      whose scoreboard row later shows it.
 *
 * The order rule, inherited from the sibling lanes: every header() call happens before the first
 * echo, because a header() after output is dropped with "Cannot modify header information" and that
 * failure is silent.
 */

declare(strict_types=1);

/** Render a byte string as printable text, with anything else as \xNN. */
function lab_printable(string $raw): string
{
    $out = '';
    for ($i = 0, $len = strlen($raw); $i < $len; $i++) {
        $o = ord($raw[$i]);
        $out .= ($o >= 0x20 && $o <= 0x7e) ? $raw[$i] : sprintf('\\x%02x', $o);
    }
    return $out;
}

/** Send the lane's header set, then return the fields for the body to print. */
function lab_respond(string $page): array
{
    // X-Lab-Sleep-Ms: hold the worker on this request for N ms before answering anything.
    //
    // The reason this knob exists is a fact about the CVE and not a convenience. FPM's scoreboard
    // reports `request uri` only for a request a worker is *currently running*: an idle worker's row
    // reads `-` (measured on this pool - after a plant finishes, its row goes back to `-`, and the
    // row of the worker answering /status?json&full always shows `/status?json&full` itself). So a
    // planted request target is visible in the status page only while the request is still in
    // flight, which is exactly the attack window and the reason a busy pool is a worse victim than a
    // quiet one. A lab pool answers in single-digit milliseconds, so without a way to hold a request
    // open the row the CVE reads can never be observed at all. It is a header and not a query
    // parameter on purpose: the request target stays byte-for-byte the fixture the store declares,
    // so the PoC plants a declared URI and not a fixture-shaped-for-the-harness one.
    $sleep = (int) ($_SERVER['HTTP_X_LAB_SLEEP_MS'] ?? 0);
    if ($sleep > 0) {
        usleep($sleep * 1000);
    }

    $fields = [
        'app' => 'cve-2026-150387',
        'php' => sprintf('%s-%s', PHP_VERSION, PHP_SAPI),
        'script' => (string) ($_SERVER['SCRIPT_NAME'] ?? '-'),
        'request_uri' => (string) ($_SERVER['REQUEST_URI'] ?? '-'),
        'query' => (string) ($_SERVER['QUERY_STRING'] ?? ''),
        'method' => (string) ($_SERVER['REQUEST_METHOD'] ?? '-'),
        'pid' => (string) getmypid(),
    ];
    header('Content-Type: text/html; charset=UTF-8');
    header('X-Lab-App: ' . $fields['app']);
    header('X-Lab-PHP: ' . $fields['php']);
    header('X-Lab-Script: ' . $fields['script']);
    header('X-Lab-Request-Uri: ' . lab_printable($fields['request_uri']));
    header('X-Lab-Query: ' . lab_printable($fields['query']));
    header('X-Lab-Query-Hex: ' . bin2hex($fields['query']));
    header('X-Lab-Method: ' . $fields['method']);
    header('X-Lab-Pid: ' . $fields['pid']);
    header('X-Lab-Sleep-Ms: ' . $sleep);
    $fields['page'] = $page;
    return $fields;
}

/** The routes this image serves, so a parameterless request can answer with the truth. */
function lab_routes(): array
{
    $file = __DIR__ . '/routes.json';
    if (!is_file($file)) {
        return [];
    }
    $routes = json_decode((string) file_get_contents($file), true);
    return is_array($routes) ? $routes : [];
}

/** One page of the lab app: the requested script, and the exact query it was given back. */
function lab_page(array $fields, string $heading, string $extra = ''): string
{
    $q = htmlspecialchars($fields['query'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    $rows = '';
    foreach ($fields as $k => $v) {
        $rows .= '  <dt>' . htmlspecialchars($k, ENT_QUOTES, 'UTF-8') . '</dt><dd>'
               . htmlspecialchars($v, ENT_QUOTES, 'UTF-8') . "</dd>\n";
    }
    $routes = '';
    foreach (lab_routes() as $route) {
        $routes .= '    <li>' . htmlspecialchars($route, ENT_QUOTES, 'UTF-8') . "</li>\n";
    }
    return <<<HTML
<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>{$heading}</title>
<link rel="stylesheet" href="/assets/app.css">
</head><body>
<h1>{$heading}</h1>
{$extra}
<h2>as the pool saw this request</h2>
<dl>
{$rows}</dl>
<h2>routes this image serves</h2>
<ul>
{$routes}</ul>
</body></html>

HTML;
}
