<?php
/**
 * CVE-2026-151055 lab victim - the application half of the advisory.
 *
 * The advisory's exploitation condition is not only a PHP version. GHSA-m3cq-rxj5-32q9: an
 * attacker who controls a WSDL that an application loads with SoapClient or SoapServer crashes
 * the process handling that request - and the work-queue decision names the ways a WSDL reaches
 * PHP: "as a WSDL supplied by users or served at a SOAP endpoint". A stock php image has no
 * application that loads WSDLs at all (and, before this Containerfile compiled ext-soap in, did
 * not even have the extension), so the victim is this file: the smallest app that exercises every
 * load path the decision names and reports enough to tell a vulnerable answer from a fixed one.
 *
 * The WSDLs this app serves and loads are the upstream test fixtures vendored in
 * lab/php-151055/ref/ (ext/soap/tests/GHSA-m3cq-rxj5-32q9/ from php-src PHP-8.4), copied into
 * src/wsdl/ - not hand-written WSDLs. That matters twice: the reference code is what the skill
 * requires the PoC to be built from, and the first hand-written fixtures this lane shipped were
 * wrong in two ways only upstream exposes (a hand-written WSDL using the wsdl-namespace URI
 * http://schemas.xmlsoap.org/wsdl/soap/ as soap:binding/@transport instead of the SOAP-over-HTTP
 * transport URI http://schemas.xmlsoap.org/soap/http answers "Could not find any usable binding
 * services in WSDL" - and, for the patched arm, an attribute-free "normal" WSDL cannot tell the
 * fix's error from any other parse failure. The fixtures were measured against both arm images on
 * 2026-12-18: every cycle fixture constructs to a SoapFault on 8.4.29 with the fix string and
 * SIGSEGVs the php process on 8.4.26; ref.wsdl (upstream's positive control) constructs on both.)
 *
 * Every other route file in the document root (soap.php, api.php) is a one-line `require` of
 * this file, so the path the gateway matched is the path the app answers on and `X-Lab-Route`
 * names the branch taken.
 *
 * Branches, one per load path the advisory names:
 *
 *   POST (any route)        - `wsdl-validate`: the body IS a WSDL supplied by the user. It is
 *                             written to a temp file and loaded with `new SoapServer($path)` -
 *                             SoapServer takes a WSDL by path or stream, not by content string
 *                             (measured 2026-12-18: `new SoapServer($contents)` answers
 *                             "failed to load external entity <the document>" on both arms), and
 *                             the image stages /tmp with the fixture set so a posted WSDL's
 *                             relative imports resolve (see Containerfile). The crash happens
 *                             while the SoapServer object is constructed, before any SOAP call,
 *                             exactly as the GHSA states.
 *   GET ?wsdl=<url>         - `wsdl-fetch`:   `new SoapClient($url, [cache_wsdl => NONE])`. The
 *                             app consumes a WSDL named by the request - "a malicious SOAP
 *                             service whose WSDL the application consumes", with the URL as the
 *                             matchable part; this is the exact constructor form of the upstream
 *                             GHSA-m3cq-rxj5-32q9.phpt.
 *   GET ?wsdl (empty)       - `wsdl-serve`:   serves the app's own WSDL (upstream's ref.wsdl,
 *                             the fixture that constructs on both arms) as text/xml - the plain
 *                             `?wsdl` behaviour of a real SOAP endpoint. Serving does not parse,
 *                             so this is the benign-on-both-arms row the entry's uri_regex still
 *                             claims (the 129243 "normal requests stay claimed" cost, stated
 *                             there for a shared route; here it is this route's ordinary answer).
 *   GET (no query)          - `app-page`:     a plain 200 the gateway must pass when no rule
 *                             matches the target.
 *
 * Order of operations, copied from the sibling php lanes because each step is a paid wall:
 *
 *  1. `register_shutdown_function()` before anything else (lab/php-150739): the JSONL row in
 *     /var/log/lab/app.jsonl is written even when the call throws; a segfaulting worker writes
 *     nothing, and that absence is consistent with the crash being the crash.
 *  2. every `header()` call before the first body byte (lab/php-128988: a header set after an
 *     echo is dropped with "headers already sent" and the check that reads the body still passes
 *     while the evidence is gone). The request-shape headers - route, wsdl value, body sha256 -
 *     are set BEFORE the SoapServer/SoapClient call, so a request whose construction throws
 *     still reports what it was asked to load; a request whose construction crashes reports
 *     nothing at all, and that difference is the two arms' fingerprints.
 *  3. the call, timed with microtime().
 *  4. the JSON body, built from the measured values.
 *
 * The response format is the pair the CVE turns on: the engine's answer to this input (ok /
 * fault-string) and the cost of it. On the vuln arm a PoC-WSDL request produces neither - the
 * worker dies mid-request, `curl: (18) transfer closed with outstanding read data remaining`
 * (lab/apps/php.md: a client that hides a truncated body hides the vulnerability, so poc.py
 * measures with curl, never urllib) and an Apache `child pid ... exit signal Segmentation fault
 * (signal 11)` line in the container log. On the patched arm the same request answers with the
 * SoapFault text the fix introduced - `SOAP-ERROR: Parsing Schema: recursive attribute 'ref'
 * attribute 'urn:cycle:A'` - which is the patched arm's fingerprint quoted by the manifest and
 * byte-identical to the upstream phpt's --EXPECT--.
 */

declare(strict_types=1);

const LAB_APP = 'php-151055';
const LAB_API_VERSION = '1';
const LAB_WSDL_DIR = '/var/www/html/wsdl';

/** the JSONL row sink; Containerfile makes it exist and writable (lab/php-126714 /tmp-0700 wall) */
function lab_log_dir(): string
{
    return getenv('LAB_LOG_DIR') !== false ? (string) getenv('LAB_LOG_DIR') : '/var/log/lab';
}

/**
 * Read the request body the way any WSDL-consuming app does. With enable_post_data_reading at
 * its default (On) php://input works for every Content-Type except multipart (the sibling
 * wall); our fixtures are posted as text/xml and application/xml, which php://input sees whole.
 */
function lab_request_body(): string
{
    $body = file_get_contents('php://input');
    return $body === false ? '' : $body;
}

/**
 * The SoapServer load path: materialise the WSDL content as a file and load the file (SoapServer
 * resolves a WSDL given as a plain string as a path/stream - handing it content directly answers
 * "failed to load external entity", measured on both arms). tempnam() in /tmp puts the file next
 * to the staged fixture set, so relative `xsd:import schemaLocation="cycle.xsd"` references
 * resolve the way upstream laid them out. The path is content-addressed
 * (/tmp/labpost-<sha256(body)[:16]>.wsdl) rather than tempnam(): hash-named files are race-free
 * across workers, the filename itself proves which bytes were loaded, and a segfaulting worker
 * leaves behind exactly the file whose load crashed. The file is removed after the constructor
 * returns; a segfaulting worker leaves it behind, which is itself a readable trace of the crash.
 */
function lab_load_server(string $wsdl_body): array
{
    $tmp = '/tmp/labpost-' . substr(hash('sha256', $wsdl_body), 0, 16) . '.wsdl';
    if (@file_put_contents($tmp, $wsdl_body) === false) {
        return ['soap_server' => 'error', 'server_fault' => "write to {$tmp} failed"];
    }
    // The header must be set before the constructor call, but the temp name comes from this
    // branch, so the caller receives it inside the result instead of adding another header.
    try {
        $t0 = microtime(true);
        new SoapServer($tmp);
        @unlink($tmp);
        return ['soap_server' => 'ok', 'server_ms' => round((microtime(true) - $t0) * 1000, 3),
                'server_tmp' => $tmp];
    } catch (Throwable $e) {
        @unlink($tmp);
        return ['soap_server' => 'fault', 'server_class' => get_class($e),
                'server_fault' => $e->getMessage(), 'server_tmp' => $tmp];
    }
}

/** The SoapClient load path, same contract; cache_wsdl NONE mirrors the upstream phpt. */
function lab_load_client(string $url): array
{
    try {
        $t0 = microtime(true);
        new SoapClient($url, ['connection_timeout' => 5, 'cache_wsdl' => WSDL_CACHE_NONE]);
        return ['soap_client' => 'ok', 'client_ms' => round((microtime(true) - $t0) * 1000, 3)];
    } catch (Throwable $e) {
        return ['soap_client' => 'fault', 'client_class' => get_class($e),
                'client_fault' => $e->getMessage()];
    }
}

function lab_send(int $status, string $ctype, array $headers, string $body): void
{
    http_response_code($status);
    header('Content-Type: ' . $ctype);
    foreach ($headers as $k => $v) {
        header('X-Lab-' . $k . ': ' . $v);
    }
    echo $body;
}

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$uri = $_SERVER['REQUEST_URI'] ?? '/';
$script = basename(realpath($_SERVER['SCRIPT_FILENAME'] ?? __FILE__) ?: __FILE__);
$shutdown_row = ['app' => LAB_APP, 'ts' => date('c'), 'method' => $method, 'uri' => $uri];
register_shutdown_function(static function () use (&$shutdown_row) {
    @file_put_contents(
        lab_log_dir() . '/app.jsonl',
        json_encode($shutdown_row, JSON_UNESCAPED_SLASHES) . "\n",
        FILE_APPEND | LOCK_EX
    );
});

if ($method === 'POST') {
    // ---- wsdl-validate: the body is a WSDL supplied by the user (GHSA load path 1).
    $body = lab_request_body();
    $result = lab_load_server($body);
    $shutdown_row += ['route' => 'wsdl-validate', 'body_bytes' => strlen($body)] + $result;
    lab_send(
        isset($result['server_fault']) ? 500 : 200,
        'application/json',
        array_merge(
            ['App' => LAB_APP, 'Route' => 'wsdl-validate', 'Api' => LAB_API_VERSION,
             'Script' => $script,
             'Body-Bytes' => (string) strlen($body),
             'Body-Sha256' => hash('sha256', $body)],
            isset($result['server_fault']) ? ['Soap-Fault' => $result['server_fault']] : ['Soap-Server' => 'ok']
        ),
        json_encode(array_merge(['app' => LAB_APP, 'route' => 'wsdl-validate',
                                 'body_bytes' => strlen($body),
                                 'body_sha256' => hash('sha256', $body)], $result),
                    JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT) . "\n"
    );
    return;
}

if (isset($_GET['wsdl']) && $_GET['wsdl'] !== '') {
    // ---- wsdl-fetch: the app consumes a WSDL named by the request (GHSA load path 2).
    $url = (string) $_GET['wsdl'];
    $result = lab_load_client($url);
    $shutdown_row += ['route' => 'wsdl-fetch', 'wsdl' => $url] + $result;
    lab_send(
        isset($result['client_fault']) ? 500 : 200,
        'application/json',
        array_merge(
            ['App' => LAB_APP, 'Route' => 'wsdl-fetch', 'Api' => LAB_API_VERSION,
             'Script' => $script, 'Wsdl' => $url],
            isset($result['client_fault']) ? ['Soap-Fault' => $result['client_fault']] : ['Soap-Client' => 'ok']
        ),
        json_encode(array_merge(['app' => LAB_APP, 'route' => 'wsdl-fetch', 'wsdl' => $url], $result),
                    JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT) . "\n"
    );
    return;
}

if (isset($_GET['wsdl'])) {
    // ---- wsdl-serve: the endpoint's own WSDL, the plain `?wsdl` contract. The file served is
    // upstream's ref.wsdl - the fixture that constructs on BOTH arms - so this route's body is
    // byte-identical between them and "served" stays distinguishable from "parsed".
    $wsdl = @file_get_contents(LAB_WSDL_DIR . '/ref.wsdl');
    if ($wsdl === false) {
        lab_send(500, 'text/plain', ['App' => LAB_APP, 'Route' => 'wsdl-serve'], "wsdl file missing\n");
        return;
    }
    $shutdown_row += ['route' => 'wsdl-serve', 'wsdl_bytes' => strlen($wsdl)];
    lab_send(
        200,
        'text/xml; charset=utf-8',
        ['App' => LAB_APP, 'Route' => 'wsdl-serve', 'Api' => LAB_API_VERSION, 'Script' => $script,
         'Wsdl-Sha256' => hash('sha256', $wsdl)],
        $wsdl
    );
    return;
}

// ---- app-page: the plain route. The app reads only the `wsdl` spelling; `wsdl_url` is not an
// alias here, because a prefix rule can only claim the spellings it declares and the lane states
// its own surface instead of letting the gateway guess (lab/php-150739's correction-5 pattern).
$body = LAB_APP . " - SOAP endpoint\n"
      . "routes: GET <route>?wsdl=<url> (fetch), GET <route>?wsdl (serve), POST <route> (validate body), GET <route> (this page)\n"
      . "routes-existing: index.php, soap.php, api.php\n";
$shutdown_row += ['route' => 'app-page'];
lab_send(
    200,
    'text/plain; charset=utf-8',
    ['App' => LAB_APP, 'Route' => 'app-page', 'Api' => LAB_API_VERSION, 'Script' => $script],
    $body
);
