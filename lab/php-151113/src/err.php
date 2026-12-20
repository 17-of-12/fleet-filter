<?php
/**
 * CVE-2026-151113 - the `ErrorDocument 400` target, and therefore the file whose *existence* is half
 * of the vulnerability.
 *
 * GHSA-6mvj-rw88-vq2q names this file's role as the mechanism: Apache answers a malformed request with
 * `ErrorDocument 400 /err.php`, and the vulnerable `php_handler()` services that error document as a
 * full nested PHP request while the outer request is still inside the rfc1867 multipart body parser.
 * The nested request's php_request_shutdown() frees the per-request Zend MM heap the outer request is
 * still using; when control unwinds, `_efree()` frees memory that is already gone, Zend MM detects the
 * corruption and the Apache worker dies. The fix makes the nested request *deferred*: the error page is
 * still produced, as a normal 400 response, and the outer request's heap is never torn down early.
 *
 * So this file answers in two different situations and the lane has to tell them apart:
 *
 *   1. as the error document of a refused request (the patched arm's answer to the exploit request -
 *      `X-Lab-Redirect-Status: 400` proves it, because Apache sets that on the error subrequest);
 *   2. as a normal 200 answer to `GET /err.php` (a route probe, so the A/B has a target whose only
 *      claim to existence is being this entry's own error document).
 *
 * and on the third arm (`ErrorDocument 400 default`) it must NOT answer a refused request at all -
 * Apache's built-in page does, with no X-Lab-* headers. That asymmetry between the patched arm and the
 * mit arm, both of which answer 400, is the differential that shows the bug is the nested PHP request
 * and not "8.4.26 answers differently"; poc.py scores it as `served_by_php`.
 *
 * Same header contract as index.php (every header() before the first body byte - see the note there
 * about the silent "headers already sent" loss) and deliberately tiny: on the vulnerable build this
 * script is running inside the request that is about to die, so every statement executed here is a
 * chance to blame the app for a crash that belongs to the engine.
 */

declare(strict_types=1);

const LAB_APP = 'php-151113';

$lab_facts = [];
$lab_facts_raw = @file_get_contents('/var/www/html/facts.json');
if (is_string($lab_facts_raw) && $lab_facts_raw !== '') {
    $lab_decoded = json_decode($lab_facts_raw, true);
    $lab_facts = is_array($lab_decoded) ? $lab_decoded : [];
}

function lab_err_header_value($value): string
{
    return preg_replace('/[^ -~]/', '', (string) ($value === null ? '-' : $value)) ?: '-';
}

$lab_request = [
    'method' => $_SERVER['REQUEST_METHOD'] ?? '-',
    'protocol' => $_SERVER['SERVER_PROTOCOL'] ?? '-',
    'uri' => $_SERVER['REQUEST_URI'] ?? '-',
    'script' => $_SERVER['SCRIPT_NAME'] ?? basename(__FILE__),
    // The outer request's headers are what the nested request inherits; the pair below is how a
    // reviewer sees that this PHP request was not the one the client asked for.
    'content_type' => $_SERVER['CONTENT_TYPE'] ?? '-',
    'content_length' => $_SERVER['CONTENT_LENGTH'] ?? '-',
    'transfer_encoding' => $_SERVER['HTTP_TRANSFER_ENCODING'] ?? '-',
    'redirect_status' => $_SERVER['REDIRECT_STATUS'] ?? '-',
];

$lab_headers = [
    'X-Lab-App' => LAB_APP,
    'X-Lab-Script' => basename(__FILE__),
    'X-Lab-Route' => '/err.php',
    'X-Lab-PHP' => PHP_VERSION,
    'X-Lab-Sapi' => PHP_SAPI,
    'X-Lab-Arm' => $lab_facts['arm'] ?? 'unknown',
    'X-Lab-Server-Version' => $lab_facts['server_version'] ?? 'unknown',
    // The value the arm's Apache config declares, echoed by the script that config points at: the
    // answer is evidence that the config line is the one measured (the Containerfile checks the file,
    // this checks the running server's behaviour).
    'X-Lab-Error-Document' => $lab_facts['error_document'] ?? 'unknown',
    'X-Lab-Method' => $lab_request['method'],
    'X-Lab-Protocol' => $lab_request['protocol'],
    'X-Lab-Content-Type' => $lab_request['content_type'],
    'X-Lab-Content-Length' => $lab_request['content_length'],
    'X-Lab-Transfer-Encoding' => $lab_request['transfer_encoding'],
    'X-Lab-Redirect-Status' => $lab_request['redirect_status'],
];
foreach ($lab_headers as $lab_name => $lab_value) {
    header($lab_name . ': ' . lab_err_header_value($lab_value));
}

$lab_body = $lab_request + [
    'app' => LAB_APP,
    'role' => 'error_document',
    'arm' => $lab_facts['arm'] ?? 'unknown',
    'request_us' => (int) round((microtime(true) - ($_SERVER['REQUEST_TIME_FLOAT'] ?? microtime(true))) * 1000000),
];
echo json_encode($lab_body, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), "\n";

@file_put_contents(
    '/var/log/lab/app.jsonl',
    json_encode($lab_body) . "\n",
    FILE_APPEND | LOCK_EX
);
