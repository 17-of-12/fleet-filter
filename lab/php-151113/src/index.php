<?php
/**
 * CVE-2026-151113 lab victim - the route the exploit aims at.
 *
 * WHY THIS FILE EXISTS AT ALL. The vulnerable code is `php_handler()` in sapi/apache2handler: it
 * re-enters and runs a nested PHP request for a PHP-backed `ErrorDocument 400` while the outer
 * request is still parked inside the rfc1867 multipart body parser (GHSA-6mvj-rw88-vq2q, the source
 * the work-queue entry carries). The trigger is a `POST` with malformed chunked framing, and the
 * effect is that the worker is torn down mid-request - which means the vulnerable arm answers the
 * probe with *nothing at all*. An engine has no HTTP surface of its own to answer with, so the lab
 * ships this file (and err.php, the error document itself) on every arm: the same file on the
 * vulnerable build and the fixed build, so the only difference between a crash and a clean answer is
 * the build (lab/apps/php.md, the phpAfterShell lesson: "a victim that cannot answer is
 * indistinguishable from a fixed engine").
 *
 * WHAT THIS ROUTE PROVES
 *
 *   - on the vulnerable arm (8.4.26 + `ErrorDocument 400 /err.php`) the request kills the worker, so
 *     there is no response; the lane proves the crash with the container's
 *     `AH00052: child pid N exit signal Segmentation fault (11)` line and the reference PoC's
 *     `empty reply / connection reset` verdict (lab/php-151055 counts the same lines);
 *   - on the fixed arm (8.4.29) the nested request is deferred instead of run, so the response is a
 *     clean 400 - whose body is err.php, not this file;
 *   - on the workaround arm (8.4.26 + `ErrorDocument 400 default`) no PHP runs at all, so a 400 comes
 *     back with Apache's static body and no X-Lab-* headers;
 *   - on *any* arm, a well-formed `GET /index.php` answers in milliseconds with the arm's identity,
 *     which is the request that distinguishes "the origin is alive" from "the origin is down" in the
 *     A/B (lab/php-126714's "a 404 that proves the request was answered").
 *
 * THE HEADER CONTRACT. Every header() call happens before the first body byte. lab/apps/php.md
 * records the failure this prevents: a header set after an `echo` is dropped with
 * "Cannot modify header information - headers already sent", the body still looks fine, and a check
 * that reads the body reports a pass while the evidence is gone. Values are also stripped of
 * non-printable bytes and newlines, because a header value containing CR/LF truncates the header
 * block the harness is parsing (the first 150630 index.php cost a rebuild that way).
 *
 * The request-shape headers are the point of the file for this CVE. `X-Lab-Content-Length` and
 * `X-Lab-Transfer-Encoding` together say how the request that arrived was framed: a chunked request
 * that reaches mod_php has Transfer-Encoding and no Content-Length, and a request the gateway proxied
 * arrives with a Content-Length instead - the normalisation the GHSA names as the mitigation ("a
 * front end that rejects or normalises that framing prevents this particular trigger"). Recording it
 * in the victim's own answer is what makes that a measurement rather than a claim about the proxy.
 */

declare(strict_types=1);

const LAB_APP = 'php-151113';

/** The build's own identity, written by the Containerfile and shipped in the image (friction-158). */
$lab_facts = [];
$lab_facts_raw = @file_get_contents('/var/www/html/facts.json');
if (is_string($lab_facts_raw) && $lab_facts_raw !== '') {
    $lab_decoded = json_decode($lab_facts_raw, true);
    $lab_facts = is_array($lab_decoded) ? $lab_decoded : [];
}

/** One header value, printable and single-line, whatever the request or the facts file contained. */
function lab_header_value($value): string
{
    return preg_replace('/[^ -~]/', '', (string) ($value === null ? '-' : $value)) ?: '-';
}

$lab_request = [
    'method' => $_SERVER['REQUEST_METHOD'] ?? '-',
    'protocol' => $_SERVER['SERVER_PROTOCOL'] ?? '-',
    'uri' => $_SERVER['REQUEST_URI'] ?? '-',
    'script' => $_SERVER['SCRIPT_NAME'] ?? basename(__FILE__),
    'content_type' => $_SERVER['CONTENT_TYPE'] ?? '-',
    'content_length' => $_SERVER['CONTENT_LENGTH'] ?? '-',
    // Transfer-Encoding is not in every Apache build's exported set; `-` means the header did not
    // reach PHP, which for a chunked request is itself the answer (the framing was normalised away).
    'transfer_encoding' => $_SERVER['HTTP_TRANSFER_ENCODING'] ?? '-',
    // Present when this script is running as an ErrorDocument subrequest rather than as the answer.
    'redirect_status' => $_SERVER['REDIRECT_STATUS'] ?? '-',
    'post_keys' => implode(',', array_keys($_POST)) ?: '-',
    'file_names' => implode(',', array_keys($_FILES)) ?: '-',
];

$lab_headers = [
    'X-Lab-App' => LAB_APP,
    'X-Lab-Script' => basename(__FILE__),
    'X-Lab-Route' => '/index.php',
    'X-Lab-PHP' => PHP_VERSION,
    'X-Lab-Sapi' => PHP_SAPI,
    // The arm, read out of the file the build wrote - so the answer names vuln / patched / mit and
    // not merely a version the harness could have taken from a tag.
    'X-Lab-Arm' => $lab_facts['arm'] ?? 'unknown',
    'X-Lab-Server-Version' => $lab_facts['server_version'] ?? 'unknown',
    'X-Lab-Error-Document' => $lab_facts['error_document'] ?? 'unknown',
    'X-Lab-Method' => $lab_request['method'],
    'X-Lab-Protocol' => $lab_request['protocol'],
    'X-Lab-Content-Type' => $lab_request['content_type'],
    'X-Lab-Content-Length' => $lab_request['content_length'],
    'X-Lab-Transfer-Encoding' => $lab_request['transfer_encoding'],
    'X-Lab-Redirect-Status' => $lab_request['redirect_status'],
    'X-Lab-Post-Keys' => $lab_request['post_keys'],
    'X-Lab-File-Names' => $lab_request['file_names'],
];
foreach ($lab_headers as $lab_name => $lab_value) {
    header($lab_name . ': ' . lab_header_value($lab_value));
}

$lab_body = $lab_request + [
    'app' => LAB_APP,
    'php_version' => PHP_VERSION,
    'sapi' => PHP_SAPI,
    'arm' => $lab_facts['arm'] ?? 'unknown',
    'request_us' => (int) round((microtime(true) - ($_SERVER['REQUEST_TIME_FLOAT'] ?? microtime(true))) * 1000000),
];
echo json_encode($lab_body, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), "\n";

// The app's own ledger. Written after the response is produced, because an unwritable path must not
// turn an answering request into a failed one (lab/php-151055's /tmp incident: a warning emitted
// before the remaining header() calls deleted the rest of the header block).
@file_put_contents(
    '/var/log/lab/app.jsonl',
    json_encode($lab_body) . "\n",
    FILE_APPEND | LOCK_EX
);
