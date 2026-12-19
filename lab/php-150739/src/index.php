<?php
/**
 * CVE-2026-150739 lab victim - the application half of the advisory.
 *
 * The advisory's exploitation condition is not only a PHP version. GHSA-2cjx-4p9f-p5vq:
 * "Exploitation requires an application that passes request-influenced values as the timestamp
 * arguments of DateTimeZone::getTransitions() or timezone_transitions_get() for a time zone with a
 * daylight saving rule. Applications that call them without arguments, or only with values they
 * compute themselves, are not exposed." A stock php image has no such application, so the victim is
 * this file: the smallest app that does what the advisory describes and reports enough to tell a
 * vulnerable answer from a fixed one.
 *
 * Every other route file in the document root (calendar.php, datetime.php, timezone.php,
 * api/time.php, api/calendar.php) is a one-line `require` of this file, so the path the gateway
 * matched is the path the app answers on and `X-Lab-Script` names it in the response.
 *
 * Order of operations, and why each step is where it is:
 *
 *  1. `register_shutdown_function()` before anything else. A memory-limit fatal cannot be caught
 *     and the body of such a response is PHP's own error text, so without a shutdown hook the one
 *     row the lane most needs (the request that killed the worker) would be the one row with no
 *     application-side record. The hook writes the JSONL row at shutdown: the row exists whether
 *     the call returned, threw, or fatalled.
 *  2. `header()` calls before the first body byte. lab/apps/php.md: a header set after an `echo`
 *     is dropped with "Cannot modify header information - headers already sent", and a check that
 *     reads the body still passes while the evidence is gone. The request-shape headers are set
 *     before the call is made, so a row that fatals still reports the arguments it was called with.
 *  3. the call, timed with microtime().
 *  4. the JSON body, built from the measured values.
 *
 * What the app reports is the pair the CVE turns on: the *answer* - so the vulnerable and the fixed
 * engine can be compared byte for byte - and the *cost* of getting it, in microseconds and peak
 * bytes. The advisory's claim is that the cost of the same answer differs, so a table of HTTP
 * statuses would prove nothing; see lab/php-150739/README.md for the measured table.
 */

declare(strict_types=1);

const LAB_APP = 'php-150739';
const LAB_API_VERSION = '1';

/** every sink lab/exploits/CVE-2026-150739 quotes is read back out of this file */
function lab_log_dir(): string
{
    return getenv('LAB_LOG_DIR') !== false ? (string) getenv('LAB_LOG_DIR') : '/var/log/lab';
}

/**
 * The argument set the advisory names, taken from the request the way an application takes it.
 *
 * `tz`     - the time zone; defaults to the container's `date.timezone`, which the lab Containerfile
 *            sets to Europe/Berlin on purpose. The advisory excludes zones without a DST rule ("Time
 *            zones without a daylight saving rule, such as UTC or Asia/Tokyo, are not affected
 *            either"), and the stock image's default IS UTC, so the default here is the ini value
 *            rather than a hard-coded UTC: the request that omits `tz` still reaches a DST zone,
 *            which is the configuration the advisory assumes.
 * `since`  - $timestampBegin.  `begin`, `start`, `ts_begin` are accepted aliases.
 * `until`  - $timestampEnd.    `end`, `to`, `ts_end` are accepted aliases.
 * `fn`     - which of the two functions the advisory names answers: `method`
 *            (DateTimeZone::getTransitions) or `proc` (timezone_transitions_get).
 *
 * Argument rules, each of which exists because the alternative produced a wrong measurement:
 *
 *   * both absent  -> call the function with no arguments at all. That is the advisory's own
 *     "Applications that call them without arguments ... are not affected" row, and it can only be
 *     measured if the app does not invent values: `getTransitions()` answers from the zone's whole
 *     history (144 entries for Europe/Berlin, first LMT, last 2037-10-25) whereas `getTransitions(0,
 *     2147483647)` answers 117 entries - a different call, a different answer, both measured.
 *   * one absent   -> the absent one is filled, `since` with 0 and `until` with 2147483647. Passing
 *     `null` instead - the parameter's own default - is deprecated since 8.1 on an `int` parameter
 *     (measured on both arms: "Deprecated: DateTimeZone::getTransitions(): Passing null to parameter
 *     #1 ($timestampBegin) of type int is deprecated"), and with display_errors=On that notice lands
 *     in the body of every probe, which is noise the fixed and unfixed arms emit identically.
 *   * not an integer -> refused with 400 before the call is made, so a malformed query cannot be
 *     mistaken for the vulnerability (an application that casts `?until=abc` gets 0, and the answer
 *     for 0 is the epoch's answer, not an error). The lab says so instead of guessing.
 */
function lab_request(array $get): array
{
    $pick = static function (array $get, array $names): ?string {
        foreach ($names as $name) {
            if (isset($get[$name]) && $get[$name] !== '') {
                return (string) $get[$name];
            }
        }
        return null;
    };

    $tz = $pick($get, ['tz', 'timezone']) ?: (ini_get('date.timezone') ?: 'UTC');
    $since = $pick($get, ['since', 'begin', 'start', 'ts_begin']);
    $until = $pick($get, ['until', 'end', 'to', 'ts_end']);
    foreach (['since' => $since, 'until' => $until] as $name => $value) {
        if ($value !== null && preg_match('/^-?\d{1,19}$/', $value) !== 1) {
            http_response_code(400);
            header('Content-Type: application/json');
            header('X-Lab-Error: not-an-integer:' . $name);
            echo json_encode(['app' => LAB_APP, 'error' => sprintf(
                "%s=%r is not an integer; the lab refuses it rather than casting it to 0, because an "
                . "application that casts would answer with the year-1970 answer and the lab would "
                . "record that as the vulnerability's answer", $name, $value)], JSON_PRETTY_PRINT), "\n";
            exit(0);
        }
    }
    $fn = strtolower($pick($get, ['fn', 'api']) ?? 'method');
    if (!in_array($fn, ['method', 'proc'], true)) {
        $fn = 'method';
    }

    // The filling happens here and nowhere else, so the header, the JSON body and the call all report
    // the same effective arguments. Reporting the raw `''`/absent value in `X-Lab-Since` while calling
    // the function with 0 - the first version of this file did that - means the header and the body of
    // one response disagree about what the request asked, which is the class of defect
    // lab/fpm-150387's correction 1 records (two copies of one fact, one of them edited).
    $both_absent = $since === null && $until === null;
    $given = [$since, $until];
    $effective_since = $since ?? ($given[1] === null ? null : '0');
    $effective_until = $until ?? ($given[0] === null ? null : '2147483647');

    return [
        'script' => $_SERVER['SCRIPT_NAME'] ?? ($_SERVER['SCRIPT_FILENAME'] ?? '?'),
        'php' => PHP_VERSION,
        'sapi' => PHP_SAPI,
        'tz' => $tz,
        'since' => $effective_since,
        'until' => $effective_until,
        'since_raw' => $since,
        'until_raw' => $until,
        'both_absent' => $both_absent,
        'fn' => $fn,
    ];
}

/**
 * The call the CVE is in, timed.
 *
 * Returns the fields the app reports. The answer is reduced to what two engine versions can be
 * compared on - the number of transitions plus the first and last entry - because `n=144` is
 * comparable across versions while a whole 16 041-entry array is not worth shipping.
 */
function lab_call(array $req): array
{
    $tz = $req['tz'];
    $since = $req['since'];
    $until = $req['until'];

    $t0 = microtime(true);
    $result = null;
    $error = null;
    $invoked = null;

    try {
        if ($req['fn'] === 'proc') {
            // timezone_transitions_get($object, $timestampBegin, $timestampEnd): the second
            // function the advisory names. Omitting an argument here means passing null, which is
            // that parameter's documented default, so the "no arguments" row is still reachable.
            $invoked = sprintf('timezone_transitions_get(%s, %s, %s)', var_export($tz, true),
                $since ?? 'null', $until ?? 'null');
            $zone = new DateTimeZone($tz);
            $result = $since === null && $until === null
                ? timezone_transitions_get($zone)
                : timezone_transitions_get($zone, (int) $since, (int) $until);
        } else {
            $invoked = sprintf('new DateTimeZone(%s)->getTransitions(%s, %s)', var_export($tz, true),
                $since ?? 'default', $until ?? 'default');
            $zone = new DateTimeZone($tz);
            $result = $since === null && $until === null
                ? $zone->getTransitions()
                : $zone->getTransitions((int) $since, (int) $until);
        }
    } catch (Throwable $e) {
        $error = get_class($e) . ': ' . $e->getMessage();
    }

    $row = [
        'invoke' => $invoked,
        'call_us' => (int) round((microtime(true) - $t0) * 1_000_000),
        'peak_mem' => memory_get_peak_usage(true),
        'error' => $error,
    ];

    if (is_array($result)) {
        $row['transitions'] = count($result);
        $row['first'] = $result[0] ?? null;
        $row['last'] = $result ? $result[count($result) - 1] : null;
        $row['return'] = 'array';
    } else {
        $row['transitions'] = null;
        $row['return'] = $error === null ? var_export($result, true) : null;
    }

    return $row;
}

$lab_request = lab_request($_GET);
$lab_rows = [];

register_shutdown_function(static function () use (&$lab_request, &$lab_rows): void {
    $each = error_get_last();
    $foreachRow = $lab_rows ? $lab_rows : [['note' => 'no row recorded: shutdown before the call']];
    foreach ($foreachRow as $row) {
        $line = array_merge($lab_request, $row, [
            // 'Y-m-d\TH:i:s\Z' - the `s` is the seconds format character and must not be escaped.
            // The first version of this file wrote \s, which is a literal `s`, so every row this app
            // logged carried "2026-12-18T16:10:sZ" and a reader could not tell when the row was
            // written. Caught by reading the artefact the manifest quotes, not by any test.
            'ts' => gmdate('Y-m-d\\TH:i:s\\Z'),
            'app' => LAB_APP,
            'memory_limit' => ini_get('memory_limit'),
            'display_errors' => (string) ini_get('display_errors'),
            'last_error' => $each['message'] ?? null,
        ]);
        @file_put_contents(lab_log_dir() . '/app.jsonl', json_encode($line, JSON_UNESCAPED_SLASHES) . "\n",
            FILE_APPEND | LOCK_EX);
    }
});

// 2. the response-shape headers, before the call, so a request that fatals still answers with what
//    it was asked. `X-Lab-` is the lab's own prefix, the same one lab/php-128988 and
//    lab/php-150728 use for the fields a signature is built from.
http_response_code(200);
header('Content-Type: application/json');
header('X-Lab-App: ' . LAB_APP);
header('X-Lab-Api-Version: ' . LAB_API_VERSION);
header('X-Lab-Script: ' . $lab_request['script']);
header('X-Lab-PHP: ' . $lab_request['php'] . ' ' . $lab_request['sapi']);
header('X-Lab-Tz: ' . $lab_request['tz']);
header('X-Lab-Since: ' . ($lab_request['since'] ?? 'default'));
header('X-Lab-Until: ' . ($lab_request['until'] ?? 'default'));
header('X-Lab-Fn: ' . $lab_request['fn']);
header('X-Lab-Memory-Limit: ' . ini_get('memory_limit'));

// A route that exists but takes no date arguments - `/api/status.php` - answers without touching the
// vulnerable function at all. It is the app-side negative control: the gateway must proxy it and the
// app must answer fast, which is what distinguishes "the gateway passed this through" from "the
// victim is down" in the A/B (lab/php-126714's "a 404 that proves the request was answered").
if (basename($lab_request['script']) === 'status.php') {
    $body = [
        'app' => LAB_APP,
        'route' => '/api/status.php',
        'status' => 'ok',
        'php' => $lab_request['php'],
        'sapi' => $lab_request['sapi'],
        'note' => 'no DateTimeZone call on this route: the app-side negative control',
    ];
    header('X-Lab-Route: status');
    echo json_encode($body, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), "\n";
    $lab_rows[] = ['route' => 'status', 'call_us' => 0, 'transitions' => null, 'invoked' => null];
    return;
}

// 3. the call, and 4. the body.
$lab_call = lab_call($lab_request);
$lab_rows[] = $lab_call;

$body = array_merge($lab_request, [
    'result' => $lab_call,
    'request_us' => (int) round((microtime(true) - $_SERVER['REQUEST_TIME_FLOAT']) * 1_000_000),
]);
echo json_encode($body, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), "\n";
