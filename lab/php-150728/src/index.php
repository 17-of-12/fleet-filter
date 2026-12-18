<?php
/**
 * CVE-2026-150728 / GHSA-8mvj-9vcm-2r68 - the victim application.
 *
 * THE BUG, IN ONE SENTENCE. With session.use_strict_mode on (not the default), PHP's files session
 * handler answers "is there a session file for this ID?" before it answers "is this ID legal?", so a
 * cookie like `PHPSESSID=x/../../index.php` makes the engine stat
 * /var/www/html/sessions/sess_x/../../index.php - a path outside save_path - and the reply differs
 * between an existing target and a missing one. That difference is the vulnerability: a read of the
 * server's directory tree through a session cookie, with no session to hijack and no output echoed.
 *
 * WHERE THIS FILE COMES FROM. The upstream fix (ref/GHSA-8mvj-9vcm-2r68.patch) ships three tests,
 * and this app is the networked form of one of them, `GHSA-8mvj-9vcm-2r68-cookie.phpt`:
 *
 *     --COOKIE--  PHPSESSID=x/../../GHSA-8mvj-9vcm-2r68-cookie.php
 *     --FILE--    mkdir($savePath . '/sess_x', 0777, true);
 *                 session_save_path($savePath);
 *                 var_dump(session_start(), session_id() === $_COOKIE['PHPSESSID']);
 *
 * Everything the .phpt does is here, in the same order, plus three things a .phpt does not need and a
 * networked victim does:
 *
 *   1. the answer mirrored into response headers. lab/apps/php.md's first lesson is that a fatal
 *      after the first echo byte keeps the status and loses the headers, so a capture that keeps only
 *      headers is still a measurement; and the gateway-side evidence tooling stores headers per
 *      request, so the discriminator has to be readable there and not only in the JSON body;
 *   2. `headers_list()` in the body, because "did the engine send a Set-Cookie" is one of the
 *      measured answers (a resumed session resends the cookie, an aborted session does not) and the
 *      response header is not otherwise recoverable once the body is written;
 *   3. deleting after itself, below.
 *
 * WHY IT DELETES THE SESSION IT CREATED. `probe('missing')` creates sess_missing on a vulnerable
 * build and on a patched one. Ask twice and the second ask answers "existing", so the negative
 * control silently turns into a positive on the second run of the same table. The .phpt solves this
 * with session_destroy() and a --CLEAN-- section; this app does the same and then restores the two
 * fixtures it needs to keep existing (the sess_x directory and the sess_present file). The check that
 * this works is `poc.py --check`, which replays the table twice and compares.
 */
declare(strict_types=1);

/**
 * The fixture set, in one place, so the file the app runs and the table poc.py replays cannot drift
 * into disagreeing about which session IDs are supposed to exist (lab/fpm-150387's correction: two
 * copies of a table, one of them older). lab/php-150728/gen_store_entry.py imports nothing from here
 * - the PHP side is this function and the Python side is PROBES, and the test that they agree is
 * `gen_store_entry.py --check-sync`, which re-reads this file and asserts every fixture id it
 * declares is present in it.
 *
 * @return array{dir: string[], file: string[]}
 */
function fixtures(): array
{
    return ['dir' => ['x', 'lab'], 'file' => ['present']];
}

/** Create what is missing and report, per fixture, whether it already existed or was made now. */
function ensure_fixtures(string $save_path): array
{
    $state = [];
    foreach (fixtures() as $kind => $names) {
        foreach ($names as $name) {
            $path = $save_path . '/sess_' . $name;
            if ($kind === 'dir') {
                $state['sess_' . $name] = is_dir($path)
                    ? 'exists'
                    : (@mkdir($path, 0777, true) ? 'created-by-this-request' : 'FAILED-to-create');
            } else {
                $state['sess_' . $name] = is_file($path)
                    ? 'exists'
                    : (@file_put_contents($path, '') ? 'created-by-this-request' : 'FAILED-to-create');
            }
        }
    }
    return $state;
}

// ---------------------------------------------------------------------------------------------
// headers first, before a single body byte (lab/apps/php.md), and only static ones at that point:
// the values that depend on the session are set after session_start(), which is also the only way to
// see the Set-Cookie the engine itself adds.
// ---------------------------------------------------------------------------------------------
header('Content-Type: application/json; charset=utf-8');
header('X-Lab-Cve: CVE-2026-150728');
header('X-Lab-Php: ' . PHP_VERSION . ' ' . PHP_SAPI);

$report = [
    'lab' => [
        'cve' => 'CVE-2026-150728',
        'ghsa' => 'GHSA-8mvj-9vcm-2r68',
        'app' => 'index.php',
        'php' => PHP_VERSION,
        'sapi' => PHP_SAPI,
        // PHP_ZTS is "1" in a threaded build and "" in the NTS build the php:*-apache images ship;
        // lab/php-150185's whole entry is a ZTS-only bug, so an arm record that does not say which
        // build it was answers a question the reviewer asked.
        'zts' => PHP_ZTS === '1',
    ],
    'ini' => [
        // The four settings the CVE is defined by, read back from the running engine rather than from
        // the ini file, so the record says what the process believed (lab/php-126714: configured is
        // not the same as loaded, and lab/php-150630: the image ships a value, the app may override
        // it, only the engine's answer is evidence).
        'session.save_handler' => (string) ini_get('session.save_handler'),
        'session.save_path' => (string) ini_get('session.save_path'),
        'session.use_strict_mode' => (string) ini_get('session.use_strict_mode'),
        'session.use_cookies' => (string) ini_get('session.use_cookies'),
        'session.use_only_cookies' => (string) ini_get('session.use_only_cookies'),
        'session.name' => (string) ini_get('session.name'),
        'session.cache_limiter' => (string) ini_get('session.cache_limiter'),
        'session.serialize_handler' => (string) ini_get('session.serialize_handler'),
    ],
];

$save_path = rtrim((string) ini_get('session.save_path'), '/');

// ---------------------------------------------------------------------------------------------
// the fixtures, which are the preconditions the advisory states and no image ships.
//
// The traversal needs a *directory* whose name begins with `sess_`: an ordinary session is a regular
// file, and `<save_path>/sess_<id>/..` only resolves when sess_<id> is a directory. Two are planted:
//
//   sess_x      the reference test's own directory name - `probe('x/../../' . basename(__FILE__))`
//               in ref/GHSA-8mvj-9vcm-2r68.phpt - so the lab's primary probe string is upstream's;
//   sess_lab    a second known directory, for the reason a header_value signature needs: the gateway
//               matches literals, so an entry that names only `x/..` claims one string from a PoC.
//               Measuring a second directory name is what lets the entry declare the class
//               (`<known dir>/../...`) rather than the token `x` - lab/php-139934's rule that a
//               variant's fixtures are the spellings that were observed, and lab/xo-133469's answer
//               to the same problem (one variant per observed spelling of one payload).
//
//   sess_present  an ordinary session file: the honest cookie, which must be answered the same way on
//               every arm (the negative fixture for the variant and the control against "this app
//               answers everything").
// ---------------------------------------------------------------------------------------------
$report['pre'] = ensure_fixtures($save_path);

// ---------------------------------------------------------------------------------------------
// the request, as the gateway saw it
// ---------------------------------------------------------------------------------------------
$supplied = $_COOKIE['PHPSESSID'] ?? null;
$report['request'] = [
    'method' => (string) ($_SERVER['REQUEST_METHOD'] ?? ''),
    'uri' => (string) ($_SERVER['REQUEST_URI'] ?? ''),
    // The raw header value, which is the string the gateway's header_value matcher compares against.
    'cookie_header' => (string) ($_SERVER['HTTP_COOKIE'] ?? ''),
    'cookie_phpsessid' => $supplied,
];

// The path the files handler builds for this ID - `ps_files_path_create` with dirdepth 0 is
// `<save_path>/sess_<id>` - and whether it exists. On a vulnerable engine this is the oracle: the
// engine stats this path and its answer decides the response. On a patched engine the path is never
// built for an ID the validator rejects, so the same two fields come from the *validator's* answer
// instead, and that is the whole difference between the arms.
$built = $save_path . '/sess_' . (string) ($supplied ?? '');
$report['oracle'] = [
    'path_the_handler_builds' => $built,
    'exists' => $supplied === null ? null : file_exists($built),
    'is_dir' => $supplied === null ? null : is_dir($built),
    'realpath' => $supplied === null ? null : (@realpath($built) ?: null),
];

// ---------------------------------------------------------------------------------------------
// the probe: session_start(), and everything the engine said
//
// set_error_handler rather than only @: the two warnings this CVE produces
//   - "Session ID is too long or contains illegal characters: x/../../index.php"  (ps_files_open)
//   - "session_start(): Failed to read session data: files (path: ...)"           (php_session_start)
// are E_WARNINGs, and they are the arm discriminator - a patched engine emits neither, because it
// never reaches the code that raises them. Capture them instead of relying on display_errors (which
// the image turns off for CLI and on for Apache, so the same bug looks different per SAPI).
// ---------------------------------------------------------------------------------------------
$warnings = [];
set_error_handler(static function (int $errno, string $message) use (&$warnings): bool {
    $warnings[] = [$errno, $message];
    return true;                                       // consumed; no HTML error markup in the body
});
$started = @session_start();
restore_error_handler();

$status = session_status();
$after = (string) session_id();
$destroyed = null;
$fixtures_after = null;
if ($status === PHP_SESSION_ACTIVE) {
    // The .phpt's --CLEAN-- half, inline: without it, every probe leaves a file behind and the table
    // stops being reproducible after the first run - `probe('missing')` would answer "existing" the
    // second time it is asked. The fixtures are then put back, because session_destroy() removes
    // sess_<id>, and for the `present` probe that file is itself a fixture.
    $destroyed = @session_destroy();
    $fixtures_after = ensure_fixtures($save_path);
}
$report['post'] = ['fixtures_after_restore' => $fixtures_after];

$report['session'] = [
    'session_start' => $started,
    'session_id' => $after,
    'session_status' => $status,
    'session_status_name' => [
        PHP_SESSION_DISABLED => 'disabled',
        PHP_SESSION_NONE => 'none',
        PHP_SESSION_ACTIVE => 'active',
    ][$status] ?? (string) $status,
    // The boolean the reference test prints second: `session_id() === $_COOKIE['PHPSESSID']`. True
    // means the engine accepted the attacker's ID as the session's ID; false means it generated one.
    'id_equals_supplied' => $supplied === null ? null : ($after === $supplied),
    'session_destroy' => $destroyed,
    'warnings' => array_map(static fn (array $w): array => ['errno' => $w[0], 'message' => $w[1]],
                            $warnings),
];

// The X-Lab-* mirrors, then the full header list. The order matters twice over: headers must be sent
// before the body (lab/apps/php.md), and `headers_list()` has to run after them to report the
// Set-Cookie the engine added next to the ones this script added - a resumed or newly created session
// resends the cookie, an aborted one does not, which is itself one of the measured answers.
foreach ([
    'X-Lab-Session-Start' => $started ? 'true' : 'false',
    'X-Lab-Session-Id' => $after,
    'X-Lab-Id-Equals-Supplied' => $supplied === null ? 'n/a' : ($after === $supplied ? 'true' : 'false'),
    'X-Lab-Strict' => (string) ini_get('session.use_strict_mode'),
    'X-Lab-Warning-Count' => (string) count($warnings),
] as $name => $value) {
    header($name . ': ' . $value);
}
$report['headers_sent_by_php'] = headers_list();

// phpcs:ignore - the body is the report; every field above is also on a header where it fits.
echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), "\n";
