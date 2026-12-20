<?php
/**
 * CVE-2026-151070 lab victim - the application half of a mysqlnd bug.
 *
 * The advisory (GHSA-2pc2-jj6q-5rph) is not only a PHP version. It is a bug in the escaping that
 * `mysqli_real_escape_string()`, `mysqli::real_escape_string()` and `PDO::quote()` perform when the
 * connection character set is `gb18030`: a lead byte (0x81-0xFE) that does not start a complete
 * character is copied without its own backslash, so MySQL joins it with the backslash PHP adds in
 * front of the following quote, the quote ends the string literal, and the rest of the value is
 * parsed as SQL. "Exploitation requires an application that uses gb18030 as the connection
 * character set and places request-controlled strings into SQL statements through the affected
 * escaping functions or through emulated prepared statements."
 *
 * A stock php image has no such application (and, on this host, not even the extensions: see
 * lab/php-151070/Containerfile), so the victim is this file. It is the reference PoC's two scripts
 * served over HTTP, byte for byte in what it computes and in what it prints:
 *
 *   ref/0xVyper-CVE-2026-151070-PoC/poc/login.php   -> the `mysqli` route
 *   ref/0xVyper-CVE-2026-151070-PoC/poc/quote_pdo.php -> the `pdo` route
 *
 * and everything it asserts is a value the upstream test suite also asserts, vendored in
 * ref/php-src-af41f33-ext-mysqli-ghsa-2pc2-jj6q-5rph.phpt and
 * ref/php-src-af41f33-ext-pdo_mysql-ghsa-2pc2-jj6q-5rph.phpt (the two tests php-src commit af41f33
 * added alongside the fix, so the expected bytes come from the vendor rather than from this lab).
 *
 * Every other route file in the document root (login.php, quote.php) is a one-line `require` of
 * this file - lab/php-150739's pattern - so the path the gateway matches is a path the app answers
 * on, and `X-Lab-Script` names which one answered.
 *
 * Order of operations, and why each step is where it is:
 *
 *   1. `register_shutdown_function()` first. A request can die in PHP (a fatal in the driver) and
 *      the response body is then PHP's own error text; the hook writes the JSONL row at shutdown, so
 *      the row exists whether the call returned, threw, or fatalled (lab/php-150739's rule).
 *   2. every `header()` call before the first body byte. lab/apps/php.md: a header set after an
 *      `echo` is dropped with "Cannot modify header information - headers already sent" and a check
 *      that reads the body still passes while the evidence a signature is built from is gone. The
 *      request-shape headers are set *before* any driver call, so a row that dies still reports the
 *      value it was given.
 *   3. the driver calls, timed.
 *   4. the JSON body, built from the same measured values the headers carry (a session export shows
 *      a body, and the reference PoC's own output format is reproduced in it).
 *
 * What the app reports is the pair this CVE turns on: the *escaped bytes* - so the vulnerable and
 * the fixed engine can be compared byte for byte, which is the only place the bug is visible - and
 * the *SQL outcome* - the login the injection wins or loses. An HTTP status cannot tell the two
 * arms apart (both answer 200), and lab/apps/php.md names that class: "a status code alone cannot
 * tell 'blocked' from 'the app ignored it'".
 */

declare(strict_types=1);

const LAB_APP = 'php-151070';
const LAB_LOG_DEFAULT = '/var/log/lab';

/**
 * The three route files, and which escaping surface each one is the reference PoC uses for it.
 *
 * `/index.php` and `/login.php` are the mysqli half (ref/poc/login.php); `/quote.php` is the PDO
 * half (ref/poc/quote_pdo.php). `?mode=` overrides the mapping so a probe can drive either surface
 * from either path - the reason is the store: a variant declares a path, and the A/B has to be able
 * to ask that path for the value the variant is about without the answer depending on which file
 * Apache chose.
 */
function lab_routes(): array
{
    return [
        '/index.php' => 'mysqli',
        '/login.php' => 'mysqli',
        '/quote.php' => 'pdo',
    ];
}

/** Values and settings the build baked into the image (Containerfile writes facts.json). */
function lab_facts(): array
{
    static $cache = null;
    if ($cache === null) {
        $file = __DIR__ . '/facts.json';
        $decoded = is_readable($file) ? json_decode((string) file_get_contents($file), true) : null;
        // A facts file that does not parse is reported, not hidden: "unknown" in a header says the
        // image did not answer, which is a different fact from an empty string that says nothing.
        $cache = is_array($decoded) ? $decoded : ['unknown' => 'facts.json unreadable or not an object'];
    }
    return $cache;
}

/** One header, set exactly once; the last write for a name wins in PHP, so guard it. */
function lab_set(array &$headers, string $name, string $value): void
{
    $headers[$name] = $value;
}

/**
 * The value under attack, taken the way the reference takes it.
 *
 * ref/poc/login.php takes `$argv[1]` (username) and `$argv[2]` (password, default `anything`, which
 * is ref/poc/run.sh's own default); ref/poc/quote_pdo.php hard-codes the payload. Over HTTP the
 * value comes from the query string or a urlencoded body, so both spellings are read and the
 * parameter name the store declares is the one the app answers on: `username=` on the mysqli routes,
 * `v=` on the PDO route, each accepted on both so a fixture written for one route still works on the
 * other. `+` and `%20` both decode to a space through PHP's own urldecode, so a fixture can spell
 * the payload either way (lab/php-150739: the value the probe table names is the value the app must
 * see, and `X-Lab-Value-Hex` is how the lane proves it instead of asserting it).
 */
function lab_value(array $params): array
{
    foreach (['v', 'username', 'user'] as $name) {
        if (array_key_exists($name, $params)) {
            return [$name, (string) $params[$name]];
        }
    }
    return [null, ''];
}

function lab_password(array $params): string
{
    // ref/poc/run.sh: `"$PHP" login.php "$payload" "anything"` - the password is not the attack.
    return array_key_exists('password', $params) ? (string) $params['password'] : 'anything';
}

/**
 * The mysqli half: ref/poc/login.php, served.
 *
 * `real_escape_string()` on a gb18030 connection, then the two queries the upstream test and the
 * reference PoC run on the result:
 *
 *   - `SELECT 'x' = '<escaped>'` - the .phpt's own assertion. Its --EXPECT-- is `string(1) "0"` for
 *     the fixed engine; on the vulnerable engine the injected ` OR 1=1 -- ` is what the server
 *     evaluates, and the answer is `1`. That single byte is the cleanest effect-side oracle the
 *     advisory offers, because it is the vendor's own expected value rather than a lab opinion.
 *   - `SELECT username, role FROM users WHERE username = '<escaped>' AND password = '<pw>'` -
 *     ref/poc/login.php's login query, whose success on the vulnerable arm is the impact the GHSA
 *     describes ("bypass checks that are implemented in SQL, such as a login query").
 */
function lab_mysqli(string $dsn_host, int $port, string $user, string $pass, string $db,
                    string $charset, string $value, string $password): array
{
    $report = ['mysqli' => ['available' => extension_loaded('mysqli') ? 'yes' : 'no']];
    if (!extension_loaded('mysqli')) {
        $report['mysqli']['error'] = 'extension not loaded';
        return $report;
    }
    // MYSQLI_REPORT_OFF first: the reference does the same, so a connect failure or a rejected
    // `SET NAMES` is a value the app reports instead of an exception that kills the response and
    // takes the headers down with it (lab/php-151055: "a request that kills the worker answers
    // nothing at all - the headers die in PHP's buffer with the child").
    mysqli_report(MYSQLI_REPORT_OFF);
    $link = @new mysqli($dsn_host, $user, $pass, $db, $port);
    if (mysqli_connect_errno()) {
        $report['mysqli']['error'] = 'connect: ' . mysqli_connect_error();
        return $report;
    }

    // The precondition the whole CVE rests on, recorded as asked-and-got rather than assumed: the
    // reference's own script dies when set_charset fails (its .phpt SKIPIF: "skip Cannot set charset
    // 'gb18030'"), and lab/apps/php.md's rule for a precondition is to report what the application
    // *obtained*, not what it requested (the 128988 locale and 150739 timezone rows).
    $applied = @$link->set_charset($charset);
    $report['mysqli']['set_charset_requested'] = $charset;
    $report['mysqli']['set_charset_applied'] = $applied ? 'yes' : 'no';
    if (!$applied) {
        $report['mysqli']['set_charset_error'] = $link->error;
        // Without the charset the escaping is the single-byte one and every value in the table
        // would answer like the fixed engine - a victim that looks fixed for a reason that has
        // nothing to do with the version. Refuse rather than mislead.
        return $report;
    }
    // What the server actually runs the connection as - three variables, because mysqlnd's escaping
    // follows the client character set and MySQL derives it from these.
    $res = @$link->query("SELECT @@character_set_client, @@character_set_connection, @@character_set_results");
    $row = $res ? $res->fetch_row() : null;
    $report['mysqli']['server_charset'] = $row
        ? ($row[0] . '/' . $row[1] . '/' . $row[2])
        : ('query failed: ' . $link->error);

    // ---- the affected function ---------------------------------------------------------------
    $escaped = $link->real_escape_string($value);
    $report['mysqli']['escape_input_hex'] = bin2hex($value);
    $report['mysqli']['escape_output_hex'] = bin2hex($escaped);

    // ---- the upstream .phpt's assertion ------------------------------------------------------
    $oracle = @$link->query("SELECT 'x' = '{$escaped}' AS v");
    $row = $oracle ? $oracle->fetch_assoc() : null;
    // The second piece of injection evidence, and the reason this line used to be written carefully:
    // when the escaped value breaks out of the string literal, MySQL swallows the `AS v` alias with the
    // injected comment and names the result column after the injected expression instead of `v`. The
    // first version of this app read $row['v'] unguarded, so the exploited request emitted
    // `Warning: Undefined array key "v" in /var/www/html/index.php on line 187` - printed before the
    // header() calls, which then all failed with "Cannot modify header information - headers already
    // sent". The single request that proved the vulnerability was the one request that returned no
    // evidence headers (lab/apps/php.md: a run whose strongest response looks like an unrelated
    // failure). Read the row without warning and keep the column names as part of the record.
    $report['mysqli']['oracle_columns'] = $row === null ? [] : array_keys($row);
    $report['mysqli']['oracle'] = $row === null
        ? ('query failed: ' . $link->error)
        : (string) ($row['v'] ?? reset($row));

    // ---- ref/poc/login.php's login query -----------------------------------------------------
    $escaped_pw = $link->real_escape_string($password);
    $sql = "SELECT username, role FROM users WHERE username = '{$escaped}' AND password = '{$escaped_pw}'";
    $report['mysqli']['query'] = $sql;
    $res = @$link->query($sql);
    if ($res === false) {
        $report['mysqli']['login'] = 'query failed: ' . $link->error;
        $report['mysqli']['login_rows'] = 0;
    } else {
        $first = $res->fetch_assoc();
        $report['mysqli']['login'] = $first === null
            ? 'login failed'
            : "LOGIN OK as {$first['username']} (role={$first['role']})";
        // The reference PoC quotes a row count for the PDO half; the mysqli half gets one too, so a
        // fixture row can say "2 rows" or "0 rows" instead of only "ok"/"failed".
        $rows = 0;
        if ($first !== null) {
            $rows = 1;
            while ($res->fetch_assoc() !== null) {
                $rows++;
            }
        }
        $report['mysqli']['login_rows'] = $rows;
    }
    return ['mysqli' => $report['mysqli']];
}

/**
 * The PDO half: ref/poc/quote_pdo.php, served.
 *
 * `PDO::quote()` and emulated prepares (PDO_MySQL's default, which the GHSA names as exposed: "with
 * emulation, PHP quotes the bound parameters itself and sends the complete statement as text"), plus
 * the GHSA's own control - a statement prepared on the server, which "send[s] their parameters
 * separately from the SQL text and [is] not affected". Measuring both halves is what lets the lane
 * say "the emulated path is injectable and the native path is not" from the same response instead of
 * from the advisory's word.
 */
function lab_pdo(string $dsn_host, int $port, string $user, string $pass, string $db,
                 string $charset, string $value): array
{
    $report = ['pdo' => ['available' => extension_loaded('pdo_mysql') ? 'yes' : 'no']];
    if (!extension_loaded('pdo_mysql')) {
        $report['pdo']['error'] = 'pdo_mysql not loaded';
        return ['pdo' => $report['pdo']];
    }
    $dsn = sprintf('mysql:host=%s;port=%d;dbname=%s;charset=%s', $dsn_host, $port, $db, $charset);

    // ---- emulated prepares (the default, and the exposed configuration) ---------------------
    try {
        $pdo = new PDO($dsn, $user, $pass, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        $pdo->setAttribute(PDO::ATTR_EMULATE_PREPARES, true);
        $quoted = $pdo->quote($value);
        $report['pdo']['emulate_prepares'] = '1';
        $report['pdo']['quote_hex'] = is_string($quoted) ? bin2hex($quoted) : 'NULL';
        $report['pdo']['oracle'] = (string) $pdo->query(sprintf("SELECT 'x' = %s", $quoted))->fetchColumn();
        $report['pdo']['rows_emulated'] = (string) (function () use ($pdo, $value) {
            $st = $pdo->prepare('SELECT COUNT(*) FROM users WHERE username = ?');
            $st->execute([$value]);
            return (string) $st->fetchColumn();
        })();
    } catch (Throwable $e) {
        $report['pdo']['error'] = get_class($e) . ': ' . $e->getMessage();
    }

    // ---- native prepares (the GHSA's "not affected" arm) ------------------------------------
    try {
        $pdo = new PDO($dsn, $user, $pass, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_EMULATE_PREPARES => false,
        ]);
        $report['pdo']['emulate_prepares_native'] = '0';
        $st = $pdo->prepare('SELECT COUNT(*) FROM users WHERE username = ?');
        $st->execute([$value]);
        $report['pdo']['rows_native'] = (string) $st->fetchColumn();
    } catch (Throwable $e) {
        $report['pdo']['error_native'] = get_class($e) . ': ' . $e->getMessage();
    }
    return ['pdo' => $report['pdo']];
}

// ---------------------------------------------------------------------------------------------
// request
// ---------------------------------------------------------------------------------------------

$started = microtime(true);
$logs = [];
register_shutdown_function(function () use (&$logs, $started) {
    if ($logs === []) {
        return; // nothing was answered: the shutdown happened before any request was handled
    }
    foreach ($logs as $log) {
        $log['elapsed_us'] = (int) round((microtime(true) - $started) * 1e6);
        @file_put_contents(
            rtrim(getenv('LAB_LOG_DIR') !== false ? (string) getenv('LAB_LOG_DIR') : LAB_LOG_DEFAULT) . '/app.jsonl',
            json_encode($log, JSON_UNESCAPED_SLASHES) . "\n",
            FILE_APPEND
        );
    }
});

// $_GET wins over a urlencoded body, so a body cannot shadow the request target the gateway matched
// (lab/php-128988/notes.md: a multipart body is invisible to $_POST entirely, so the query string is
// the one place the fixture and the app are guaranteed to agree).
$params = array_merge($_POST, $_GET);
$script = $_SERVER['SCRIPT_NAME'] ?? (__FILE__);
$routes = lab_routes();
$route = $routes[$script] ?? 'index';
// `?fn=` / `?mode=` force the mysqli (the function name the GHSA names) or PDO (the function name
// the GHSA names) half from any path. `fn=`/`mode=` both aliases, so each route's canonical query
// keeps a single parameter name and the store can declare it.
$forced = null;
foreach (['mode', 'fn'] as $name) {
    if (array_key_exists($name, $params)) {
        $forced = strtolower((string) $params[$name]);
        break;
    }
}
if ($forced === null) {
    $mode = $route === 'pdo' ? 'pdo' : 'mysqli';
} else {
    // `php`/`mysqli`/`real_escape_string` all mean the mysqli half; `pdo`/`quote` the PDO half.
    $mode = in_array($forced, ['pdo', 'quote'], true) ? 'pdo' : 'mysqli';
}

[$value_param, $value] = lab_value($params);
$password = lab_password($params);
$facts = lab_facts();
$charset = (string) (getenv('LAB_CHARSET') !== false ? getenv('LAB_CHARSET') : 'gb18030');
$db_host = (string) (getenv('DB_HOST') !== false ? getenv('DB_HOST') : '127.0.0.1');
$db_port = (int) (getenv('DB_PORT') !== false ? getenv('DB_PORT') : 3306);
$db_user = (string) (getenv('DB_USER') !== false ? getenv('DB_USER') : 'root');
$db_pass = (string) (getenv('DB_PASS') !== false ? getenv('DB_PASS') : 'poc');
$db_name = (string) (getenv('DB_NAME') !== false ? getenv('DB_NAME') : 'poc');

$headers = [
    // The first header is the probe id, so a harness that captures `curl -D -` for a batch can split
    // the stream on it (lab/php-150739/151055 header contract) and so an arm's answer can always be
    // tied to the row that produced it.
    'X-Lab-App' => LAB_APP,
    'X-Lab-Script' => $script,
    'X-Lab-Route' => $route,
    'X-Lab-Mode' => $mode,
    // The image's own identity, from the build: a tag is a claim, the binary's answer is the
    // measurement (friction-158), and this CVE's claim is about a specific mysqlnd.
    'X-Lab-PHP' => (string) ($facts['php'] ?? phpversion()),
    // The SAPI answering *this request*, measured by PHP itself. What the row declared and what the
    // build captured are reported next to it, so a mismatch is visible in the same response instead of
    // being hidden by whichever value the harness happened to read (friction-158: an image tagged one
    // thing whose binary answered another; and inside a build `php -r 'echo PHP_SAPI'` says `cli` even
    // for the -apache image, so the build-time value is not the same fact as this one).
    'X-Lab-Sapi' => PHP_SAPI,
    'X-Lab-Sapi-Declared' => (string) ($facts['sapi'] ?? 'unknown'),
    'X-Lab-Sapi-Build' => (string) ($facts['build_sapi'] ?? 'unknown'),
    'X-Lab-Server-Version' => (string) ($facts['server_version'] ?? 'unknown'),
    'X-Lab-Zts' => (string) ((int) (bool) ($facts['zend_thread_safety'] ?? PHP_ZTS)),
    // The CVE is in ext/mysqlnd; PDO_MySQL built against libmysqlclient would not be, so every
    // answer names which client library escaped it (`php -i`'s own `Client API` line).
    'X-Lab-Client-Api' => (string) ($facts['client_api'] ?? 'unknown'),
    'X-Lab-Charset' => $charset,
    'X-Lab-Value-Param' => $value_param ?? 'none',
    // Everything the escaping was asked to do, before the escaping is done.
    'X-Lab-Value-Hex' => bin2hex($value),
];

if ($mode === 'mysqli') {
    $result = lab_mysqli($db_host, $db_port, $db_user, $db_pass, $db_name, $charset, $value, $password);
    $m = $result['mysqli'];
    // `X-Lab-Esc` is the field this signature exists for: the bytes the engine produced for the
    // value. It is present whenever escaping happened, on either mode.
    if (isset($m['escape_output_hex'])) {
        $headers['X-Lab-Esc-Mode'] = 'mysqli_real_escape_string';
        $headers['X-Lab-Esc'] = $m['escape_output_hex'];
    }
    if (isset($m['server_charset'])) {
        $headers['X-Lab-Conn-Charset'] = $m['server_charset'];
    }
    if (isset($m['set_charset_applied'])) {
        $headers['X-Lab-Charset-Applied'] = $m['set_charset_applied'];
    }
    if (isset($m['oracle'])) {
        $headers['X-Lab-Oracle'] = $m['oracle'];
    }
    // The result column names of the oracle query. On an exploited request the alias `AS v` is
    // commented out by the injected `-- -`, so the column is named after the injected expression -
    // that rename is the injection, and a header is how the lane records it without parsing the body.
    if (isset($m['oracle_columns'])) {
        $headers['X-Lab-Oracle-Columns'] = implode(',', $m['oracle_columns']);
    }
    if (isset($m['login'])) {
        $headers['X-Lab-Login'] = $m['login'];
        $headers['X-Lab-Login-Rows'] = (string) $m['login_rows'];
    }
    if (isset($m['error'])) {
        $headers['X-Lab-Error'] = strtr($m['error'], ["\r" => ' ', "\n" => ' ']);
    }
} else {
    $result = lab_pdo($db_host, $db_port, $db_user, $db_pass, $db_name, $charset, $value);
    $p = $result['pdo'];
    if (isset($p['quote_hex'])) {
        // `PDO::quote()` is the second affected function the GHSA names, and its output carries the
        // same lead-byte evidence (the .phpt's --EXPECT-- is the quoted string's hex).
        $headers['X-Lab-Esc-Mode'] = 'pdo_quote';
        $headers['X-Lab-Esc'] = $p['quote_hex'];
    }
    foreach (['oracle' => 'X-Lab-Oracle', 'rows_emulated' => 'X-Lab-Rows-Emulated',
              'rows_native' => 'X-Lab-Rows-Native', 'error' => 'X-Lab-Error',
              'error_native' => 'X-Lab-Error-Native',
              'emulate_prepares' => 'X-Lab-Pdo-Emulate-Prepares'] as $key => $header) {
        if (isset($p[$key])) {
            $headers[$header] = strtr((string) $p[$key], ["\r" => ' ', "\n" => ' ']);
        }
    }
}

// Headers before the body, always (lab/apps/php.md).
foreach ($headers as $name => $value_header) {
    // One sanitiser for every header rather than one per field: a value with a newline in it makes
    // header() warn, and a warning printed before the remaining header() calls deletes the rest of the
    // evidence set (the `Undefined array key "v"` case above). Values here are hex, versions and
    // single-line strings, so anything outside printable ASCII is replaced rather than trusted.
    header($name . ': ' . preg_replace('/[^ -~]/', '', (string) $value_header));
}
header('Content-Type: application/json; charset=ascii');

$logs[] = array_merge(
    ['ts' => gmdate('c'), 'script' => $script, 'mode' => $mode,
     'value_hex' => bin2hex($value), 'params' => $params],
    $result,
    ['headers' => $headers]
);

echo json_encode(array_merge(
    // The reference PoC's own output keys, so a lane transcript and the reference's
    // evidence/docker-output.txt can be read side by side.
    ['app' => LAB_APP, 'php' => $headers['X-Lab-PHP'], 'sapi' => PHP_SAPI,
     'sapi_declared' => $headers['X-Lab-Sapi-Declared'],
     'client_api' => $headers['X-Lab-Client-Api'],
     'charset' => $charset, 'value_hex' => bin2hex($value), 'mode' => $mode],
    $result
), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), "\n";
