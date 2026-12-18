<?php
/**
 * CVE-2026-150185 - the victim application: a PHP page that escapes a caller's argument and says
 * what the escaping produced and what it cost.
 *
 * Why this app exists at all. The CVE is in two escaping functions inside libphp
 * (escapeshellarg(), escapeshellcmd()); an engine has no HTTP surface, so nothing can answer an
 * HTTP request about it until an application calls the functions. The lab's app is deliberately the
 * thinnest thing that still does what the advisory describes: take a value from the request, put it
 * through BOTH named functions, restore the locale the way the end of a request does, and report
 * (a) what each function returned and (b) how long each call took. The second half is what this
 * CVE is about - the first half is what its sibling CVE-2026-128988 is about - and both halves live
 * in one response, in headers *and* in the body, so one HTTP response is the evidence.
 *
 * The shape of the request the advisory names: "an argument that ends in an incomplete multibyte
 * character", so the value is a truncated character (`%c1` alone, `%e3%81` alone) rather than the
 * complete pair (`%c1%5c`) that CVE-2026-128988's requests carry. lab/php-150185/src/values.json
 * is the table of such values, generated from the store entry by gen_store_entry.py, and it is the
 * list this page answers and poc.py replays.
 *
 * Every field in the response exists because the ledger, the PoC or the A/B reads it:
 *
 *   X-Powered-By / X-Lab-PHP:      8.4.26-cli-server - the version attestation the manifest quotes
 *      for step 1 ("confirm the affected version is in range"), taken from the engine rather than
 *      from a document. conf/expose_php.ini keeps `expose_php` on, as the sibling lane does.
 *   X-Lab-Zts:                     enabled|disabled, from the engine's own `Thread Safety` answer.
 *      This is the axis the CVE turns on - "On thread-safe (ZTS) builds ... Non-thread-safe builds
 *      with glibc are not affected" - so a victim that is not ZTS cannot demonstrate it, and the
 *      lane ships three arms and prints which one it is on every single response.
 *   X-Lab-Locale:                  what setlocale(LC_CTYPE, LAB_LOCALE) returned, plus the
 *      single-byte-vs-multibyte question the response answers for the whole lane. The advisory
 *      assumes the application selected a multibyte locale, and the sibling lane's rule (lab/apps/
 *      php.md: "a locale the app *asked for* and did not *get* is the difference between a victim and
 *      a picture of one") is written for CVE-2026-128988, whose payload is a GBK pair. For this CVE
 *      the answer is the other way round - measured on all three arms, GBK hides the bug (255 of 255
 *      values identical) and C shows it (113 differ) - so this container runs `LAB_LOCALE=C` and the
 *      header says so; the Containerfile carries the measurement and the reasoning, and both
 *      measurements are in probes/. The `locale_installed` line below is what tells a reader whether
 *      the arm could have answered `zh_CN.GBK` at all if it had been asked to.
 *   X-Lab-Arg-Esc / X-Lab-Cmd-Esc: hex of each function's output for this value. The measured table
 *      lab/php-150185/arms/*.json is built from these, and the disagreement between the arms on the
 *      truncated values is this CVE's observable (see the lane README for what each arm answers).
 *   X-Lab-Arg-US / X-Lab-Cmd-US:   microseconds each call took, from hrtime() around the call - the
 *      hang the advisory describes, measured instead of asserted. Reported for every value,
 *      including the innocent ones, so "it did not hang" is a number and not an adjective.
 *   X-Lab-Req-US:                  total handler time (the last header set before the body flushes).
 *   X-Lab-Pid / X-Lab-Seq:         which process served the request and its per-process request
 *      counter. A ZTS build keeps the state in a *thread*, so a recorded run has to show that the
 *      request it blames for poisoning a thread and the request it blames on that thread were served
 *      by the same one - getmypid() plus a counter is the cheapest honest way to say it.
 *
 * Order matters and is the sibling lane's second wall: `header()` after any `echo` is dropped with
 * "Cannot modify header information", which fails silently - a `check` that reads the body still
 * passes while the headers a signature is built from are gone. So this file computes, then sends
 * every header, then writes the body.
 *
 * Why the app runs the command only when asked (`?run=1`). The sibling lane always ran
 * `/bin/echo LABAPP <escaped>` because its whole claim was "the value's own command executed". This
 * CVE's claim is a hung worker, and a fork costs ~1 ms, which would swallow the 0-600 µs differences
 * this lane has to measure. So the timing is measured on every request and the execution is opt-in,
 * and the PoC asks for it exactly on the rows where the escaped value is a command the app would
 * really run (`arg=id`, `arg=%c1%5cid`) - see lab/php-150185/poc.py's RUN_ROWS.
 */

declare(strict_types=1);

$started = hrtime(true);

$here = __DIR__;
$php = sprintf('%s-%s', PHP_VERSION, PHP_SAPI);
$banner = 'CVE-2026-150185-ALIVE';

// --- the request ---------------------------------------------------------------------------------
$route = isset($_SERVER['REQUEST_URI']) ? (string) $_SERVER['REQUEST_URI'] : '-';
$self = isset($_SERVER['SCRIPT_NAME']) ? (string) $_SERVER['SCRIPT_NAME'] : '-';
$method = isset($_SERVER['REQUEST_METHOD']) ? (string) $_SERVER['REQUEST_METHOD'] : '-';

$value = null;
foreach (['GET', 'POST'] as $source) {
    $bag = $source === 'GET' ? $_GET : $_POST;
    if (isset($bag['arg']) && !is_array($bag['arg'])) {
        $value = (string) $bag['arg'];
        break;
    }
}
$run = isset($_GET['run']) && $_GET['run'] === '1';

// --- everything that will be reported, computed before the first byte of the response ------------
// The CVE's precondition, measured on this request rather than asserted in a document.
$wanted = getenv('LAB_LOCALE') !== false ? (string) getenv('LAB_LOCALE') : 'zh_CN.GBK';
$applied = @setlocale(LC_CTYPE, $wanted);
$installed = is_file('/usr/lib/locale/locale-archive') || is_dir('/usr/lib/locale/zh_CN.gbk');

$arg_esc = null;
$cmd_esc = null;
$arg_us = null;
$cmd_us = null;
$run_us = null;
$exec_out = null;
if ($value !== null) {
    $t = hrtime(true);
    $arg_esc = escapeshellarg($value);           // the first function the advisory names
    $arg_us = (int) ((hrtime(true) - $t) / 1000);

    // The second function the advisory names, called after the first, so whatever the first call
    // left in the thread's conversion state is visible in this one's output and duration. That pair
    // of numbers - and the same pair on a build that does not keep the state - is the whole proof.
    $t = hrtime(true);
    $cmd_esc = escapeshellcmd($value);
    $cmd_us = (int) ((hrtime(true) - $t) / 1000);

    if ($run) {
        $t = hrtime(true);
        $lines = [];
        $exit = 0;
        if (function_exists('exec')) {
            @exec('/bin/echo LABAPP ' . $arg_esc . ' 2>&1', $lines, $exit);
            $exec_out = sprintf('exit=%d out=%s', $exit, implode(' ', $lines));
        } else {
            $exec_out = 'exec-disabled';
        }
        $run_us = (int) ((hrtime(true) - $t) / 1000);
    }
}

// The locale the application selected is restored here, the way the end of a request restores it,
// because the advisory's sentence is about the call that happens AFTER the restore: "Once the locale
// is restored at the end of the request, the next call to either function on the same thread can
// hang." Inside this request the restore happens after both measured calls, so the next request on
// this thread is the call the advisory means - which is why the PoC's exploit sequence is
// poison-then-probe on one connection (poc.py's exploit()), not one request.
if ($value !== null) {
    @setlocale(LC_CTYPE, 'C');
}

// --- every header this response carries, then the body -------------------------------------------
header('Content-Type: text/plain; charset=UTF-8');
header('X-Lab-App: cve-2026-150185');
header('X-Lab-PHP: ' . $php);
header('X-Lab-Zts: ' . zts_label());
header('X-Lab-Locale: ' . ($applied === false ? 'FAILED:' . $wanted : $applied));
if ($value !== null) {
    header('X-Lab-Arg-Esc: ' . bin2hex((string) $arg_esc));
    header('X-Lab-Cmd-Esc: ' . bin2hex((string) $cmd_esc));
    header('X-Lab-Arg-US: ' . $arg_us);
    header('X-Lab-Cmd-US: ' . $cmd_us);
    if ($run) {
        header('X-Lab-Run-US: ' . $run_us);
    }
}
header('X-Lab-Pid: ' . getmypid());
header('X-Lab-Seq: ' . app_seq($here));
header('X-Lab-Req-US: ' . (int) ((hrtime(true) - $started) / 1000));

echo $banner . ' ' . $php . ' pid=' . getmypid() . " seq=" . app_seq($here) . "\n";
echo "route: {$route}\n";
echo "script: {$self}\n";
echo "method: {$method}\n";
echo "zts: " . zts_label() . "\n";
echo "locale_wanted: {$wanted}\n";
echo "locale_installed: " . ($installed ? 'yes' : 'no') . "\n";
echo "locale_applied: " . ($applied === false ? 'FALSE' : $applied) . "\n";

if ($value === null) {
    // The app is being browsed rather than used (a benign request, the A/B's control, a scanner's
    // `GET /`), so it answers with itself - the routes it serves, so one response body proves which
    // paths this image really answers (lab/php-129496's "an image that served a page its own spec did
    // not contain", answered the same way in lab/php-128988/src/index.php).
    echo "mode: banner\n";
    echo "serves:\n";
    foreach (app_routes($here) as $declared) {
        echo "  {$declared}\n";
    }
    return;
}

echo "mode: escape\n";
echo "value: " . safeline($value) . "\n";
echo "value_hex: " . bin2hex($value) . "\n";
echo "arg_esc: " . safeline((string) $arg_esc) . "\n";
echo "arg_esc_hex: " . bin2hex((string) $arg_esc) . "\n";
echo "arg_us: {$arg_us}\n";
echo "cmd_esc: " . safeline((string) $cmd_esc) . "\n";
echo "cmd_esc_hex: " . bin2hex((string) $cmd_esc) . "\n";
echo "cmd_us: {$cmd_us}\n";
if ($run) {
    echo "run_us: {$run_us}\n";
    echo "exec_out: " . safeline((string) $exec_out) . "\n";
}

/**
 * Print a byte string on one line without letting it break the line-oriented format: bytes outside
 * printable ASCII (exactly the legacy-charset bytes this CVE is about) become their \xNN spelling, so
 * `value:` and `value_hex:` stay readable side by side.
 */
function safeline($raw)
{
    $out = '';
    $len = strlen((string) $raw);
    for ($i = 0; $i < $len; $i++) {
        $c = $raw[$i];
        $o = ord($c);
        $out .= ($o >= 0x20 && $o <= 0x7e) ? $c : sprintf('\\x%02x', $o);
    }
    return $out;
}

/**
 * Whether this engine is a thread-safe build, as the string every PHP lane quotes.
 *
 * `PHP_ZTS` is defined by ZTS builds and not by NTS ones (measured: `true` in php:8.4.26-zts,
 * `false` in php:8.4.26-cli), which is the cheap answer. The reason the app also reads `php -i`'s
 * `Thread Safety` line is that the same string is what the manifest's version attestation quotes for
 * every other PHP lane (`Thread Safety => enabled`), so the claim in the ledger and the claim in the
 * response come from one measurement instead of two. Both are read once and cached in a static: the
 * shell-out costs a fork, and this file must not make the thing it measures slower.
 */
function zts_state()
{
    static $cached = false;
    static $value = null;
    if (!$cached) {
        $cached = true;
        if (defined('PHP_ZTS')) {
            $value = (bool) constant('PHP_ZTS');
        } else {
            $out = @shell_exec('/usr/local/bin/php -i 2>/dev/null');
            if (is_string($out) && preg_match('/Thread Safety\s*=>\s*(\w+)/i', $out, $m)) {
                $value = strtolower($m[1]) === 'enabled';
            }
        }
    }
    return $value;
}

function zts_label()
{
    $s = zts_state();
    return $s === null ? 'unknown' : ($s ? 'enabled' : 'disabled');
}

/**
 * The routes this image answers, from the table the image ships. values.json is generated by
 * gen_store_entry.py from the store entry's fixtures, so what the app lists, what the entry declares
 * and what the A/B replays are one list with one source (the fix for lab/php-129496's three copies of
 * one table, inherited with the rest of this lane's layout).
 */
function app_routes($here)
{
    $table = is_file($here . '/values.json')
        ? (array) json_decode((string) file_get_contents($here . '/values.json'), true)
        : [];
    $routes = [];
    foreach ($table as $row) {
        foreach ((array) ($row['serves'] ?? []) as $s) {
            $routes[$s] = true;
        }
    }
    // The pages themselves are routes whether or not a row names them, because the image ships them
    // as real files: this file and shell.php. The asset is only listed when a row names it, so the
    // list cannot claim a file the build removed (the wall lab/php-126714 records as a doc claiming
    // an image's own byte count from a previous draft).
    foreach (['/index.php', '/shell.php'] as $s) {
        $routes[$s] = true;
    }
    $out = array_keys($routes);
    sort($out);
    return $out;
}

/**
 * A per-process request counter.
 *
 * A PHP request's execution context is rebuilt per request, so a `static` counter always answers 1
 * under `php -S` (measured on the first build of this lane, and the reason the sibling lane's app has
 * no counter at all). The counter this lane needs proves a *sequence* - "the request that poisoned the
 * thread and the request that hung on it were the same process, in this order" - so it lives in a file
 * the process appends to, with LOCK_EX, and it is deliberately not in the docroot: a writable docroot
 * is its own problem (lab/php-126714's note), and /tmp is writable in every arm's image.
 */
function app_seq($here)
{
    static $seq = null;
    if ($seq === null) {
        $file = sys_get_temp_dir() . '/lab-150185-seq';
        $seq = 0;
        if (is_file($file)) {
            $seq = (int) trim((string) @file_get_contents($file));
        }
        if (@file_put_contents($file, (string) ($seq + 1), LOCK_EX) === false) {
            $seq = -1;                     // unwritable /tmp: say so rather than lie with a constant
        } else {
            $seq = $seq + 1;
        }
    }
    return $seq;
}
