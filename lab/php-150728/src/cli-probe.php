<?php
/**
 * CVE-2026-150728 / GHSA-8mvj-9vcm-2r68 - the fix's own three tests, runnable one per process.
 *
 * WHY THIS FILE EXISTS NEXT TO index.php. The upstream patch (ref/GHSA-8mvj-9vcm-2r68.patch) ships
 * its evidence as three .phpt files, and a .phpt needs the `run-tests.php` runner that the official
 * php:*-apache images do not carry. Copying a --FILE-- body into a plain script and running it under
 * `php -f` is how the lab executes the reference test itself instead of an imitation of it, and one
 * section per process is how the runner's own contract is respected: a .phpt gets a fresh process per
 * test, and session state (save_path, the active session id, the registered handler) is per-process.
 * lab/php-150630 did the same thing for its reference repro for the same reason.
 *
 * The three sections are the three files, byte for byte apart from the two substitutions noted under
 * each one, with the --CLEAN-- body inlined so a second run starts from the same filesystem:
 *
 *   --section=phpt     GHSA-8mvj-9vcm-2r68.phpt            (four probes via session_id(), strict on)
 *   --section=cookie   GHSA-8mvj-9vcm-2r68-cookie.phpt     (the ID supplied through $_COOKIE, which
 *                                                            is what an HTTP request does; the shape
 *                                                            lab/php-150728/src/index.php reproduces)
 *   --section=destroy  GHSA-8mvj-9vcm-2r68-destroy.phpt    (SessionHandler::destroy() unlinking a
 *                                                            path outside save_path - the same
 *                                                            path_create bug, a different sink)
 *
 * SUBSTITUTIONS, both in the `cookie` section, both forced by running a file that has a different
 * name than the test file:
 *   * the test's target is the test file itself (`__DIR__ . '/GHSA-8mvj-9vcm-2r68-cookie.php'`), so
 *     this script creates a file of that exact name next to itself and removes it afterwards;
 *   * --INI-- values become ini_set() calls, which is the only way to set them in a script; they are
 *     set before session_start() in every section, which is when they are read.
 *
 * This script holds no expectations. The `--EXPECT--` text a section has to produce is read from
 * ref/GHSA-8mvj-9vcm-2r68*.phpt by poc.py, so upstream's file is the only copy of the answer and a
 * disagreement cannot be hidden by a table maintained beside the code (the lab/fpm-150387
 * correction: two copies of a payload table, one of them older).
 */
declare(strict_types=1);

$section = getenv('FF_SECTION') ?: 'phpt';
foreach (array_slice($argv, 1) as $arg) {
    if (preg_match('/^--section=([\w-]+)$/', (string) $arg, $m)) {
        $section = $m[1];
    }
}
if (!in_array($section, ['phpt', 'cookie', 'destroy'], true)) {
    fwrite(STDERR, "unknown section: {$section}\n");
    exit(2);
}

/**
 * The .phpt runner's job that a plain script has to do by hand: run a body, then run its --CLEAN--.
 * Everything the sections create lives under one directory per section so CLEAN can glob it.
 */
function run_section(string $section): void
{
    $dir = __DIR__ . '/GHSA-8mvj-9vcm-2r68' . ($section === 'phpt' ? '' : "-{$section}");

    if ($section === 'phpt') {
        // ---- GHSA-8mvj-9vcm-2r68.phpt ----
        // --INI-- session.save_handler=files, use_cookies=0, use_strict_mode=1, cache_limiter=""
        ini_set('session.save_handler', 'files');
        ini_set('session.use_cookies', '0');
        ini_set('session.use_strict_mode', '1');
        ini_set('session.cache_limiter', '');
        mkdir($dir . '/sess_x', 0777, true);
        touch($dir . '/sess_existing');
        session_save_path($dir);

        $probe = static function (string $id): void {
            session_id($id);
            var_dump(session_start(), session_id() === $id);
            session_destroy();
        };
        // The test's own four probes. `basename(__FILE__)` in the test is this script's file name;
        // the traversal resolves two levels above save_path, which is this script's directory, so the
        // first probe asks about a file that really exists and the second about one that does not.
        $probe('x/../../' . basename(__FILE__));
        $probe('x/../../missing');
        $probe('existing');
        $probe('missing');
        clean($dir);
        return;
    }

    if ($section === 'cookie') {
        // ---- GHSA-8mvj-9vcm-2r68-cookie.phpt ----
        ini_set('session.save_handler', 'files');
        ini_set('session.name', 'PHPSESSID');
        ini_set('session.use_cookies', '1');
        ini_set('session.use_only_cookies', '1');
        ini_set('session.use_strict_mode', '1');
        ini_set('session.cache_limiter', '');
        mkdir($dir . '/sess_x', 0777, true);
        session_save_path($dir);

        // The test's `GHSA-...-cookie.php` is the test file itself; here it is a file of that name
        // created beside this script and removed by clean(), so the cookie resolves to the same
        // relative target it resolves to upstream.
        $target = __DIR__ . '/GHSA-8mvj-9vcm-2r68-cookie.php';
        if (!is_file($target)) {
            file_put_contents($target, "<?php\n// stand-in for the test file, created by cli-probe.php\n");
            $created_target = true;
        } else {
            $created_target = false;
        }
        $_COOKIE['PHPSESSID'] = 'x/../../' . basename($target);
        var_dump(session_start(), session_id() === $_COOKIE['PHPSESSID']);
        session_destroy();
        if ($created_target) {
            unlink($target);
        }
        clean($dir);
        return;
    }

    // ---- GHSA-8mvj-9vcm-2r68-destroy.phpt ----
    ini_set('session.save_handler', 'files');
    ini_set('session.use_cookies', '0');
    ini_set('session.use_strict_mode', '0');
    ini_set('session.cache_limiter', '');
    $victim = __DIR__ . '/GHSA-8mvj-9vcm-2r68-destroy.txt';
    mkdir($dir . '/sess_x', 0777, true);
    touch($dir . '/sess_other');
    touch($victim);
    session_save_path($dir);

    $handler = new SessionHandler();
    session_set_save_handler($handler);
    session_start();
    // On a vulnerable build the first call unlinks $victim (the file two directories up, outside
    // save_path) and so prints bool(false) for file_exists(); on a patched build the ID is rejected,
    // nothing is unlinked, and the second call proves the real session file is untouched.
    var_dump($handler->destroy('x/../../' . basename($victim)), file_exists($victim));
    var_dump($handler->destroy('other'), file_exists($dir . '/sess_other'));
    clean($dir, $victim);
}

/** The --CLEAN-- body the tests share: remove what the section created, then the directory. */
function clean(string $dir, ?string $extra = null): void
{
    foreach (glob($dir . '/sess_*') ?: [] as $file) {
        is_dir($file) ? @rmdir($file) : @unlink($file);
    }
    @rmdir($dir);
    if ($extra !== null) {
        @unlink($extra);
    }
}

run_section($section);
