<?php
/*
 * The probe that produced every table in this directory.
 *
 *   php probe.php <value_hex> [previous_value_hex]
 *
 * prints three tab-separated fields: the value it was given, the hex of escapeshellarg()'s answer
 * and the hex of escapeshellcmd()'s answer - the two functions CVE-2026-150185 names, in the order
 * the advisory says the state survives between them.
 *
 * Two things about it are the whole method, and both cost a wasted sweep to learn:
 *
 * 1. one process per value. `escapeshellarg()` on a ZTS build answers differently depending on what
 *    the same thread escaped before, so an in-process sweep of 256 values measures a different
 *    function than a fresh process does (measured: 183 of 256 values answered the same way in both,
 *    and the disagreement is the bug). The only comparable condition across arms is a process that
 *    has escaped exactly one value, which is why a full table costs 255 `php -r`-style launches per
 *    arm and why `poc.py` compares against these tables rather than recomputing them live.
 *
 * 2. `setlocale()` is asked, not assumed. The call is `@setlocale(LC_CTYPE, 'zh_CN.GBK')` and it
 *    returns false on an image where the locale was never generated - the escaping then runs in the
 *    C locale and answers something else entirely. Both cases are measured and committed here:
 *    `c-locale/` is the set of images where that call fails (the stock images), `gbk/` the set where
 *    it succeeds (the lane's images, `locale-gen` in the Containerfile). The store entry is generated
 *    from `c-locale/`; `gen_store_entry.py`'s PROBE_LOCALE is the switch, and the Containerfile says
 *    why. lab/apps/php.md records the same wall from the sibling lane in one line: "a locale the app
 *    asked for and did not get is the difference between a victim and a picture of one" - for this
 *    CVE the answer happens to be that the locale the advisory names is the one that hides it.
 *
 * The optional second argument is the value to escape *first*, so the file can also reproduce the
 * two-call sequence the advisory describes (escape something that ends in a truncated character,
 * then escape the value being asked about) inside one process. `probes/multibyte.tsv` was produced
 * that way; the single-byte tables were produced with the argument empty.
 */

if ($argc < 2) {
    fwrite(STDERR, "usage: php probe.php <value_hex> [previous_value_hex]\n");
    exit(2);
}
$value = @hex2bin($argv[1]);
if ($value === false) {
    fwrite(STDERR, "probe.php: not a hex value: {$argv[1]}\n");
    exit(2);
}
if ($argc > 2 && $argv[2] !== '') {          // the poisoning call, if the caller wants one
    @setlocale(LC_CTYPE, 'zh_CN.GBK');
    $previous = @hex2bin($argv[2]);
    if ($previous === false) {
        fwrite(STDERR, "probe.php: not a hex value: {$argv[2]}\n");
        exit(2);
    }
    @escapeshellarg($previous);
    @escapeshellcmd($previous);
}
@setlocale(LC_CTYPE, 'zh_CN.GBK');           // asked, and it is fine if the image says no

// escapeshellarg() raises on a value containing a NUL byte (ValueError, since 8.0), so 0x00 has no
// answer to record and the single-byte tables have 255 rows rather than 256.
echo $argv[1], "\t", bin2hex((string) escapeshellarg($value)),
     "\t", bin2hex((string) escapeshellcmd($value)), "\n";
