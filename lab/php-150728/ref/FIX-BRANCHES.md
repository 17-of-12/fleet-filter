# CVE-2026-150728 / GHSA-8mvj-9vcm-2r68 - where the fix actually is, checked per branch

The work-queue record and the GitHub advisory name one package: `php/php` `>= 8.4.0, < 8.4.29`
(`reason` in `/var/lib/fleet-filter/workqueue/CVE-2026-150728.json`, and the same range quoted in the
candidate-review log `20261217T153837Z.log`). Every sibling advisory from the same December 2026 PHP
security release - CVE-2026-150630, CVE-2026-150387, CVE-2026-126714 - carries the five-package range
(`>=8.2.0 <8.2.37, >=8.3.0 <8.3.38, >=8.4.0 <8.4.29, >=8.5.0 <8.5.14, >=8.6.0 <8.6.1`), and an entry
that copied that range without checking would be a claim about four branches this lane never built.

So the range was checked in the source instead of copied, one tag at a time, by extracting
`ps_files_path_create` from `ext/session/mod_files.c` at each tag. That function is the fix: the CVE
is that it builds (and stats) a path from an unvalidated session ID, and the fix is the validation
call inside it.

| tag        | `ps_files_path_create` guards the key?                      | shape of the guard                          |
|------------|-------------------------------------------------------------|---------------------------------------------|
| `php-8.2.36` | no                                                          | -                                           |
| `php-8.2.37` | yes - `php_session_valid_key(ZSTR_VAL(key)) == FAILURE`     | char\* validator, called twice in the file  |
| `php-8.3.37` | no                                                          | -                                           |
| `php-8.3.38` | yes - `php_session_valid_key(ZSTR_VAL(key)) == FAILURE`     | char\* validator, called twice in the file  |
| `php-8.4.26` | no (measured on `ff-php-150728-vuln`, port 8152)            | -                                           |
| `php-8.4.28` | no (measured on `ff-php-150728-probe-28`, port 8155)        | -                                           |
| `php-8.4.29` | yes - `php_session_valid_key(ZSTR_VAL(key)) == FAILURE` (measured on `ff-php-150728-patched`, port 8153) | also adds `php_session_valid_key_ex`/`_len` |
| `php-8.5.14` | yes - `php_session_valid_key(ZSTR_VAL(key)) == FAILURE`     | `php_session_valid_key_ex` alongside        |
| `php-8.6.1`  | yes - `php_session_valid_key_ex(key) == FAILURE`            | the `zend_string` validator (no `ZSTR_VAL`) |

Two things fall out of the table that the advisory's one-line range does not say:

1. **The whole release carries it**, not only 8.4 - so the entry's `affected_range` is the five-package
   range the siblings use, and the reason is this table rather than a copy.
2. **The fix is not one patch shape.** The 8.2/8.3 branches add a call to the existing
   `php_session_valid_key(char *)`; the 8.4.29/8.5.14/8.6.1 shape validates the *whole* `zend_string`
   (`php_session_valid_key_ex`), which is the half of the bug that an embedded NUL was hiding - and the
   reason `src/cli-probe.php` runs the ID-shaped probes rather than trusting one spelling.

Commands that produced the table (kept so the claim is re-runnable, and because a table with no command
behind it is friction-105's complaint):

```sh
for t in php-8.2.36 php-8.2.37 php-8.3.37 php-8.3.38 php-8.4.26 php-8.4.28 php-8.4.29 \
         php-8.5.14 php-8.6.1; do
  curl -sf "https://raw.githubusercontent.com/php/php-src/refs/tags/$t/ext/session/mod_files.c" \
    -o "/tmp/mod_files-$t.c" || echo "MISSING $t"
done
# then, per file, print the function body:
python3 -c 'import sys;t=open(sys.argv[1]).read();i=t.find("ps_files_path_create");j=t.find("\n}",i);print(t[i:j])' /tmp/mod_files-php-8.4.26.c
```

The upstream commit the vendored patch comes from is `8d80d694ebabd677e3fe66cf14626931e5901751`
(recorded in `ref/SOURCE`); `ref/GHSA-8mvj-9vcm-2r68.patch` is the patch itself, and its three `.phpt`
files are the reference tests `src/cli-probe.php` runs.
