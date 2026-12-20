# CVE-2026-150630 - PHP apache2handler: the calling script keeps running after an included script aborts

    advisory   GHSA-q3c8-9r63-7m6r (the work-queue record carries no cvss field; the score the
               ledger uses, 5.3 MEDIUM CVSS:4.0 from security@php.net, is quoted in
               lab/exploits/CVE-2026-150630/manifest.json - the reference's own report says
               Critical 9.2, see ref/REPORT.md), affected: PHP < 8.2.37,
               8.3.x < 8.3.38, 8.4.x < 8.4.29, 8.5.x < 8.5.14, 8.6.x < 8.6.1 - apache2handler only,
               not PHP-FPM, not PHP-CGI
    our entry  controller/signatures/signatures.yaml -> CVE-2026-150630 (status: blocked)
    ledger     lab/exploits/CVE-2026-150630/manifest.json
    reference  https://github.com/Attack-Phantom/php-cve-2026-150630-150691-repro, vendored in ref/
               (see ref/SOURCE); bug1_q3c8 is this CVE, bug2_jit is a different defect
    evidence   lab/php-150630/probes/*.json (five arms) +
               data/lab/poc-runs/CVE-2026-150630-20261218T085755Z/arms.json (the gateway A/B)

    Not demonstrated here: the RCE half. See "What this lane does not claim" at the bottom.

## The build, in the order that worked

    ssh 10.20.0.226                      # ff-apache02, the node lab/manifest.json names for apache victims
    cd /tmp/lane-150630                    # deploy.sh rsyncs the lane here
    podman build -t ff-php-150630:8.4.26-vuln --build-arg PHP_FLAVOR=8.4.26-vuln .
    ./deploy.sh                            # builds every arm in arms.tsv and starts each on its port

`./deploy.sh` is the whole thing (sync + build + start + a header check per arm); `./deploy.sh
--build-only` and `--start-only` are the halves. It rebuilds every arm from `Containerfile`, which is
`ARG PHP_FLAVOR` + `ARG LAB_INI` + the `src/` directory, so an arm is (upstream image, one ini, one
document root) and nothing else - the shape lab/php-129496 and lab/php-150185 use.

## The precondition the advisory assumes and the base image does not ship

**opcache.** The reference's build (ref/modphp.Dockerfile) compiles PHP without opcache; `php:8.4.x-apache`
ships opcache **on**. That is not cosmetic - it decides what a request returns:

| arm | opcache | every request for a PHP path |
|---|---|---|
| `vuln` (8.4.26, `conf/99-vuln.ini`) | off | `200` + empty body + `curl: (18) transfer closed...`, worker replaced |
| `fleet` (8.4.26, `conf/99-opcache-on.ini`) | on | `200` + the app's own output (`noops`, `24\n5656...`, the pid, `42`) |
| `patched` (8.4.29, `conf/99-vuln.ini`) | off | `200` + empty body, complete response, no error - the fix |

So the first lane built on the plain image looked healthy and was not measuring the reference's
configuration. `conf/99-vuln.ini` exists to make the arm match `ref/modphp.ini` (`opcache.enable=0`),
and the lane keeps the opcache-on arm beside it because it is the only arm that shows what a *healthy*
8.4.26 answers - which is what proves the vulnerable arm's silence is a dead worker and not an
application with nothing to print.

## The two triggers, and the walls each one hid behind

* **`virtual()`** - `src/index.php` (byte-identical to `ref/app/index.php`, sha256
  `ebcc6cca6d5b171fc8c98693b47154ae34e9a8401ad56b72aed217f4b4b3ed12`) calls `virtual()/include` on
  `src/fatal.php`, which aborts. Everything the request returns afterwards is read from freed memory.
  The reference's exploit asks the running script to print its own variables (`ref/exploit.py`), so the
  *response body* is the leak.
* **server-side include** - `src/index.shtml` asks Apache for the same document, so the PHP script runs
  as a subrequest of a page request. This half needed a fix of its own: `a2enmod include` loads the
  module and even installs `AddOutputFilter INCLUDES .shtml`, but the php:*-apache images set `Options`
  without `Includes` for the document root, so Apache served the `.shtml` as **static text** while
  `apache2ctl -M | grep include_module` exited 0. That is recorded as **friction-161** and fixed by
  `conf/apache-lab.conf`. The three measured bodies (identical file, three arms):
  vuln 2346 B then the connection ends; patched 2377 B complete; opcache-on 2383 B complete **and the
  include's output is `noops`**.

* **measuring with the wrong client** - the first version of `poc.py` asked Python's urllib and got
  `200` with an empty body from the *dead* arm - the same answer the fixed arm gives. The distinction
  (headers arrived, body never finished) is only visible to a client that reports it, so `poc.py` now
  sends every request with `curl` on the victim host and stores `status / bytes / curl exit / curl
  stderr` per request, then classifies each as `answered | silent | died`. The reference records the
  same thing in its own transcript (`[!] connection ended: IncompleteRead(0 bytes read)`).
* **one url per arm, not one url per request** - the same first version sent every request to the arm's
  *base* url, so all 11 requests hit `/` and the table looked plausible while measuring one path.
  Fixed; `--print-request` and `check` exist because a table can be right while the code ignores it.

## What was measured (all five arms, 11 requests each, 2026-12-18)

| arm | image | the 4 `index.php` requests | `/index.shtml` | `/fatal.php` | the 4 non-PHP paths |
|---|---|---|---|---|---|
| vuln | ff-php-150630:8.4.26-vuln | died (`200 0B`, curl 18, worker replaced) | died at 2346 B | `500 0B` | `404` from Apache |
| probe-27 | ff-php-150630:8.4.27-probe | died | died | `500 0B` | `404` |
| probe-28 | ff-php-150630:8.4.28-probe | died | died | `500 0B` | `404` |
| patched | ff-php-150630:8.4.29-patched | `200 0B`, complete | 2377 B, complete | `500 0B` | `404` |
| fleet | ff-php-150630:8.4.26-opcache-on | `200` + `noops` / `24\n5656…` / `12\n` / `42\n` | 2383 B, contains `noops` | `500 0B` | `404` |

The fix boundary the advisory gives for the 8.4 line (8.4.29) is measured, not quoted: three in-range
versions (8.4.26/27/28) die on the same request and 8.4.29 answers it. The 8.2/8.3/8.5/8.6 boundaries
are quoted from the advisory and from `ref/REPORT.md`.

## The gateway A/B (`gw-ab.py`) - the half the ledger's `blocked` status rests on

Two gateway processes off one commit, one rendered `--only CVE-2026-150630`, one `--exclude` it, both
fronting the same vulnerable origin, and the entry's own fixture list replayed through each
(ports 8852/8853; 8806 is the deployed listener and other lanes own 8834-8849 - `start_arm` refuses a
busy port instead of measuring somebody else's policy):

    with      5 answered inline (all 3 positives + the 2 negatives other entries also claim),
              2 origin 404s, 1 truncated (`/`, which nothing claims, still reaches the origin and kills it)
    without   3 answered inline (by CVE-2026-129496 / 128988 / 150185), 3 origin answers -
              `/index.shtml` now *reaches* the origin and comes back truncated, `/fatal.php` comes back 500,
              and the origin's worker list gains two pids where the `with` arm gained one

`/index.shtml` and `/fatal.php` are the rows that belong to this entry alone; `/index.php` is answered
on both arms (three other entries claim it) and the note in the manifest says so instead of pretending
the A/B attributes it.

## Reproduce

    ./poc.py --print-request            # the request table the fixtures are generated from
    ./poc.py capture --all              # 5 arms x 11 requests -> probes/*.json + measured.json
    ./poc.py check --all                # re-send and diff; exit 1 if an arm's answer moved
    ./poc.py exploit --arm vuln         # ref/exploit.py's own three requests + its parse
    ./poc.py offsets                    # std_object_handlers for the image, from nm -D (0x5deb08: matches ref)
    ./gw-ab.py --run data/lab/poc-runs/CVE-2026-150630-<ts>   # the A/B above

Tables live in `gen_store_entry.py`; `poc.py`, `gw-ab.py` and the store entry all import it, which is
the fix recorded in `lab/fpm-150387`'s correction 1 (prose and data disagreed after one was edited).
`gen_store_entry.py --check-sync` is the check that the store still matches the code. Note its
`as_store_block()` - `as_yaml(entry)[4:]`, the first version, wrote an entry the checker could not find
because the store indents its entries under `signatures:`.

## What this lane does not claim

The reference's second payload (`exp/bug1_q3c8`) turns the corruption into code execution by reading a
`Box` object's `ce` and computing libphp's base (`handlers - 0x5deb08`). On the reference's
source-built 8.4.28 that request returns `ce=0xe18556202018`. On the official images the same request
either returns an **intact** string (`24\n5656…` - opcache on, so the freed slot was not reused by the
time it was read) or nothing at all (opcache off - the worker dies before answering), so the pointer
leak itself is not reproduced here; `poc.py offsets` verifies the *offset* the arithmetic needs (the
same `0x5deb08` the reference hardcodes, from `nm -D` on our image) but an address we cannot leak
cannot be cross-checked. The entry claims the memory-corruption half (a request that runs the app kills
the worker in range, answers cleanly out of it) and the RCE half stays in `next[0]`.
