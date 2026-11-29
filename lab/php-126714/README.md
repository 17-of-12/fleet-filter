# CVE-2026-126714 lab victim (phpAfterShell)

A victim that runs the application the advisory's mechanism needs, on a PHP this fleet actually
runs, with the runtime property the bug depends on (a memory-bounded cgroup) written down instead
of assumed.

| | |
|---|---|
| CVE | CVE-2026-126714 - the `files` session save handler writes an update into the existing file without clearing it first, so a write interrupted mid-flight leaves the new serialisation spliced onto the old one and bytes of an ordinary string unserialize as objects. GHSA-fm2m-fjf5-v3cp (`security@php.net`, 2026-11-19): **8.2.\* before 8.2.36, 8.3.\* before 8.3.37, 8.4.\* before 8.4.28, 8.5.\* before 8.5.13**, fixed in 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13 — NVD lists no CPE set for this CVE (vulnStatus Awaiting Analysis), so the range is quoted from the advisory |
| Base image | `docker.io/library/php:8.4.26-apache` — the image `lab/manifest.json` declares for `ff-php` (the fleet's own PHP), inside the affected range. `ARG PHP_VERSION` makes 8.4.27 (the reference's pin) and 8.4.28 (the fix) the same file |
| Reference lab | https://github.com/VABISMO/PHPAfterShell-poc (MIT, Copyright (c) 2026 PHPAfterShell-poc contributors) at commit `3c6c48723b8316d39fe4baf6369dd3c70ec354b0` — `src/` (their `app/`), `conf/apache-tuning.conf`, `poc/`, `tests/test_geometry.py`, `phpaftershell-poc` and `LICENSE` are copied from there; `conf/vuln.ini` and `conf/mitigated.ini` are ours (see *Changes* below) |
| Earlier reference | https://github.com/ashrafzaryouh/CVE-2026-126714 — `safecheck_phpaftershell.py` is a read-only configuration checker (it prints the PHP version, `session.save_handler` and `session.upload_progress.enabled`), sends no request and performs no exploitation, so it cannot yield a signature or a run; the store entry's `source` therefore names VABISMO |
| PoC | `poc/` in this directory — the reference's drivers (`lab.py`, `remote.py`, `stage1_splice.py`, `stage2_oom.py`, `charge_trace.py`) plus the `phpaftershell-poc` launcher |
| Deployed as | `ff-php-126714` (`:8110`, vulnerable), `ff-php-126714-mit` (`:8111`), `ff-php-126714-patched` (`:8112`), `ff-php-126714-8427` (`:8113`) on `ff-apache02` (10.20.0.226); their own compose service also runs on the control host as `phpaftershell-victim-1` (docker, 127.0.0.1:8087) |
| Signature | `CVE-2026-126714:upload_progress_marker` in `controller/signatures/signatures.yaml`; run recorded in `data/lab/poc-runs/CVE-2026-126714-20261129T174142Z` and `data/lab/sessions/cve-2026-126714-deploy` |

## Why this victim had to be built

Three things have to be true at once for this CVE to be reproducible, and the fleet's existing `ff-php`
provides only the first:

1. **The PHP is in range.** `ff-php` is `php:8.4.26-apache`, which the advisory lists as affected
   (8.4.* before 8.4.28; NVD publishes no CPE set for this CVE, so the range comes from the GHSA — the
   wall is recorded in `lab/apps/php.md`). So the version question was already answered, and building a
   new container was not about the version.
2. **The webroot has to be writable and the session directory readable.** The exploit's proof is a
   file the injected `FileCache` gadget writes, so the docroot needs mode 0777 (`Containerfile`,
   `entrypoint.sh`), and the image ships `/tmp` mode 0700 — which hides `sess_*` from any check that
   is not `exec`'d into the container. The lab bind-mounts `/tmp` out and sets it 1777 in the
   entrypoint, because a volume mount replaces the image's mode (their compose does the same).
3. **The container has to be memory-bounded.** The interruption is a *cgroup* OOM, not a PHP limit:
   `poc/lab.py` sizes every body against a 64 MiB budget (`F_MAX = 7_000_000`, `post_max_size`
   untouched) and the reference compose sets `mem_limit: 64m`. A container without that limit cannot
   reproduce this CVE however the request is shaped — which is why the Containerfile documents the
   runtime flags rather than trying to encode them (`docker run --memory=64m --memory-swap=64m`).

Four images come from one Containerfile so the twins cannot drift in any direction but the one being
tested: `8.4.26-vuln` (`conf/vuln.ini`), `8.4.26-mit` (`conf/mitigated.ini` — one line differs, the
vendor's `session.upload_progress.enabled = 0`), `8.4.28-patched` (the fix) and `8.4.27-apache` (the
reference's pin, so a run aimed at their version does not need a second host).

## Changes made to the reference lab, and why

| change | why |
|---|---|
| `docker-compose.yml` → `Containerfile` + `entrypoint.sh` | the fleet builds images, not compose projects; the entrypoint is their supervisor loop vendored (`apache2-foreground` respawned when the pidfile's pid disappears, because a memcg OOM may kill the *master* and docker's restart backoff starves the exploit's attempt budget) |
| their `app/` → our `src/`, their `config/` → our `conf/` | `lab/php-115560` and `lab/php-129474` establish `src/` + `conf/` for every PHP lab; `conf/apache-tuning.conf` is vendored byte for byte and applied to *every* twin, including the mitigated one upstream leaves untuned, so the pair varies the ini and nothing else |
| their `config/mitigation.ini` → our `conf/mitigated.ini` | theirs is three comment lines and one setting; ours restates every value from `conf/vuln.ini` so that "these two containers differ by one setting" is a fact about the build rather than a claim about the runtime |
| `poc/` vendored, `tests/test_geometry.py` kept | the geometry (`L1 = 2_010_000`, `LF = 3000`, `N_FILLERS = 4`, `F_MAX = 7_000_000`) is what the store comment quotes, and the offline test is the only cheap way to notice the lab and the PoC have drifted apart |
| `poc/lab.py` run through a `docker` shim on `ff-apache02` | that host runs podman; `bin/docker` on the account's `PATH` (`#!/bin/sh` + `exec sudo -n podman "$@"`) is what their `docker exec` calls need. Two podman differences are documented in `lab/apps/php.md`: `podman update --memory 0` is rejected where docker accepts it as *unlimited*, and `podman stop` waits 10 s (Apache's SIGWINCH fallback) where their 10 s readiness poll assumed docker's faster shutdown |
| `--attempts` budgets and target ports, per run | recorded in `data/lab/poc-runs/CVE-2026-126714-20261129T174142Z/run-direct.sh`, which is the command list, including the wrapper used for the 8.4.26 stage-1 run |

## Running it

```bash
# the reference's own drivers, from a copy of this directory (their tools resolve ./app,
# ./sessions and ./config relative to the cwd - see lab/apps/php.md, "the lab dir is the lab")
python3 poc/stage1_splice.py 8110            # deterministic splice -> object injection -> webshell
python3 poc/stage2_oom.py 8087               # the real memcg-interrupted write (needs docker's accounting)
./phpaftershell-poc --target http://10.20.0.226:8110 --command id --attempts 50   # HTTP-only chain
```

The current verdict and every caveat live in `lab/exploits/CVE-2026-126714/manifest.json`; the walls
hit while building this (the 0700 `/tmp`, the podman restart window, the `--memory 0` rejection, the
four no-hit HTTP runs) are in `lab/apps/php.md`.
