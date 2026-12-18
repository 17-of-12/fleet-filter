# CVE-2026-150387 lab victim

A victim that runs the artifact the advisory names — the `status.html` the php-fpm package ships — in
both the version the CVE is in and the version that fixes it, so the A/B is a diff of the upstream
release and not of anything this lane wrote.

| | |
|---|---|
| CVE | CVE-2026-150387 — the PHP-FPM sample status page inserts the status values as HTML, so the `request uri` an attacker put in the query string of any earlier request becomes markup for whoever opens the page next. GHSA **GHSA-q8fm-p8fx-h6r6**, NVD https://nvd.nist.gov/vuln/detail/CVE-2026-150387, source `security@php.net` |
| Affected | `8.2.*` before 8.2.37, `8.3.*` before 8.3.38, **`8.4.*` before 8.4.29**, `8.5.*` before 8.5.14, `8.6.*` before 8.6.1 |
| CVSS | **5.3 MEDIUM (CVSS:4.0)**, `source: security@php.net`, published via the GHSA above; NVD lists the same vector, so the range and severity here come from the advisory rather than from a CPE set |
| References | https://github.com/advisories/GHSA-q8fm-p8fx-h6r6 · https://nvd.nist.gov/vuln/detail/CVE-2026-150387 · the upstream fix itself, `ref/fix-8.4.26-to-8.4.29.diff` (`cell.innerHTML = value` → `cell.textContent = value`) |
| Queue | `/var/lib/fleet-filter/workqueue/CVE-2026-150387.json`, source `candidate-review`; EPSS 0.0, not in KEV — the reason this lane was built is that the store had no PHP-FPM status entry, not that the score demanded one |
| Deployed as | `ff-fpm-150387-vuln` (php **8.4.26**-fpm, `:8145`) and `ff-fpm-150387-patched` (php **8.4.29**-fpm, `:8146`) on `ff-apache02` (10.20.0.226), each behind its own nginx front end, both on the `ff-fpmnet` network the CVE-2026-129289 lane created |

## What the CVE actually is, in the lab's words

Two files in the php-fpm package are the whole vulnerability, and neither is libphp: the status
endpoint (`pm.status_path`, answered by the FPM master) and `sapi/fpm/www/status_scripts_src/status.html`,
the page that renders that endpoint's JSON for a human. The page assigns the JSON fields into the DOM
as **HTML**, so the `request uri` field — which FPM keeps verbatim, up to 511 bytes, for the last
request each worker handled — becomes markup. An attacker needs no vulnerable script: any ordinary
request whose request target carries markup gets remembered, and the next operator who opens the
status page executes it. That is why the entry has two variants, one per half of the class
(`fpm_status_surface` for the page, `pool_script_markup_in_query` for the planting request), and why
the fix is two words in a shipped file.

## The build that worked

From this directory, on any host that can reach the victim (the build itself runs over `ssh -n`):

```bash
# images: one Containerfile, one ARG, two tags — the version is the only variable allowed
podman build --build-arg PHP_VERSION=8.4.26 -t localhost/ff-fpm-150387:8.4.26-vuln .
podman build --build-arg PHP_VERSION=8.4.29 -t localhost/ff-fpm-150387:8.4.29-patched .

# as run on 2026-12-17 (syncs the lane to /tmp/lane-150387, builds both tags, starts both arms):
./deploy.sh                     # both arms
./deploy.sh --build-only
./deploy.sh --start-only
ARMS=vuln ./deploy.sh           # one arm only, when an A/B needs one rebuilt
./deploy.sh --refresh-status-page   # re-extract status.html from an image, rewrite the committed copy
```

`web/vuln/status.html` (`e198a42d…`) and `web/patched/status.html` (`fb509eb4…`) are those two files
copied out of the two images by `deploy.sh`, committed with their `.sha256`; the build refuses to
start an arm whose committed copy no longer matches the image, so the page the PoC hashes is the page
the image carries.

## The precondition the advisory assumes and the image does not ship

`pm.status_path` is **unset in the stock image** — measured: `php-fpm -tt` on `php:8.4.26-fpm` prints
`pm.status_path = undefined` — so without it there is no `/status`, no scoreboard, and nothing to
render. `conf/zz-lab-status.conf` sets it:

```ini
[www]
pm.status_path = /status
php_admin_value[expose_php] = On
pm = dynamic
pm.max_children = 4
```

and the build **verifies it landed** (`php-fpm -tt | grep -Eq 'pm\.status_path\s+=\s+/status$'`)
instead of trusting that an ini line was read. The path is configurable, so a pool that sets
`/fpm-status` needs its own prefix in the entry — this victim answers the value the advisory and the
image both use. The same class of wall, one version down: the first version of the Containerfile
grepped `php-fpm -ttm` (a typo — `-t` checks the config, `-m` lists modules; only `-tt` dumps the
merged config), which is a check that cannot fail for the right reason.

## The request that proves it, and its negative control

Proving *this* CVE needs two requests, and the lane records both per arm:

```bash
# check: replay all 27 declared fixtures at the arm and compare to the store
lab/fpm-150387/poc.py --arm vuln    check --out <run-dir>     # 27 of 27 declared fixtures match
lab/fpm-150387/poc.py --arm patched check --out <run-dir>     # 27 of 27 declared fixtures match

# exploit: plant, read the pool's memory while the plant still holds a worker, then render the page
lab/fpm-150387/poc.py --arm vuln    exploit --out <run-dir>
lab/fpm-150387/poc.py --arm patched exploit --out <run-dir>
```

* **Without the control (vuln arm).** The plant is `GET /index.php?x=<details/open/ontoggle=document.title=1>`.
  The pool remembers that request target verbatim; the page assigns it with `innerHTML`, so it becomes
  `<details open="" ontoggle="document.title=1">` and the browser runs the handler: `document.title`
  becomes `1` (`rendered-vuln.json`, captured in Chromium against the live arm).
* **The negative control (patched arm, php 8.4.29).** The *same* plant, the same kind of pool, the same
  page: `cell_html` is `/index.php?x=&lt;details/open/ontoggle=document.title=1&gt;` — escaped text, no
  element, title unchanged (`rendered-patched.json`). That is `ref/fix-8.4.26-to-8.4.29.diff` observed
  in a browser rather than read in a diff, and it is the only form this CVE can produce for
  "failing through the control": a page that never contained the markup at all would also fail to
  execute, so *the same request, two pages* is what separates "the fix stopped it" from "nothing was
  planted".
* **Through the gateway.** `lab/fpm-150387/gw-ab.py` renders the store twice from one commit
  (`--only CVE-2026-150387` / `--exclude CVE-2026-150387`), runs a gateway per arm and replays every
  declared target with a distinct source address per request; the per-target diff in `arms.json` is
  the attribution (the moved rows are moved only when this entry is in the policy).

## Walls hit in this lane (each one cost time, all of them in `lab/apps/php.md`)

* **A finished request disappears from the scoreboard.** Reading `/status?json&full` *after* replaying
  a plant shows nothing; the read has to happen while the worker is still holding the request. The PoC
  does it with the app's own `X-Lab-Sleep-Ms` header; the first version read afterwards and produced
  one row on both arms, which proves nothing.
* **The page caches its own fetch.** The first re-render showed the *previous* plant; the browser half
  has to force the page's own refresh (`Manual Refresh`) and read the JSON with a `no-store` fetch.
* **`<img src=x onerror=…>` does not execute here.** `probes/payload-execution.json` measures which
  strings the rendered page actually runs: `details/open/ontoggle` executes; `<img/src=x/onerror=…>`
  parses the whole remainder as the `src` value (no `onerror` attribute, so nothing fires) and executes
  only in the raw-space form, which the gateway's own parser answers `400`; `script` inserted by
  `innerHTML` never executes. The store entry that shipped after the first release still declared the
  retired `img`/`svg` tags while the generator, `probes/fixtures.json` and the recorded transcripts
  declared `details`/`video`/`script` — the store was never regenerated after the payload table was
  corrected, and no gate runs a lane generator's `--check-sync` (filed). The entry is now the
  generator's output byte for byte.
* **The gateway matches literal prefixes, so `/status` also answers `/status.htm`, `/status.php`,
  `/status.json` and `/statusbar.html`** — four of variant one's eight declared negatives are served
  inline. Narrowing the prefix set is the next change and is recorded in the entry's `next`, not left
  as a surprise.
* **The nine raw-angle-bracket fixtures never reach the pool through this listener**: the gateway's HTTP
  parser answers them `400` with an empty body, identically with and without this entry. Only the
  percent-encoded half of the claim is servable in front of this front end.
* **`poc.py` cannot be run twice at once.** Every response goes to one shared path,
  `/tmp/ff-poc-150387/{headers,body}.<slot>` plus `sha-body`, so a second invocation in flight
  overwrites the first one's answer: a parallel run of the two arms produced a vuln transcript that
  reported the *patched* arm's page hash and `verdict NOT PROVEN` while exiting 0. Run the arms
  sequentially, and diff the output rather than trusting the exit code alone (filed).
* **`bin/check.sh` reads the main checkout when `FLEET_FILTER_REPO` is set** (the dispatch harness exports
  it), so a worktree's own `.commit-lint-baseline` is ignored and the gate lints 343 commits of main's
  history instead of the branch's (filed as friction-158; the worktree baseline now names main's tip).
* **`bin/commit-lint.py` refuses a 73-character subject** after `git commit` has done everything else,
  and the rejection leaves the file staged with no indication the commit did not happen.
* **`bin/check.sh --all` in a worktree needs a public clone that nothing creates.** With
  `FLEET_FILTER_REPO` unset (the only way to get the worktree's own lint baseline — see the entry
  above), `bin/review-packet.sh` derives the public clone as `<this checkout>/tmp/public-clone`, and
  in a fresh worktree that path is absent while the script still exits `0` and writes
  `state: absent - no repository at this path`. `tests/unit/test_review_packet.py::PacketShape` then
  reads its packet, finds the empty `.published-tree`, and fails the whole gate with
  `the published head <sha> names no private commit: ''` — a red check whose cause is a missing
  mirror, not the branch (measured 2026-12-18, cost ~15 min to trace). The fix is the line the
  packet itself prints:

  ```bash
  git clone --quiet https://github.com/17-of-12/fleet-filter.git tmp/public-clone   # 8s
  ```

  Same family as friction-158: the check's inputs are keyed off `FLEET_FILTER_REPO`, so every
  checkout needs its own copy of state that only the main checkout is ever provisioned with.

## What the lane ships as evidence

Four directories, and the manifest says which claim each one carries:

| path | what it is |
| --- | --- |
| `data/lab/poc-runs/CVE-2026-150387-20261218T042620Z` | **the current run** - both `check` transcripts, both `exploit` transcripts with the Chromium DOM captures, both `status-while-planted` reads, and `arms.json` (47 probes: 25 inline / 13 proxied / 26 spool with this entry, 17 / 21 / 17 without) |
| `data/lab/poc-runs/CVE-2026-150387-20261218T013205Z` | the run recorded before the store entry was rebuilt; kept because its `arms.json` (planted `%3cimg`) against its `check-*.txt` (declared `details`) is what exposed the drift |
| `data/lab/sessions/cve-2026-150387-deploy-20261218T044746Z` | **the live listener now** - 44 requests, policy sha256 `38bcaf5f68cb...`, store sha256 `f7d626ff3175...`; its spool holds 16 claims but only 7 are from this recording - `--spool` copies the live spool, which still carried 9 claims from the `655055c5` policy (correction 3), and 42 of the 44 responses are the gateway's own, not the pool's |
| `data/lab/sessions/cve-2026-150387-deploy` | the same listener on the previous policy (`655055c578ba...`, store `7c21cd282c9a...`): 39 requests, 9 claims |

## Re-running this lane from a clean checkout

```bash
python3 -m venv .venv && .venv/bin/pip install pyyaml            # the generators need yaml
.venv/bin/python lab/fpm-150387/gen_store_entry.py --check-sync  # store vs derivation, exit 1 on drift
.venv/bin/python lab/fpm-150387/gen_store_entry.py --summary     # the fixture set as a table
.venv/bin/python lab/fpm-150387/gen_session_probes.py --check-sync  # the session matrix vs the entry

# the PoC half, sequentially (one shared /tmp response path - see the wall above)
.venv/bin/python lab/fpm-150387/poc.py --arm vuln    check   --out data/lab/poc-runs/CVE-...-<UTC>
.venv/bin/python lab/fpm-150387/poc.py --arm patched check   --out data/lab/poc-runs/CVE-...-<UTC>
.venv/bin/python lab/fpm-150387/poc.py --arm vuln    exploit --out data/lab/poc-runs/CVE-...-<UTC>
.venv/bin/python lab/fpm-150387/poc.py --arm patched exploit --out data/lab/poc-runs/CVE-...-<UTC>

# the gateway half: two renderings of one store, replayed, plus each arm's pool board
.venv/bin/python lab/fpm-150387/gw-ab.py --run data/lab/poc-runs/CVE-...-<UTC> --arm vuln

# the live listener, from the policy it actually runs
.venv/bin/python bin/lab-session.py --name cve-2026-150387-deploy-<UTC> \
    --probes lab/fpm-150387/session-probes.json --url http://127.0.0.1:8806 --no-victim-log \
    --policy var/deploy/policy.toml --gateway-log var/deploy/gateway.log \
    --spool var/deploy/spool --map var/deploy/quarantine.map

.venv/bin/python bin/exploit-status.py CVE-2026-150387 --require-deploy
```

`--map var/deploy/quarantine.map` does not exist on this host yet (`map load failed ... No such file
or directory` in the gateway's own log); the session records it anyway because the path is what
`render-topology.py` configures, and the gateway creates it on the first drain.

`gen_store_entry.py` is the single source: `--dump-arms` (for `deploy.sh` and `poc.py`),
`--dump-fixtures` (`probes/fixtures.json`), `--dump-entry` (the store entry) and `--check-sync`
(drift check). Routes come from `src/routes.json`, generated from the app's own route table, so a
fixture the store declares but the app would not answer cannot exist quietly.
