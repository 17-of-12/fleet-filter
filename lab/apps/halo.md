# HaloPSA — lane runbook

Lanes so far: CVE-2026-160777 (`lab/halopsa-160777`, Halo2Shell chain).

## What is real vs. tabled

HaloPSA is Windows/IIS and ships no container image anywhere, so `app/halo.py` is table-only:
every request shape is a `ROUTES` row derived from the vendored PoC (`ref/reproduce.py`, copied
from github.com/MSPNightmare/CVEs 0-Days/Halo/Halo2Shell because the queue row's `reference_code`
was empty). The vuln arm answers `2.250.112` / `database_version 2250` (the PoC's own
`EXPECTED_APP_VERSION`, inside NVD's `0 < 2.250.115`); the patched arm answers `2.250.115`.
Emulation choices that are NOT vendor-quoted and must stay labelled as such when anyone "fixes"
them against a real box: the ASP.NET Web API 401 wording (`Authorization has been denied for this
request.`), the preview response bodies (both arms answer 200 with an arm-varying body — the PoC
documents an HTTP 500 after native execution on the crashing renderer; the fix changed *who may
call*, not *what renders*), the IIS 404 page, and the API-key fixture `b7d9f4c2-...` in
`x-halo-api-key`. The PoC itself is intrusive (resets the Administrator password); never run it
live against a shared tenant without `--dry-run`/`--no-reset-admin-password`.

## Build + provision (the exact commands that worked)

```
python3 -m py_compile lab/halopsa-160777/app/halo.py
python3 lab/halopsa-160777/app/halo.py --arm vuln --dump-arm > /tmp/v.json   # never redirect onto a file the tool reads (--dump-arm reads app/arms/<arm>.json for entry_sha256 unless --entry-sha256 is passed — friction-158)
python3 lab/halopsa-160777/app/halo.py --self-test && --execute   # 18 routes, 0 problems both arms
python3 lab/halopsa-160777/gen_store_entry.py --write-store --write-app      # BEFORE provisioning: provision.sh gates on --check-sync/--check-render and both fail while the store lacks the entry
SSH=... RUNTIME=podman lab/halopsa-160777/provision.sh    # defaults to operator@10.20.0.226 + podman; builds both arms (Containerfile RUN asserts gate the build), ports 8201/8202
python3 lab/halopsa-160777/poc.py --mode both             # writes data/lab/poc-runs/CVE-2026-160777-<YYYYMMDDT%H%M%SZ> (compact stamp — the colon form other tools refuse) and measurements.json
python3 lab/halopsa-160777/gen_store_entry.py --write-store --write-app      # store verify text now cites the live run
python3 lab/halopsa-160777/gw-ab.py --direct --out data/lab/poc-runs/<same dir>   # ports 8908/8909, free pair (8806-8898 taken by other lanes)
```

Gateway pair measured: with entry `2b5cf4d4…` 11 inline / 10 claims; without
`--exclude CVE-2026-160777` `089d5b66…` 0 inline / 0 claims; every proxied row byte-identical to
`app/arms/vuln.json`. Count the 11 from `gateway-ab.json` (`arms.with.probes` grouped by
`(class, variants)`), never from prose: 8 rows carry a variant, 2 are the prefix-only
GET /api/Tickets/43901 twins, 1 is the after-group `GET /` answered by the generic profile — the
first manifest text said "6 rows the variants claim" and was wrong (corrections[0]).

### Deploy session (the command, which this runbook used to omit)

```
bin/lab-session.py --name cve-2026-160777-deploy-<YYYYMMDDTHHMMSS>Z \
  --probes lab/halopsa-160777/session-probes.json --url http://127.0.0.1:8806 \
  --gateway <repository>/dist/fleet-filter-gateway \
  --policy var/deploy/policy.toml --drain --settle 300 --no-victim-log
```

Four flags carry lessons of their own:

- **`--gateway` is not cosmetic.** Its default is `~/.cache/fleet-filter-gateway/target/release/…`, which
  is usually not the binary the unit runs, and `session.json` records whatever you pass. The
  20270101T034725Z session names the cargo-target build while the listener on this host runs
  `dist/fleet-filter-gateway`; a reviewer comparing `session.json.gateway_binary` with the
  manifest's `deployment.gateway_binary` sees two different binaries (PR #220 round 2). Name the
  deployed binary.
- **`--settle 300`** outlives the policy's `map_memo_ttl = 300`. Without it the *after* group can be
  served from the memo instead of the map and the two are indistinguishable afterwards - that is what
  made the 034725Z after-group unreadable (corrections[3]).
- **`--no-victim-log`** - the arms are containers whose access log this host cannot read; omitting the
  flag leaves a `victim/access.log` that is empty and a *wire check not run* line a reader takes for a
  missing check.
- **It records whatever `var/deploy/policy.toml` currently is**, so re-record after every re-render: the
  221213Z session is pinned to the pre-rebase `4c7c2878`/`573622e7` while the manifest's
  `deployment.policy_sha256` is `c82030eb` - a reviewer reading only that session will not find the
  policy the entry ships (PR #220 F3).

**The reload line itself.** A reload has no committed witness anywhere in this repo: `var/` is
untracked, and `bin/lab-session.py` copies only the log the session produced, which starts *after*
the reload line. `bin/gateway-reload.sh` prints the line it waits for, so keep it here where the
claim is checkable - `var/deploy/gateway.log:20`:

```
policy reload ok: policy version=behind-lb-plain-build01.lab mode=serve posture=standard bind=127.0.0.1:8806 backend=http://10.20.0.226:8201 tls=no alpn=http/1.1 on_quarantined=inline deception=inline(detected=exploit-probe,quarantined=generic,drips=32) sha256=4c7c287835b516086e05c0366de3f3b1831dd3462f06409217ab16e207732865 -> policy version=behind-lb-plain-build01.lab mode=serve posture=standard bind=127.0.0.1:8806 backend=http://10.20.0.226:8201 tls=no alpn=http/1.1 on_quarantined=inline deception=inline(detected=exploit-probe,quarantined=generic,drips=32) sha256=c82030eb68fe95a5dba9b86eab3c8b8fe5d7253cdaff2e339a17ff87bd445edd
```

The three sessions this lane now ships: `20261231T221213Z` (the deploy as first confirmed, pre-rebase
policy), `20270101T034725Z` (the first recording through the fixed `header_args`) and
`20270101T050013Z` (recorded from `c441515a`, the commit that carries the fix, with the full command
above - the one `deployment.verified_by` points at).

## Walls hit that were not the bug

- **`answer_map` key collision (the vnu class, this lane's variant).** Rows here differ only by
  `x-halo-api-key` (keyed vs anonymous twins of GET /api/Tickets/43901, POST /api/EmailTemplate,
  POST /api/FieldInfo). The inherited `gw-ab.py` keyed `METHOD target body` and the first A/B
  reported 6 rows as not matching the origin answer; key by headers too and hash the request body
  into the saved-body filename (two probes share a path) — fixed, re-run is zero-fail.
- **Provision ordering.** `provision.sh` runs `gen_store_entry.py --check-sync`/`--check-render`;
  both need the entry already in `controller/signatures/signatures.yaml`, so `--write-store` must
  precede the first provision even when the verify text is still a stub.
- **`--write-store` printed one char per line.** `write()` returned the rendered entry string and
  `main()` iterated it; fixed to wrap strings in a list.
- **Run-dir naming.** `poc.py` first made `CVE-2026-160777-2026-12-31T220204Z` (colon form);
  peers and tooling use `20261231T220431Z`. Keep the compact form in the dir name and the ISO form
  in `measured_at`.
- **Port pair.** Four lanes sharing 8806 is how a listener ended up owned by another worktree
  (friction-108); survey `grep -h port_ lab/*/gw-ab.py` and pick a free pair (8908/8909 here).
- **Policy source_commit.** `render-topology.py --source-commit` wants the full 40-char HEAD hash;
  an abbreviated guess silently renders a wrong provenance line (re-render rather than hand-patch).
- **`headers` as a JSON object silently sends no header.** `bin/lab-session.py` built the curl
  argv with `for name in probe.get("headers", ()): argv += ["-H", name]`; on a dict that iterates
  the *keys*, and curl reads `-H x-halo-api-key` (no colon) as "remove this header". Three probes
  of this lane's session went out anonymously, and the two the arm answers `201`/`200` with a key
  were recorded `401` while their own notes said "authenticated POST, 201 on both arms"
  (PR #220 F1, corrections[1]). Fixed in `header_args()` (dict → `"Name: value"`, list kept as-is,
  `tests/unit/test_lab_session.py`); the fix was proved by re-recording the same probe file against
  the same listener - rows 9 and 11 became 201 and 200 and every other row kept its status and body
  sha. "Byte-for-byte unchanged" was an overstatement (PR #220 round 2, corrections[3]): 10 of those
  19 rows changed their `X-Fleet-Filter-Class` header, because `session-probes.json` runs the same
  routes from the same sources while the quarantine state behind them has moved on. Compare statuses
  and `body_sha256`, and quote the class header per row from `requests.jsonl` instead of summarising
  it - `normal;source=stale-map` means the map entry was *refused for age* and the fallback answered
  (`gateway/src/classify.rs:93-95,365-382`), not "the map answered".
- **`review_by` is the entry's, not the manifest's - and count it, don't recall it.** Measured on the
  published store (`controller/signatures/signatures.yaml`: 53 entries, 47 carrying both dates, 37 of
  them added + 181 or 182 days) the convention is added + 6 months; this lane's manifest said
  `2027-06-30` while the shipped entry says `2027-01-31`, and the first version of this line quoted
  "41 of the other 49", a number no parse of the file reproduces. The entry wins and the manifest now
  mirrors it: editing the entry would change
  `entry_sha256 6fe4484b…`, which `app/arms/vuln.json`, `app/arms/patched.json`,
  `measurements.json` and the run directory all cite, and the arm files are baked into the built
  images behind provision.sh's app-sha assert.
- **Shared listener rotation.** This host runs one gateway at 127.0.0.1:8806 and each lane rotates
  it to its own backend (`stop` + `systemd-run` from the lane worktree + `bin/gateway-reload.sh
  --pid var/deploy/gateway.pid --log var/deploy/gateway.log`; the flagless form needs the pid file
  to exist first).
