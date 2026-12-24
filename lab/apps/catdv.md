# CatDV Server (Quantum / Squarebox) runbook

Runbook for building and testing CatDV Server victims, not a CVE write-up. The CVE row is
[../exploits/CVE-2026-156441/manifest.json](../exploits/CVE-2026-156441/manifest.json) and the corpus
entry is in [../../docs/EXPLOIT-CORPUS.md](../../docs/EXPLOIT-CORPUS.md); this file is the runnable
version of the same work, plus the walls.

## Versions

| version | role | how it is represented in the lab |
|---|---|---|
| 10.8.0 | vulnerable | the version the confirmed customer incident was running; `unauthenticated_user_create: true` |
| 10.8.1 | patched | the fix release (2026-12-04); `unauthenticated_user_create: false` |

Quantum ships Windows/macOS installers, **no container image of any release**, so both arms are the
lane's own `app/catdvserver.py` on `docker.io/library/python:3.12-alpine`. Everything the server says
about itself is generated from the arm spec, not hardcoded in the handler: `apiVersion 9`, the banner
`CatDV Web Interface 10.8.0 (Server)` / `... 10.8.1 (Server)`, the `Reply` envelope
(`status` OK/ERROR/AUTH/MODIFIED, `data`, `errorMessage`), the seeded users (`admin` ID 1, `editor`
ID 2) and the 22-row request table.

## Where the victims live

`ff-apache02` (10.20.0.226, reached as `operator@10.20.0.226` with `~/.ssh/fleet_dispatch_key`;
there is no DNS name and no ssh-config alias for it):

| container | image | port |
|---|---|---|
| `ff-catdv-156441-vuln` | `localhost/ff-catdv-156441:10.8.0-vuln` (id `7b29f6f165a2…`, digest `bee8d1fb00f8…`) | 8188 |
| `ff-catdv-156441-patched` | `localhost/ff-catdv-156441:10.8.1-patched` (id `19c3558e400e…`, digest `a0829ac2a7a6…`) | 8189 |

Port choice rule, learned from three collisions in other lanes: read **both** `lab/manifest.json` on
main *and* every `tmp/worktrees/*/lab/*/arms.tsv`, **and** `sudo -n podman ps` / `ss -ltn` on the host -
in-progress lanes register ports their own worktree only. 8184/8185 are the Node lane, 8186/8187 the
Movable Type lane, 8168/8169 the PingAM lane; 8188/8189 were free on the host and on every worktree.

## The exact commands that built it (in order, because the order is load-bearing)

```bash
cd tmp/worktrees/CVE-2026-156441

# 1. regenerate and validate the single table the victim and the signature both come from
python3 lab/catdv-156441/build-vhost.py --check      # exits 1 naming any stale generated file

# 2. build both images on ff-apache02 and start both containers; appends to provision.log
./lab/catdv-156441/provision.sh                      # --build-only / --vuln-only / --patched-only exist

# 3. measure both arms -> data/lab/poc-runs/CVE-2026-156441-<UTC>Z/
./lab/catdv-156441/poc.py all                        # arms.json, check-{vuln,patched}.txt,
                                                     # exploit-{vuln,patched}.txt, local-poc-{vuln,patched}.txt

# 4. the store entry (must come AFTER the poc run, which the verify block cites,
#    and BEFORE the gateway A/B, whose with-arm renders --only CVE-2026-156441 from the store)
.venv/bin/python lab/catdv-156441/gen_store_entry.py --write-store
.venv/bin/python bin/store-sync.py --lane catdv-156441   # the check that catches a drifted render

# 5. gateway A/B into the same run directory (its own two listeners, stops them itself)
.venv/bin/python lab/catdv-156441/gw-ab.py --run data/lab/poc-runs/CVE-2026-156441-<UTC>Z \
    --backend http://10.20.0.226:8188              # writes gateway-ab.json, check-with.txt, check-without.txt

# 6. deploy (one shared transient unit per host - see "Deploys from this worktree")
.venv/bin/python bin/render-topology.py --topology behind-lb-plain --host ff-apache02 \
    --backend http://10.20.0.226:8188 --trusted-proxy 127.0.0.1/32 --bind 127.0.0.1:8806 \
    --spool-dir var/deploy/spool --map var/deploy/quarantine.map \
    --source-commit "$(git rev-parse HEAD)" --out var/deploy/policy.toml
bin/gateway-stop.sh && sudo -n systemd-run --unit=fleet-filter-gateway --uid=operator \
    --property=WorkingDirectory="$PWD" \
    --property=StandardOutput="append:$PWD/var/deploy/gateway.log" \
    --property=StandardError="append:$PWD/var/deploy/gateway.log" \
    ~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway --policy "$PWD/var/deploy/policy.toml"
bin/gateway-reload.sh --pid <mainpid> --log var/deploy/gateway.log   # keep the printed line

# 7. record the listener session (the flags are not optional - see Gotchas)
.venv/bin/python bin/lab-session.py --name cve-2026-156441-gw-$(date -u +%Y%m%dT%H%M%SZ) \
    --url http://127.0.0.1:8806 --probes lab/catdv-156441/session-probes.json --no-victim-log --drain \
    --policy var/deploy/policy.toml --gateway ~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway \
    --gateway-log var/deploy/gateway.log --spool var/deploy/spool --map var/deploy/quarantine.map

# 8. the ledger entry, written last so it can cite the real measured artefacts
.venv/bin/python lab/catdv-156441/gen_manifest.py --write    # + registers lab/manifest.json rows

# 9. gates
.venv/bin/python bin/exploit-status.py CVE-2026-156441 --require-deploy
.venv/bin/python bin/exploit-regress.py && .venv/bin/python bin/exploit-upstream.py && bin/check.sh --all
```

`lab/catdv-156441/deployment.json` (host, at, `reload_confirmed`, `verified_by`, plus the policy sha and
the unit it replaced) is what `gen_manifest.py` reads for the manifest's `deployment` block;
`bin/exploit-status.py` refuses a placeholder value there, so write it from the real reload line.

## The request that proved it, and the negative control

No public source names an endpoint, a payload, or an exploit implementation for this CVE, so the shape
comes from the vendor's own docs. The main REST API Reference documents `/catalogs`, `/clips`,
`/sourcemedia`, `/thumbnail`, `/media`, `/smartfolders`, `/cliplists`, `/session`, `/suggest`,
`/uploads` - and **no `/users`**. User administration lives in a separate page, the *REST Admin API*
("Server 7 introduces a new Administration REST API"), which documents `Endpoint: /users` with the
`User` object fields `ID, name, notes, roleID, role` and `POST /users` = "Add a new user to the system.
POST data contains JSON User object. Returns the ID of the newly created User". Since Server 6.8 the
embedded web server listens on 8080 and every call is `/catdv/api/<version>/<endpoint>` (apiVersion 9),
`/catdv/api/info` being the one call that takes neither version nor auth.

```
POST /catdv/api/9/users
{"name":"auditcheck","password":"Ch4nge!me","roleID":1,"role":"Administrator"}
```

* vuln 10.8.0 -> `200 {"data":{"ID":3,"name":"auditcheck","role":"Administrator","roleID":1},"status":"OK"}`
  (body sha256 `c3e033ba2955183724b4595099aaf32f6a0bfe6558491c9fad636585871418cb`), and the authenticated
  read `GET /catdv/api/9/users` (Basic `YWRtaW46Y2hhbmdlbWU=`) then lists admin, editor, **auditcheck**
  (sha256 `5bd55ad70ee77f5dde519c84d4943094fa87d053a43d439216e5a603260c0ea5`);
* patched 10.8.1 -> `401 {"apiVersion":9,"errorMessage":"Authentication Required","status":"AUTH"}`
  (sha256 `595c98aa4c10d479ff32ca3bd39818a71712d20a71b371eb3cff72297fb29f16`) and the list is unchanged
  (sha256 `fc2e1c01c3259236ae7854f0d777970ee3479c5607f03a4ea5c922c37cf88ffd`).

Both numbers appear in the store's `verify` block, in `app/arms/{vuln,patched}.json`, and in
`data/lab/poc-runs/CVE-2026-156441-20261224T035542Z/`. The in-container negative control is the same
`--execute` run against the patched container; the *gateway* negative control is `check-without.txt`.

## Verify (what the run must print)

* `build-vhost.py --check` -> nothing (any output is a stale generated file);
* `provision.sh` -> per container, `/app/build-probe.txt`: `catdv-156441 EXPLOITED arm=vuln
  version=10.8.0` / `catdv-156441 NOT-VULNERABLE arm=patched version=10.8.1`;
* `poc.py all` -> `0 mismatches` for both arms (it exits non-zero on any MISMATCH row);
* `gen_store_entry.py --check` -> `OK entry matches the render`; `bin/store-sync.py --lane catdv-156441`
  -> `in-sync`;
* `gw-ab.py` -> `gateway-ab.json` with the with arm `inline > 0` and `effect_observed_at_origin: false`,
  the without arm `inline: 0` and `effect_observed_at_origin: true`;
* `bin/exploit-status.py CVE-2026-156441 --require-deploy` -> `8 of 8 required complete`.

## Walls that looked like the bug and were not

* **Two serialisations of the same answer.** `reply()` used `json.dumps(obj)` (insertion order) while
  `write_state` persisted with `sort_keys=True`, so once `/app/state.json` existed the same answer hashed
  differently and three graded rows reported MISMATCH against a correct 200. Every body is now
  `json.dumps(obj, separators=(",", ":"), sort_keys=True)`, and the expectation table in the arms is
  generated by the same code path (`build-vhost.py`).
* **`exploit-vuln.txt` contradicting `check-vuln.txt`.** The harness graded the create and then *sent it
  again* to produce the exploit transcript, so the artefact quoted `ERROR User name auditcheck already
  exists` while the table recorded 200. `exploit_exchange()` now composes `exploit-<arm>.txt` from the
  already-graded rows, so the two files cannot disagree.
* **The in-container probe lying twice.** First it built `ssh` without a host (`ssh: Could not resolve
  hostname exec`); once fixed it reported `NOT-VULNERABLE` for the *vuln* arm because `/app/state.json`
  still held the user the graded pass had created. It now runs `--execute` with
  `--state /tmp/probe-<runstamp>.json`, a fresh state file per run.
* **`grade()` had lost its `rows.append(row)`** - an empty table, and a `KeyError`/`NameError` two
  functions later; four stale `data/lab/poc-runs/` directories from before the fix were deleted so the
  lane cites one clean run.
* **Trailing-slash normalisation** stripped `/catdv/` to `/catdv` and answered a 302 to itself; the strip
  applies only to `/catdv/api/...` now (`/catdv` still redirects to `/catdv/`).
* **A store render that ate its neighbour's comment.** `gen_store_entry.py --write-store` originally left
  a blank line between the header comment and `  - id:` and trailing blank lines at EOF; the store keeps
  entries contiguous, so `--check`/`bin/store-sync.py` flagged DRIFT (friction-159's class). Also fixed:
  a fixture whose payload starts with a double quote (`"roleID": 1`) must be emitted through `json.dumps`
  or the YAML will not parse.
* **`lab/manifest.json` registration died with `IndexError`** on two unrelated `expected[]` rows that
  publish no ports (`ff-wp-db`, `ff-drupal-db`, both `ports: []`) - the generator indexed `ports[0]`
  unconditionally.
* **The A/B with-arm cannot be rendered `--only CVE` for a body-marker-only entry** (friction-210), which
  is why this lane has a URI variant; with one present, `--only CVE-2026-156441` works and yields one
  enforced prefix plus the marker.

## Gotchas

* The Admin API and the REST API Reference are **two different documents**; reading only the latter
  convinced an early pass that CatDV had no user endpoint at all.
* The gateway enforces **path prefixes, not methods**: the prefix `/catdv/api/9/users` claims
  `GET /catdv/api/9/users` and `/catdv/api/9/usersx` too. The A/B records that over-match as an explicit
  `mismatch` row (`app_surface GET /catdv/api/9/usersx`) instead of hiding it.
* The body marker `"roleID":` (quote-colon adjacent, 9 bytes - the floor is 8) matches `{"roleID": 1}`
  as `json.dumps` writes it, and cannot match `{"roleID" : 1}`; that near-miss is a declared negative
  covered by the URI variant.
* `bin/lab-session.py` defaults `--spool/--map/--gateway-log/--policy` to `var/lab-gw/*`; on a host whose
  gateway runs from `var/deploy/` it records `claims recorded: 0` while the real spool is full
  (friction-215). Pass the four flags, or read them out of the policy you point it at.
* `bin/gateway-reload.sh` prints `policy reload: unchanged (...)` when the running process already has
  this file - the honest line after a re-create - and `sha256=<old> -> sha256=<new>` when it does not.
  Only the second proves a policy change reached the listener.
* The A/B harness must match `tests/unit/test_gw_ab.py`'s family contract (`sha256()` over **bytes**, the
  four-octet `127.0.0.<n>` source template, `run_arm`'s `try/finally` release, refusing an arm that
  answered nothing) - the test globs every `lab/*/gw-ab.py`, so one lane's deviation fails the suite.
* One shared transient `fleet-filter-gateway` unit per host: `ExecStart` named
  `tmp/worktrees/CVE-2026-144980/var/deploy/policy.toml`, so a "reload" without a re-create re-reads
  another lane's policy; and stopping it takes that lane's listener with it.

## Deploys from this worktree

| policy sha | listener | rendered from | reload line |
|---|---|---|---|
| `92b2457bd409895b55ec1d372f854457305f3f236b1dc2d024571052c8cb4908` | `127.0.0.1:8806` | commit `81e7abbae29e…` (behind-lb-plain, backend `http://10.20.0.226:8188`) | `policy reload: unchanged (... sha256=92b2457bd409…)` |

Verified on the live listener: `GET /catdv/api/9/users` from `127.0.0.81` -> `404` with
`X-Fleet-Filter-Deception: exploit-probe;drip_ms=2550;chunks=52` and one spool claim
`1798085596-127.0.0.81-prefix__catdv_api_9_users.json`; `GET /catdv/api/info` from `127.0.0.82` -> the
origin's own `200 Server: CatDV-Server/10.8.0`. Session:
`data/lab/sessions/cve-2026-156441-gw-20261224T041639Z` (20 probes, 7 inline, 11 proxied, 8 claims,
post-drain pair `403 generic` for the quarantined source / proxied for a fresh bystander).
