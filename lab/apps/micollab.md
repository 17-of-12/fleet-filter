# Mitel MiCollab — AWV (Audio, Web and Video Conferencing) runbook

MiCollab ships no container image: the product is installed on a Mitel appliance or as a VM, and the AWV
component is a service inside it. For CVE-2026-146879 there is therefore nothing to `podman run` and the
victim pair is built the way `lab/pingam-133146`, `lab/apim-139934`, `lab/dlink-151073` and
`lab/asaftd-131524` build theirs — one Containerfile, one `ARG ARM`, and arm specs generated from the
store entry so the served table and the declared signature cannot disagree (the class friction-159
covers). What the vendor publishes and what this lane adds are separated everywhere: MISA-2026-0015
names a *component*, not a route, and no credential string, so both halves of the signature are declared
by the lane rather than quoted.

Related: `lab/exploits/CVE-2026-146879/manifest.json` (the ledger entry), `lab/micollab-146879/` (the
lane directory), `docs/EXPLOIT-CORPUS.md` (the corpus section).

## Where the victims live

| container | host | port | image | arm |
| --- | --- | --- | --- | --- |
| `ff-micollab-146879-vuln` | ff-apache02 (10.20.0.226) | 8170 | `localhost/ff-micollab-146879:10.3.0.18-vuln` @ `6c35a8a1ac13cec47416114ccdc9f22addc2c58c29ca8146c3c42df3e4fb45bc` | `credentials.embedded_accepted: true` |
| `ff-micollab-146879-patched` | ff-apache02 (10.20.0.226) | 8171 | `localhost/ff-micollab-146879:10.3.0.105-patched` @ `9c3579f782e1978f034afbf212b2e2d7e990da134d43c5fd5b6443d30a35d6e9` | `credentials.embedded_accepted: false` |

Ports come from `lab/micollab-146879/arms.tsv`, the single source `provision.sh`, `build-vhost.py` and
`gen_store_entry.py` all read. Both versions are quoted from the record, not inferred: NVD's affected
range ends at `10.3 (10.3.0.18)` and the advisory's fix is `10.3 HF1 (10.3.0.105)` — unlike
`lab/pingam-133146`, whose patched `8.1.2` was a label for a behaviour.

Two credentials exist in the specs and they are the whole point of the pair: the **embedded** one
(`mitel:mitel` → `Basic bWl0ZWw6bWl0ZWw=`, the value the product hard-codes) and the **deployment** one
(`awvsvc:Kf7Qm2xR` → `Basic YXd2c3ZjOktmN1FtMnhS`, this install's own). The vuln arm accepts both, the
patched arm accepts only the second. That is what lets one request be 200 on one arm and 401 on the other
while the benign pages answer identically on both.

## The exact commands that built it

```bash
# 1. app/routes.json + app/arms/{vuln,patched}.json, rendered from the store entry's own tables
.venv/bin/python lab/micollab-146879/build-vhost.py            # --check refuses if the tree != the render

# 2. both images built and both containers started on ff-apache02 (ssh + sudo podman); writes provision.log
./lab/micollab-146879/provision.sh                              # the log is committed; the ledger reads ids from it

# 3. measure both arms -> lab/micollab-146879/probes/measured.json (the entry quotes it)
.venv/bin/python lab/micollab-146879/poc.py both \
    --vuln http://10.20.0.226:8170 --patched http://10.20.0.226:8171 \
    --out data/lab/poc-runs/CVE-2026-146879-<TS>/exploit-both.txt \
    --json lab/micollab-146879/probes/measured.json

# 4. the gateway A/B (transient listeners 8870 with / 8871 without, stopped by the script itself)
.venv/bin/python lab/micollab-146879/gw-ab.py --run data/lab/poc-runs/CVE-2026-146879-<TS> \
    --backend http://10.20.0.226:8170 --direct                # --direct also writes probes/{vuln,patched}.json

# 5. the store entry (now measurable) and then the ledger manifest
.venv/bin/python lab/micollab-146879/gen_store_entry.py --write-store
.venv/bin/python lab/micollab-146879/gen_store_entry.py --check-sync
.venv/bin/python lab/micollab-146879/gen_store_entry.py --write-manifest --status blocked \
    --session data/lab/poc-runs/CVE-2026-146879-<TS> \
    --session data/lab/sessions/cve-2026-146879-deploy-<TS> \
    --verification-file lab/micollab-146879/verification.json \
    --proof-file lab/micollab-146879/proof.json \
    --deployment-file lab/micollab-146879/deployment.json
```

Step order is not free. `gen_store_entry.py` refuses to emit "MEASURED" wording before
`probes/measured.json`, `probes/gateway-ab.json` and a `data/lab/poc-runs/CVE-2026-146879-*` directory
all exist, and until then it writes `DECLARED (awaiting measurement)` instead — so the store is written
*after* steps 3 and 4, and `--write-manifest` after the deployment exists (the manifest's `deployment`
block quotes the reload line). Editing `app/` afterwards moves `app_sha256`, which invalidates the built
images and the ids the manifest just recorded: the same trap `lab/apps/pingam.md` records, where a lint
fix cost a full re-provision and re-measure rather than a commit.

## The request that proved it, and the negative control

```
GET /mca/Conferences                       Authorization: Basic bWl0ZWw6bWl0ZWw=
  vuln    200 {"application":"MiCollab AWV","account":"embedded-service-account","count":2,
               "conferences":[{"conferenceId":"4471","title":"Weekly product review", ...}, ...]}
              sha256 89eb0e355749508c…
  patched 401 {"error":"Authorization failed","statusCode":401}   sha256 38c4fec3a37568b4…
```

That single pair is the CVE: an unauthenticated caller reads conferencing metadata with a credential it
was never issued, and the fixed arm takes exactly that away. The control is not `GET /` alone — it is
three requests on the same path (`poc.py`'s `exploit_sequence`): the same path with the *deployment*
credential (200 on both arms, sha `432e422ed97206bf…`, so the patched arm is not a server that refuses
everything), the public Welcome page (200 on both, sha `dcf4bd8d328f2f2d…`), and the seven coded route
negatives (`/mca`, `/mca/Conferences.json`, `/mca/Join/`, `/Mca/`, `/mca/assets/app.js`, `/mcdir/`,
`/portal/`), each answering 404 on both arms. The A/B then shows the gateway's side: with the entry,
9 inline / 12 proxied / 9 spool claims and `mismatch: []`; with the entry excluded, 0 inline and 21
proxied. The 9 inline rows are exactly the requests carrying the embedded credential — which is what a
*credential* rule should look like beside a path rule (the tier-2 route alone would be proxied).

Through the deployed listener (`data/lab/sessions/cve-2026-146879-deploy-20261220T163025Z`) the same set
answers `404 X-Fleet-Filter-Deception: exploit-probe;drip_ms=2550;chunks=52` and the drain copies
`1797784226-127.0.0.9-shape_CVE-2026-146879_awv_service_account_authorization.json` — a claim key no
other entry can file. The session also carries the row that proves the *fold* claim rather than asserting
it: `/mca/Welcome` sent with `Authorization: basic bWl0ZWw6bWl0ZWw=` (lower-case scheme) is answered
inline by the gateway, while the origin answers that spelling 401.

## The response profile and the gateway's view

`slow_404_app_shaped` is the entry default (AWV is an IIS/.NET-shaped app, so the answer cost matches the
app's own 404). `awv_service_account_authorization` renders as a gateway **shape**
(`… header_value=Authorization=bWl0ZWw6bWl0ZWw=`), and `awv_conference_pages` at tier 2 renders as
**log-only** — `bin/render-gateway-detection.py:152` emits no enforcement for a variant that does not
carry tier 1, which is the point of tier 2 and not an accident; the note on the variant says so because
the render alone reads like a rule that vanished.

## Walls that looked like the bug and were not

* **Both containers answered `501 Unsupported method ('GET')` while `--self-test` and `--execute` were
  green.** `BaseHTTPRequestHandler` answers any method it has no `do_<METHOD>` for with 501, and the first
  `app/awvserver.py` defined only `log_message` on its handler. The two offline modes call `answer()`
  directly, so nothing exercised the socket path the containers actually use — a generated table and a
  served socket are different artefacts (`lab/apim-139934`), and "the container came up" is not the claim
  (`lab/apps/apache.md`: a victim that looks broken reads as not-vulnerable). `handler_for(spec)` now
  writes `answer_text` **verbatim**, which also means the bytes on the wire equal the `response_sha256`
  the arm spec records; `self_test` checks the body digest separately from the response digest because
  `poc.py` hashes the body and the spec hashes the response, and a row that checks only one of them hides
  a body that moved under a status line that did not.
* **The entry rendered green and the gateway refused to start on it** (friction-182). A `[detection]`
  shape string is split on whitespace, so `header_value=Authorization=Basic bWl0ZWw6bWl0ZWw=` becomes a
  second token and the load dies with `shape has unknown predicate "bWl0ZWw6bWl0ZWw"`
  (`gateway/src/policy/mod.rs:433`); `bin/render-gateway-detection.py:184` validates the header *name*
  only. The entry therefore declares the credential (`bWl0ZWw6bWl0ZWw=`) rather than the
  `Basic bWl0ZWw6bWl0ZWw=` form — free, because the matcher tests containment, so both the canonical and
  the lower-case spelling match and the unpadded `Basic bWl0ZWw6bWl0ZWw` does not. The refused render is
  kept at `lab/micollab-146879/probes/header-value-shape-reject.policy.toml`, and the first A/B of this
  lane failed there.
* **PAGES needed a `status` the server was already reading.** `answer()` reads `int(page["status"])` for
  every page; the first PAGES table carried `public`/`content_type`/`body`/`serves_account` only, so
  `arm_spec()` raised `KeyError` the moment the generator tried to import the server it had just written
  (the generator-cycle wall: the spec is generated *by* the code the spec describes).
* **Image naming moved once.** The lane was first provisioned as `ff-mitel-146879:*`; the convention is
  `ff-<app>-<cve>` with the *product* (`micollab`), not the vendor, so the images and `arms.tsv` now say
  `ff-micollab-146879`. Rebuilding after a rename changes every id in `provision.log`, and
  `gen_store_entry.built_images()` takes the newest occurrence — a manifest that quotes the older id is
  the stale-deploy class `lab/exploits/CVE-2026-105519` corrections record.
* **`--replay` cannot carry a drain** (`bin/lab-session.py`, friction-115) — record the session fresh with
  `--drain` if the drain and the post-quarantine rows matter; a replay reproduces the requests, not the
  spool state.
* **`bin/gateway-reload.sh` is bash** — `python3 bin/gateway-reload.sh` is a `SyntaxError`; and on this
  host it needs `--pid var/deploy/gateway.pid --log var/deploy/gateway.log` because the gateway runs under
  `systemd-run`, not the shipped unit (friction-162, fixed in `e4365dba`).
* **The entry kept saying `DECLARED (awaiting measurement)` after the run.** `measure_text()` builds the
  `verify:` body from `probes/measured.json` + `probes/gateway-ab.json`, so the entry written *before* the
  A/B is stale afterwards and `bin/store-sync.py` calls it drift — the artefacts exist but the entry never
  re-read them. Re-run `gen_store_entry.py --write-store` after the A/B *before* committing, then again
  after anything the verify text quotes changes (`0fbf98be`).
* **The worktree was in sync and the exported clone was not** (`926f846c`). `bin/export-public.py` rewrites
  estate addresses (`10.20.0.226` → `10.20.0.226`), and shortening a string inside a folded scalar
  re-wraps the whole block, so the shipped entry and a render of the exported generator disagreed while
  the worktree agreed perfectly — the class `bin/store-sync.py` keeps six lanes in `DECLARED` for. The fix
  was to stop quoting the host in the entry: `arm_label()` names each arm by its image, the way
  `lab/exploits/CVE-2026-133146/manifest.json` does. Check an export before releasing, not only the
  worktree - export the tree (the script that does it is `export-public.py`, itself excluded from what
  the export publishes, which is why the corpus row cannot name it as `bin/export-public.py`) and run
  `bin/store-sync.py --repo <the exported tree>`.
* **Launching the gate with `nohup` fails `tests/unit/test_gateway_reload.py` twice** (friction-183) —
  `nohup` sets SIGHUP to `SIG_IGN`, and a non-interactive `bash -c` responder cannot install
  `trap … HUP` for a signal it inherited ignored, so the fake gateway never writes the `hup` file the test
  waits for; the suite takes 30.5 s and reports two failures, then passes in 0.9 s when run without
  `nohup`. Two release attempts were lost to it. Run the gate as `VENV=$PWD/.venv
  PYTHONS=$PWD/.venv/bin/python TIMEOUT=900 bin/check.sh --all` in the foreground, or background it with
  `setsid … &`, never `nohup`.

## Deploys from this worktree

```bash
sudo -n systemd-run --unit=fleet-filter-gateway --uid=operator \
    --property=WorkingDirectory=$PWD \
    --property=StandardOutput=append:$PWD/var/deploy/gateway.log \
    --property=StandardError=append:$PWD/var/deploy/gateway.log \
    /home/operator/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway \
    --policy $PWD/var/deploy/policy.toml                       # the unit is transient; var/ is gitignored
bin/render-topology.py --topology behind-lb-plain --host build01.lab \
    --backend http://10.20.0.226:8170 --trusted-proxy 127.0.0.1/32 --bind 127.0.0.1:8806 \
    --spool-dir var/deploy/spool --map var/deploy/quarantine.map \
    --source-commit <the commit that carries the entry> --out var/deploy/policy.toml
bash bin/gateway-reload.sh --pid var/deploy/gateway.pid --log var/deploy/gateway.log
journalctl -u fleet-filter-gateway -n 5 --no-pager             # the line the reload waited for
```

Five renders have been loaded from this worktree, and `lab/exploits/CVE-2026-146879/manifest.json`
records both:

| `--source-commit` | policy sha256 | reload answer |
| --- | --- | --- |
| `67aa1dea` (later rewritten as `f9a04f31` by the rebase) | `6b8e038d9d54f782cd5c8c6838ad7952da3f7ddd8a6839065cb83d0a4cb8199d` | `policy reload: unchanged (…)` — correct for a file the process had just been started from |
| `49bf7e00` (the head between the rebase and the amend) | `53b72a700dfca7d1275ffc28ecc5c27ce21c6a7183f7628bd5562e0d9880f345` | `policy reload ok: … sha256=6b8e038d… -> … sha256=53b72a70…` |
| `f9a04f31` (the entry before the store-sync fix) | `7db689a223804efb09b9b982acded3f2bd0f3b43af7934e1efec19ed54e69b83` | `policy reload ok: … sha256=53b72a70… -> … sha256=7db689a2…` |
| `0fbf98be` (the entry after the first store-sync fix) | `128bd895ce9e3512597f76ddf8a3eb41f04e58d64017275d6fe0cfbfec896352` | `policy reload ok: … sha256=7db689a2… -> … sha256=128bd895…` |
| `926f846c` (the entry as it now reads) | `feb905b684c3c001a502aa560715f83262844737729beb03f48d24f306892802` | `policy reload ok: … sha256=128bd895… -> … sha256=feb905b6…` |

The render must be made *after* the commit that carries the entry — and again after any rebase, because
the reload line quotes the file's hash and the `source_commit` line is the only thing tying the render to
a commit (`diff` the two renders with `generated_at`/`source_commit` removed and they are byte-identical,
which is the check that the rebase moved nothing else). A rebase is otherwise the quiet way a lane's
deployment record starts quoting a commit that no longer exists. Re-verify the control after the reload
rather than trusting the transition line:

```bash
curl -sS --interface 127.0.0.21 --path-as-is -H 'Authorization: Basic bWl0ZWw6bWl0ZWw=' \
    -o /dev/null -D - -w '%{http_code} %{time_total}s\n' http://127.0.0.1:8806/mca/Conferences
# 404 in 2.61s, X-Fleet-Filter-Deception: exploit-probe;drip_ms=2550;chunks=52
```

`bin/exploit-status.py CVE-2026-146879 --require-deploy` is what checks the record.

Run the gate the way `bin/release-cve.sh` does — `VENV=$PWD/.venv PYTHONS=$PWD/.venv/bin/python
TIMEOUT=900 bin/check.sh --all`. Run without `PYTHONS`, `bin/check.sh --all` adds `/usr/bin/python3` and
runs every suite twice, which is roughly twice as long (this lane's `tests/unit/test_export_policy.py`
alone is ~50 s per interpreter, because its `setUpClass` builds a real export with `bin/export-public.py`);
the run then looks like a hang from the inside and is only slow.
