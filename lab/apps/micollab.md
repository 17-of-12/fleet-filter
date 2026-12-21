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

## CVE-2026-146888 (`lab/micollab-146888`) — the command-injection lane

Same product, same component, a different bug and a different shape: `legid` on the AWV `vcs_call` CGI is
interpolated unquoted into a shell command, so the signature is a query prefix and the evidence is a delay.
This lane reuses the 146879 scaffolding deliberately (Containerfile with `ARG ARM`, generated arm specs,
`provision.sh`, `poc.py`, `gw-ab.py`) and diverges in the two places a second lane on the same app has to:
the served surface (the CGI's routes, not `/mca/`) and the fix model (two switches, not one credential).

### Where its victims live

| container | host | port | image | the two arm switches |
| --- | --- | --- | --- | --- |
| `ff-micollab-146888-vuln` | ff-apache02 (10.20.0.226) | 8172 | `localhost/ff-micollab-146888:10.3.0.18-vuln` @ `5893e34adf34e6d1171e76ae2311453029b12e38fe493438cbf41188955c2cd7` | `unauthenticated_hold_allowed: true`, `legid_escaping: false` |
| `ff-micollab-146888-patched` | ff-apache02 (10.20.0.226) | 8173 | `localhost/ff-micollab-146888:10.3.0.105-patched` @ `1c817b777816d653a3867f8391b167a8c7ee086aa7b3d28e08bc2b1945076709` | `unauthenticated_hold_allowed: false`, `legid_escaping: true` |

Ports come from `lab/micollab-146888/arms.tsv`, which — unlike the 146879 lane, where `arms.tsv` is the
generator's input — is *generated* by `build-vhost.py` from `gen_store_entry.py`'s `ARM_TABLE`, so the store
entry, the ledger's `victims[]` and `provision.sh`'s `podman run` line cannot be edited into disagreement.
8172/8173 are the pair after the 146879 lane's 8170/8171; `lab/manifest.json` carries both rows.

The two switches are the vendor fix as the advisory describes it: the 10.3.0.105 arm refuses an
unauthenticated `action=hold` with `code="1500" message="Signin cookies invalid"` *before* building any
command, and where it does build one it shell-quotes `legid`. Both arms serve the identical 22-row set, so a
patched arm that answered 404 where the vulnerable arm answers 200 could not be a control (an earlier draft
that narrowed the patched arm's rows was removed for exactly that reason).

### The exact commands that built it

```bash
# 1. app/routes.json + app/arms/{vuln,patched}.json + arms.tsv, rendered from the generator's tables
.venv/bin/python lab/micollab-146888/build-vhost.py          # --check refuses a tree that != the render

# 2. build both arms and start them (tar-over-ssh stage to /tmp/ff-micollab-146888-stage, then podman)
./lab/micollab-146888/provision.sh                           # run it WITHOUT a pipe: a piped run reports tail's exit
./lab/micollab-146888/provision.sh --build-only               # build only
SSH= RUNTIME=docker ./lab/micollab-146888/provision.sh        # build locally in seconds to validate the Containerfile

# 3. measure both arms -> probes/measured.json + probes/exploit-both.txt (78 probes, 0 differ from spec)
.venv/bin/python lab/micollab-146888/poc.py both \
    --vuln http://10.20.0.226:8172 --patched http://10.20.0.226:8173   # exits 0 only if both arms match

# 4. the gateway A/B (transient listeners 8872 with / 8873 without, stopped by the script itself)
.venv/bin/python lab/micollab-146888/gw-ab.py --repo . \
    --run data/lab/poc-runs/CVE-2026-146888-<TS> --backend http://10.20.0.226:8172 --direct

# 5. the store entry, then the ledger — the entry prints DECLARED until measured.json, gateway-ab.json and a
#    data/lab/poc-runs/CVE-2026-146888-* directory all exist, so render it after measuring, not before
.venv/bin/python lab/micollab-146888/gen_store_entry.py --write-store
.venv/bin/python lab/micollab-146888/gen_store_entry.py --check-sync
.venv/bin/python lab/micollab-146888/gen_store_entry.py --write-manifest --status blocked \
    --session data/lab/poc-runs/CVE-2026-146888-<TS> --session data/lab/sessions/cve-2026-146888-deploy-<TS> \
    --verification-file lab/micollab-146888/verification.json \
    --deployment-file lab/micollab-146888/deployment.json \
    --proof-file lab/micollab-146888/proof.json

# 6. deploy the listener and record it (the render must cite the commit that carries the entry)
.venv/bin/python bin/render-topology.py --topology behind-lb-plain --host build01.lab \
    --backend http://10.20.0.226:8172 --trusted-proxy 127.0.0.1/32 --bind 127.0.0.1:8806 \
    --spool-dir var/deploy/spool --map var/deploy/quarantine.map --source-commit <entry-commit> \
    --out var/deploy/policy.toml
sudo -n systemd-run --unit=fleet-filter-gateway --uid=operator --property=WorkingDirectory=$PWD \
    --property=StandardOutput=append:$PWD/var/deploy/gateway.log \
    --property=StandardError=append:$PWD/var/deploy/gateway.log \
    ~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway --policy $PWD/var/deploy/policy.toml
systemctl show -p MainPID --value fleet-filter-gateway.service > var/deploy/gateway.pid
bash bin/gateway-reload.sh --pid var/deploy/gateway.pid --log var/deploy/gateway.log
.venv/bin/python bin/lab-session.py --name cve-2026-146888-deploy-<TS> \
    --probes lab/micollab-146888/session-probes.json --url http://127.0.0.1:8806 \
    --policy var/deploy/policy.toml --gateway ~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway \
    --gateway-log var/deploy/gateway.log --spool var/deploy/spool --map var/deploy/quarantine.map \
    --db var/deploy/state.db --drain --no-victim-log
```

`gateway-reload.sh` is bash (`python3 bin/gateway-reload.sh` is a SyntaxError) and needs `--pid`/`--log`
whenever the gateway runs under `systemd-run` rather than as a foreground process (friction-162).

### The request that proved it, and the negative controls

`gen_store_entry.py` publishes `REFERENCE_REQUEST` — the one string `ref/poc.py` builds — and `provision.sh`,
`poc.py`, `gw-ab.py` and the entry's verify text all quote it instead of three near-variants:

```
GET /awcuser/cgi-bin/vcs_call?action=hold&calltype=conference&call_callid=4417&legid=%24%28sleep%201%29&suppress_signin=1
```

* vulnerable arm: `200` in **1.004 s**, `<vcs_call_response code="0" message="Success"/>`, and the body carries
  the command it built — `/usr/awc/tns/tpclient leg.hold 4417 $(sleep 1)` — whose execution *is* the 1 s.
* patched arm: `200` in **0.0015 s**, `code="1500" message="Signin cookies invalid"`, no command at all.
* the authenticated spelling of the same route (`awvsession=ff146888c0ffee`, `suppress_signin=0`), which the
  patched arm does serve, is the control that makes `legid_escaping` observable rather than decorative: the
  vuln arm hands tpclient `… 4417 4472` (expanded), the patched arm hands it `… 4417 '$(echo 4472)'` (quoted).
* the `vcs%5fcall` spelling is a second declared route, not a cute alias — the gateway folds escapes rather
  than decoding them, so a signature that declares only `vcs_call` misses the request the PoC sends.
* negative controls on the victim: the `404` catch-all (`/nope`), the honest `legid=1` / `legid=27` rows, and
  the static `/`, `/awv/`, `/awv/index.html`, `/awcuser/`, `/awcuser/cgi-bin/` rows, all identical on both
  arms; in the A/B those five are the rows the with-arm still proxies.

What the advisory and the image both leave out, and the lane therefore declares rather than discovers:
`/usr/awc/tns/tpclient` (the Containerfile installs a stub that prints its argv, so `--execute` verifies a
real `/bin/sh` run instead of trusting a model), the AWV session cookie *name* (derived from the 146879
lane's `mitel:mitel` precedent and kept out of the signature for that reason), the parameter order of
`vcs_call` (taken from `ref/poc.py`'s `build_url`), and a live `call_callid` (4417 declared valid, 9999
declared invalid — the `AC:H` half of the CVSS vector, modelled as a row rather than as a caveat).

### Walls that looked like the bug and were not

1. **The `Containerfile` ended with `--serve 8080`, copied from the 146879 app.** This lane's
   `vcsserver.py` defines `--port`, not `--serve`: the container exited at start with
   `error: unrecognized arguments: --serve 8080` and `provision.sh`'s `wait_for` reported only
   "nothing listening on 8172". Cross-lane copies inherit the sibling's CLI; diff the `argparse` block too.
2. **The shell model was not portable between runtimes.** `--execute` passed on the worker host's docker copy
   of `python:3.12-alpine` and failed the *podman* build on ff-apache02: the same tag prints
   `groups=0(root),0(root),1(bin),…` under docker and `groups=0(root),1(bin),…` under podman, and the spec had
   predicted one `id` line. Declaring a payload means predicting its stdout, so the id-expanding payloads came
   out of the table (`$(echo 4472)` replaced `$(id)` in the authenticated family) and the file written by
   `$(id > /tmp/ff-146888)` carries the container's real identity.
3. **`handler._respond` normalised the path before the row lookup** (`posixpath.normpath('/awv/')` is
   `/awv`), so every trailing-slash route served the catch-all 404 while `--self-test` and `--execute` stayed
   green — the same shape as the 146879 `501` wall: the offline modes call `answer()` directly and never touch
   a path. A second, smaller version of it lived in `find_row`, which indexed only *raw* declared queries, so
   the row declared `legid=$(id>%2Ftmp%2Fff-146888)` was unreachable from its own decoded spelling (fixed by
   `row_index()`, which indexes raw and normalised forms with the raw spelling winning).
4. **`poc.py`'s own escaping produced 68 of 78 "DIFFERS-FROM-SPEC"** while the lane's data was consistent:
   `http.client` refuses a raw space, and the first escape set percent-encoded the underscores in `vcs_call`
   and `call_callid`, so every probe asked for a route the arm does not declare and got the 404 body. The fix
   was in the probe (`WIRE_SAFE` = RFC 3986 unreserved + the sub-delims a request target carries), not in the
   generator — which is the reason `poc.py` records both the declared target and the bytes actually sent.
5. **A failed remote build leaves `provision.log` holding only its header**: `build()` captures the ssh output
   and `set -e` aborts before the append, and `./provision.sh 2>&1 | tail -25` reports *tail's* exit status.
   Run it with a redirect (`> /tmp/provision-run.log`) or check `$?` before reading the log.
6. **`timeout … lab/micollab-146888/gw-ab.py` exited 126 `Permission denied`** — written without the execute
   bit the sibling lanes' scripts carry. Mode is part of a lane's files; `chmod +x` before the first run.
7. **`bin/check.sh --all` carries one failure this branch did not cause**:
   `tests/unit/test_docstrings.py::TheRepository::test_main_reports_the_counts_and_exits_zero` fails on
   `tests/unit/test_recut_squash.py:191`'s docstring in the main checkout too, so it is inherited from the
   branch base `c75d5305` and fixing it is an unrelated one-line change, not lane work.
8. **Eight positive fixtures the store's validator cannot read** (`bf03a76c`).
   `tests/unit/test_signatures.py` accepts a fixture as a bare URI only when it has no space, and otherwise
   parses it as an Apache log line — whose `uri` group also stops at the first space — so every row declared
   in decoded form (`legid=$(sleep 1)`, `legid=$(echo 4472)`) came back "input is neither a bare URI/header
   nor a parseable log line", and four more failures were the injection variant's `log_positive` list, which
   held its `gateway_prefixes`: a prefix is what the gateway compares, not a string its `uri_regex` accepts
   (`/awcuser/cgi-bin/vcs_call?` cannot fullmatch a regex that requires an `action` and a `legid`).
   `bin/store-sync.py --check-sync` and `bin/exploit-status.py` were both green while this was broken, because
   they compare the render against the generator and the fixtures against the regex — neither checks the
   fixture *grammar*. `lab/dlink-151073` is the precedent: it ships `x%60uname%20-a%60` beside `x$(id)` and
   never a literal `$(uname -a)`, and neither sibling URI variant declares a `log_positive` at all.

### Deploys from this worktree

| render | policy sha256 | listener | reload line |
| --- | --- | --- | --- |
| `7b3483ed` → `var/deploy/policy.toml` | `8f33de8503480d5ba089b00b5da61461d471fd8443c4b11402c4f0eaadd4f120` | `127.0.0.1:8806` → `http://10.20.0.226:8172` | `gateway-reload: confirmed: policy reload: unchanged (… sha256=8f33de85…)`, pid 1945239 |
| `bf03a76c` → `var/deploy/policy.toml` | `8d3f648ed98f9c92faf7ac749cf7db1dc390f871309810feea1d346306742879` | `127.0.0.1:8806` → `http://10.20.0.226:8172` | `gateway-reload: confirmed: policy reload ok: (… sha256=8f33de85…) -> (… sha256=8d3f648e…)`, pid 1945239 |
| A/B with (`--only CVE-2026-146888`) | `cb151b0493e8ad2b…` (detection `2c786fab1e0178ed…`) | `127.0.0.1:8872` | transient, stopped by `gw-ab.py` |
| A/B without (`--exclude CVE-2026-146888`) | `e4049d8b28c26303…` (detection `d66d3c6753308ad2…`) | `127.0.0.1:8873` | transient, stopped by `gw-ab.py` |

The shared 8806 listener was this worktree-family's unit for 146879 (`67aa1dea`…`926f846c`, tabulated above);
that unit was gone when this lane started, so the journal shows the 146879 unit stopped 19:09:36 and this one
started in its place. Cite the commit that carries the *entry* in `--source-commit`, not the record's own
head: amending the record moves its hash and invalidates the render it names.

## CVE-2026-155111 (`lab/micollab-155111`) — the insecure-default lane

The third accepted MISA-2026-0015 finding is not a route bug and not a credential: the AWV web server
publishes the content sitting in its `userfiles` staging directory to anyone, with no authentication, on a
build where every authenticated page demands one. The lane shape is the 146879 shape (Containerfile with
`ARG ARM`, arm specs generated from the store entry, `provision.sh`, `poc.py`, `gw-ab.py`); the arm switch is
`anonymous_userfiles_read`, and the finding is observable as one fact rather than two behaviours — the same
path answers 200 anonymously on the vuln arm and 401 anonymously / 200 with the deployment credential on the
patched arm.

### Where its victims live

| container | host | port | image | the arm switch |
| --- | --- | --- | --- | --- |
| `ff-micollab-155111-vuln` | ff-apache02 (10.20.0.226) | 8178 | `localhost/ff-micollab-155111:10.3.0.18-vuln` @ `923dbe4c985c542d2b5144c2f9ac34a5642fde8c59dda5903b82eb15f1373da4` | `anonymous_userfiles_read: true` |
| `ff-micollab-155111-patched` | ff-apache02 (10.20.0.226) | 8179 | `localhost/ff-micollab-155111:10.3.0.105-patched` @ `e0db2593b33a94d8231bd5eec0394129e58c46beabf3346a5ee7ea7509f38cfe` | `anonymous_userfiles_read: false` |

8178/8179 is the next free pair on ff-apache02 after 151070's 8163/8164, 151113's 8165 and 133146's
8168/8169; `lab/manifest.json` carries both rows and `arms.tsv` is generated from `gen_store_entry.ARM_TABLE`
as on 146888. The container also has to *create* the web-server account before any `RUN` —
`addgroup -g 500 www`, `adduser -D -u 500 -G www -s /sbin/nologin www`, `COPY --chown=www:www app /app`,
`USER www` — so that the build-time `--execute` runs as uid 500 and the `id` line the patched arm models is
measured rather than asserted. The 146879 lane ran its container as root and so recorded `uid=0(root)` while
claiming `uid=500(www)`; that fidelity gap is closed here and the 146879 lane still carries it.

### The exact commands that built it

```bash
# 1. app/routes.json + app/arms/{vuln,patched}.json + arms.tsv + app/userfiles/*, rendered from the generator
.venv/bin/python lab/micollab-155111/build-vhost.py            # --check refuses a tree that != the render

# 2. build both arms and start them (tar-over-ssh stage to /tmp/ff-micollab-155111-stage, then podman)
./lab/micollab-155111/provision.sh                              # the build output is appended to provision.log
./lab/micollab-155111/provision.sh --build-only                 # one arm: --vuln-only / --patched-only

# 3. measure both arms -> probes/measured.json (+ --out transcript), 23 rows: 17 routes + the 6 negatives
.venv/bin/python lab/micollab-155111/poc.py both --vuln http://10.20.0.226:8178 \
    --patched http://10.20.0.226:8179 --out /tmp/ff-155111-session.txt   # then copy into the run directory

# 4. the gateway A/B (transient listeners 8878 with / 8879 without, both fronting the VULNERABLE victim)
.venv/bin/python lab/micollab-155111/gw-ab.py --repo . --run data/lab/poc-runs/CVE-2026-155111-<TS> \
    --backend http://10.20.0.226:8178 --direct

# 5. the store entry, then the ledger — the entry prints DECLARED until measured.json, gateway-ab.json and a
#    data/lab/poc-runs/CVE-2026-155111-* directory all exist, so measure first and render the entry last
.venv/bin/python lab/micollab-155111/gen_store_entry.py --write-store && .venv/bin/python \
    lab/micollab-155111/gen_store_entry.py --check-sync
.venv/bin/python lab/micollab-155111/gen_store_entry.py --write-manifest --status blocked \
    --session data/lab/poc-runs/CVE-2026-155111-<TS> --session data/lab/sessions/cve-2026-155111-deploy-<TS> \
    --verification-file lab/micollab-155111/verification.json \
    --deployment-file lab/micollab-155111/deployment.json \
    --proof-file lab/micollab-155111/proof.json --corrections-file lab/micollab-155111/corrections.json

# 6. deploy the listener and record it (the render cites the commit that carries the entry)
bin/render-topology.py --topology behind-lb-plain --host build01.lab \
    --backend http://10.20.0.226:8178 --trusted-proxy 127.0.0.1/32 --bind 127.0.0.1:8806 \
    --spool-dir var/deploy/spool --map var/deploy/quarantine.map --source-commit <entry-commit> \
    --out var/deploy/policy.toml
sudo -n systemd-run --unit=fleet-filter-gateway --uid=operator --property=WorkingDirectory=$PWD \
    --property=StandardOutput=append:$PWD/var/deploy/gateway.log \
    --property=StandardError=append:$PWD/var/deploy/gateway.log \
    ~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway --policy $PWD/var/deploy/policy.toml
systemctl show -p MainPID --value fleet-filter-gateway.service > var/deploy/gateway.pid
bash bin/gateway-reload.sh --pid var/deploy/gateway.pid --log var/deploy/gateway.log
.venv/bin/python bin/lab-session.py --name cve-2026-155111-deploy-<TS> \
    --probes lab/micollab-155111/session-probes.json --url http://127.0.0.1:8806 \
    --policy var/deploy/policy.toml --gateway ~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway \
    --gateway-log var/deploy/gateway.log --spool var/deploy/spool --map var/deploy/quarantine.map \
    --db var/deploy/state.db --drain --no-victim-log
```

| render | policy sha256 | listener | reload line |
| --- | --- | --- | --- |
| `e97b7dee` → `var/deploy/policy.toml` | `ee76c8c16cd2cdd7c770881b24ad886eefdb6221454300de2772ae8e5d229a48` (detection `08e7f5166862f8dd…`, store `76c2962a21959161…`) | `127.0.0.1:8806` → `http://10.20.0.226:8178` | `gateway-reload: confirmed: policy reload: unchanged (… sha256=ee76c8c1…)`, pid 346049 |
| A/B with (`--only CVE-2026-155111`) | `52afd384a0b1062b…` (detection `08e7f5166862f8dd…`) | `127.0.0.1:8878` | transient, stopped by `gw-ab.py` |
| A/B without (`--exclude CVE-2026-155111`) | `1bd7f94ee41580f9…` (detection `48cf88b9c65de088…`) | `127.0.0.1:8879` | transient, stopped by `gw-ab.py` |

The 8806 unit before this one belonged to the CVE-2026-133146 worktree (stopped 10:27:34); a fresh worktree
has no `var/` at all, and `bin/render-topology.py` does **not** create a missing `--map`, so
`mkdir -p var/deploy/spool && touch var/deploy/quarantine.map` is part of the deploy, not an afterthought.

**The three *shipped* topology files are a second, different render.** Step 6 writes `var/deploy/policy.toml`
for the host that actually listens; `deploy/topologies/<topology>/policy.toml` is the committed example, and
it is rendered from the inputs `tests/unit/test_topologies.py` declares in `EXAMPLE_INPUTS` with backend
`http://127.0.0.1:8080` - the same call the test makes, which is why the test passes on it:

```bash
# edge-tls
.venv/bin/python bin/render-topology.py --topology edge-tls --host gateway.example.edu \
    --backend http://127.0.0.1:8080 --cert /etc/fleet-filter/tls/gateway.crt \
    --key /etc/fleet-filter/tls/gateway.key --source-commit <entry-commit> \
    --out deploy/topologies/edge-tls/policy.toml
# behind-lb-plain  (no cert, two trusted proxies)
.venv/bin/python bin/render-topology.py --topology behind-lb-plain --host origin.example.edu \
    --backend http://127.0.0.1:8080 --trusted-proxy 10.0.0.0/8 --trusted-proxy 10.30.0.0/16 \
    --source-commit <entry-commit> --out deploy/topologies/behind-lb-plain/policy.toml
# behind-lb-tls  (pool cert, one trusted proxy)
.venv/bin/python bin/render-topology.py --topology behind-lb-tls --host origin.example.edu \
    --backend http://127.0.0.1:8080 --cert /etc/fleet-filter/tls/pool.crt \
    --key /etc/fleet-filter/tls/pool.key --trusted-proxy 10.0.0.0/8 \
    --source-commit <entry-commit> --out deploy/topologies/behind-lb-tls/policy.toml
```

Passing `--spool-dir var/deploy/spool --map var/deploy/quarantine.map` here instead of omitting them
writes `map = "var/deploy/quarantine.map"` into a committed file that should carry the default
`/etc/fleet-filter/quarantine.map`, and that single line is the difference between a render of the
topology and a render of one worktree. Verified by rendering over the committed files and diffing with
`generated_at`/`source_commit` stripped: byte-identical.

A generated file like this cannot be merged by hand when two branches re-render it from different stores -
`git checkout --ours` drops one CVE's routes and `--theirs` drops the other's. Render it from the merged
store (the store itself almost always auto-merges, since each CVE writes its own block). That is how the
three files were resolved at this lane's rebase onto `f658ce08`, and it is the only answer that keeps both.

### The request that proved it, and the negative control

`poc.py` does not send one request, it sends three, because for an insecure default the pairing *is* the
finding — one response cannot distinguish "no access control" from "no file":

```
GET /awv/                      -> 200 (the origin is alive, and the same body both arms serve)
GET /awv/userfiles/x.aspx      -> 200 on the vuln arm, and its body carries
                                 'content: /awv/userfiles/x.aspx' + 'executed as: uid=500(www) gid=500(www) groups=500(www)'
GET /awv/userfiles/x.aspx      -> with 'Authorization: Basic bWl0ZWw6bWl0ZWw=' the same 200 and the same body;
   on the patched arm the anonymous request is 401
   '<html><head><title>Unauthorized</title>…401 - Unauthorized: Access is denied due to invalid credentials.'
   with 'WWW-Authenticate: Basic realm="MiCollab AWV"', and only the credentialed request returns that 200.
```

The six negative fixtures are as much a part of the claim as the staged rows: `/mca/Conferences` and `/mca/`
(CVE-2026-146879's surface, which this entry does not claim), `/awcuser/cgi-bin/vcs_call` (CVE-2026-146888's),
an honest `/favicon.ico`, and the prefix pair `/awv/userfilesx` / `/awv/user` that pins the rule to the folder
rather than to a prefix. They are not served by the app, so `poc.py`'s `store_rows()` adds them from the
rendered entry's `tests.negative` — otherwise a recorded session would measure only what the app happens to
serve, and the entry's own claims would go unverified. All six answer 404 on both arms.

### Walls that looked like the bug and were not

1. **The staged page's body was its script source** (`6c79999f`). A `kind: staged` page holds a `/bin/sh`
   script; the image's build-time `--execute` runs it and compares the real stdout to the row, and the first
   build failed there because the row recorded the script text as the body. A page now carries `script` (the
   source installed to disk) and `body` (the modelled `echo` output the generator computes with
   `awvserver.model_stdout`), and `page_body(execute=False)` returns the *output*. Cite the output as the
   served body; the source is what the file on disk is.
2. **A relative `staged_dir` resolved differently on the first render than on the second** — the earlier
   `script_file()` joined the module directory only if the subdirectory already existed, so the first render
   recorded `/bin/sh app/userfiles/x.aspx` and the next recorded the absolute path, and `build-vhost.py
   --check` failed immediately after a successful write. It now joins unconditionally; the consequence is that
   the arm rows carry absolute workstation paths, which `bin/export-public.py` rewrites and the store does
   not quote.
3. **`page_for()` normalised away the declared spelling.** The entry declares `/awv/userfiles/` and the app
   keying normalised it to `/awv/userfiles`, so the declared path had no row. Key by the literal request
   target (the same rule that keeps `/awv/userfiles/x%2easpx` its own row — friction-161) and let the
   generator emit the two spellings as two rows.
4. **`staged_path` joined twice** on the rows for the directory listing, producing
   `userfiles/userfiles/default.aspx` in the `content:` line.
5. **`avvs`/`Awvs` typos in the first copy of the generator** survived until a grep pass — the lane inherited
   the name from the 146879 file it was adapted from, and a victim that calls itself something else in its own
   `Server` header is a different product.
6. **A `bash -n` clean `provision.sh` still lost a failed build's error text**: `out=$(ssh …)` under `set -e`
   aborts before the `provision.log` append, and `./provision.sh 2>&1 | tail -25` reports *tail's* status — the
   same class as 146888's finding. Both build branches now capture with `|| status=$?` and log an
   `## exit status N` line plus the output.
7. **The ssh branch's credential probe was wrong while the socket was right**: the remote command embedded
   `Authorization: Basic bWl0ZWw6bWl0ZWw=` unquoted, so the space split it into stray curl arguments and the
   patched arm's credentialed probe printed 401 although the socket answers 200. The 146879 provision line
   single-quotes the value; that lane's output cannot be cited as evidence until it does.
8. **`/awv/userfilesx` answered inline in the A/B and the harness called it a mismatch.** The gateway enforces
   the declared literal *prefixes* and pins no regex engine, so `/awv/userfiles` matches it even though the
   variant's anchored `uri_regex` refuses it. That over-match is written in the variant note as an accepted
   cost, so the correct fix was the generator (`gen_store_entry.py` adds it to `tests.negative` **and** to
   `gateway_prefixes`), not a quieter harness.
9. **The tier-[2] surface variant is log-only.** `bin/render-gateway-detection.py` inline-enforces only
   variants whose tier list includes tier 1, so the seven `app_surface` rows proxy on both arms by design —
   the with-arm's inline count comes from the staged variant alone.
10. **Measure, then render the entry, then commit — in that order.** The entry's MEASURED text quotes
    `probes/measured.json`'s own `started` stamp, so re-running `poc.py` after `--write-store` invalidates the
    entry and forces another render.
11. **`bin/exploit-status.py` exits 1 while a required row is MISSING**, so `… && git commit` silently skips
    the commit; run it as its own command.
