# Ping Access Manager (PingAM) — runbook

PingAM has no container image. The product is installed as an RPM/VM appliance (the ForgeOps
deployments run the same binary), so for CVE-2026-133146 there is nothing to `podman run` and no
fixed release to put on the other side of the pair: the aggregate record's `fixed_version` field is
null, and the reference's affected ranges end at 8.0.2 and 8.1.1 without naming what replaces them.
Everything below is what the lab built instead, and what each arm can and cannot prove.

Related: `lab/exploits/CVE-2026-133146/manifest.json` (the ledger entry), `lab/pingam-133146/` (the
lane directory), `docs/EXPLOIT-CORPUS.md` (the corpus section).

## Where the victims live

| container | host | port | image | arm |
| --- | --- | --- | --- | --- |
| `ff-pingam-133146-vuln` | ff-apache02 (10.20.0.226) | 8168 | `localhost/ff-pingam-133146:8.1.1-vuln` @ `sha256:6ac55805…61a02ac` | `reserved_name_check: false` |
| `ff-pingam-133146-patched` | ff-apache02 (10.20.0.226) | 8169 | `localhost/ff-pingam-133146:8.1.2-patched` @ `sha256:5ca11384…4a9df7c` | `reserved_name_check: true` |

One Containerfile, one `ARM` build arg, and arm specs generated from the store entry — the pattern
`lab/dlink-151073` and `lab/asaftd-131524` use when the vulnerable thing is a program that cannot be
installed here. `lab/pingam-133146/arms.tsv` is the single source for the port/image/tag facts that
`provision.sh`, `build-vhost.py` and `gen_store_entry.py` all read, for the reason friction-159 gives
(artefacts of one lane describing different victims). The `8.1.2` string on the patched arm is
**inferred** — see Walls — and the ledger entry says so rather than implying a release exists.

The reason this lane is a Python app victim and not the `lab/apim-139934` nginx pattern is that the
evidence here is the *response body* plus a state change (a username now exists in the identity
store): nginx cannot validate a username out of a POST body without lua/njs, and a static vhost
cannot show the escalation, only a status code. `app/amserver.py` keeps an identity store, so the
same anonymous caller can read back what the registration created.

## The exact commands that built it

```bash
# 1. app/ (routes.json + arms/{vuln,patched}.json) generated from the store entry, then verified
.venv/bin/python lab/pingam-133146/build-vhost.py --check      # refuses if the tree != the render

# 2. both images built and both containers started on ff-apache02 (ssh + podman); writes provision.log
cd lab/pingam-133146 && ./provision.sh                          # --build-only builds without restart

# 3. measure both arms -> probes/measured.json, the file the store entry quotes its shas from
.venv/bin/python lab/pingam-133146/poc.py both \
    --vuln http://10.20.0.226:8168 --patched http://10.20.0.226:8169 \
    --json lab/pingam-133146/probes/measured.json
# order matters: gen_store_entry quotes the measurement, so --write-store AFTER this, not before

# 4. the store entry and the ledger manifest from that measurement
.venv/bin/python lab/pingam-133146/gen_store_entry.py --write-store
.venv/bin/python lab/pingam-133146/gen_store_entry.py --check-sync
.venv/bin/python lab/pingam-133146/gen_store_entry.py --write-manifest --status blocked \
    --session data/lab/poc-runs/CVE-2026-133146-<TS> \
    --verification-file lab/pingam-133146/probes/verification.json \
    --proof-file lab/pingam-133146/probes/proof.json

# 5. the gateway A/B (its own two listeners, 8836 with / 8835 without; stops them itself)
.venv/bin/python lab/pingam-133146/gw-ab.py --run data/lab/poc-runs/CVE-2026-133146-<TS> \
    --backend http://10.20.0.226:8168 --direct
```

## The request that proved it, and the negative control

The vendor's own shape (docs.pingidentity.com/pingam/8.1: a self-service journey is fetched, then
submitted with `?_action=submitRequirements`), which the reference scanner never resolves and never
sends — and never can, because it only grades versions, as its README states — is two requests. Both
appear in each mount spelling the product answers (`/am/json/realms/root/...` and `/json/...`):

```
POST /am/json/realms/root/selfservice/userRegistration?_action=submitRequirements
     {"userName":"amadmin", ...}
  vuln    200 {"state":"existing-identity-registered","status":{"success":true},"tag":"end",
               "type":"selfRegistration","userName":"amadmin","uuid":"12da9c2c-8376-…"}   sha a8fc70d9d461df39
  patched 400 {"code":400,"message":"The user name amadmin is reserved.","reason":"Bad Request"}   sha 98b9129b1662b635
```

`amadmin` is the reserved name, so the two answers are the whole claim: the vulnerable arm hands an
unauthenticated caller an identity that already existed, the patched arm refuses the name. The
negative control is the pair's *benign* traffic — `GET /am/json/realms/root/users?_queryFilter=*`
(`am-users(4)`, sha `75fa50c5a2fa4be9` on both arms), the requirements GET and the login redirect all
answer identically on both arms, so the difference is attributable to the fix rather than to a dead
container. The A/B records the same shape from the gateway's side: with the entry installed, 8 of 29
probes answered inline and every one of them is a declared positive fixture (`mismatch: []`); with the
entry excluded, 0 inline and all 29 proxied.

## The response profile and the gateway's view

`slow_404_app_shaped` (drip 2550 ms, 52 chunks) is what the entry's inline answers use, so an
answered probe costs the same as the app's own 404. `apache_inline` is emitted as a *string* —
`RewriteCond %{REQUEST_URI} <regex>` plus the `RewriteRule` — not a mapping (friction fixed in this
lane: `render-gateway-detection.py` reads the field as text), and its regex is the same one
`match.uri_regex` uses, computed once by `gen_store_entry.uri_regex_for()`.

The query string is part of what the gateway matches (the `wp2shell` precedent in the store), so the
action has to live inside `uri_regex` — a signature for `/am/json/realms/root/selfservice/userRegistration`
without `?_action=submitRequirements` would not match the request that actually registers someone.
`bin/render-signature-rules.py` still reports this entry's variants as *not expressible* for the
apache24 backend ("uri_regex combined with other fields needs both PCRE and an expression") — the same
answer apim and CVE-2026-63030 get, so the gateway, not mod_rewrite, is the enforcement point here.

## Walls that looked like the bug and were not

* **`IMAGE_${arm}=$(…)` is not an assignment** (friction-178). Bash only accepts `name=value` when
  `name` is literal; the two-arm loop form died as `bash: IMAGE_vuln=tagged: command not found`,
  exit 127. `printf -v "IMAGE_$arm" '%s' "$(…)"` is the portable form. Lanes that hard-code their two
  images (`lab/apim-139934/provision.sh`) never hit it, so nothing in the tree documented it.
* **`gen_store_entry.variant_requests()` calls the field `body`; `app/routes.json` calls it
  `request_body`** (friction-179). A harness that reads the committed artefact sends an empty body and
  every registration POST answers `400 No user name was supplied.` — while exiting 0. The vuln matrix
  then looks exactly like a patched arm. Same class as the `liveness.py` rule: an exit code is not an
  observation.
* **The app is stateful, so measuring twice is not the same measurement.** The first POST for
  `admin` answers `am-created(admin)`; every later one answers `am-replay(admin)`, with a different
  sha. A re-measure therefore rewrites `probes/measured.json` (and with it the store entry's quoted
  shas) unless the container is recreated first. `data/lab/poc-runs/CVE-2026-133146-20261220T103808Z`
  and `-20261220T104822Z` are two measurements of the same victim pair for exactly this reason, and
  the ledger cites the later one.
* **`GET /` answers 302 with no body.** That is the login redirect, and it is the correct answer — a
  harness that treats an empty body as a failure will report the victim as broken.
* **The version trap.** `7.5.4`/`7.5.5` are PingIDM builds carrying a different advisory
  (CVE-2026-80325/CVE-2026-80326), not a PingAM fix, and the reference's README documents the trap;
  `fixed_version` is null, so `8.1.2` on the patched image tag is a label for the *behaviour*, not a
  claimed release. Say that in the entry instead of letting a table imply it.
* **Two reference URLs in the queue item are dead** (both `docs.pingidentity.com/bundle/…` pages now
  render "Page Moved or Not Found"); the entry cites the surviving `/pingam/8.1` tree plus its own
  measured artefacts rather than a link that 404s.
* **`bin/gateway-reload.sh` is bash** — `python3 bin/gateway-reload.sh` exits with a SyntaxError
  (already recorded for the php lane, and it still catches people).
* **A build log that is `| tail -3` is not an artefact.** `provision.sh` used to discard everything but
  the last three lines of the image build; the ledger cites `provision.log` for image ids, so the
  script now writes the full output and echoes only the tail.
* **`gen_store_entry.build_manifest()` gave both victims the *patched* arm's `source_sha256`.** The
  victims loop read `spec_path` from the loop above it, which ends on `patched.json`, so the vuln victim
  was recorded with the wrong source hash — and nothing noticed until a `ruff` fix changed `app_sha256`
  and forced a regeneration, at which point the value moved and the mismatch became visible. Any lane
  field derived from a loop variable has to be re-derived inside the loop that uses it; check the
  generated manifest's hashes against `sha256sum app/arms/*.json` once, by hand.
* **`.venv/bin/ruff check .` before `bin/release-cve.sh`.** The first release attempt passed the
  checklist, `exploit-regress`, `exploit-upstream`, every python suite, and then died at the gate's
  `python: ruff check` step on three findings in the lane's own files (W291 trailing space in
  `app/amserver.py`, F401 unused `base64` in `poc.py`, E741 `l` in `gen_store_entry.py`) — 15 minutes of
  gate to learn a two-minute lint. Worse, touching `app/amserver.py` moves `app_sha256`, which changes
  `app/routes.json` and `app/arms/*.json`, which invalidates the built images and the hashes in the
  manifest: so a lint fix costs a full re-provision, re-measure, re-render and reload, not a commit.

## Deploys from this worktree

```bash
bin/render-topology.py --topology behind-lb-plain --host build01.lab \
    --backend http://10.20.0.226:8168 --trusted-proxy 127.0.0.1/32 --bind 127.0.0.1:8806 \
    --spool-dir var/deploy/spool --map var/deploy/quarantine.map \
    --source-commit <the commit that carries the entry> --out var/deploy/policy.toml
bin/gateway-reload.sh --pid var/deploy/gateway.pid --log var/deploy/gateway.log   # bash, not python
journalctl -u fleet-filter-gateway -n 5 --no-pager                                 # the reload line
```

Two policies have been loaded on this listener, and both are in the record:
`sha256=7424eae5221bffec…` (`--source-commit 6754dd55`, answered `policy reload: unchanged`) and
`sha256=5ec4c939a3ea9f24…` (`--source-commit 13b8ee78`, answered `policy reload ok: …
sha256=7424eae5… -> … sha256=5ec4c939…`). Render with `--source-commit $(git rev-parse --short HEAD)`
*after* committing, not before: the sha the reload line quotes has to be the sha of the file the commit
carries, and a policy rendered from an uncommitted tree is the thing reviewers then cannot reproduce.

The A/B harness's listeners (8836/8835) are transient; if one is left behind, `bin/gateway-stop.sh
--port 8836`. The deployment record the ledger wants — `host`, `at`, `reload_confirmed`, `verified_by`
— goes in `lab/exploits/CVE-2026-133146/manifest.json` under `deployment`, and
`bin/exploit-status.py CVE-2026-133146 --require-deploy` is what checks it.
