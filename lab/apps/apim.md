# Azure API Management (Classic) — the lab's first non-packaged Microsoft victim

The lab knows this product through **CVE-2026-139934** (MSRC 2026-Dec, CVSS 3.1 9.8
`AV:N/AC:L/PR:N/UI:N`, CWE-863 *Incorrect Authorization*, CISA KEV 2026-12-04, EPSS 0.015, marked
exploited in the MSRC record itself): *"Incorrect authorization in Azure API Management allows an
unauthorized attacker to elevate privileges over a network."* The affected product is APIM on the
**Classic** tiers (Developer/Basic/Standard/Premium); the v2 and Consumption tiers are not affected.
Nothing about it is in `config/estate.yaml` (which lists apache, php, wordpress, openssl) and, like
CVE-2026-87887, **no source publishes the triggering request** — so this file records what was
derived instead of what was downloaded.

Lab record: `lab/exploits/CVE-2026-139934/manifest.json`. Store entry: `CVE-2026-139934` in
`controller/signatures/signatures.yaml` (3 variants, 48 path spellings). Lab code:
`lab/apim-139934/` (README there explains the derivation). Corpus write-up: `docs/EXPLOIT-CORPUS.md`,
"CVE-2026-139934: the surface Microsoft documents instead of the request it didn't".

## Where the victims live

| container | host | port | image | role |
|---|---|---|---|---|
| `ff-apim-139934` | ff-apache02 (10.20.0.226) | 8120 | `localhost/ff-apim-139934:1.0.0-vuln` | answers every declared path without asking who sent it; the A/B and the deploy evidence were recorded against this one |
| `ff-apim-139934-patched` | ff-apache02 | 8121 | `localhost/ff-apim-139934:1.0.0-patched` | same route set, every location requires `Authorization:` and answers 401 without it |

8120/8121 are the next free ports in ff-apache02's allocation (8090–8119 were taken; 8118/8119 were
CVE-2026-87887's). The worktree's deployed policy (`var/deploy/policy.toml`) points
`default_backend` at `http://10.20.0.226:8120` — the per-CVE pattern (132165 → 8104, 136716 →
8106, 133469 → 8108, 129243 → 8116, 87887 → 8118). A/B listeners on this host were 8820/8821
(transient, started and stopped by `gw-ab.py`); the shared listener is 127.0.0.1:8806.

## The exact commands that built it

```bash
cd lab/apim-139934
./provision.sh                                  # → tmp/conf.d/{vuln,patched}.conf, both images, both containers
```

`provision.sh` defaults to `SSH=operator@10.20.0.226` with `sudo -n podman`, because that is where
`lab/manifest.json` allocates victim ports. What it runs there, expanded (ff-apache02 has **podman
and no rsync**, so the context ships as a tar — the same shape `lab/apps/acronis.md` documents):

```bash
tar -C lab/apim-139934/tmp -cf - . \
  | ssh -i ~/.ssh/fleet_dispatch_key -o StrictHostKeyChecking=no operator@10.20.0.226 \
      'sudo -n rm -rf build-ff-apim-139934 && sudo -n mkdir -p build-ff-apim-139934 \
       && sudo -n tar -C build-ff-apim-139934 -xf -'
for arm in vuln patched; do
  ssh -i ~/.ssh/fleet_dispatch_key operator@10.20.0.226 \
    "cd build-ff-apim-139934 && sudo -n podman build --build-arg ARM=$arm \
       -t localhost/ff-apim-139934:1.0.0-$arm ."
done
ssh -i ~/.ssh/fleet_dispatch_key operator@10.20.0.226 \
  'sudo -n podman run -d --name ff-apim-139934 -p 8120:80        localhost/ff-apim-139934:1.0.0-vuln;
   sudo -n podman run -d --name ff-apim-139934-patched -p 8121:80 localhost/ff-apim-139934:1.0.0-patched'
```

Base image: `docker.io/library/nginx:alpine` (the Containerfile's `BASE_IMAGE` arg; the digest the
build resolved to is recorded in the manifest, not in the file — the vendored-tag rule). The build
itself is the check that the config is the generated one:

```
RUN nginx -t -c /etc/nginx/nginx.conf \
 && test "$(grep -c 'location = ' /etc/nginx/nginx.conf)" -eq 48
```

## What the advisory assumes that nothing ships

The advisory assumes a *resource*: an APIM instance with a subscription id, a resource group and a
service name, addressed as
`/subscriptions/{guid}/resourceGroups/{rg}/providers/Microsoft.ApiManagement/service/{name}/…`.
There is no artefact for "APIM Classic before the fix" — the fix was server-side in a managed
service, so unlike Acronis (a downloadable .deb) or Drupal (a tarball) there is nothing to pin. Two
consequences, both recorded rather than hidden:

* **the route set is derived, from two vendor documents**: the *Rotating credentials in Azure API
  Management* guide (Tech Community, 2026-11-21/22) — which is what the MSRC record and
  GHSA-qmg2-29m3-vhvm point at for remediation, and whose every step is an HTTPS call of the ARM
  form above — and the [APIM REST reference][ref] / [2024-05-01 spec][spec] for the response bodies.
  `lab/apim-139934/build-vhost.py` renders them into the vhost **from the store entry**, so the
  victim's route set cannot drift from the signature under test (this is the pattern
  `lab/apps/wordpress.md` and `lab/apps/xen-orchestra.md` reached from the other direction).
* **`vuln` and `patched` differ in nginx config, not in product code.** The patched arm adds
  `if ($http_authorization = "") { return 401 … }` to all 48 locations with
  `WWW-Authenticate: Bearer authorization_uri="https://login.microsoftonline.com/…",
  resource="https://management.azure.com/"`. That is the fix expressed at the only layer the lab can
  express it at, and the manifest says so instead of implying we have the vulnerable binary.

[ref]: https://learn.microsoft.com/en-us/rest/api/apimanagement/
[spec]: https://github.com/Azure/azure-rest-api-specs/tree/main/specification/apimanagement/resource-manager/Microsoft.ApiManagement/ApiManagement/stable/2024-05-01

## The request that proved it, and the negative control

```
POST /subscriptions/a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d/resourceGroups/rg-fleet-prod/providers/
     Microsoft.ApiManagement/service/ff-lab-apim/tenant/access/listSecrets?api-version=2024-05-01
→ 200, 184 B, sha256 f28e34f2b3001985…
  {"id":"5f3e2d1c0b9a87654321fe01",
   "primaryKey":"ff-lab-apim-legacy-access-primary-8f2c4d9e1a7b3c5d",
   "secondaryKey":"ff-lab-apim-legacy-access-secondary-6e5f4a3b2c1d0e9f","enabled":true}
```

sent with no `Authorization:` header at all. The negative control is the same request at the patched
twin: `401`, 242 B, `WWW-Authenticate: Bearer …` — and, because a dead container also answers 401 in
some stacks, the same request **with** a bearer token answers `200` with the same 117–184 B body, so
the 401 is provably a verdict on the request. `poc.py` runs all 66 fixtures (48 positives, 18
negatives) per arm and prints the verdict string the ledger gates on: `EXPLOITED` on 8120,
`NOT-VULNERABLE` on 8121.

Method matters here: the secret operations are `POST` (the guide's own `az rest --method post`) and
the collection reads are `GET`, so `poc.py` probes each path with the method its variant declares
rather than GET-for-everything. A `GET` to a POST-only ARM operation would still answer on this
victim, but not on Azure, and the entry's `match.method` is the reason the harness reads methods at
all (same lesson `lab/apps/geoserver.md` records about query spelling).

### The four commands behind that control, and the correction they forced

`poc.py` grew `--token` late. The version committed on 2026-12-04 could send only anonymous requests
(or a `Host:` header for the gateway arm), yet the entry and this page both described a with-token row
as if it were measured - and pointing at the 2026-12-04 run, which contains none (`grep -c Bearer
check-patched.txt` → 0). That is correction 1 on the entry. The four commands that now back the claim,
both run against the live twins and re-checked byte-for-byte against the committed transcripts:

```bash
# anonymous half - data/lab/poc-runs/CVE-2026-139934-20261204T232106Z
.venv/bin/python lab/apim-139934/poc.py check --target http://10.20.0.226:8120 --arm vuln
.venv/bin/python lab/apim-139934/poc.py check --target http://10.20.0.226:8121 --arm patched
# with-token half - data/lab/poc-runs/CVE-2026-139934-20261206T054641Z (poc.py with --token)
.venv/bin/python lab/apim-139934/poc.py check --target http://10.20.0.226:8121 --arm patched \
    --token ff-lab-probe-2f6c81d0a4b7
.venv/bin/python lab/apim-139934/poc.py check --target http://10.20.0.226:8120 --arm vuln \
    --token ff-lab-probe-2f6c81d0a4b7
```

The token value is not a secret and must not be treated as one: the patched vhost decides with
`map $http_authorization $ff_authorised { default 1; "" 0; }`, presence rather than validation, so
any non-empty value unlocks every route and the vuln arm ignores it outright. What the pair proves is
narrow and deliberate - the 401 is the front door's verdict on an unauthenticated request, not a
dead container - and nothing more, because the real service validates the token and this lab cannot.

A general habit falls out of this: when a run dir is handed to you uncommitted (or even when it is
committed), re-run the harness and diff before you build on the claim. Here all four outputs matched
their files byte for byte, which is what turned "the doc says so" into "the lab still does that".

## Walls that looked like the bug and were not

1. **`mcr.microsoft.com/azure-api-management/gateway:latest` answers `200` with 0 bytes for every
   path.** It is the self-hosted *data-plane* gateway, not the Classic management surface, and
   unconfigured it cannot serve anything: it logs `No valid authentication was configured for the
   configuration API.` and needs a real APIM resource to pull its configuration from. A victim that
   answers 200-no-body for everything would have "proved" the CVE for every route in existence —
   including `/` — which is exactly the shape of evidence this project refuses.
2. **A `404` from nginx is not ARM's `404`.** The first vhost drafts answered the entry's negative
   fixtures with nginx's default 404 HTML page. The entry's negatives are supposed to prove the
   *regex refuses* them, so the vhost now serves ARM's `ErrorResponse` envelope
   (`{"error":{"code":"InvalidResourceType",…}}`) for everything unmatched, which is what
   `poc.py` classifies as `arm-error(InvalidResourceType)` instead of `other`.
3. **The `.json`/query-string spellings a prefix cannot refuse.** `…/tenant/access/listSecrets.json`
   is a string that *starts with* the declared prefix, and the `…listSecrets?api-version=…` fixtures
   that two variants list as negatives are still covered by variant 1's prefix. The A/B showed
   exactly three such rows answered inline in the `with` arm (25 inline = 22 declared positives + 3
   extras) — the same measured-but-unclaimed class CVE-2026-87887 documents for `.php.bak`. Not a
   bug: a property of prefix matching, and the manifest names all three.
4. **The 403-vs-404 asymmetry on a live listener.** In the deploy session, the tier-2 route
   (`…/apis?api-version=2024-05-01`, a path the deployed policy does *not* enforce) answered
   `403 generic;drip_ms=2600;chunks=53` rather than being proxied — because that source had already
   been claimed by an earlier probe and `on_quarantined = "inline"` answers a known source from the
   map. Whether tier 2 is enforced is therefore only answerable from **fresh** sources (the A/B,
   where its 26 positives are proxied in both arms). `lab/apps/wordpress.md` and
   `lab/exploits/CVE-2026-136716` document the same asymmetry; a session that reuses one source
   measures the map, not the rule.
5. **`var/deploy/spool` does not exist until the gateway has something to write.** The startup line
   `spool dir=var/deploy/spool written=0 failed=0` is printed against an absent directory; the A/B
   harness `mkdir`s its own, but a plain deploy needs `mkdir -p var/deploy/spool` before the first
   matching request if the claim is supposed to land. (Filed in `bin/friction.py`.)
6. **`bin/gateway-reload.sh` without `--pid/--log` fails and exits 0 through a pipe** on this host
   (`Failed to kill unit fleet-filter-gateway.service: Access denied as the requested operation
   requires interactive authentication`) — already on record from CVE-2026-136716 and CVE-2026-87887;
   the pid-file form (`--pid var/deploy/gateway.pid --log var/deploy/gateway.log`) is the one that
   works from a non-tty session, and `gateway.pid` must hold the value from
   `systemctl show -p MainPID --value`, not `$!`.
7. **The deploy policy's `source_commit` is the store commit, not the newest commit.** The policy is
   a render of the store; after committing the manifest and run artefacts, `git rev-parse HEAD` moves
   but `--source-commit` must still name the commit that carries `controller/signatures/signatures.yaml`
   (here `d07a3e3`). Re-rendering with the newer HEAD would make the policy claim a commit that
   contains no policy change.
8. **A branch can be current with `origin/main` and still be mergeable-looking but not
   mergeable.** `bin/release-cve.sh:96` measures "ahead" as
   `git -C "$WORKTREE" rev-list --count origin/main..cve/<CVE>`, but the merge (line 130) is
   `git -C "$REPO" merge --ff-only cve/<CVE>` against the **local** `main` ref. On 2026-12-06 the
   local `main` was five commits ahead of `origin/main` (the `lane/harness`/`lane/queue` merges were
   made locally and never pushed), so the guard answered "3 ahead, proceed" and the merge would have
   died with `Not possible to fast-forward`. Rebase onto the local `main` when the two disagree.
9. **`bin/check.sh --all` in a worktree does not always check that worktree.** Every script that
   resolves `REPO="${FLEET_FILTER_REPO:-<its own dir>}"` — `bin/rehearse-failures.sh:27`,
   `bin/review-packet.sh:25`, `bin/release-cve.sh:30` — prefers the environment's repository over the
   checkout it was called from, and the dispatch environment sets `FLEET_FILTER_REPO`
   (`<repository>`). The rehearsal and liveness steps then ran the **main
   checkout's** harness while rust/python ran the worktree's; the output named
   `<repository>/tmp/rehearse.IlIgIK/...` from a run started inside this worktree.
   `03fbee5` fixed the same class for the review-packet test; to verify a worktree, run
   `FLEET_FILTER_REPO=$PWD bin/check.sh --all`.
10. **A rehearsal total is not a set of cases.** `55d3368` ("pin case B and C to the merged
    behaviour") restored `case_c_once` but left `case_b` undefined, so `lanes_suite` printed
    `tests/lanes/rehearse-lanes.sh: line 626: case_b: command not found` and still answered
    `10 passed, 0 failed` — five lanes, two assertions each — because `bin/rehearse-failures.sh` runs
    `set -u -o pipefail` without `set -e`, so a missing function is a printed word, not an exit
    status. That case had a second defect once it was callable: its red control appended
    `open(SEED_LEDGER, "a").close()`, which changes an mtime without changing a byte, so git still
    called the tree clean and the control reported "could not run, so it proved nothing". `aa76b87`
    restored the wrapper, re-anchored the control on `default_ledger()`'s real resolution, and dropped
    the `--ledger <tracked path>` that made the green half dirty too → `12 passed, 0 failed`. Read the
    `note` lines; do not trust the total.
11. **`bin/correction.py` edits the ledger of whichever repo `FLEET_FILTER_REPO` names, and reformats
    the file it writes.** Two faces of walls 3 and 9. Run plainly from this worktree it resolves
    `FLEET_FILTER_REPO=<repository>`, so it appends the correction to the **main
    checkout's** entry, exits 0, and leaves the worktree's entry untouched — the working form is
    `FLEET_FILTER_REPO=$PWD .venv/bin/python bin/correction.py …`. Its writer is
    `json.dump(…, indent=2, sort_keys=True)` with ASCII escaping, so filing the first correction an
    entry has ever had rewrites the whole file (68 insertions / 59 deletions on a 59-line manifest) and
    sorts the keys away from the `id, schema, status, layer, …` order every pre-correction manifest
    uses. Everything edited after a correction has to keep the tool's serialisation, or the file
    toggles format on every commit and the diff stops being reviewable.

## Deploys from this worktree

```bash
bin/render-topology.py --topology behind-lb-plain --host build01.lab \
  --backend http://10.20.0.226:8120 --trusted-proxy 10.20.0.0/24 --bind 127.0.0.1:8806 \
  --spool-dir var/deploy/spool --map /etc/fleet-filter/quarantine.map \
  --source-commit "$(git rev-parse HEAD)" --out var/deploy/policy.toml
# → sha256 ea90fea7df0305fc675cddb2a0ca24a413d05ef365352566ac79548c61250beb
sudo systemctl stop fleet-filter-gateway.service       # the transient unit, currently 87887's
sudo systemd-run --unit=fleet-filter-gateway --uid=operator --property=WorkingDirectory=$PWD \
  --property=StandardOutput=append:$PWD/var/deploy/gateway.log \
  --property=StandardError=append:$PWD/var/deploy/gateway.log \
  ~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway --policy $PWD/var/deploy/policy.toml
sudo systemctl show -p MainPID --value fleet-filter-gateway > var/deploy/gateway.pid
bin/gateway-reload.sh --pid var/deploy/gateway.pid --log var/deploy/gateway.log
```

`behind-lb-plain` is the only topology this host can run for a plaintext victim, and with it HTTP/2
shapes cannot fire — which the render's own header says, and why this entry is URI-only.

## Releasing it (the 2026-12-06 re-cut)

The CVE content shipped on 2026-12-05 as PR #84 (`release/2026-12-05T000629Z`, exported from
`bc12045`); the item came back as `re-cut after stale release #84` because that PR's base went stale.
A re-cut needs no new victim work — the manifest and its two sessions were already accepted — it needs
`bin/release-cve.sh --cve CVE-2026-139934 --open-only` to pass, which on this host meant, in order:

```bash
git -C tmp/worktrees/CVE-2026-139934 rebase <current-local-main>   # see walls 8 and 10
FLEET_FILTER_REPO=$PWD bin/check.sh --all                          # green, all steps
bin/release-cve.sh --cve CVE-2026-139934 --open-only               # -> release/cve-2026-139934, PR #85
```

The script mints its own `ghs_` token when the file is missing or older than 3300 s, refuses an
unclean worktree, and publishes through `bin/publish-public.sh` + `bin/publish-open-pr.py`, which
reuse `release/cve-<CVE>` rather than minting a dated branch. If `main` moves while the gate runs (it
moved twice here in thirty minutes, `55d3368` then `82bbf33`), the merge fails *after* a green gate —
re-run it, do not re-debug it. A post-release commit (this runbook, the attempt notes) goes on the
same branch and is republished to the same PR: `release-cve.sh` short-circuits once the branch has
nothing ahead of `origin/main`, so the manual pair
`bin/publish-public.sh … --pr --branch release/cve-<CVE>` + `bin/publish-open-pr.py --branch
release/cve-<CVE>` is how an already-merged release is updated.

**PR #85 was itself closed without merge** at 15:49:56Z on 2026-12-06 with zero reviews — the bot's
close comment blames the same default the tree had already fixed (`41c8092`/`93e6807`, ledger item 58:
the exported tree's `.commit-lint-baseline` made the lint range `HEAD..HEAD`), and names the branch
kept and the CVE re-queued. Two consequences for whoever re-cuts next, both learned the hard way:

* the branch content can already be **in** `main` while the PR dies on tooling — check with
  `git merge-base --is-ancestor <branch-tip> main` before assuming work was lost; and
* that second re-cut still owed evidence: the with-token run sat uncommitted and unregistered (wall 11
  and *The four commands behind that control*), because the first recording's prose had claimed a row
  it had not produced. Commit the evidence and register it in the manifest in the same change, then
  release.
