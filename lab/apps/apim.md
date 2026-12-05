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
