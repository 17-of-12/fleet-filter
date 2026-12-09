# SharePoint Server Subscription Edition — the second non-packaged Microsoft victim

SharePoint on-prem is an IIS product with a farm, a config database and a Windows-only setup path in
front of every interesting HTTP surface. Nothing about it can be installed on the lab host, so every
SharePoint victim here is **a rendered HTTP surface, not the product**: the paths and response bodies
come from the signature entry and from Microsoft's own pages/documents, and the half of the
vulnerability that lives in a managed DLL is argued with a patched twin rather than reproduced. That
trade is stated in the manifest of each CVE that does it (CVE-2026-130196 is the first), and it is the
same trade `lab/apps/apim.md` makes for a managed control plane.

## Versions, and the route vocabulary that comes from them

| what | where it comes from | note |
|---|---|---|
| SharePoint Server Subscription Edition | NVD's `cpe`/Microsoft's advisory, e.g. `16.0.0 < 16.0.20326.20440` | SE's product version is `16.0.<build>`; the build number, not the "16.0.0", is what tells you which CU a host has |
| CU → build | the KB's own file list CSV on the Microsoft Download Center | KB5002945 (Nov 2026) = 16.0.20326.20278; KB5002953 (Dec 2026) = 16.0.20326.20440 |
| lab victim base image | `docker.io/library/nginx:alpine` (`lab/spse-130196/Containerfile`, `ARG BASE_IMAGE`) | there is no Microsoft container for a WFE to pull, so the base image is a plain web server and is described as such rather than as a stand-in |

For any new SharePoint CVE, resolve the advisory's KB to a build before building anything: the
build tells you which files changed, and the changed files are the only public source for the route.

### Route vocabulary (what a WFE answers, and which of it a URI rule can act on)

| path | what it is | CVE class seen here |
|---|---|---|
| `/_trust/default.aspx` | the WS-Federation sign-in landing page of a claims-authenticated web application — where the STS POSTs the token back | CVE-2026-130196, CVE-2026-50522 / CVE-2026-58644 (July 2026, same product family) |
| `/_trust/logout.aspx` | the sign-out leg, `wa=wsignout1.0` | same surface; tier 2 on 130196 because a URI rule cannot say which verb carried the token |
| `/_layouts/15/...` | the application page namespace (`login.aspx`, `download.aspx`, every master page asset) | CVE-2019-0604 (`Referer` header deserialisation) |
| `/ScriptResource.axd` | ASP.NET AJAX script handler | CVE-2020-1147 class |
| `/_api/...`, `/sites/{site}/_api/site` | REST | readable, and a *negative* fixture for a `/_trust` signature |
| `/_vti_bin/client.svc/ProcessQuery` | CSOM | authorised but reachable, same caveat |
| `/sites/{site}/...` | host-named and path-based site scopes | any prefix must be authored with a site scope, not only at the root |

## The exact commands that built it

```bash
cd lab/spse-130196                            # the CVE directory that owns the pair
PYTHON=<repository>/.venv/bin/python ./provision.sh
```

`provision.sh` does four things and each of them is a separate failure source, so run it whole
before believing one arm:

1. regenerates `tmp/conf.d/{vuln,patched}.conf` with `build-vhost.py` (17 `location` blocks per arm,
   every one of them a path the *store entry* declares) and then runs `build-vhost.py --check`, which
   fails if the staged file and the render disagree — that is what stops a hand-edited vhost from
   being mistaken for the entry's own surface;
2. stages `tmp/` to `ff-apache02:/tmp/ff-spse-130196-stage` over `ssh -i ~/.ssh/fleet_dispatch_key`
   + `tar` (the host is 10.20.0.226; `sudo -n podman` there);
3. builds `localhost/ff-spse-130196:1.0.0-vuln` with `--build-arg SHAREPOINT_BUILD=16.0.20326.20278`
   and `localhost/ff-spse-130196:1.0.0-patched` with `16.0.20326.20440`. The Containerfile's own
   `RUN` step runs `nginx -t`, counts the 17 locations and greps the arm's proof string
   (`SPRoger=c2pf...` for vuln, `IDX10720` for patched), so a broken vhost fails the image build
   rather than the conclusion;
4. runs `ff-spse-130196` on :8122 and `ff-spse-130196-patched` on :8123 and probes both.

Ports in use on ff-apache02: 8120/8121 (APIM), **8122/8123 (SharePoint 130196)**. Check
`ssh … "sudo -n podman ps --format '{{.Names}} {{.Ports}}'"` before picking a port; the manifest's
`port` field and the running container must agree.

## What the advisory assumes that nothing ships

* **A claims-authenticated (WS-Federation) web application.** `/_trust/default.aspx` exists only on a
  web app configured for claims-based authentication with a trusted identity provider; on a
  classic-mode web application the URL 404s and the surface the CVE describes does not exist. This is
  the SharePoint equivalent of the WordPress-permalinks case: a missing configuration setting, not a
  missing patch, produces the "not vulnerable" answer.
* **nginx quoting for ASP.NET markup.** A `return 200 "…"` body containing `ctl00$PlaceholderMain$…`
  must escape every `$` (nginx reads `$name` as a variable and `nginx -t` fails with *unknown
  variable*), as must `"` and `\`. `build-vhost.py`'s `quote()` does it now; before it did, two
  hand-edits of the generated conf hid the problem (see walls).
* **Line length in the generator.** ruff (`bin/check.sh`) caps lines at 120 and the HTML bodies are
  longer; the fix is tokens built from short literals (`INPUT_USER`, `INPUT_PASS`, `BODY_SITE`), not
  wrapping the string — see walls, and always prove the regenerated conf is byte-identical.

## The request that proved it, and the negative control

```bash
P=<repository>/.venv/bin/python
$P lab/spse-130196/poc.py check   --target http://10.20.0.226:8122 --arm vuln    --out …
$P lab/spse-130196/poc.py exploit --target http://10.20.0.226:8122 --arm vuln    --out …
$P lab/spse-130196/poc.py check   --target http://10.20.0.226:8123 --arm patched --out …
$P lab/spse-130196/poc.py exploit --target http://10.20.0.226:8123 --arm patched --out …
$P lab/spse-130196/gw-ab.py --run <run-dir> --backend http://10.20.0.226:8122    # :8820/:8821
```

`poc.py` takes its probe list from the store, so it cannot quietly test less than the entry claims.
The measurements that matter:

| request | vuln :8122 | patched :8123 | through the gateway :8806 |
|---|---|---|---|
| `POST /_trust/default.aspx?wa=wsignin1.0&wctx=…` (+ `wresult=<t:RequestSecurityTokenResponse …><Cookie …>…</Cookie>`) | `200` 1,559 B `b1dbd3d2…` → class `token-deserialised(SPROGER=c2pf…)` | `400` 1,167 B `ca763d49…` → `auth-refused(IDX10720)` | `404` 155 B `exploit-probe;drip_ms=2550;chunks=52` + a spool claim |
| `GET /_trust/default.aspx?wa=wsignin1.0&wctx=…` (same URL, no POST) | `200` 1,559 B `b1dbd3d2…` → `app-page(Sign In)` | `200` 1,559 B `6574898…` → `app-page(Sign In)` | `404` 155 B, same claim class |
| `GET /` | `200` 1,070 B — the site page, the benign control | `200` 1,070 B | `200` 1,070 B in ~2.7 ms, no deception header |
| the eight negative fixtures (`/sites/fleet/default.aspx`, `/_api/site`, `/.bak` and `wsignin1.1` spellings) | their documented pages | identical bytes | proxied untouched |

The verdict rule matters more than it looks: **vote on the POSTs only.** The CVE is a deserialisation
of the token in the POST body, so a `GET` of the same URL is the sign-in page in *both* arms and is
the control, not half an exploit. The first version counted both and printed `PARTIAL`
(`lab/exploits/CVE-2026-130196/manifest.json` correction 1).

## Walls that looked like the bug and were not

* **The route is not in the advisory, and grepping the CU file list does not give it either.** The KB
  CSVs are not uniformly path-shaped (two sections, different formats; KB5002945 is 3,388 lines,
  KB5002953 is 6,563). `grep -i trust` finds no `/_trust/default.aspx` string. The signal is
  `Microsoft.SharePoint.Internal.Federation.dll`: `File version` unchanged at `1.0.3728.1` while the
  size moved 361,808 → 361,816 (its `.GAC` twin moved identically). A changed hash with an unchanged
  version is the category to look in — 1,517 of 3,164 comparable files changed hash and 521 of them
  kept their version string, only 118 of which carry a real version at all. `patch-diff.py` is the
  tool; keep it rather than re-deriving by grep next time.
* **`patch-diff.py` wrote nothing and exited 0.** Its `--out` defaulted to `None`, so
  `python3 patch-diff.py` reported nothing while the file it seemed to write did not exist
  (`head: cannot open 'patch-diff-2026-11-vs-12.txt'`). Default-to-file, and print the path it wrote.
* **The nginx `$` quoting wall** (preconditions) — the symptom is `nginx -t` failing *inside the
  image build*, not a bad response, so it looks like a Dockerfile mistake. It was the generator.
* **The A/B that answered itself** — `poc.probe()` had no `source_address`, so all 58 probes arrived
  from 127.0.0.1 and the gateway's `map_memo_ttl` answered 39 of them from the quarantine map instead
  of from the rule under test: `58/58 inline` with 19 spool entries. Bind a fresh source per probe
  (correction 2) and treat "inline answers > matched requests" as the smell.
* **`bin/gateway-reload.sh --pid` takes a pid *file*, not a pid value.** `--pid $(cat …)` gives
  `cat: 3278602: No such file or directory` then `kill: '': not a pid`; and the plain
  (no `--pid/--log`) form fails on this host from a non-tty session — both documented in
  `lab/exploits/CVE-2026-139934/manifest.json`.
* **A worktree is not the repo for tools that resolve the repo.** `bin/check.sh` and
  `bin/correction.py` honour `FLEET_FILTER_REPO` (the dispatch environment sets it to
  `<repository>`), so from a worktree they read the *main* checkout: `check.sh`
  demands `.venv` and `correction.py` says "no ledger entry". `ln -s
  <repository>/.venv .venv` and prefix `FLEET_FILTER_REPO=$PWD`
  (friction 95).
* **Adding any signature stales `deploy/topologies/{edge-tls,behind-lb-plain,behind-lb-tls}/policy.toml`.**
  `tests/unit/test_topologies.py` compares each shipped example to a fresh render and says "re-render
  it"; the inputs it uses live in that test's `EXAMPLE_INPUTS`, so render with those exact inputs
  (`render_policy(name, host, "http://127.0.0.1:8080", cert, key, trusted_proxies, source_commit)`).
  The per-host render under `var/` is a separate, fleet-wide step and is not what this fixes.

## Gotchas, one line each

* Claims are per (source, prefix) and rate-limited: repeated probes of one prefix from one source
  produce `spool=rate-limited` lines, so a session's claim count is not its request count.
* `on_quarantined = "inline"` means a claimed source asking an *unclaimed* path gets `403 generic`,
  not a proxy — never conclude "tier 2 is enforced" from a claimed source; use the A/B from fresh
  sources.
* The gateway logs `listening on` before the bind succeeds; believe a listener only with log line +
  live process + accepting socket (the A/B harness encodes all three).
* `var/deploy/spool` is created only when the gateway has a claim to write, so an arm that never
  matched leaves no directory — create it up front so empty and missing are distinguishable.
* The two CU CSVs use different formats between their sections; parse them per section
  (`patch-diff.py` does) rather than with one regex.
* SharePoint `16.0.x` builds: never infer a CU from "16.0.0"; read the KB's file list.

## Deploys from this worktree

```
bin/render-topology.py --topology behind-lb-plain --host build01.lab \
    --backend http://10.20.0.226:8122 --trusted-proxy 10.20.0.0/24 \
    --bind 127.0.0.1:8806 --spool-dir var/deploy/spool --map var/deploy/quarantine.map \
    --source-commit ff2c82722d36559bbe9db4ffd4ef9dc1e9895a91
# → var/deploy/policy.toml, sha256 5b2f0acf35eed9510b26a0a7ed4963820ffc6027672a4f4f281256ca47a0dd8f
```

Two things that command refuses to do, both of which cost time: `behind-lb-plain` **requires** at
least one `--trusted-proxy` (`bin/render-topology.py:115-119`, "sits behind a load balancer and needs at
least one --trusted-proxy prefix"), so the short `--topology X --host Y --backend Z --out F` form that
works for `edge-tls` exits 2 here; and with `FLEET_FILTER_REPO` set the tool resolves the *main*
checkout rather than the worktree (friction 95), which is why `--source-commit` is passed explicitly
instead of being read from the tree being deployed.

```
bin/gateway-reload.sh --pid var/deploy/gateway.pid --log $PWD/var/deploy/gateway.log
# → gateway-reload: sent SIGHUP
# → gateway-reload: confirmed: policy reload: unchanged (policy
#   version=behind-lb-plain-build01.lab mode=serve posture=standard bind=127.0.0.1:8806
#   backend=http://10.20.0.226:8122 tls=no alpn=http/1.1 on_quarantined=inline
#   deception=inline(detected=exploit-probe,quarantined=generic,drips=32)
#   sha256=5b2f0acf35eed9510b26a0a7ed4963820ffc6027672a4f4f281256ca47a0dd8f)
```

`unchanged` is the correct shape (gateway/src/main.rs:2315 prints `policy reload: unchanged (…)` when
the reloaded file equals the running one): the process had just been *started* from that file, so the
SIGHUP changes nothing. An earlier version of this section quoted a `policy reload: policy sha256
5b2f0acf9c20… source_commit 6269f0b…` line, which the binary cannot emit and which matched no
artifact — recorded as correction 3 in `lab/exploits/CVE-2026-130196/manifest.json`, and the lesson is
to copy a deploy record from the manifest and the log, never from memory.

The unit itself: `fleet-filter-gateway.service`, recreated from this checkout with `systemd-run
--unit=fleet-filter-gateway --uid=operator --property=WorkingDirectory=$PWD
--property=StandardOutput/StandardError=append:$PWD/var/deploy/gateway.log` at 2026-12-09T18:46:33Z,
having named CVE-2026-139934's policy before that (journalctl shows the `Stopped …/CVE-2026-139934/…`
then `Started …/CVE-2026-130196/…` pair); `var/deploy/gateway.pid` holds the MainPID read back with
`systemctl show -p MainPID --value`, not `$!`. For the per-host rendering rules and the shared-listener
caveat, see `lab/apps/apache.md` and `lab/apps/apim.md`, "Deploys from this worktree".
