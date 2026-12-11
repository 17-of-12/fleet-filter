# IIS / HTTP.sys runbook

Applies to any CVE whose affected product is **IIS** or **HTTP.sys** (the kernel HTTP driver every IIS
site is built on). First entry: CVE-2026-145705 (IIS2BLEED, an HTTP.sys multi-range over-read). The
per-CVE evidence for it is in
[../exploits/CVE-2026-145705/manifest.json](../exploits/CVE-2026-145705/manifest.json) and
[../iis-145705/README.md](../iis-145705/README.md); this file is what carries across the next IIS CVE.
For a bug that lives in **ASP.NET on IIS** rather than in IIS itself, read
[dotnet.md](dotnet.md) instead - that victim is an nginx vhost, and the reason for the difference is
the first item under *Build*.

## Versions

- HTTP.sys is Windows-only, and the version that decides exposure is the **HTTP.sys build shipped with
  the OS**: Server 2016 / Windows 10 1607 = `10.0.14393`, Server 2019 = `10.0.17763`, Server 2022 =
  `10.0.20348`, Server 2025 / Windows 11 = `10.0.26100`. A Microsoft bulletin names the KB
  (`KB507...`) as well as the OS list, and the KB is the only thing that separates a patched 20348 from
  a vulnerable one. **The CVE-2026-145705 queue record carried no CPE** (`"product": "(no CPE)"`), so
  there was no `deployed:` string in `config/estate.yaml` to compare against: the version confirmation
  is the MSRC/queue text plus the response shape the reference PoC's own validators accept. When NVD
  enriches a queue row late, reconcile through `bin/correction.py` rather than editing the claim
  silently (the CVE-2026-139934 pattern).
- The queue's CVSS was `CVSS:3.1/AV:N/AC:L/PR:N/UI:N 7.5`, `KEV: false`, `EPSS: 0.109` - an
  unauthenticated information-disclosure bug, which means the *proof* has to be a secret, not a status
  code. Here that secret is `<machineKey validationKey="5ba532c37925c104...">` from the site's
  `web.config`, recovered by the reference's `scan_secrets()` and then **verified** by
  `verify_viewstate_mac()` against the live `__VIEWSTATE`, so "leaked" is something the reference proves
  rather than something we assert (the rule in `skills/exploit-signature-pipeline.md`: the reference's
  code decides what counts as vulnerable).
- The emulated site's own version string lives in one place, `lab/iis-145705/app/iis_httpsys.py`
  (`Server: Microsoft-IIS/10.0`), and `build-vhost.py --check` is what keeps it from drifting from the
  store entry.

## Build (the shape that works)

An IIS bug in the **response bytes the server assembles** cannot be served by nginx - computing
`Content-Range` correctly is what nginx does, so nginx cannot be made to produce the wrong one. The
precedent is `lab/panos-0342/app/panos.py`: when the artefact under test is the response, the victim is
**code**, and it has to be the same file the evidence table was generated from.

```bash
cd lab/iis-145705
<repository>/.venv/bin/python gen_store_entry.py --check   # store entry == generator output
<repository>/.venv/bin/python build-vhost.py --check        # app/ == store: 9 files, 12 routes, 21 answer rows per arm
SSH=operator@10.20.0.226 ./provision.sh                                       # podman build x2, run x2 on the victim host
```

- Ports **8130 (vuln)** and **8131 (patched)** on `ff-apache02` / 10.20.0.226, declared in
  `lab/manifest.json` as `ff-iis-145705-vuln` and `ff-iis-145705-patched`. Read `lab/manifest.json`
  *and* `podman ps` before picking a port; the host is often ahead of the merged manifest.
- One image, one `ARG ARM`: `python:3.12-alpine` plus `app/iis_httpsys.py` plus the arm's spec
  (`app/arms/vuln.json` / `app/arms/patched.json`). The only behavioural difference between the two
  images is `behaviour.range_mode` (`wrapped` vs `correct`) plus `behaviour.reject_tilde` on the patched
  arm - which is what makes the pair a control rather than two containers that happen to differ.
- The Containerfile's `RUN` executes `iis_httpsys.py --self-test` for the arm being built, so a
  hand-edited `app/` fails the build instead of shipping a site that answers the wrong things.
- **`provision.sh` has to stage `reference_poc.py` into `STAGE/app/`.** `iis_httpsys.py` imports
  `reference_poc` at import time and the Containerfile `COPY app/`; the first provision omitted it and
  the build died in the self-test with `ModuleNotFoundError: No module named 'reference_poc'` (fixed in
  the follow-up, 23b8fda - the message was later amended, so the object this sentence used to name,
  2872344, is no longer reachable). Cost: one rebuild plus a redeploy.
- Check what the running container actually serves before believing a report:
  `ssh host podman exec ff-iis-145705-vuln sha256sum /app/arms/vuln.json` vs `app/arms/vuln.json` in the
  tree. A stale image answers last week's fixtures and every downstream artefact still looks green.
- The A/B, and the **only** way to record a gateway-side run honestly:

  ```bash
  <repository>/.venv/bin/python lab/iis-145705/gw-ab.py \
      --run data/lab/poc-runs/CVE-2026-145705-<stamp> --backend http://10.20.0.226:8130
  ```

  It renders both policies from the store (`renders/{with,without}-detection.toml`), starts a gateway
  per arm, replays 42 probes from fresh source addresses, and writes `check-{with,without}.txt`,
  `{with,without}/{policy.toml,gateway.log,bodies/,spool/}` and `arms.json`. It **refuses a port that is
  already accepting**, which is what stops a stale arm from answering for the policy under test; move the
  pair with `--port-with/--port-without` (defaults 8830/8831) instead of killing someone else's listener.

## Deploy (the control node's shared listener)

The A/B proves the rule on an ephemeral gateway; the release also wants the CVE deployed on the host's
one shared listener, and on this host that is a **transient** unit, so "reload" means "start the unit from
this worktree, then reload it". The sequence that worked, with the worktree's own render:

```bash
W=$PWD   # <repository>/tmp/worktrees/CVE-2026-145705
bin/render-topology.py --topology behind-lb-plain --host build01.lab \
    --backend http://10.20.0.226:8130 --trusted-proxy 10.20.0.0/24 \
    --bind 127.0.0.1:8806 --spool-dir var/deploy/spool --map var/deploy/quarantine.map \
    --source-commit $(git rev-parse HEAD) --out var/deploy/policy.toml
sudo -n systemd-run --unit=fleet-filter-gateway --uid=operator \
    --property=WorkingDirectory=$W \
    --property=StandardOutput=append:$W/var/deploy/gateway.log \
    --property=StandardError=append:$W/var/deploy/gateway.log \
    /home/operator/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway \
    --policy $W/var/deploy/policy.toml
sudo -n systemctl show fleet-filter-gateway -p MainPID --value > var/deploy/gateway.pid
bash bin/gateway-reload.sh --pid var/deploy/gateway.pid --log var/deploy/gateway.log
```

- **`127.0.0.1:8806` is the shared listener** every lane on this node uses (CVE-2026-142748, 0342,
  145717, 87887 all record the same bind with their own `--backend`), and the A/B's 8830/8831 are not it.
  `--host build01.lab` is the site identity the earlier renders used; the node's address today is
  10.20.1.148, which the older manifests do not name - quote what `hostname -I` says, not what a past
  lane wrote.
- **`systemd-run` refuses to recreate an active unit**, so a lane that starts while another lane's
  gateway runs has to stop it first (`sudo -n systemctl stop fleet-filter-gateway.service`) - which is why
  the journal always shows a `Stopped ... --policy <other>/var/deploy/policy.toml` next to the
  `Started ... --policy <this>/var/deploy/policy.toml` pair, and why the manifest quotes both lines.
- **The reload line's sha256 is the check that the running binary serves this worktree's render**: compare
  it to `sha256sum var/deploy/policy.toml` before quoting either. `policy reload: unchanged (...)` is the
  correct answer when the process was started from that exact file seconds earlier (142748 says the same),
  and the flagless `gateway-reload.sh` still needs `--pid`/`--log` here - and must be run with `bash`, not
  with the venv interpreter (see *Walls*).

## Preconditions the advisory assumes and the image does not ship

- **An HTTP/2 or HTTP/3 listener.** On a real host the vulnerable parser is only reached over h2/h3; the
  emulation keeps the *parser*, not the *framing* (`app/iis_httpsys.py` is an HTTP/1.1 `http.server`).
  Behind the fleet-filter gateway an h2c client is terminated by hyper and forwarded upstream as
  HTTP/1.1 anyway, so this pair is the shape a real IIS site behind this gateway presents - the same
  boundary `lab/apps/f5.md` and `lab/apps/apim.md` record for their victims. Consequence for probes: the
  **victim** answers `curl-error(...)` for an `--http2-prior-knowledge` request, the **gateway** answers
  it inline, and only the HTTP/1.1 send reaches the victim. `poc.py` sends each header fixture over both
  protocols so the `protocol: [h2, h2c]` predicate is *measured* rather than asserted.
- **A cache neighbour.** The over-read returns bytes of whatever the response cache held next to the
  served file, so the arm spec declares `leak_behind` per route (`/iisstart.png` -> `web.config`).
  Without it a Range past the end can only answer `206-correct` and the bug cannot be shown at all; the
  same field also bounds the leak, so `bytes=4096-,1024-` cannot leak more than the neighbour holds.
- **The static-file handler's fingerprint** (`ETag`, `Last-Modified`, `Accept-Ranges: bytes`) - the
  headers that make the site read as IIS rather than as Python; asserted by the self-test.
- **The vendor's workaround on the patched arm.** Microsoft's published mitigation is a request-filtering
  rule denying `~`, rendered here as `reject_tilde: true`, which is why `/WEB~1.CON` answers **400** on
  the patched arm and **404** on the vulnerable one. Omit it and the workaround half of the fix is
  untested while the signature's `webconfig_short_name` variant still looks proven.

## Verification: the request that proves it, and the negative controls

```
GET /iisstart.png                                   vuln      200  13338B  sha256 4225b69904fd...
GET /iisstart.png  Range: bytes=13338-,256-         vuln      206  26662B  sha256 8571c47d4bcca47e...
                                                                    -> second part
                                                                       `Content-Range: bytes 256-254/13338`
                                                                       (end *below* start = the stale count)
                                                                    -> web.config tail -> validationKey
                                                                       5ba532c37925c104... verified against
                                                                       the live __VIEWSTATE
                                                            class: leak-206(5ba532c37925c104...)
same request, patched arm                           patched   206-correct (satisfiable ranges only)
GET /WEB~1.CON                                      vuln 404  |  patched 400  (the vendor `~` rule)
GET /wp-login.php  (nothing to do with IIS)         both      404  missing-404
```

- `poc.py classify()` is the single classifier used by both report files and by the A/B, and the two
  things it reports are the reference's own: `parse_multipart` splits a 206 body into parts, and
  `scan_secrets` supplies the `validationKey` the class string quotes (`leak-206(5ba532c3...)`). The
  other two validators the reference uses are **not** in `classify()`: `find_stale_part` (accepts
  exactly the two-part stale-count response) and `verify_viewstate_mac` (proves the recovered key signs
  the site's page) run in `app/iis_httpsys.py --self-test`, the Containerfile's build gate. This
  runbook used to claim classify() ran all four - the review of PR #124 caught it - and the answer is
  recorded rather than argued: `self-test-vuln.txt` and `self-test-patched.txt` in the run directory
  (the image build sends that gate to /dev/null). vuln: `find_stale_part: part 1 (256, 254, 13338)`,
  `scan_secrets: 1 validationKey candidate(s) 5ba532c37925c1042ad6...`,
  `verify_viewstate_mac(/asp.net_form/default.aspx): {"compatibility_mode": "Framework45", ...}`;
  patched: `find_stale_part: expected exactly two multipart parts`, `0 validationKey candidate(s)`.
  A row must not mean one thing in the terminal and another in the ledger.
- `check-<arm>.txt` is the full 33-request matrix, `exploit-direct-<arm>.txt` the 15 requests the entry
  declares; both from the same file, both hashed (`bodies/` in the A/B holds the bytes the hashes name),
  and **both end in the JSON verdict block `poc.py main()` prints** - ` "arm": "vuln",` then
  ` "verdict": "EXPLOITED",` (indent 1, one key per line; the patched file's says `NOT-VULNERABLE`).
  The first recording of these four files predated that print, so the ledger quoted a verdict the files
  did not contain; they were re-run at 04:39:26Z and the rows came back byte-identical.
- The A/B counters have to be consistent with the reports before the manifest quotes them. This run: with
  arm 11 inline / 31 proxied / 11 spool claims / 3 leak-206, without arm 0 inline / 42 proxied / 0 claims
  / 6 leak-206. `arms.json` is the machine-readable version of that sentence - quote it, do not
  paraphrase it.

## Walls

| symptom | what it actually was |
|---|---|
| `ValueError: unsupported format character ' ' (0x20) at index 10` from `gw-ab.py` | `'%-6s %-8 %-34s ...'` - `%-8` with no conversion type is not a valid format spec; the A/B died on the first probe (friction 106). |
| **the A/B exits 0, 42 rows, and zero inline answers on both arms** | probe source addresses were built as `'127.0.0.%d.%d'` (five octets), so every `curl --interface 127.0.0.2.2` died with `(45) Could not bind ... No such device` and every row was recorded as a no-response. The sibling harnesses use `'127.%d.%d'` (`lab/dotnet-142748/gw-ab.py:231`, `lab/f5-145717/gw-ab.py:208`). A run where *no probe spoke* exited 0 - the expensive class of silent failure (friction 107). Any A/B that reports `inline: 0, proxied: 42, leaks: 0` on the with arm should be read as "nothing reached the gateway", not as "the control did not fire". |
| the port you wanted already answers | an arm left running by an earlier attempt answers with the *old* policy, so the A/B proves nothing about the one under test; `gw-ab.py` now refuses a busy port. |
| an h2c probe against the victim answers `curl-error(...)` | not the bug: the emulated listener speaks HTTP/1.1. The same request through the gateway is answered inline - that difference is the evidence for the `protocol` predicate, so record it instead of hiding it. |
| `/WEB~1.CONF` and `/WEB~1.CON.bak` are answered inline although they are declared *negatives* | the enforceable projection of `webconfig_short_name` is the URI **prefix** `/web~1.con`, which is also the first ten bytes of both, while the entry's `uri_regex` is anchored. State it in the entry (this one does) or fix the projection; the same class of gap is recorded as CVE-2026-142748 correction 1, where declared negatives were answered inline through a prefix another variant shares. |
| the store entry says one thing and the generated `app/` another | the store was edited by hand. `gen_store_entry.py --write` then `build-vhost.py --check`; a hand-edited entry is the reason both scripts exist (`lab/apim-139934`: "a `--check` that compared nothing"). |
| a policy hash quoted in the store can never be right | the gateway policy is *rendered from* the store, so a `verify:` string that embeds the rendered policy's own sha256 moves the hash it quotes (and the A/B of the next session reports a different one). Keep render outputs (`policy_sha256`, `detection_sha256`) in `arms.json` and the manifest, and the store's `verify:` pointing at the run directory - the split CVE-2026-142748 uses after its correction 2. |
| `set -e` in `provision.sh` killing a stage on an empty `grep` | the standing trap in the skill; here it bit in the shape of a stage that "succeeded" while printing nothing. |
| `SyntaxError: closing parenthesis ')' does not match opening parenthesis '['` from `bin/gateway-reload.sh` | the file is a bash script (`.sh`, `#!/bin/bash`) and this lane's habit is to prefix every `bin/` tool with the venv interpreter; `python bin/gateway-reload.sh` parses it as Python. Run it as `bash bin/gateway-reload.sh ...` - the three `.py` gates take the interpreter, the two `.sh` ones do not. |
| `bin/lab-session.py` records an `h2c` probe with `"http_version": "1.1"` | the recorder read every field of a probe **except** `protocol` and built one curl argv for all of them, so the h2c row was the HTTP/1.1 request - exactly the row this entry exists to distinguish. Fixed on this branch: `curl_argv()` now adds `--http2-prior-knowledge` for `protocol: h2c` on a cleartext URL (what `lab/iis-145705/poc.py:probe` already did for the A/B) and the row carries `request_protocol` next to `http_version`, with tests in `tests/unit/test_lab_session.py`. Read `http_version`, never the probe's own note, to know what was sent. |
| a session runs `--drain` and still reports `drains: 0`, and the quarantine map is never written | the recorder inserts the drain **only in front of a probe whose `group` is literally `"after"`** (`bin/lab-session.py:501`), so a probe file written without an `after` group records requests, copies the spool, and never drains - no `drain.log`, no map, no post-quarantine rows. The default probe list has `after` rows; a custom one has to add them (this entry's now does). |
| `bin/correction.py <CVE>` says "no ledger entry" for an entry that exists in the worktree | `bin/correction.py` resolves the repo from `FLEET_FILTER_REPO` (the dispatcher sets it to `<repository>`), so it reads the **main** checkout's ledger and refuses anything unmerged - while `bin/exploit-regress.py`, `bin/exploit-status.py` and `bin/exploit-upstream.py` resolve `REPO_ROOT` from `__file__` and do read the worktree. Run it as `FLEET_FILTER_REPO=$PWD bin/correction.py ...` from the worktree (filed as friction, refused at the lane's 3-per-2h cap). |

## Gotchas

- The patched arm is not "the site after the fix" in one setting: it is the corrected parser
  (`range_mode: correct`) **and** the vendor's `~` rule (`reject_tilde`) in one image. If a future CVE
  needs them separately, add a third arm rather than overloading one.
- `poc.py --no-h2c` exists for hosts without an h2-capable curl; using it silently halves the
  `multi_range_h2_get` fixture set, so the report says so in its header.
- `data/lab/poc-runs/CVE-2026-145705-<stamp>/run-command.txt` is the file that tells a reviewer how the
  directory was produced; if you re-run one stage, update it in the same commit (an arms.json whose
  `source_commit` predates the store it rendered from is the thing reviewers keep catching).
- Nothing here proves HTTP/2 framing. Say so in the manifest (`verification.why`) rather than letting a
  reader infer that an HTTP/1.1 emulation validated an HTTP/2 parser.
