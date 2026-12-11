# IIS / HTTP.sys runbook

Applies to any CVE whose affected product is **IIS** or **HTTP.sys** (the kernel HTTP driver every IIS
site is built on). First entry: CVE-2026-145705 (IIS2BLEED, an HTTP.sys multi-range over-read). The
per-CVE evidence for it is in
[../exploits/CVE-2026-145705/manifest.json](../exploits/CVE-2026-145705/manifest.json) and
[../iis-145705/README.md](../iis-145705/README.md); this file is what carries across the next IIS CVE.
Second entry: CVE-2026-105519 (IIS path equivalence, KB5143584) - its lane is
[../exploits/CVE-2026-105519/manifest.json](../exploits/CVE-2026-105519/manifest.json) and the section
below is what that lane learned. For a bug that lives in **ASP.NET on IIS** rather than in IIS itself,
read [dotnet.md](dotnet.md) instead - that victim is an nginx vhost, and the reason for the difference
is the first item under *Build*.

## CVE-2026-105519 (IIS path equivalence, KB5143584)

The bug is in **name resolution**, not in the response assembly, and that changes which knob the two
arms turn. `lab/iis-145705/app/iis_httpsys.py` switches on `behaviour.range_mode`; this lane's
`lab/iis-105519/app/iis_patheq.py` switches on the **resolver** (`equivalence` vs `strict`) and keeps
one route table. Both arms answer `/web.config` with the same `302 Location:
/Account/Login.aspx?ReturnUrl=%2Fweb.config` - that row is the benign control, and if the patched arm
starts answering it differently you have built a different site, not a patched one.

```bash
cd lab/iis-105519
<repository>/.venv/bin/python gen_store_entry.py --check   # entry sha256 8370ca9574eabfd8
<repository>/.venv/bin/python build-vhost.py --check       # 21 files, 74 answer rows per arm
./provision.sh                                                                  # builds both ARMs on ff-apache02, runs both
ssh operator@10.20.0.226 "sudo -n podman exec ff-iis-105519-vuln \
    python3 /app/iis_patheq.py --arm vuln --self-test"                          # 74 rows + 5 reference checks, 0 failures
```

- **Ports 8134 / 8135** on ff-apache02, continuing the per-CVE table (142748 :8124, 145717 :8126,
  0342 :8128, 145705 :8130, 147577 :8132). `lab/iis-145705/provision.sh` takes `SSH=operator@...`;
  this one hardcodes the host, so read the script before assuming a variable exists.
- **The `--check` output changed on this branch** (f984777): `gen_store_entry.py --check` now prints
  `store sha256` and `rendered entry sha256` and exits 0. Before that fix `--check` on an entry that was
  never written printed `False` - and `build-vhost.py --check` printed a file list but no verdict, so a
  "green" check could mean "compared nothing". Take the hash it prints as the thing to quote in
  `run-command.txt`.
- **The reference PoC is vendored and executed, not quoted.** `lab/iis-105519/reference_poc.py` is
  dinosn/CVE-2026-105519's `poc.py`; `app/iis_patheq.py --self-test` calls its `attack_path(file, rid)`
  and `machine_key(path)` and asserts the result equals the URI and the key the store declares (the five
  `reference_poc....` lines at the end of every self-test). That is what stops the entry from declaring
  a request the published PoC would not send - the failure mode CVE-2026-142748's review caught, where
  the quoted literal and the reference's own builder disagreed. Its one ruff exception
  (`lab/*/reference_poc.py = ["E501"]`) exists because reformatting a vendored file breaks the
  byte-identity the manifest quotes.
- **The PoC's own input grammar constrains the fixtures.** `--file` accepts only
  `[A-Za-z0-9_./-]+` - no tilde, no percent-encoding - which is why the 8.3 short-name spellings
  (`/web~1.con`) belong to 145705's entry and not to this one, even though both disclose `web.config`.
- **`podman` on ff-apache02 is rootless for a plain `ssh operator@...` and rootful for the fleet.** The
  fleet's containers are only visible through `sudo -n podman`; without `sudo` the exec exits 0-ish and
  prints `Error: no container with name or ID "ff-iis-105519-vuln" found`, and that error is what the
  first `self-test.txt` recorded. (friction 112.)
- **A run directory needs the harness's word in it, not just the responses.** `poc.py` writes
  `check-<arm>.txt` / `exploit-direct-<arm>.txt` and the `verdict:` block goes into the same file; the
  first version wrote the rows only and printed the verdict, which is 145705's correction 2 recurring in
  a second lane. The four files were re-recorded after the fix rather than hand-patched.
- **Render the policy from the commit that carries the entry**, not from the working tree with the
  change uncommitted: `--source-commit $(git rev-parse HEAD)` after committing the store row. The
  `gateway-reload.sh` line quotes the policy's sha256, and a reviewer checks that hash against
  `sha256sum var/deploy/policy.toml` - if the render was made before the entry existed, the hash the
  deployment quotes belongs to an older store and the check fails in the gate, not in the field.
- **Re-running the A/B moves every hash the prose quotes, and the prose has to be moved in the same
  commit.** This lane re-ran its A/B (section 5 of the run directory explains why: the first render was
  made from `f984777`, whose tree had no CVE-2026-105519), and the store's `verify:` text kept naming
  the *first* pair of policy hashes while the shipped `with/policy.toml` was the second pair - the same
  defect class in the other direction, an entry quoting a file the evidence directory does not contain.
  Fix it at the generator (`MEASURED` in `gen_store_entry.py`), not in the YAML: `--write` regenerates
  the entry, and then every document that quotes the entry hash (`run-command.txt` section 1,
  `docs/EXPLOIT-CORPUS.md`, this file) has to be updated in the same commit and the change recorded with
  `bin/correction.py`, because the exporter and the reviewers both diff those quotes.
- **A store edit with no `match` change still stales all three shipped topologies.** An earlier version
  of this file said the render "does not move" for a `verify:`-only change, and commit 1b97238 repeated
  it; both were wrong (correction 2, friction 114). `bin/render-topology.py` copies
  `store_sha256: <sha>` into the `[detection]` header of every policy it writes, and
  `tests/unit/test_topologies.py:52` ignores only `generated_at` and `source_commit` - the hash line is
  compared, so the gate refuses the branch until the three files are re-rendered from the store they now
  name. The temp-path diff this file recommends is only conclusive if it includes that line; the render
  that follows a store change is a *re-render*, and the way to tell the two apart is the
  `store_sha256:` line itself:

  ```bash
  HEAD_SHA=$(git rev-parse HEAD)
  bin/render-topology.py --topology behind-lb-plain --host origin.example.edu \
      --backend http://127.0.0.1:8080 --trusted-proxy 10.0.0.0/8 --trusted-proxy 10.30.0.0/16 \
      --spool-dir /var/lib/fleet-filter-gateway/spool --source-commit "$HEAD_SHA" \
      --out deploy/topologies/behind-lb-plain/policy.toml
  # and the same pair for edge-tls (gateway.example.edu + its cert pair) and behind-lb-tls
  # (origin.example.edu + pool.crt/pool.key + 10.0.0.0/8) - EXAMPLE_INPUTS in that test is the list.
  ```

  `--spool-dir` has to be given on the command line: the CLI default is `/var/lib/fleet-filter/spool`
  while `render_policy()`'s default - and the shipped files - use
  `/var/lib/fleet-filter-gateway/spool`, which is what the unit's `ReadWritePaths` allows.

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
| the same, but on a `--replay` recording | `--replay` accepts `--drain` and ignores it: `replay()` (`bin/lab-session.py:528-573`) calls `session_counts(results, spool, [])`, so a replayed session carries `"drains": []` and writes no `drain.log`, no `map-before.txt`, no `map-after.txt` - CVE-2026-139934's replay shows the same. A re-rendered deployment therefore needs **two** directories shipped, the original recording for the drain half and the replay for the live-fire half, which is what CVE-2026-105519's `sessions` list now does (the worker lane's friction window was at its three-report cap by the time this was found, so it is written here instead of filed). |
| `bin/check.sh --all` says all three shipped topologies are stale, and a fresh render "looks the same" | the one line that moved is `#   store_sha256:` in the `[detection]` header, which `tests/unit/test_topologies.py:52` does **not** ignore (only `generated_at` and `source_commit` are). Any store edit re-renders the three files, including a `verify:`-only edit. On this lane the temp-path diff was run, read as "only header lines the tests ignore", and committed anyway - the same class as an exit-0 command that did nothing (friction 114, correction 2). |
| a published document refuses to name a run directory it plainly has | backticks are how `tests/unit/test_export_policy.py:205` marks a citation, and the export prunes `data/`, so `` `data/lab/sessions/<x>` `` in a published doc is a dead end it refuses. House style is unbackticked: `The run: data/lab/poc-runs/<x>/`. |
| `bin/correction.py <CVE>` says "no ledger entry" for an entry that exists in the worktree | `bin/correction.py` resolves the repo from `FLEET_FILTER_REPO` (the dispatcher sets it to `<repository>`), so it reads the **main** checkout's ledger and refuses anything unmerged - while `bin/exploit-regress.py`, `bin/exploit-status.py` and `bin/exploit-upstream.py` resolve `REPO_ROOT` from `__file__` and do read the worktree. Run it as `FLEET_FILTER_REPO=$PWD bin/correction.py ...` from the worktree (filed as friction, refused at the lane's 3-per-2h cap). |
| the same, but it *succeeds* - and the file you edited is not the one you are working on | `bin/correction.py` writes into the checkout `FLEET_FILTER_REPO` names, so running it without `FLEET_FILTER_REPO=$PWD` from a worktree updates `<repository>/lab/exploits/<CVE>/manifest.json` and exits 0 while the worktree copy stays as it was. Three consequences, all learned at once: the branch commit missed the corrections, the primary checkout was left dirty, and `bin/release-cve.sh` - which checks the *worktree* for uncommitted changes but merges inside `$REPO` - then died with `not a fast-forward; rebase the branch on main first` when the real error above it was `Your local changes to the following files would be overwritten by merge`. Reconcile by hand (the two copies differ only in the fields each one fixed), then `git checkout --` the primary copy before the release. |
| a published number disagrees with the code it describes (`66 positive` written where the entry declares 67) | count from the generator, not from the prose: 14+8+19+14+12 = 67, and the A/B sends 96 probes = 67 positives + 28 negatives + 1 control, so 66 cannot be right (PR #126 review, correction 6). Once `main` points at the commit that carried the wrong number, do not rewrite the message - a rebase breaks the fast-forward and orphans the shas the entry quotes; correct it in the files and in a correction. |
| `image_digest` in a ledger entry holding the podman **image id** | `provision.sh` prints both (`--> 99b1881165af` at build, `digest vuln localhost/...@sha256:530f1d83...` from `podman inspect --format '{{index .RepoDigests 0}}'`); the field means the RepoDigest (that is what CVE-2026-145705 quotes), so quote the measured digest and keep the image id under `image_id` - the entry's own provisioning script is the file that says a value nobody measured is a claim the next session cannot check (correction 7). |
| the corpus says the disclosed body carries `validation=HMACSHA1` and the transcript says `HMACSHA256` | the algorithm string comes from the disclosed file (`web.config` sets HMACSHA256), and the four `/classified.aspx` disclosures print `validation=?` with an empty key because that file has no `machineKey` element - quote the file, not a remembered value (correction 4). |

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
