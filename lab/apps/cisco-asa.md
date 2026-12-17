# Cisco ASA / FTD (the VPN web server) — runbook

The estate's only Cisco entries are this one. ASA Software and FTD Software ship as signed images for
appliance hardware and for ASA-on-ESXi/KVM — there is no Linux package to install and no vendor
container to pull, so the victim here is an authored emulator: `app/asavpn.py`, generated from the store
entry, run from a Containerfile whose only difference between the two arms is the arm's spec (the
pattern `lab/fortinet-147577`, `lab/pan-os-0342` and `lab/dlink-151073` use for appliances). What the
emulation can and cannot prove is stated below and in `lab/exploits/CVE-2026-131524/manifest.json`.

Related: `lab/exploits/CVE-2026-131524/manifest.json` (the ledger entry), `lab/asaftd-131524/` (the lab
directory), `docs/EXPLOIT-CORPUS.md` (the corpus section).

## Versions

The advisory's *Fixed Software* table is the only place the affected set is written down, and the
prose ("prior to 9.16.4.103, 9.18.4.94, 9.20.4.49, 9.22.3.26, 9.23.1.47, 9.24.1.26") is the same list
read the other way round: every one of those six is the first fixed build of its train, so the last
*vulnerable* build of the 9.24 train is 9.24.1. FTD's list (7.0.10, 7.2.12, 7.4.8, 7.6.6, 7.7.13,
10.0.2, 10.1.0) is the same advisory's other half.

| arm | version | why this one |
| --- | --- | --- |
| vuln | `9.24.1` | the last release before 9.24.1.26 on the 9.24(x) train, so it is inside the affected set rather than an invented number |
| patched | `9.24.1.26` | the fix release the advisory names for that train — a real Cisco build, not a mitigation twin (unlike D-Link, Cisco ships the fix) |

The FTD twins (7.x / 10.x) were not built: one vulnerable/patched pair is what the proof needs, and the
advisory attributes both products to the same VPN web server, so a second pair would repeat the same
measurement at a different version string. The `versions` table lives in `gen_store_entry.py` and every
artefact (arm specs, image tags, manifest, store header) is rendered from it.

## Where the victims live

| container | host | ports | image | arm |
| --- | --- | --- | --- | --- |
| `ff-asaftd-131524-vuln` | ff-apache02 (10.20.0.226) | 8138 | `localhost/ff-asaftd-131524:9.24.1-vuln` @ `sha256:1989069acb79b440cf48bb1510c512a106a6166c60b49a14d060c550392cc145` | ASA 9.24.1, `buffer_bound_check: false` |
| `ff-asaftd-131524-patched` | ff-apache02 (10.20.0.226) | 8139 | `localhost/ff-asaftd-131524:9.24.1.26-patched` @ `sha256:296572dd4fa66073d95356c619554238d24fbdecca0d617f91b1d81b84495b27` | ASA 9.24.1.26, `buffer_bound_check: true` |

8138/8139 are this CVE's pair (`lab/manifest.json` is the only place that records which port belongs to
which CVE; 8136/8137 are CVE-2026-151073 and 8132/8133 CVE-2026-0342). The gateway's own listener on
this node is 127.0.0.1:8806 and the A/B's two temporary listeners are 8834/8835 — three different
port families, and confusing them is its own wall (below).

## The exact commands that built it

```bash
# 1. the store entry, then the app and both arm specs generated from it, then prove the tree matches
python3 lab/asaftd-131524/gen_store_entry.py --write     # renders the entry into the store
python3 lab/asaftd-131524/build-vhost.py --all           # --all is REQUIRED (no default action, see Walls)
python3 lab/asaftd-131524/build-vhost.py --check         # 0 problems, or the tree is stale

# 2. build both images and start both containers on ff-apache02 (ssh + `sudo -n podman`), print the
#    parity table and both image digests into provision.log
cd lab/asaftd-131524 && ./provision.sh                   # SSH=operator@10.20.0.226 is the default

# 3. the A/B and the four direct transcripts, in the shape bin/check.sh --all expects
.venv/bin/python lab/asaftd-131524/gw-ab.py \
    --run data/lab/poc-runs/CVE-2026-131524-<run> \
    --backend http://10.20.0.226:8138 --direct
# starts its own two gateway listeners (8834 with, 8835 without) and stops them itself;
# a stale one is stopped with bin/gateway-stop.sh --port 8834 (never `pkill -f`, see Walls)

# 4. the same two transcripts without an A/B, when you only want the victim's answer
.venv/bin/python lab/asaftd-131524/poc.py --arm vuln    check   --url http://10.20.0.226:8138
.venv/bin/python lab/asaftd-131524/poc.py --arm patched exploit --url http://10.20.0.226:8139

# 5. the policy this worktree deploys, and the reload the manifest records
.venv/bin/python bin/render-topology.py --topology behind-lb-plain --host build01.lab \
    --backend http://10.20.0.226:8138 --trusted-proxy 10.20.0.0/24 --bind 127.0.0.1:8806 \
    --spool-dir var/deploy/spool --map var/deploy/quarantine.map --source-commit <commit> \
    --out var/deploy/policy.toml
bash bin/gateway-reload.sh --pid var/deploy/gateway.pid --log var/deploy/gateway.log
journalctl -u fleet-filter-gateway -n 5 --no-pager      # or read the --log file it tails
```

Order matters in step 1: `app/arms/*.json` and `app/routes.json` embed `entry_sha256` and
`store_sha256`, so after any change to `render()` the sequence is `gen_store_entry.py --write` →
`build-vhost.py --all` → `--check`. Running `--check` alone after a store edit reports three stale
files that a regeneration fixes (this cost one round trip).

## What the advisory assumes and the image does not ship

The vulnerability is in a *program* Cisco ships inside a closed appliance: the VPN web server parses a
request field, copies it into an internal buffer, and the copy is what overruns ("an increase in memory
utilization or a crash of the device, or allow remote code execution as root"). Nothing outside Cisco
can run that program, so the emulator has to model the *mechanism*, not just the routes. What it models,
and where each choice is recorded:

* `app/asavpn.py: field_of()` decides which bytes the server copies (`webvpn=` from the query string,
  else the document name, else the form-body value), and `BUFFER = 64` is the size. The advisory names
  no size, so the size is declared in code and the store's tier-1 regex is generated from it
  (`[A-Za-z0-9._~%/+-]{65,}$`) — the entry cannot claim a longer value than the victim overflowed on,
  and cannot claim a shorter one either.
* `copy_into_buffer()` allocates 64 bytes plus a marker block (`session-struct`), performs the copy and
  returns what is in both. `--execute` runs it for every declared row and compares the bytes with the
  recorded ones, so the vuln arm's `--execute` is the overflow *happening* (the byte at offset 64 is
  gone) and the patched arm's is the refusal (both blocks unchanged). The `X-Asa-Crash:
  heap-block-corrupt` header and the `/var/log/crashinfo` line are generated from that result rather
  than hard-coded, which is why the patched arm cannot produce them: a build that bounds the copy
  cannot crash, so `append_crashinfo()` returns None.
* The routes are the five portal paths the ASA detection source names (`/+CSCOE+/*`, `/+CSCOU+/*`,
  `/+webvpn+/*`, `/+CSCOT+/*`, `/CACHE/sdesktop/*`) plus the pages under them — not one page invented
  for the CVE — so the tier-2 surface variant lists what the vhost really answers.

What it cannot prove: that Cisco's httpd really allocates 64 bytes, or that a real appliance returns 500
with that header. The honest claim is the one the manifest makes — the *shape* of the request, the
version pair, and the counterfactual are grounded in the advisory; the buffer size is the lane's own
modelled constant, declared in code where a reviewer can disagree with it.

## The request that proved it, and the negative control

```
GET /+CSCOE+/logon.html?webvpn=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
                                                       (65 bytes — one past the modelled 64-byte buffer)

HTTP/1.1 500 Internal Server Error          (vuln arm, 9.24.1)
Server: cisco-IOS
content-type: text/html; charset=UTF-8
x-ff-arm: ff-asaftd-131524-vuln
x-asa-crash: heap-block-corrupt
  → body: "…<h1>Internal Error</h1><p>The VPN web server encountered an internal error while
    processing this request.</p>…" and the container's /var/log/crashinfo gains
    `<timestamp> webvpn field: 65 > 64 | buffer_after=… | adjacent_after=AAAA…`

HTTP/1.1 414 Request-URI Too Long           (patched arm, 9.24.1.26), same request bytes
  → body: "…<h1>Request-URI Too Long</h1><p>The requested target exceeds the 64-byte limit for the
    field this server copies it into.</p>…" and no `x-asa-crash` header at all
```

The negative control is the pair of ordinary requests: `GET /` answers the same 221-byte redirect
document on both arms (`location: /+CSCOE+/logon.html`), and `GET /+webvpn+/index.html` with an empty
value answers the portal page on both. Without them the 500 on the vuln arm could be a broken container,
and that is the failure `lab/iis-145705` and `lab/dlink-151073` both write about. Through the gateway the
same control appears as the bystander rows in the session: proxied by the origin in single-digit
milliseconds from an unclaimed address while the claimed address is dripped.

## Walls that looked like the bug and were not

Every one of these cost time in this lane and each is fixed in the lane's own files, not just here:

1. **The entry was written in the pre-63030 shape.** The first version of `gen_store_entry.py` rendered
   `name/vendor/product/cvss/cwe/status` at the entry level and `uri_regex` directly on the variant.
   `tests/unit/test_signatures.py` reads `variant["match"]["uri_regex"]`, so every fixture of this entry
   answered "input is neither a bare URI/header nor a parseable log line": the signature existed in the
   store and nothing in it could be evaluated. The field set is now the 63030 one
   (`id, cve, title, source, class, vuln_layer, response_profile_default, verdict_to_report, applies_to,
   fp_guard, ttl, added, review_by, evidence_max_bytes, variants[]`) — copy the schema from
   `lab/dlink-151073` or `lab/pan-os-0342`, not from an older lane.
2. **`render()` had a leading newline, then a trailing blank line.** `build-vhost.py --check` compares
   `stored[start:].rstrip() + "\n"` (start = the byte index of `block_marker()`) against `render()`, so
   a leading `\n` or a trailing blank line can never match — the entry is in the store and the check
   still fails. Both were removed; `lab/dlink-151073`'s generator ends its line list without a trailing
   `add("")`, which is the reason its check passes.
3. **`build-vhost.py` has no default action.** `python3 build-vhost.py` exits 1 with
   `error: one of --arm, --all, --check or --print-app is required`, and `provision.sh` copied from
   dlink (whose build-vhost defaults to "regenerate") died on it. The flag is now explicit in
   `provision.sh`.
4. **`"$PWD/.venv/bin/python" bin/check.sh --python` is a SyntaxError.** `bin/check.sh` is bash; the
   gate line in the work-queue addendum tempts you into running it with the venv interpreter, which
   answers `SyntaxError: closing parenthesis ')' does not match opening parenthesis '[' on line 77`. Run
   `bash bin/check.sh --python`. (Same class as `bin/gateway-reload.sh`, recorded in `lab/apps/iis.md`.)
5. **The live `Server` header was `cisco-IOS ` with a trailing space.** `BaseHTTPRequestHandler` builds
   it as `server_version + " " + sys_version`, so `sys_version = ""` still left the space and
   `check-vuln.txt` reported *116 declared routes, 116 mismatches* while every row's body hash said
   `OK` and `missing_headers=server`. `serve()` now overrides `version_string()`. A header comparison
   that fails on whitespace looks exactly like a wrong arm answering.
6. **`poc.py` read `gse.BUFFER`** (the constant lives in `app/asavpn.py`, reachable as `gse.asavpn`).
   The exception fired *after* both gateway arms had been measured and before `arms.json` was written, so
   the run directory was half-full and the whole A/B had to be re-run. Anything that runs after the
   expensive part deserves a read-through before the expensive part.
7. **`pkill -f` is banned on this host** (a wrapper refuses it: procps matches the whole command line,
   including the shell running it, and three sessions were lost on 2026-12-11). Use
   `bin/gateway-stop.sh --port 8834`, `systemctl stop <unit>`, or the `pgrep -f '[g]w-ab.py' | xargs -r
   kill` bracket trick.
8. **A stale gateway arm makes `gw-ab.py` refuse**, with a message that reads like a bug
   (`127.0.0.1:8834 is already accepting - an arm from an earlier run is still running`). It is right,
   and the fix is to stop that pid rather than to pick another port and leave a second listener behind.
9. **`/+CSCOU+/home%20page.html` is not decoded by the victim.** The portal's real document name has a
   literal space in it and the fixture spells it `%20`; `field_of()` deliberately does not percent-decode
   (the overflow happens on the bytes as sent), so `%2E`×24 is 72 bytes and overflows while the decoded
   24-byte name would not. An entry that decoded before measuring would under-claim.
10. **The gateway's prefix projection over-matches the honest values.** `gateway_prefixes` ends at
    `?webvpn=`, so `/+CSCOE+/logon.html?webvpn=DefaultWEBVPNGroup` — a tier-1 *negative* to the regex —
    is still enforced inline. The store comment says so instead of leaving it to be discovered, and
    `lab/dlink-151073`'s PR #140 note is the format this copies.
11. **`bin/lab-session.py --no-victim-log` did nothing** (friction 151, since fixed). The flag was
    parsed at `bin/lab-session.py:442` and read at no call site — the victim log was fetched whenever
    `--victim` was non-empty. So this session's `--victim ff-apache02:8138`, the `host:port` pair the
    lab manifest gives where the flag's own form is `user@host:/vhost/dir` (`:37`, and that example path
    was itself wrong: `/var/lib/lib/ff-httpd/2.4.49`), made ssh fail, and the tool stored
    `log read failed: ssh: Could not resolve hostname ff-apache02` *as the log body*. `wire_check()` takes
    any non-empty string for a log, so every proxied row read `proxied but absent from the victim log`
    and the first session for this CVE shipped `wire mismatches: [6, 7, 10]` for three rows the origin
    had answered with 200s. Both paths now resolve the victim through `victim_log_source()`, the flag
    wins over `--victim`, and a failed ssh read leaves the log empty instead of becoming it, so the rows
    say `no victim log available` and the tally says `wire mismatches: none` — the answer the flag always
    promised. The general lesson: a manifest names a victim as `host:port` and the recorder wants
    `user@host:/vhost/dir`, and any tool that records "the check ran" from a string it failed to read is
    reporting its own plumbing as a finding.
12. **`lab/manifest.json` has to declare the victims before the gate believes the verdict.**
    `bin/exploit-regress.py` answers `CVE-2026-131524: victim ff-apache02/9.24.1 is not declared in
    lab/manifest.json` and exits 1 while the two containers are missing from ff-apache02's `expected`
    list, even though `lab/exploits/CVE-2026-131524/manifest.json` describes them. The version strings
    must match the exploit manifest exactly (`9.24.1`, `9.24.1.26`). That file is `indent=1` JSON: writing
    it back with `json.dumps(..., indent=2)` reformats 544 lines and buries the 20-line addition in a
    whole-file re-render the reviewer has to read (this lane reset that commit and redid it at indent 1).
13. **Any later store edit re-stales the three shipped topologies** (the same wall
    `lab/apps/dlink.md` item 9 records). The store edit that filled this entry's `MEASURED` block moved
    `store_sha256` from `0633349e…` to `3530b1a4…`, and `tests/unit/test_topologies.py` compares that
    comment line, so all three `deploy/topologies/*/policy.toml` had to be re-rendered again in a second
    commit (`7b2e5e6`). Render them from the inputs the test pins in `EXAMPLE_INPUTS` —
    `gateway.example.edu` / `origin.example.edu`, backend `http://127.0.0.1:8080`, the proxies each
    example declares — *not* from this lane's host and backend: those belong to `var/deploy/policy.toml`,
    and rendering the shipped example with them is a change the test still rejects.

## Deploys from this worktree

`var/deploy/policy.toml` (sha256 `d00bd69acdef4a523252590ee9d201ec3a842b0a53d2b711269af58e59c721f4`,
`source_commit e9c1502`), started as the transient unit
`sudo -n systemd-run --unit=fleet-filter-gateway --uid=operator … --policy $PWD/var/deploy/policy.toml`
(pid 1373075, recorded in `var/deploy/gateway.pid`), reloaded with `bin/gateway-reload.sh`, and verified
with `bin/lab-session.py` → `data/lab/sessions/cve-2026-131524-deploy-20261217T063918Z`: three trigger
rows answered `404 exploit-probe;drip_ms=2550;chunks=52`, the drain filed the three declared prefixes,
the map went from empty to `127.0.0.3 1`, and `GET /` from 127.0.0.2 was served by the origin in 2.2 ms.
Every lane on this node runs the same `behind-lb-plain` topology against `build01.lab`; the
other two shipped topologies need a certificate this node does not hold.

The second run needed a clean map: the first session's claims lived in `var/lab-gw/state.db`, which the
gateway restores on restart, so `rm var/deploy/quarantine.map` is not enough — stop the unit, remove the
map and the spool, start it again, and only then record the session, or the "before" half of the session
shows an already-claimed address and the trigger rows stop being detections.

## What the gates say

```
bin/exploit-regress.py     exit 0   CVE-2026-131524  blocked  app  4 signature(s), 2 session(s)
bin/exploit-upstream.py    exit 0   ready CVE-2026-131524 … “Every entry is contributable.”
bin/check.sh --all         exit 1   4 → 2 failures: test_prune_scratch.py (python, python3)
```

Both remaining failures are the worktree, not the lane, and are already filed as friction 150: the same
test file passes 257/0 in the main checkout and fails here with `prune-scratch: …/projects is not named
tmp/ or $FLEET_FILTER_TMP` because a worktree has no `CLAUDE.md` to name the project. `test_topologies.py`
was the other two failures and is fixed by the re-render in wall 13.
