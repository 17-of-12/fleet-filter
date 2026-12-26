# TRENDnet (application runbook)

Cves: CVE-2026-155980 (TEW-921DAP `ezmesh_connect.lua` / `dpp_info`, lane
[../trendnet-155980/](../trendnet-155980/)).

The device is an ARM Wi-Fi EasyMesh access point and its HTTP layer is a set of Lua files inside the
vendor firmware, so there is no vendor container image to run and no fixed firmware to put beside a
vulnerable one (TRENDnet did not respond; IONIX records the model end-of-life). Everything here is
therefore the *emulated* shape, built the way lab/dlink-151073 and lab/catdv-156441 emulate a firmware
program: one Python file that reproduces the handler's behaviour, generated from the store entry so the
image cannot ship a route set its own signature disagrees with.

## Versions

| firmware | arm | what it is |
| --- | --- | --- |
| `2.18B03` | vuln | the affected release the queue names (2.13B02 is the other; the lane builds only 2.18B03) |
| `2.18B03-patched` | patched | the same build with `dpp_info` shell-quoted before interpolation - a mitigation twin, not a release: the `-patched` suffix is the house form (lab/dlink-151073 `1.01ALB12-patched`, lab/catdv-156441 `10.8.1`) when no vendor fix exists |

Both arms answer `Server: TRENDBrowser/2.18B03`. That banner is a lane declaration - no publication
records the device's HTTP banner - so it must not be quoted as a measured fact (see
`lab/trendnet-155980/gen_store_entry.py`'s PROVENANCE).

## Build

From the lane directory, on a machine with the repo (the venv is a symlink to the parent checkout's
`.venv` in a worktree, so `$PWD/.venv/bin/python` works but `python3` alone has no PyYAML):

```bash
cd lab/trendnet-155980
./provision.sh                      # regenerate, build both arms on ff-apache02, run both containers
./provision.sh --build-only         # build the images, leave the containers alone
SSH= RUNTIME=docker ./provision.sh  # build and run on the machine you are on
```

`provision.sh` runs `build-vhost.py` and then `build-vhost.py --check` first, so a stale committed
`app/` fails provisioning instead of quietly producing an A/B of a different site; it stages
`Containerfile` + `app/` into the gitignored `tmp/`, tars that to `operator@10.20.0.226:/tmp/ff-trendnet-155980-stage`,
and builds `localhost/ff-trendnet-155980:2.18B03-{vuln,patched}` with `sudo -n podman build`. One
variable (`FIRMWARE`) is the source of the image tag - a second default that disagrees with
`lab/manifest.json` is PR #140's finding on the D-Link lane. Container ports are 8190 (vuln) and 8191
(patched), the pair `lab/manifest.json` allocates to this CVE; read them from there, never from memory.

First run in this worktree needed `chmod +x provision.sh` - the file was written without its execute
bit and `./provision.sh` answered `Permission denied`, which reads like a sudo problem and is a mode
bit.

## Preconditions

The advisory assumes the thing it never ships. Three things had to be built before any request could
prove anything:

* **the handler's program.** `app/ezmesh.py` models `handle_request`: it reads `dpp_info` from the query
  string and the POST body (body wins over query, the way a CGI dispatcher does), builds
  `wifi_dpp --uri <value>` (vuln) or `wifi_dpp --uri '<value>'` (patched), runs it through `/bin/sh` and
  returns the captured stdout base64'd in the JSON answer. The program name is a declaration; the file
  `app/wifi_dpp` is a `/bin/sh` stub installed at `/usr/local/bin/wifi_dpp` whose output is a function
  of its arguments only (no hostname, date or uid), which is what lets `--execute` compare bytes on the
  developer host and in the container.
* **a shell model that is not `str.split()`.** `";id;"` under the vuln arm is `wifi_dpp --uri ";id;"` -
  one quoted word, semicolons passed through, no second command - so a naive tokenizer invents an
  exploit that the shell would not run. `shell_words()` in `app/ezmesh.py` removes one level of quoting
  and expands unquoted backticks and `$(...)`, and the payload table records which spellings actually
  split.
* **host-independent expectations.** Every declared `command_stdout` must be byte-stable across images,
  except the one row whose value *is* the image (`dpp_info=A1B2C3D4E5;id`), which is marked
  `verifiable: false`, skipped by `--execute` with a printed skip line, and quoted from the container's
  real `id` output by `provision.sh`.

## Verification

The request that proves the victim vulnerable, and its negative control - both must be run, the second
is what stops "the app answers 200" from being mistaken for "the CVE is fixed":

```bash
# the exploit request (read back out of app/arms/vuln.json by provision.sh, never retyped)
GET /json/ezmesh_connect.lua?dpp_info=A1B2C3D4E5;echo pwned
#   vuln    {"command":"wifi_dpp --uri A1B2C3D4E5;echo pwned",
#            "command_stdout":"ZHBwLXVyaT1BMUIyQzNENEU1CnB3bmVkCg==", ...}   -> dpp-uri=... / pwned
#   patched {"command":"wifi_dpp --uri 'A1B2C3D4E5;echo pwned'",
#            "command_stdout":"ZHBwLXVyaT1BMUIyQzNENEU1Cg==", ...}           -> dpp-uri=... only
# the negative controls: the same route with no payload, and the origin's ordinary page
GET /json/ezmesh_connect.lua                      # 200 {"status":"error","message":"missing dpp_info"}
GET /                                             # 200, 305 bytes, identical on both arms
```

```bash
./poc.py check   --arm vuln      # 58 declared routes against :8190, 0 mismatches
./poc.py exploit --arm vuln      # verdict: EXPLOITED (9 of 30 responses carried injected output)
./poc.py check   --arm patched   # 58 declared routes against :8191, 0 mismatches
./poc.py exploit --arm patched   # verdict: NOT-VULNERABLE (0 of 30 ...)
./gw-ab.py --run data/lab/poc-runs/<run> --backend http://10.20.0.226:8190 --direct
```

The container's own build transcript is part of the verification, not a side effect: the Containerfile
runs `--self-test` (re-simulate every declared route and compare) and `--execute` (run every declared
command through the real `/bin/sh`) at build time, and `provision.sh` copies both out with
`sudo -n podman exec ff-trendnet-155980-<arm> cat /app/build-execute.txt` so the ledger can quote
`uid=0(root) gid=0(root)` from the image rather than from a guess. Through the gateway, the same
`GET /json/ezmesh_connect.lua?dpp_info=A1B2C3D4E5;echo pwned` answered
`404 exploit-probe;drip_ms=2550;chunks=52` with the gateway's deception body - and the difference is
measurable: the with-arm body is the deception page, the without-arm body is the JSON above carrying
`pwned`, so the blocked request is the one where the command did not run.

## Walls

* **`locate()` returning line indices to a caller that wanted byte offsets.** The first version of
  `gen_store_entry.py`'s block locator returned `(start_line, end_line)` and `write_store()` sliced the
  file with them, which truncated `controller/signatures/signatures.yaml` to 190 lines and failed
  `yaml.safe_load` with a `ScannerError` at line 350. Fixed by returning character offsets and by
  bounding the block the way `lab/catdv-156441` does (this entry's header comment to the next entry's
  header comment) rather than to end-of-file - the failure mode `lab/xdb-127507` and `lab/node-143945`
  both recorded when something was appended after them. Nothing printed an error: the write succeeded and
  the file was gone, which is why `bin/store-sync.py --repo` is run before and after any store edit.
* **A regex that changes between runs, and a `$` that wasn't escaped.** The `dpp_info` alternation was
  built with `sorted(set, key=len, reverse=True)`, which leaves equal-length values in set-iteration
  order, so the rendered entry - and its sha256 - moved between runs with no edit. Sorting by
  `(-len(value), value)` fixed the drift; `re.escape()` on each value fixed the next failure, where
  `$(echo pwned)` made the fixture miss its own matcher in `tests/unit/test_signatures.py`.
* **A fixture that encoded the wrong character.** `dpp_info=A1B2C3%44E5` decodes to `A1B2C3DE5`, not to
  `A1B2C3D4E5` (`%44` is `D`, not `4`); the intended spelling is `A1B2C3D%34E5`. A route can look
  perfectly declared and still carry a value the payload family never had - check decodings, not just
  spellings.
* **Row matching that ignored the body.** `dispatch()` selected a recorded row with
  `row.get("request_body") in (None, body)`, so the declared body-less `POST /json/ezmesh_connect.lua`
  negative answered every `POST` that *did* carry `dpp_info=`; `--self-test` then died parsing the
  missing-parameter body as a dispatch answer. Match on `(method, request, request_body)` exactly and
  fold HEAD onto GET only for the same target.
* **An expectation copied from the wrong base image.** `DECLARED_STDOUT["id"]` said
  `uid=0(root) gid=0(root) groups=0(root,root)` (a GNU coreutils line, and the one lab/dlink-151073's
  image prints) while this image is `python:3.12-alpine`, whose busybox `id` prints
  `uid=0(root) gid=0(root)`. The row is skipped by `--execute` either way, but a declared value that
  contradicts the container is a claim the ledger can no longer check.
* **The parity table that hid the CVE.** Two categories (identical / differing) counted the quoted
  `";id;"` row as "differing" alongside real injections and put the well-formed values in "identical"
  although their command strings differ. `build-vhost.py` now writes three: `identical` (the CVE is not
  involved), `command_only` (both arms ran the same command, only the quoting differs) and `effect`
  (`command_stdout` differs - the vulnerability), and `--check` prints the three counts.
* **The gateway's own request-line parser, again.** A raw double quote in the request target is answered
  400 before detection runs (lab/apps/dlink.md records it for the same class of payload), so the
  percent-encoded `%22` spelling is the sendable one and the raw spelling is only ever a fixture.
* **`provision.sh` without its execute bit** (`Permission denied` from `./provision.sh`), and a worktree
  `.venv` that is a symlink to the parent checkout's venv - use `<repository>/.venv/bin/python`
  or `$PWD/.venv/bin/python`, not a bare `python3`, or PyYAML is missing and the generator exits 2.

## Gotchas

* The gateway on this host listens on `127.0.0.1:8806` and every victim on ff-apache02 is reached through
  it, so a session that reuses one source address gets `on_quarantined = "inline"` behaviour after the
  first claim: the A/B's *without* arm showing 8 inline answers is CVE-2026-151073's body marker firing
  on a body this entry declares as a negative plus the quarantine that follows it - not this entry
  matching while excluded. Read `arms.json`'s `spool_files` before concluding anything about an arm.
* `bin/lab-session.py` only triggers the spool drain on a probe whose group is literally `after`, and
  the gateway files at most one claim per `(source, key)` per `[spool] min_interval_s` (300), so a
  recording with four signature probes shows three claims and that is correct.
* Victim logs are not local files: they are `podman logs` on ff-apache02, fetched over
  `ssh -i ~/.ssh/fleet_dispatch_key operator@10.20.0.226`; run `bin/lab-session.py` with
  `--no-victim-log` and keep the fetched copies next to the PoC transcripts.
* The host clock is EST, so journal and `systemctl` timestamps print five hours behind the UTC every
  record here uses.
