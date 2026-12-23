# Node.js (the bundled V8 engine) runbook

Applies to any CVE whose affected product is **Node.js core or the V8 it bundles**. The reason this is
a separate runbook from `apache.md` or `php.md`: for an engine bug the *build* is the vulnerability, so
nothing about the application tells you whether you are standing on an affected version, and the lab
cannot emulate its way around that. First entry:
[CVE-2026-143945](../exploits/CVE-2026-143945/manifest.json) - a use-after-free in V8's JSON parser,
lane directory [../node-143945/](../node-143945/).

## CVE-2026-143945 (use-after-free in `deps/v8/src/json/json-parser.cc`, December 2026)

Vendor facts, kept apart from what the lab measured:

* Advisory range: **Node.js >= 26.0.0 and < 26.15.1**, plus the 27 alphas up to `27.0.0-alpha.0.3.0`;
  fixed in **26.15.1** and `27.0.0-alpha.0.4.0` by the backport of V8
  `c00d450dc6098c50b94569ec8ae8a5c0ca77cb7f` (`nodejs/node#68338`). `CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
  (9.8), CWE-416, GHSA-x786-6gw9-p85p. NVD is still *Awaiting Analysis* and carries **no CPE set**, so
  the range cannot be read from NVD - it comes from the nodejs.org advisory and the GHSA.
* Published impact is memory corruption and denial of service. The working RCE against stock 26.15.0 is
  binary-specific and non-public, so this lane never describes it as an RCE PoC.
* Reference PoC `github.com/badrelhouari/cve-2026-143945`, vendored byte-for-byte (a restyled vendored
  PoC stops being citable by hash - the `lab/iis-145705` rule):
  `app/http-target.js` `0c775bba…`, `app/local_poc.js` `c84aa6c9…`, `reference_remote_poc.py` `bff2fd8c…`,
  `reference_README.md` `302caad9…`. The vendored README links to two more files in that repo, so those
  are vendored too - `LICENSE` `12d692c135cd…`, `docs/technical-analysis.md` `bc39ebc90a10…` - because
  `bin/check-doc-links.py` checks every tracked Markdown file's relative links and an unvendored target
  fails the gate; editing the README's links instead would have broken the cited hash.

The request that proves it, and the answer on each arm:

```text
POST / HTTP/1.1                      body 40002 B, sha256 c75934beed18dac9…  = '[1,\n' x 10000 + '1]'

vuln arm (v26.15.0)  two manifestations, both observed:
                       a) connection closed with no response, container ExitCode 139 (SIGSEGV),
                          OOMKilled false
                       b) 200 `parse error: SyntaxError; lines=not-array` (body sha256 984747b7c735…) -
                          the type confusion: JSON.parse threw, the catch ran, and `body.split('\n')`
                          on the freed string returned a 3-character string instead of an array
patched arm (v26.15.1) 200 `parse error: SyntaxError; lines=10001`, container still running
```

| arm | version | where the number comes from |
|---|---|---|
| vuln | `v26.15.0` | `node --version` inside `docker.io/library/node:26.15.0` (image id `d98b8fe1…`) - the last release the bug exists in, and the build the reference PoC was written against; the Containerfile asserts the string at build time and the local probe prints it again (`node v26.15.0 v8 14.6.202.34-node.58`) |
| patched | `v26.15.1` | `node --version` inside `docker.io/library/node:26.15.1` (image id `787d2dbf…`) - the fix release named by the advisory and the GHSA |

V8's own version is the number the fix landed in (`14.6.202.34-node.58`, printed by the probe), and
the only other version-like signal the endpoint gives: `node --version` is the sole header-free way to
tell the two arms apart, because a plain `http.Server` sends no `Server:` value at all. The vendored
`http-target.js` prints a NOTE claiming the server is vulnerable on `26.0.0 .. 26.15.0` and its own
condition is off by one - it warns on exactly `v26.15.0`, which the advisory lists as the last
vulnerable release, so the note is right about the arm and wrong about the range. The file is vendored
byte-for-byte, so the quirk is documented here rather than patched (lab/iis-145705's rule).

Both images already exist on `ff-apache02`; **do not rebuild them** - `provision.sh` starts them, and
rebuilding costs a pull and can change an id the manifest cites.

## Build (what actually ran)

```bash
./lab/node-143945/gen_store_entry.py --write        # store entry + arms.tsv + app/arms/*.json + probes
./lab/node-143945/gen_store_entry.py --write-app     # the derived app tree (http-target, local_poc, arms)
./lab/node-143945/provision.sh                       # both arms on ff-apache02, podman build + run
./lab/node-143945/provision.sh --build-only          # images only; --vuln-only / --patched-only exist
```

The Containerfile takes two coupled args (`BASE_IMAGE`, `EXPECTED_NODE_VERSION`), both from `arms.tsv`,
and fails the build unless `node --version` prints the expected string - `FROM ${BASE_IMAGE}` succeeds
whatever the tag resolves to, so the build asks the engine rather than the tag. A second arg,
`EXPECTED_PROBE_RESULT`, makes the build run the vendored `local_poc.js` and require the arm's own
verdict (`VULNERABLE` on 26.15.0, `clean` on 26.15.1), which is step 0 recorded inside the image.

## Preconditions the advisory assumes and the image does not ship

1. **The handler must reuse the parsed body.** The reference's `http-target.js` answers a caught
   `SyntaxError` and then calls `body.split('\n')`; that reuse is the use-after-free. A handler that
   catches and replies with a constant survived 25 repeat payloads without corrupting anything, so a
   vulnerable *build* is not a vulnerable *endpoint* - which is why the vendored target, not a framework,
   is the victim here.
2. **Depth has to reach ~7200.** Measured on the exact build: depth 7000 answers cleanly
   (`lines=7001`), 7200 corrupts, 10000 corrupts. A 200-byte deeply-nested body proves nothing.
3. **Only that byte sequence corrupts.** The reference tested four shapes and the lane re-measured them:
   `'[' x N`, `'[{' x N` and `'[1,' x N` without the newline do not trigger it. An arbitrary "deep JSON"
   payload is not this CVE, and the CRLF spelling (`[1,\r\n[1,\r\n1]`) is parsed but not corrupted *and*
   is not matched by an LF marker - the disclosed residual risk.
4. **The gateway must buffer the body.** `deploy/topologies/behind-lb-plain/policy.toml` ships
   `max_body_bytes = 8388608`, so a 40002-byte payload is read and searchable; with a smaller cap the
   request would be rejected before any marker could match, and the lane would be proving a size limit.
5. **Root podman on `ff-apache02`.** The victim containers live in root's podman; rootless
   `podman ps` answers "no such container" for them, so every runtime call goes through `sudo -n podman`
   (and over ssh by **ip**, not the `ff-apache02` name, which this work host cannot resolve).

## Verify

```bash
<repository>/.venv/bin/python lab/node-143945/poc.py all
# -> data/lab/poc-runs/CVE-2026-143945-<UTC>/  arms.json + check-/local-poc-/exploit-/reference-poc-<arm>.txt
<repository>/.venv/bin/python lab/node-143945/gw-ab.py \
    --out data/lab/poc-runs/CVE-2026-143945-<UTC>/
# -> gateway-ab.json, the with/without transcripts (ports 8897/8898 by default)
```

`poc.py` sends every row of the `gen_store_entry.REQUESTS` table to each arm and grades the answer
against the same table, and it also runs the vendored reference CLI once per arm so the reference's own
verdict line is on the record. `--dry-run` prints what *would* be sent; it is not a run (an earlier
directory was deleted for exactly that reason - see Walls 3).

## The 14-row matrix and why each row is in the set

| row | why |
|---|---|
| `GET /`, `HEAD /`, `GET /healthz` | empty-body baselines: the arms' answers must be identical with and without the rule |
| `POST /` `{"a":1}`, `POST /api/data` `{"status":"ok","n":42}` | bodies that *parse*, so nothing can be corrupted - the benign control in the A/B |
| `POST /` `[1,\n1]` | the near-miss negative: one unit short of the marker, corrupts at no depth |
| `POST /` depth 2, 3, 8, 10 | the marker positives the store quotes verbatim (10/14/34/42 B) |
| `POST /` `[1,\r\n[1,\r\n1]` | the CRLF shape: malformed, uncorrupted, unmarked - the gap on the record |
| `POST /` depth 7000 | the reference's "clean at 7000", measured on the exact build |
| `POST /` depth 7200, 10000 | the CVE rows: the vuln arm's allowed answers are `crash`, `lines=not-array`, or the clean line; the patched arm's is only the clean line |

## Walls (each one looked like the bug and was not)

1. **`reference_remote_poc.send()` returns only the status line.** A harness that reports "the response"
   from it is quoting a 17-byte string; and `http.client` *raises* on the zero-byte crash response, which
   is why `poc.py` owns one raw-socket sender that returns status, headers, body and body digest for
   every row, and uses `http.client` only for `HEAD` (where there is no body to hash).
2. **Node answers chunked.** The first harness graded a correct patched answer as
   `200 22\r\nparse error: SyntaxError; lines=1\n\r\n0` - the chunk-size line inside the body. A
   `dechunk()` is now part of the sender; `http.client` had been hiding this in the earlier draft.
3. **`--dry-run` output is not a verdict.** `reference-poc-patched.txt` in the first directory quoted a
   `python3 - <<'PY'` heredoc; a later commit captured the real CLI invocation. The directory itself was
   replaced (see `corrections` in the manifest).
4. **ssh built from the arm's `host` name** (`ff-apache02`) fails to resolve from this work host -
   `exit 255`, and both arms looked like dead victims. `poc.py` now builds `user@ip` from the arm row.
5. **The expectation table lied by omission.** It declared `crash` or the clean answer at depth >= 7200
   and omitted `lines=not-array`, which is exactly what the vulnerable arm answered - so the two rows
   carrying the CVE were reported `MISMATCH` until the table was corrected.
6. **A segfaulted container is not restarted by anything.** After the first crash the container stays
   `exited 139` and every later request is refused: the first A/B attempt returned 502 for all four rows
   of the `without` arm because the origin had died between the arms, not because the rules differed.
   Both harnesses now restart the origin before each request and record it.
7. **`--only CVE-2026-143945` is refused by `render-gateway-detection.py`** for an entry whose only
   projection is a body marker (friction 210): the check counts only uri/header projections as
   enforceable. Render the full store and the store-minus-one instead - that is what the deployed
   listener runs anyway, and it makes both arms identical except for the entry under test.
8. **One shared source address let a stranger's rule answer our negatives.** The first probe file gave one
   address to every non-marker row and a fresh one to each marker row. `/api/data` is covered by a
   different signature (`prefix:/api/data`), which claimed `127.0.0.21`; the two later rows bound to that
   same address then came back `403 generic` from the quarantine map instead of the origin's answer, so two
   of our own negative fixtures were being "proved" by another lane's claim. Every row now gets its own
   address, and the `after` pair is the only place where answering from the map is the point.

## Gotchas

* `node --version` is the only version signal the endpoint gives; there is no banner and no `Server:`
  value that distinguishes 26.15.0 from 26.15.1, so a *header-shaped* signature could never have
  detected this class and the entry is a body marker by necessity.
* The reference CLI classifies only crashes. On the poisoned-answer run it prints
  `target RESPONDED … -> no crash from this request`, which is true and incomplete - the body digest is
  the evidence, and the manifest says so rather than quoting the line alone.
* The vendored `http-target.js` NOTE line warns "vulnerable on 26.0.0 .. 26.15.0" *including* 26.15.0,
  which the advisory says is fixed. The file is vendored byte-for-byte, so the off-by-one is documented
  here and not fixed in place.
* **Do not run `bin/check.sh --all` with `TMPDIR` set to a repository directory.** `bin/check.sh:313` says
  it outright - "Pointing TMPDIR at the repository wholesale is not the fix: the test suite cleans up
  temporary directories and unrelated tests fail with 'Directory not empty'" - and the run this lane did
  with `TMPDIR=<repository>/tmp` is the confirmation: 18 failed checks (`test_app`,
  `test_audit`, `test_bypass`, `test_claim_expiry`, `test_commit_lint`, `test_gateway_reload`,
  `test_ladder`, `test_render_stamp`, `test_test_modules_import`, once per interpreter) and nothing else
  failing. The same file run directly, `TMPDIR=<repository>/tmp
  .venv/bin/python tests/unit/test_app.py`, exits 1, while with the default `/tmp` it prints
  `87 passed, 0 failed`; the shared `tmp/` holds directories an earlier lane could not delete
  (friction-201), so the `mkdtemp`/`rmtree` cycle inside it always fails. `/tmp` here has 29 G free, and
  the quota warning in that same comment is about exports - it is not a reason to point `TMPDIR` at a
  repo. A gate log full of failures of this kind is an environment problem: re-run it before believing it,
  and check whether the branch even touches what failed.
* **A gate that fails only `test_gateway_reload.py` was launched with `nohup` - not slow, not the branch.**
  `nohup` sets SIGHUP to `SIG_IGN`, and a POSIX non-interactive shell cannot trap (or reset) a signal it
  inherited ignored, so the test's responder - `bash -c 'trap "... hup ..." HUP; ...'` at
  `tests/unit/test_gateway_reload.py:66` - never runs its handler and never writes `hup`. Measured here on
  2026-12-23: with the trap set, the file gives the identical 3 failures in 77.1 s that the gate's run gave
  in 77.1 s; with the trap cleared it is 9 passed in 3.4 s in the same shell, and
  `GATEWAY_RELOAD_WAIT=45` changes nothing because the handler is unreachable rather than slow (the earlier
  attribution of this class to host load, friction-198, is only half of it - now filed as friction-212).
  So: run the gate as `bin/check.sh --all > tmp/gate/<ts>.log 2>&1 &` or in the foreground, never with
  `nohup`; `bin/release-cve.sh` inherits whatever the calling shell's disposition is, so
  `GATEWAY_RELOAD_WAIT=45 nohup bin/release-cve.sh ...` refused a tree whose every other step was green.
  Confirm before believing any gate failure: run the named file directly with the same interpreter, and
  `git diff main...HEAD -- tests/ bin/gateway-reload.sh` - empty here, so the script and its test are
  byte-identical to main.

## Deploy (the shared listener, and the one thing the reload line does not prove)

The listener on this host is one process serving one policy for every lane, and the policy file each lane
renders lives in that lane's own worktree (`var/` is gitignored, so the deployment is recorded by path,
hash and the log line rather than by committing the render). The commands that ran here:

```bash
bin/render-topology.py --topology behind-lb-plain --host ff-apache02 \
    --backend http://10.20.0.226:8184 --trusted-proxy 127.0.0.1/32 --bind 127.0.0.1:8806 \
    --spool-dir var/deploy/spool --map var/deploy/quarantine.map \
    --source-commit "$(git rev-parse HEAD)" --out var/deploy/policy.toml
# first render (store c969bdf94f78…): 33326 bytes, sha256 bd4003aae77dbb5f2d321c11dc8ee12a33d6efeb51e306684d70f5ddc5358c65
#    line 24 bind = "127.0.0.1:8806", line 33 max_body_bytes = 8388608,
#    line 38 default_backend = "http://10.20.0.226:8184", one body marker from this entry
# re-render after correction 7 (store 3ffaf94fbc41…): same 33326 bytes,
#    sha256 325eecf7906723b083cfa98d5ed555fb0f6f4cc71ca0bf52fb6983919f7a69d1
# re-render after correction 9 (store 81a64898943b…): sha256 fc57269eff7968df3b46219821d440d3d25fdeb4b415ac17354e861e127ecb64

bash bin/gateway-reload.sh --pid var/deploy/gateway.pid --log var/deploy/gateway.log
# first time -> gateway-reload: confirmed: policy reload: unchanged (... sha256=bd4003aae77dbb5f…)
# after the re-render -> gateway-reload: confirmed: policy reload ok: policy version=…-ff-apache02 …
#    sha256=bd4003aae77dbb5f… -> policy version=…-ff-apache02 … sha256=325eecf7906723b0…
# after correction 9 -> gateway-reload: sent SIGHUP to 2054997 (owner 1000) with kill
#    gateway-reload: confirmed: policy reload ok: … sha256=325eecf7906723b0… -> …
#    sha256=fc57269eff7968df…
```

* **The order the store forces, learned the hard way.** The store's `verify` block quotes the A/B record
  and the deployment session, the A/B record embeds the policy hashes that derive from the store, and the
  session embeds both - so the only order that does not need a second pass is: finish *every* word of the
  entry (`gen_store_entry.py --write`) → render the three shipped topologies and `lab/pingam-133146`
  (they embed `store_sha256`) → run `gw-ab.py` → render `var/deploy/policy.toml` and reload → record the
  session → write the manifest → render the ticker → commit. Editing the entry after the A/B invalidates
  the record it just produced; that cost two extra `gw-ab.py` runs here, because the first wording said
  the `without` arm answered `502` (the origin had crashed on the request a minute earlier and the
  harness recorded the restart) and the next run answered `200 984747b7c7…` again. The entry now names
  both branches, which is what the arm's declared answer set already said (correction 3).

* **`--host` names the victim host, not this machine.** `ff-apache02` is where the backend arm lives;
  the header comment of a render built from the merged store also lists the *other* lanes' victims, which
  is why the shared file was rendered for `ff-apache02` rather than for `node-143945` - renaming it would
  have moved the `version=` string every other lane's recorded session quotes.
* **A restart, not a reload - and then a reload that said something.** `journalctl` showed the last
  transient instance (the XDB lane's, started 03:49:46) had already deactivated, so `gateway-reload.sh`
  had no process to signal; the unit was started from this worktree with `systemd-run` and
  `--policy $PWD/var/deploy/policy.toml`, the main pid read back into `var/deploy/gateway.pid`
  (2054997). The first reload answered `policy reload: unchanged (...)`, which is the form the XDB entry
  warns about: `unchanged` proves the file was not touched, only `sha256=old -> new` proves a *new*
  render took effect. The re-render after correction 7 produced that line - `bd4003aae77dbb5f… ->
  325eecf7906723b0…` - and it is the one the manifest now quotes; a render whose hash cannot be tied to
  a reload line is a render nobody proved was loaded.
* **The sessions recorded against it.**
  `data/lab/sessions/cve-2026-143945-gw-20261223T142147Z` (`policy_sha256 bd4003aae77d…`,
  `store_sha256 c969bdf94f78…`, `git_head e476100d`) was the first: 14 requests, four proxied with the
  origin's answers, seven answered inline as `exploit-probe` and filed, one answered inline by another
  entry's rule, plus the post-drain pair. An earlier recording of the same policy (its first, with a
  shared source address for the negative rows) was deleted rather than kept - see Walls 8. When the store
  moved (correction 7) the policy moved with it, so a second session was recorded against the render the
  listener actually serves: `data/lab/sessions/cve-2026-143945-gw-20261223T155438Z`
  (`policy_sha256 325eecf79067…`, `store_sha256 3ffaf94fbc41…`, `git_head a03dda63`, sources
  `.101`-`.114` per the rule in correction 5, 8 claims, spool drained to 0, no wire mismatches). Its
  `map-before.txt` carries the first session's sources and its `map-after.txt` adds the new block, which
  is the ordering the first record got wrong. A third session, `data/lab/sessions/cve-2026-143945-gw-20261223T172800Z`
  (`policy_sha256 fc57269eff79…`, `store_sha256 81a64898943b…`), exists because the listener's policy
  moved again with correction 9: the rule is that the session names the render the listener serves, so
  every re-render costs a recording, and `lab-session.py --name` is what lets the store and the manifest
  cite a directory before it is written (the same trick the `verify` block uses for its own A/B path).
  It was recorded from a dirty worktree - `git_head 3b512a6b`, the session directory itself is what the
  commit adds - which is what correction 8 already accepted for the other two.
