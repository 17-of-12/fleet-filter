# Runbook: PaperCut MF / NG victims

Used by: CVE-2026-160619 (device-integration Java deserialisation RCE, GHSA-pwc6-rh3c-5mx7, CNA CVSS
4.0 9.2 / GHSA CVSS 3.1 9.8, CISA KEV 2026.12.30 with remediation due 2027-01-02).
Lane: `lab/papercut-160619/`. This file records what the generic pipeline skill cannot carry per
application: which versions exist and why none of them is an image, which routes the device interface
actually answers on and where that was learned, what each arm answers to each request shape, and the
walls - several of which are JVM walls that the next Java lane will hit identically.

## versions

| what | value | how known |
|---|---|---|
| vulnerable range | 26.0.0 <= v <= 26.0.7 (fixed by 26.0.8); 25.0.0 <= v <= 25.0.14 (fixed by 25.0.15); 24.x and earlier have **no fix** and must move to 26.0.8 | vendor bulletin 29-Dec-2026 + 26-0-8 upgrade checklist |
| vendor artefact | a shell installer + installer app; **no container image exists** for PaperCut MF or NG | vendor KB; the vendor ships the Application Server as an installer, so there is no `podman pull` for this product |
| pair used | rebuilt app, `localhost/ff-papercut-160619:26.0.7-vuln` (image `87a67860d370`) and `:26.0.8-patched` (image `0a841a12c564`) | built by `lab/papercut-160619/provision.sh` from one Containerfile, one source tree, one `ARM` build arg |
| runtime | `docker.io/library/eclipse-temurin:21-jdk` (build) / `:21-jre-jammy` (runtime); the workstation's own `/usr/bin/java` is OpenJDK 21.0.13.1 and agrees | `provision.log`, `arms.tsv` |
| app version string | the `X-papercut-version` header is *asserted* by the app (`--version 26.0.7` / `26.0.8`), not read from a vendor artefact | `DeviceServer.java`; `arms.tsv` `version_note` says the vendor's embedded server is emulated |
| sibling CVEs in the same bulletin | CVE-2026-160620 (9.2), -160621 (7.5), -160616 (7.1), -160617 (7.1), -150054 (6.3), -160618 (5.9); 25.0.15 does **not** include the 10-Dec Linux/macOS Print Provider fixes, so 26.0.8 is the only clean target on those platforms | bulletin; recorded so a future lane does not grade 25.0.15 clean on Linux/macOS |

## build (the command that worked)

```bash
lab/papercut-160619/provision.sh                    # both arms (SSH operator@10.20.0.226, sudo -n podman)
lab/papercut-160619/provision.sh --build-only       # rebuild images, do not run
lab/papercut-160619/provision.sh --vuln-only        # one arm
```

Before building anything it runs every artefact check in the lane's generator
(`gen_store_entry.py --check-sync --check-routes --check-arms --check-probes --check-render`) and
aborts on the first mismatch - so the store, the routes file, the arms table and the probe set cannot
drift from each other and the log proves it. It stages `Containerfile`, `app/src`, `lib/src`,
`payloads/`, `routes.txt` into `lab/papercut-160619/tmp` and tars them over ssh to
`/tmp/ff-CVE-2026-160619-stage`, builds with `--build-arg BASE_IMAGE/ARM/EXPECTED_VERSION/VICTIM`,
runs `-d --restart=no -p <host>:9193`, waits by polling `ss -ltn` for the port, and appends both the
command log and each image's own `/opt/app/build-probe.txt` transcript to
`lab/papercut-160619/provision.log`.

Ports: the pair sits on ff-apache02 host **8198** (vuln) and **8200** (patched), each publishing
container port **9193** - the vendor's device-RPC port (KB *Firewall Ports used by NG & MF*: 9191
HTTP, 9192 HTTPS, 9193 device RPC "only used for embedded copier/MFP solutions"). 8199 was skipped:
`ss -ltn` shows a stray unlabelled container (`jolly_hopper`, `127.0.0.1:8199 -> 80`) that is in nobody's
manifest - see walls. Both rows are now in `lab/manifest.json` (and `--check-lab` verifies them).

## preconditions the advisory assumes and any container would not ship

* **The device interface itself.** PaperCut's device API on 9193 is not published by any image; the
  lane builds it. The route set is a *derivation*, recorded as such: `/rpc/extdevice/xmlrpc` from the
  Foregenix write-up of the sibling CVE-2023-39143 ("authenticates to the XML-RPC interface at
  `/rpc/extdevice/xmlrpc` using the hardcoded API credentials"), `/app/rpc/extdevice/xmlrpc` from the
  vendor's `/app` context (demo.papercut.com, and the foxcornlab scanner inventory), and the
  `.app`/`.jsp`/`.exe` spellings of both from the vendor's own URL style. `routes.txt` in the lane
  declares exactly those six and the app serves exactly what `routes.txt` says (`--routes` is generated
  from it), so a fixture and a served route cannot disagree.
* **The app must answer the route set in *every* spelling the store's fixtures declare.** The first run
  answered 404 on `/app/rpc/extdevice/xmlrpc.app` because `handle()` only accepted paths ending
  `/xmlrpc`; a store that declares a route the victim does not serve is a fiction in either direction.
  Fix: `isXmlRpcPath()` accepts ``, `.app`, `.jsp`, `.exe` (the same rule now applies to the `/rpc/...`
  prefix), and the images were rebuilt - not the entry narrowed.
* **The jar hash has to be a gate, not a comment.** The builder versions the jar
  (`ff-papercut-mf-${EXPECTED_VERSION}.jar`), writes `/build/jar.sha256`, and the runtime stage refuses
  to build unless `--expected-sha $(cat /opt/app/jar.sha256)` matches the jar it is running, so the two
  arms are provably the same bytes apart from the `ARM` arg (a placeholder `COPY` line and an empty
  `--expected-sha` once made this a no-op - see walls).
* **The payload must not leave its evidence in the image layer.** The payload's command is
  `touch /tmp/ff-160619-rce`; the build stage runs the server's `--self-test`, which creates it, and the
  same `RUN` layer does `rm -f /tmp/ff-160619-rce`. Leave it and every later `test -e` on an untouched
  container is true, which destroys per-request attribution for a file-write RCE.
* **A gadget payload for a modern JVM is not a download.** See walls - the six failed attempts are the
  reason the lane ships a purpose-built `com.vendor.legacy.SessionState` (`tools/Mint.java` writes the
  109-byte `payloads/legacy-session.bin`, sha256 `7e9af87f…`, command in a sidecar `.cmd` that the app
  also reads).

## the answer matrix (measured on the 26.0.7 / 26.0.8 pair, one request per shape)

| request shape | 26.0.7 vuln (host 8198) | 26.0.8 patched (host 8200) |
|---|---|---|
| `GET /`, `GET /app` | `200`, 294 bytes (`e229d204…`) | `200`, 294 bytes (`04d9b1a4…`) |
| `GET` on a device route | `405` + `Allow: POST`, 40 bytes (`0323b09a…`) | `405`, same bytes |
| `POST` raw stream (`application/x-java-serialized-object`) to `/rpc/extdevice/xmlrpc`, `/app/rpc/extdevice/xmlrpc`, `/app/rpc/extdevice/xmlrpc.app` | `200`, 197 bytes (`36904bf7…`) = `com.vendor.legacy.SessionState(command=touch /tmp/ff-160619-rce)`, **and `/tmp/ff-160619-rce` appears** | `400 InvalidClassException:filter status: REJECTED`, no marker |
| `POST` the same payload wrapped in an XML-RPC `methodCall` (`text/xml`, 298 bytes `30fe9d3f…`) | `200` `registerDevice`, **no marker** | `200` `registerDevice`, no marker |
| `POST` benign XML-RPC `getVersion` (`text/xml`, 90 bytes `47c42a37…`) | `200` `26.0.7` | `200` `26.0.8` |
| `POST /` (not a device route) with the Java content type | `404` from the app; **inline 404 from the gateway** (`java_serialized_content_type`) | same |

Two readings matter. The XML-RPC-wrapped payload is the *sink's* negative control: only a body beginning
with the serialisation stream is deserialised, so the base64 form is inert and is not the attack. And
`405` from the app versus `404` from the gateway on a GET is the fingerprint of the control being in the
way: `bin/render-gateway-detection.py` installs a uri_regex variant as a **bare prefix**, so the
deployed gateway answers GETs on those routes inline even though the variant declares `method: [POST]`
(the store's own log matcher does enforce the method - the `log_negative` GET fixtures prove it).

## Verification: the commands, in order

```bash
# 1. victim pair up (runs the generator's checks first, then builds and runs both arms)
lab/papercut-160619/provision.sh
# 2. exploit + matrix, published as a poc-run; the stamp becomes the run dir AND the generator's RUN_STAMP
.venv/bin/python lab/papercut-160619/poc.py --arm both --mode both --stamp <UTCstamp> --publish --json
#    -> data/lab/poc-runs/CVE-2026-160619-<stamp>/{check-*,exploit-*,victim-matrix-*,measurements.json,run-command.txt}
# 3. regenerate the entry so its verify strings cite that stamp, then re-render the deployed policy
.venv/bin/python lab/papercut-160619/gen_store_entry.py --write
bin/render-topology.py --topology behind-lb-plain --host build01.lab \
    --backend http://10.20.0.226:8198 --trusted-proxy 127.0.0.1/32 --trusted-proxy 10.20.0.0/24 \
    --bind 127.0.0.1:8806 --spool-dir var/deploy/spool --map var/deploy/quarantine.map \
    --source-commit "$(git rev-parse HEAD)" --out var/deploy/policy.toml
# 4. gateway A/B (own listener per arm, cwd must be the arm dir)
.venv/bin/python lab/papercut-160619/gw-ab.py --out data/lab/poc-runs/CVE-2026-160619-<stamp> \
    --backend http://10.20.0.226:8198 --port-with 8818 --port-without 8819 \
    --gateway <repository>/dist/fleet-filter-gateway
# 5. session against the deployed listener
bash bin/gateway-reload.sh --pid var/deploy/gateway.pid --log var/deploy/gateway.log
.venv/bin/python bin/lab-session.py --name CVE-2026-160619 \
    --probes lab/papercut-160619/session-probes.json --url http://127.0.0.1:8806 \
    --policy var/deploy/policy.toml --gateway <repository>/dist/fleet-filter-gateway \
    --no-victim-log --drain
# 6. gates
.venv/bin/python bin/exploit-regress.py && .venv/bin/python bin/exploit-upstream.py CVE-2026-160619
```

Order matters in a way the other lanes' runbooks do not always show: `gen_store_entry.py`'s `RUN_STAMP`
is the run directory name, the run directory is what `poc.py --publish` creates, and the A/B is merged
into that same directory - so stamp the generator, run the PoC, *then* write the entry (its verify
strings read `measurements.json` and `gateway-ab.json`), then reload the gateway so the live policy's
hash matches the store, and only then run the session. Doing it the other way round leaves an entry whose
verify strings quote a measurement that does not exist yet, which is exactly the failure
`bin/exploit-regress.py` exists to catch.

## walls and gotchas

1. **Every ysoserial gadget chain fails to *deserialise* on OpenJDK 21.0.13.1** - six attempts, six
   errors, none of them the app's fault: `CommonsCollections1` needs
   `java --add-opens java.base/sun.reflect.annotation=ALL-UNNAMED` just to generate, and the 1417-byte
   stream it produces then throws `java.lang.annotation.IncompleteAnnotationException: java.lang.Override
   missing element entrySet` from `AnnotationInvocationHandler.readObject`; `CommonsCollections2` throws
   `IllegalAccessError: ... com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl` (`java.xml` does
   not export that package to the unnamed module; ysoserial exits 70); `CommonsCollections7` mints a
   stream that throws `StreamCorruptedException`; `CommonsCollections5` and `CommonsCollections6` produce
   no payload at all; and a hand-built CC6 graph (`HashMap` keyed by a `TiedMapEntry` over a `LazyMap`
   with a `ChainedTransformer`) fails at *construction* with `NotSerializableException:
   java.lang.ProcessImpl`, because `HashMap.put` hashes the key, which calls `LazyMap.get`, which runs the
   transformer and caches the live `Process` in the inner map (and in 3.2.1 `LazyMap.decorate` returns
   `Map`, not `LazyMap`, so it will not even compile that way). Pin the JDK before choosing a payload.
2. **A `.app`/`.jsp`/`.exe` spelling you declare but do not serve.** The store's first fixtures claimed
   `/app/rpc/extdevice/xmlrpc.app` while the app matched only `.../xmlrpc`, so the PoC recorded a 404
   with no `X-PaperCut-Result` header for a route the entry said existed. Fix the app or fix the entry,
   but never leave the two disagreeing - and never narrow the entry silently to whatever the app happens
   to answer.
3. **A `--expected-sha` that is empty is not a check.** An early Containerfile copied a placeholder jar
   and passed an empty `--expected-sha`, so the "same bytes on both arms" claim was unenforced; the gate
   now copies the versioned jar *and* its `.sha256` and the app refuses to start on a mismatch.
4. **`javac` with a quoted file list.** `javac "$(find … | sort)"` passes the whole list as one argument
   and fails with `invalid flag`; unquote it (or use `@argfile`).
5. **`cp -a src dst/src` does not create `dst`.** Staging failed with `cannot create directory
   .../tmp/app/src`; `mkdir -p` each destination parent first.
6. **A `write`n script is mode 644.** `timeout 60 ./lab/papercut-160619/gw-ab.py` died with
   `timeout: failed to execute process: Permission denied (os error 13)` until `chmod +x`.
7. **`%` binds to one string, not to the concatenation.** `"--url https://...?field_cve=%s" " (KEV...)"
   % CVE` left a literal `%s` in the rendered entry - the operator applied only to the first literal.
   Use `+` (or wrap the whole literal in parens) when a format string spans adjacent literals.
8. **`--check-lab` used to be an alias for `--check-manifest`.** The lane's `lab/manifest.json` rows were
   never added, and nothing noticed, because both flags called the same function; `bin/exploit-regress.py`
   requires the ledger's `victim` host/version pair to be declared there. `check_lab_manifest()` now
   compares the declared rows against `arms.tsv` (following the `lab/vnu-161211` precedent of *checking*
   a file the lane does not own rather than rewriting it).
9. **An occupied port that is in nobody's manifest.** `ss -ltn` on ff-apache02 shows `127.0.0.1:8199 ->
   80` published by a stray container (`jolly_hopper`) that `lab/manifest.json` does not list; the
   historical note that "8198 and 8199 are the next free ports" was stale. Take the next *verified free*
   port (8200 here) rather than the next number, and record it.
10. **An A/B that double-counts its spool, and a marker check that runs on the wrong host.** `gw-ab.py`
    must empty the arm's spool before probing (a re-run into the same run dir counted 18 claim files for 9
    inline answers), and its in-container marker check must ssh the **`ip` column** of `arms.tsv`
    (`10.20.0.226`) - using the host *name* made the check run local `podman` on the workstation and
    report `no container with name or ID "ff-papercut-160619-vuln" found`.
11. **A transient `systemd-run` gateway unit runs with `cwd=/` unless you pass
    `-p WorkingDirectory=$PWD`**, so relative `var/deploy/...` spool and map paths resolve against `/`
    and every detection fails with `spool write failed ... Permission denied` (friction-255). The
    gateway binary has no `--pid-file`, so write `var/deploy/gateway.pid` from
    `systemctl show -p MainPID --value fleet-filter-gateway.service`; and on this host `pkill` is refused
    - stop a lane gateway with `bin/gateway-stop.sh --port <port>`.
12. **`var/` does not exist in a fresh worktree.** The deployed policy lives in the main checkout
    (`<repository>/var/deploy/policy.toml`, rendered 2026-12-05 from a store that
    predates most lanes), so each lane renders its own `var/deploy/policy.toml` and the A/B renders
    per-arm policies from the store; the with-arm policy's sha256 is recorded in `gw-ab-command.txt` and
    the manifest, and it changes whenever the entry text changes - quote the measured one, do not
    regenerate it afterwards.
13. **`bin/commit-lint.py` (a pre-commit hook) refuses subjects over 72 characters and body lines over
    100**, and needs `--repo` to lint a worktree rather than the main checkout (friction-158). The first
    attempt at this lane's commit message was rejected on length; commit with `-F <file>`.
14. **`bin/release-cve.sh` run from a worktree resolves the wrong repository.** `REPO` defaults to the
    script's own parent directory, so the worktree's copy looks for a worktree *inside* the worktree
    (`<worktree>/tmp/worktrees/CVE-2026-160619`) and dies with `no worktree for CVE-2026-160619 at ...`
    although the branch exists there and the main checkout's copy is byte-identical. Either run
    `<repository>/bin/release-cve.sh` or set `FLEET_FILTER_REPO` to the primary
    checkout; both worktrees and the main checkout agree on the branch, so nothing else changes.
15. **the release script destroys the log you redirected it into.** The publish step pipes through
    `tee /dev/stderr` inside a command substitution (`bin/publish-public.sh:1473`), and `tee` opens its
    output file with `O_TRUNC` - so `bash bin/release-cve.sh > tmp/release.log 2>&1` wipes the checklist
    and the whole gate transcript the script had already written, the moment publishing starts (this
    lane's log collapsed to the 528-byte publish header at 05:32). Run it as
    `exec > >(tee -a tmp/release.log) 2>&1` (`-a` opens with `O_APPEND`, no truncation), and remember
    that the durable copies are `/var/lib/fleet-filter/publish-public.log` and
    `/var/lib/fleet-filter/export-gate.log` anyway.
16. **the PR number is printed once, by a step whose stdout you may have lost - and re-asking is free.**
    `bin/publish-open-pr.py --branch release/cve-2026-160619 --title "signatures: CVE-2026-160619"` is
    idempotent and prints the existing number (`218`) instead of opening a second PR, which is how the
    number was recovered here. Two host facts come with it: `/var/lib/fleet-filter/installation-token`
    expires after 3600s and `gh` answers `Bad credentials` rather than "expired" (mint a fresh one with
    `bin/github-token.py` and pass it as `GH_TOKEN`), and the main checkout's origin is the local
    `<private-remote>`, so a repository name derived from it 404s on the API - the public
    name is `17-of-12/fleet-filter` (friction-254; `bin/review-packet.sh` resolves it from
    `tmp/public-clone`'s origin and tells you when you point it at the private one).
17. **`bin/review-packet.sh` exits 0 with a smaller product when a builder fails** - the second instance
    of the "exited 0, did nothing" shape on this lane. `bin/private-commits.py` ran git with
    `text=True` (a strict UTF-8 decode) and `git blame --porcelain` echoes file content, so the lane's
    own binary fixture `lab/papercut-160619/payloads/legacy-session.bin` - first byte `0xAC`, the Java
    serialisation magic - raised `UnicodeDecodeError`; the packet builder caught it, printed `could not
    annotate commits.txt with the private commits`, wrote the other ten products, and exited 0 - and
    `tests/unit/test_review_packet.py::PacketShape::test_commits_txt_accounts_for_every_changed_path`
    is the gate that catches it, so it failed the release as soon as a packet existed. **The fix landed on
    `main` as `88244ed3` (`text=True, errors="replace"`, plus a binary-blob case in
    `tests/unit/test_review_packet.py`) inside the hour, and this lane's own patch for the same line was
    dropped as a duplicate** - the wall to remember is the race, not the fix: lanes share one checkout and
    one tool tree, so `git fetch` and read the log of the file before writing a fix for a tool another
    lane may already be fixing; the second patch buys nothing and the rebase costs a cycle.

## release (the commands, in order, second session 2026-12-31)

The first session built and deployed everything (commits `99c2152b`..`b57a05d8`) but never released; the
loop-state row still read `state=working, attempts=2`, and releasing was this session's whole job.

```bash
# from the worktree, with the primary checkout named explicitly (wall 14)
FLEET_FILTER_REPO=<repository> bash bin/release-cve.sh \
    --cve CVE-2026-160619 --open-only           # checklist -> gate -> merge main -> publish -> PR
```

| step | what it printed / cost |
|---|---|
| token | `installation-token is absent or older than 3300s; minting a fresh installation token` - the script refreshes it itself; a manual `gh` call needs `GH_TOKEN=$(bin/github-token.py)` |
| checklist | `9 of 9 required complete` (`exploit-status.py --require-deploy`) |
| gate | `gate in the worktree`: `check.sh --all` with the **worktree's `.venv` interpreter** - 102 s measured here (ruff 31 s, 3996 unit tests 23 s, the rest) versus the ~1 h multi-interpreter matrix; `--check-timeout` exists because of that gap (friction-212) |
| merge | `git merge --ff-only cve/CVE-2026-160619` in the main checkout - so the branch must be current: main moved to `86682f22` and then `88244ed3` while this session worked, each time needing `git rebase origin/main` first (the `release-cve.sh` `branch is not based on ... origin/main` refusal) |
| publish | `bin/publish-public.sh` exported 213 files and pushed `release/cve-2026-160619`; **the PR is #218**, first head `9732d203` |
| PR | `bin/publish-open-pr.py` reuses the per-CVE branch, so re-running prints `218` rather than opening a second PR |
| packet | `bin/review-packet.sh --pr 218 --out tmp/review-218` (needs the `GH_TOKEN`; wall 16 for the repository-name resolution) |

A release run that fails its gate merges nothing and publishes nothing, and the tree goes through the gate
again from the start: this session's second attempt died at `check.sh --all` with two failures, both
caused by the work the session itself had added rather than by the CVE content - `test_docstrings.py`
(functions with no docstring in a new test module) and the missing `commits.txt` annotation of wall 17.
Read the two lines it prints, not just the exit code; the gate's own log directory is removed on
success, so capture the run (`exec > >(tee -a file) 2>&1`, wall 15).

Releasing a second time after the merge (a fix found in review, or a rebase onto a moved main) is
`bin/release-cve.sh --cve CVE-2026-160619 --open-only` again - it re-gates, re-merges and re-publishes the
**same** PR; the export changes, the PR head moves, and `bin/review-packet.sh` rebuilds the packet because
`meta.json`'s head no longer matches. An already-merged PR answers `MERGED` and refuses a rebuild.
