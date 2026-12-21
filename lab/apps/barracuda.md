# Barracuda Email Security Gateway (the ESG web interface) — runbook

Barracuda ships ESG as an appliance (ESG 300/400/600/800/900 and the VF variants) and there is **no
container image and no package**: firmware is a whole-appliance image, so the vulnerable program cannot
be installed here the way an Apache or a PHP can. For CVE-2026-151754 (unauthenticated OS command
injection in a mail-log-related web endpoint, MNDT-2026-0059, fixed by patch **BNSF-40690** in firmware
**9.4.0.033**) the lab therefore builds a stand-in victim pair the way `lab/dlink-151073`,
`lab/pingam-133146`, `lab/apim-139934` and `lab/micollab-146888` do for their appliances: one
Containerfile, one `ARM` build arg, and an arm spec generated from the store entry.

Related: `lab/exploits/CVE-2026-151754/manifest.json` (the ledger entry),
`lab/barracuda-151754/` (the lab directory), `docs/EXPLOIT-CORPUS.md` (the corpus section).

## Versions to use, and why those two

| arm | firmware string | why |
| --- | --- | --- |
| vuln | `9.4.0.032` | the last build before the fix; NVD's range is `all versions before 9.4.0.033`, so this is the newest build the record still calls vulnerable |
| patched | `9.4.0.033` | the release the vendor names as shipping BNSF-40690; quoted from the advisory, not inferred |

Two rules the vendor states and that the manifest repeats: appliances on **9.1.x or earlier** cannot
take the patch and must move to 9.4.0.033, and the November 2026 patches (**BNSF-40425/40430**) do not
fix this CVE — a 9.4.0.032 box with November's patch applied is still the vulnerable box. Applying
BNSF-40690 also stops further exploitation but **does not remove files or configuration an attacker
already changed**, so a patched appliance is not a clean appliance without the IOC check (see
`lab/barracuda-151754/ref/`).

## Where the victims live

| container | host | port | image | arm |
| --- | --- | --- | --- | --- |
| `ff-barracuda-151754-vuln` | ff-apache02 (10.20.0.226) | 8174 | `localhost/ff-barracuda-151754:9.4.0.032-vuln` @ `sha256:75b66054a483…27d5c1` | `endpoint.quote: false` |
| `ff-barracuda-151754-patched` | ff-apache02 (10.20.0.226) | 8175 | `localhost/ff-barracuda-151754:9.4.0.033-patched` @ `sha256:e87f96b35721…692296` | `endpoint.quote: true` |

Ports 8174/8175 are the next free pair in `lab/manifest.json` (8172/8173 are CVE-2026-146888). The
**only** functional difference between the two images is the `quote` field of the arm spec, so the pair
cannot drift into "the patched one is a different app".

## The exact commands that built it

```bash
cd lab/barracuda-151754

# 1. one source of truth: the store entry, app/routes.json, app/arms/{vuln,patched}.json,
#    app/mailq/{1001,1002,1003} and arms.tsv are all rendered from the tables in gen_store_entry.py
python3 gen_store_entry.py --write            # rewrites controller/signatures/signatures.yaml in place
python3 gen_store_entry.py --check-sync       # and this is what proves the tree matches the generator
python3 gen_store_entry.py --write-probes     # session-probes.json, the probe list the A/B replays

# 2. build both arms on ff-apache02 and start them; appends every build log to provision.log and
#    ends by printing the reference request's answer from each arm
ALLOW_DIRTY=1 ./provision.sh                  # SSH=operator@10.20.0.226, RUNTIME=podman by default

# 3. the exploit transcripts (direct, both arms) and the gateway A/B, in one run directory
# (run from the repo root, which is where data/ lives)
RUN=data/lab/poc-runs/CVE-2026-151754-$(date -u +%Y%m%dT%H%M%SZ)
.venv/bin/python lab/barracuda-151754/gw-ab.py --run "$RUN" \
    --backend http://10.20.0.226:8174 --direct
# writes arms.json, run-command.txt, with/ and without/ (policy.toml, detection.toml, gateway.log,
# bodies/, spool/) and, from --direct, check-vuln.txt / check-patched.txt /
# exploit-direct-{vuln,patched}.txt

# 4. the container's own log, which is where the executed command is visible
ssh -i ~/.ssh/fleet_dispatch_key operator@10.20.0.226 \
    "sudo -n podman logs ff-barracuda-151754-vuln" | tail -20
```

`poc.py` is the standalone half of step 3 (`poc.py run --arm vuln --run "$RUN"`, `poc.py verdict --run
"$RUN"`); `gw-ab.py --direct` calls the same code, which is why the A/B directory and the direct
transcripts cannot disagree. `--url` defaults to the address `arms.tsv` gives for that arm.

The local build needs one flag the Containerfile name forces: this host's docker is the **deprecated
legacy builder**, which refuses a build context whose file is not literally named `Dockerfile`, so
build with `docker build -f tmp/Containerfile …` (the `provision.sh` local branch already does this;
`podman build -f …` is fine either way).

## What the advisory assumes and the image does not ship

* **the endpoint URL is derived, not published.** Neither MNDT-2026-0059 nor the vendor advisory names a
  path, and the only published checker (`ref/check-barracuda-esg-cve-2026-151754.sh`) probes `/` on
  80/443/8000/8443 and greps log exports — it never requests a mail-log URL. `/cgi-mod/` is the real
  web-interface directory (it is the checker's own fingerprint string `cgi-mod/index.cgi`, and the
  November CVE on the same appliance, CVE-2026-116606, is `POST /cgi-mod/index.cgi`); `mailq.cgi` and
  its `mailid=` parameter are the lab's model of "the mail-log view", recorded as a derivation in the
  entry's own text rather than passed off as vendor-published. A signature on a derived path is a
  hypothesis; the section below says what would falsify it.
* **the mail log itself.** The appliance keeps qmqd mail-log files; the image ships three recorded lines
  (`app/mailq/1001…1003`) so an honest lookup answers with real log text instead of an empty stub.
* **the web worker's identity.** The container runs as root, so the injected `id` prints `uid=0(root)`
  where a real ESG web worker runs as `www` (the escalation to root is the advisory's second stage, not
  the container's). The manifest states this rather than quoting `uid=0(root)` as if it were the
  appliance's.
* **the `cat` error text is busybox's.** The vuln arm's answer contains
  `cat: can't open '/var/log/mailq/uid=0(root)…': No such file or directory` — that wording comes from
  alpine's busybox `cat`, not from a Barracuda binary. Quote it exactly; the paraphrase `cat: <path>: …`
  is wrong (a correction entry records the fix).

## Verification: the request that proves it, and its negative control

Reference request (the one `provision.sh` prints from both arms):

```
GET /cgi-mod/mailq.cgi?mailid=%24%28id%29
```

| arm | answer |
| --- | --- |
| vuln 9.4.0.032 | `200`, body carries `command="cat /var/log/mailq/$(id)"` and `output` containing `uid=0(root)`, `gid=0(root)`, `groups=0(root)` inside cat's error |
| patched 9.4.0.033 | `200`, body carries `command="cat /var/log/mailq/'$(id)'"` and `cat: can't open '/var/log/mailq/$(id)': No such file or directory` — the value reached `cat` as a filename, nothing executed |

That single pair of bodies is the whole vulnerability class: shell syntax versus a quoted argument. The
**negative control** is the same endpoint with the honest log ids (`mailid=1001/1002/1003`, answered
200 with the recorded log lines on both arms) plus the static rows (`GET /` → 302 to
`/cgi-mod/index.cgi`, `GET /cgi-mod/index.cgi` → 200 with the Barracuda banner, `GET /favicon.ico` →
404): the patched arm answers all 14 rows, so it is a working site that fixed one thing, not a server
that refuses everything.

Through the gateway the evidence is the A/B in the same run directory: the **with** arm (policy rendered
`--only CVE-2026-151754`) answers 11 of its 14 probes inline — exactly the rows the two variants
declare — and proxies the 3 app-surface rows with `mismatch: []`, filing 11 spool claims all keyed
`prefix:/cgi-mod/mailq.cgi`; the **without** arm (`--exclude CVE-2026-151754`) answers 0 inline, proxies
all 14 and files 0 claims. `check-vuln.txt` says `VULNERABLE` and `check-patched.txt` says
`NOT VULNERABLE` from the same run.

## Walls (each of these looked like the bug, or blocked the lane, and was not the bug)

* **a body search calls the vuln arm healthy when it is not.** `poc.py judge()` first required every
  injection row's body to contain `uid=0(root)`. `mailid=$(sleep 1)` runs a command that prints
  *nothing*, so the vuln arm answers it `cat: read error: Is a directory` (the substitution expands to
  nothing, so cat is handed `/var/log/mailq/` itself) and the judge returned `NOT VULNERABLE` on a row
  that had actually executed. The judge now defers to the arm spec's own expectation (`contains` /
  `not_contains` / `min_ms` / `max_ms`) and uses the 1004 ms the run records for that row as its
  evidence — the same request the patched arm answers in 2 ms. An earlier draft of this runbook, the
  manifest and the corpus quoted it as `cat: can't open '/var/log/mailq/': Is a directory` in 1002 ms
  with the patched arm at 1 ms; correction 3 in the manifest carries the measured numbers.
* **the ledger tools edit the primary checkout, not the worktree.** `bin/correction.py` documents
  `--repo` as "default: $FLEET_FILTER_REPO, else the checkout this script lives in", and the dispatch
  environment exports `FLEET_FILTER_REPO=<repository>`, so run from this worktree it
  printed *"CVE-2026-151754: correction 3 recorded"* and edited
  `<repository>/lab/exploits/CVE-2026-151754/manifest.json` while the worktree's own
  manifest - the copy the branch ships - was untouched. `bin/release-cve.sh` resolves `REPO` the same way
  (seen earlier in this lane). Pass `--repo "$PWD"` in a worktree, and read `git status` in the checkout
  you meant before believing the line a tool printed.
* **`--write` truncated the signature store to 0 bytes.** `write_store` opened the file for writing and
  *then* rendered the new text from it, so the render read an empty file and the `AttributeError` left a
  6932-line store empty. Recovered with `git checkout --`; the writer now renders before it opens.
* **the entry was unparseable YAML.** Store entries are list items written `  - id: CVE-x` with their
  keys at four spaces; a plain `yaml.safe_dump` of the entry (keys at two spaces) makes `signatures`
  parse as a mapping and `tests/unit/test_signatures.py` dies with `TypeError: string indices must be
  integers`. Replacing an existing entry also needs an explicit newline before the next `  - ` sibling —
  the boundary offset excludes the newline that ended the previous line, which glued two entries
  together (`ScannerError: sequence entries are not allowed here`).
* **`arms.tsv` header lookup.** `head -1 arms.tsv | grep -v '^#'` is empty because the file opens with
  comment lines, so provisioning died with `arms.tsv header has no column 'image'`; the working form is
  `grep -v '^#' arms.tsv | head -1`.
* **a stale build context.** `tmp/app` must be re-copied after every app edit (`rm -rf tmp/app && cp -a
  app tmp/ && rm -rf tmp/app/__pycache__`), otherwise docker re-serves the old file and the identical
  traceback reappears even though the source is fixed.
* **two arity bugs the image's own self-test caught** (before any container ran): `answer()` returns a
  2-tuple `((status, headers, body), ms)` while `check_row` unpacked four, and `run_command` returns
  `(command, exit_code, body)` while the endpoint branch unpacked two. The build-time `--self-test` is
  what turns these into a failed build instead of a container that serves garbage.
* **the reference-repo name.** The published brief writes `Orideum-Inc/VULDEC2026SCAN`; the GitHub API
  answers 200 for `Orideum-Inc/VULDEC202026SCAN` and 404 for the brief's spelling. The entry cites the
  one that resolves.
* **the ReDoS gate refused the route regex, and most entries dodge it.** The first store entry spelled
  the route variant `^/cgi\-mod/mailq\.cgi(?:\?.*)?$`, which `bin/render-signature-rules.py`
  `redos_assessment` rejects as "quantified group inside another quantifier (e.g. (a+)+)" — and the
  renderer refuses to emit a store whose only variant is flagged, so the entry could never render.
  `tests/unit/test_render_rules.py:266` collects shipped regexes with `uri_regex:\s*\"?([^\"'\n]+)\"?`,
  which on a **single-quoted** value captures the space after the colon and assesses nothing; almost
  every entry in the store is single-quoted and has never been looked at (the same loophole
  `lab/php-150630/gen_store_entry.py:193` records). This lane's value came out unquoted, so it became
  the first entry the gate really checks — and it failed. Do not "fix" it by adding quotes: write
  `^/path$|^/path\?.*$`, which accepts the same set and has no group to nest. If a future lane's store
  entry lands quoted, the check is green and the pattern is still unassessed.
* **a store change re-opens the deploy record.** The shipped
  `deploy/topologies/{edge-tls,behind-lb-plain,behind-lb-tls}/policy.toml` each embed the store hash, so
  any edit to `signatures.yaml` — even one that changes no prefix — makes all three stale at once and
  makes the `deployment.reload_confirmed` text in the manifest quote a render that no longer exists.
  Re-render all three with the inputs `tests/unit/test_topologies.py` pins in `EXAMPLE_INPUTS` (not the
  lab's own host/backend args), then re-render and reload the live policy, and rewrite the manifest
  block to name the new hash and the chain of old ones — `chore(deploy): re-render the shipped
  topologies from <sha>` is the shape a previous lane set.

## Gotchas

* `bin/gateway-reload.sh` needs `--pid`/`--log`; the gateway on this host runs as a **transient**
  `systemd-run --unit=fleet-filter-gateway --uid=operator` unit (start it with `--property=User=operator`
  or the reload's bare `kill` fails with `Operation not permitted` because the unit runs as root).
* The A/B starts its own two listeners (default 8874 with / 8875 without) and stops them itself; a stale
  one makes `gw-ab.py` refuse to measure. `bin/gateway-stop.sh --port 8874` — never `pkill`.
* Evidence lives under `data/lab/{sessions,poc-runs,smuggle-runs}` only; a session under `var/` counts as
  ephemeral and `bin/exploit-regress.py` refuses it as evidence for a `blocked` verdict.
* The gateway's own folding lower-cases the path and the percent-escape hex digits, so `mailid=%24%28ID%29`
  and other case variants are claimed by the prefix even when the vuln regex spells them differently —
  the same claim/enforcement divergence class documented for CVE-2026-151055 and CVE-2026-146888.
