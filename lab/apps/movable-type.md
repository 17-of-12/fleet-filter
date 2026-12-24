# Movable Type (Six Apart) — runbook

Applications this lane knows things about. Read the whole file before building an Movable Type
victim: everything here is a fact the generic skill cannot give you, because it was learned from an
image that did not behave the way the advisory said it would.

    Application : Movable Type (Six Apart) — mt-data-api.cgi Data API
    Lanes       : CVE-2026-144980 (this file's first entry)
    Last run    : 2026-12-23, worktree cve/CVE-2026-144980, in progress

## The build that worked

    # from the worktree root; every container fact comes from lab/mt-144980/arms.tsv
    .venv/bin/python lab/mt-144980/gen_store_entry.py --write-app --write-arms --write-probes
    ./lab/mt-144980/provision.sh                      # ssh ff-apache02, sudo -n podman, ~90 s
    ./lab/mt-144980/provision.sh --vuln-only           # rebuild one arm
    ./lab/mt-144980/provision.sh --build-only         # build images, leave containers alone

    # the checks the Containerfile also runs, without ssh:
    .venv/bin/python lab/mt-144980/app/mtdataapi.py --arm vuln --self-test
    .venv/bin/python lab/mt-144980/app/mtdataapi.py --arm vuln --execute   # also fetches over a socket

Images: `localhost/ff-mt-144980:9.3.2-vuln` → `ff-mt-144980-vuln` on **ff-apache02:8186**,
`localhost/ff-mt-144980:9.3.3-patched` → `ff-mt-144980-patched` on **ff-apache02:8187**.
Port pair 8186/8187 was chosen by continuing the allocation in `lab/manifest.json` (topped out at
8185) and then checking the host and every worktree's `arms.tsv` — the step whose absence is
friction-159 (three names for one victim) and why `gen_store_entry.py` renders `arms.tsv` instead
of the script reading a hand-written one.

## Preconditions the advisory assumes and no image ships

* **Movable Type publishes no container images**, and 9.3.2 is not downloadable without a licence.
  So there is no way to satisfy step 0 ("confirm the deployed version is in the affected range")
  with a vendor artefact: the pair is *emulated* (app/mtdataapi.py), the version is a claim the
  lane makes about the emulation (`X-MT-Version: 9.3.2` / `9.3.3`), and the honest statement of what
  was tested is the one in the store entry's header comment — the tested set is the fixture list,
  the matched set is the regex, and the two are documented as different rather than conflated.
* **The affected range is three release lines plus a product line.** JVN#87281170: 9.3.2 and
  earlier, 9.0.12 and earlier, 8.8.8 and earlier, and Premium 9.3.2 / 9.0.12 / 2.20 and earlier.
  Fixing at 9.3.3 is the current branch; building 9.0.13 or 8.8.9 would be a second pair, not this
  one. A lane that builds "Movable Type 9.3.3 patched vs 9.3.2 vuln" is at the boundary the
  advisory names — do not pick a version that is neither the last affected nor the first fixed.
* **The advisory publishes no PoC and no request line.** The nearest thing to one is the vendor's
  workaround (delete or un-execute `mt-data-api.cgi`, or restrict `mt.cgi`/`mt-data-api.cgi` to
  trusted IPs), which pins the surface to a *file*, not a route. Derive the request shape from the
  CGI's two spellings (see "The surface" below), not from the CVE summary text.

## The surface (what to put in the signature)

`mt-data-api.cgi` answers the same question in two spellings, and they are separate variants —
the CVE-2026-63030 / CVE-2026-142748 rule that a path-keyed match and a query-keyed match are two
facts:

| spelling | example | variant |
|---|---|---|
| v2 REST path | `/mt/mt-data-api.cgi/v2/entries?blog_id=1`, `/mt-bin/mt-data-api.cgi/v2/entries/42` | `data_api_v2_list` |
| legacy query | `/mt/mt-data-api.cgi?__mode=list&blog_id=1&type=entry`, `…&__mode=get&…&entry_id=41` | `data_api_legacy_query` |

Three mount spellings exist in the wild and all three are claimed: `/mt/`, `/mt-bin/`, and the CGI
at the document root (`/mt-data-api.cgi`). A `gateway_prefixes` entry may carry a query string
here — `match_detection` compares `path?query` (gateway/src/main.rs:1526) — so the legacy variant
declares mount × mode (six prefixes) and the v2 variant declares the three mounts.

`vuln_layer: app` (docs/spec/DETECTION-INPUTS.md §3a): the leaking code is Movable Type's, so the
gateway match is mitigation *and* deception, unlike an httpd-layer CVE where a rewrite rule is
deception only. `docs/EXPLOIT-CORPUS.md`'s pseudocode says layer app → "a downstream control, not a
URI rule"; that row contradicts §3a and the blocked CVE-2026-138442 manifest (layer `app`, three
signatures) — follow §3a.

## Walls that looked like the bug and were not

1. **`entrys`, not `entries`.** Deriving a v1 collection from `type=entry` by appending `s` gives
   `entrys`, which no MT release has, so every legacy `list` row answered 404 on *both* arms —
   exactly the shape of "the vulnerability is fixed", on the arm that was supposed to be vulnerable.
   Use the explicit `V1_TYPE_TO_COLLECTION` table. (Same family as friction-45.)
2. **`entrie.list`.** The v1 response's `request` field is the *singular* type name
   (`"request":"entry.list"`); deriving it by trimming the plural's last letter gives `entrie`, so
   a 200 body differed from the real CGI's for a reason that had nothing to do with the CVE.
3. **A HEAD row asked as a GET.** The `--execute` check asserted "a HEAD carried a body" while
   fetching HEAD rows with the GET method, so it could never see the body it complained about; and
   the handler did send a body for HEAD. Fix both: fetch the row's own method, and send no body on
   HEAD (`Content-Length` still says what GET would return).
4. **A port that listens but refuses.** A victim whose server binds `127.0.0.1` *inside* the
   container leaves `podman run -p 8186:8080` published on a dead address: `ss -ltn` on the host
   shows `0.0.0.0:8186` LISTEN, `curl http://127.0.0.1:8186` says connection refused, and the
   container is Up with empty logs. Bind `0.0.0.0` in the container (here: `ENV MT_BIND=0.0.0.0`),
   default to loopback when run directly on a shared host.
5. **`ARG` is not visible to `CMD`.** `CMD ["sh","-c","… --arm ${ARM} …"]` gets an empty value —
   build args do not exist at runtime; copy the arg into an `ENV` (`ENV MT_ARM=${ARM}`) and read the
   env var, otherwise the container dies with `argument --arm: expected one argument` *after* a
   successful build.
6. **`arms.tsv` comments vs the copied provision.sh.** The template parses rows by skipping only the
   `role` header row; a generated `arms.tsv` that starts with comment lines makes it treat a comment
   as an arm (`arms.tsv puts # One row per arm, … on `). Either skip `#` lines (this lane does) or
   keep comments out of generated TSVs.
7. **Any edit to `app/mtdataapi.py` invalidates `app/arms/*.json`** (they record `app_sha256`), and
   `provision.sh` runs `--check-app` before building, so the build refuses. Run
   `gen_store_entry.py --write-app` after every app edit — the refusal is the check working, and
   it is cheaper than finding the drift at session time (lab/apps/pingam.md).
8. **`--out data/lab/poc-runs/...` is a relative path and `Popen(cwd=...)` makes it wrong.** gw-ab.py
   starts its gateway with `cwd=<arm dir>` and `--policy <arm dir>/policy.toml`; if the run directory
   came in as a relative path, the child resolves it against its own cwd and fails with
   `Error: "data/lab/.../with/policy.toml: No such file or directory (os error 2)"` after the parent
   wrote the file successfully. `os.path.abspath()` the run directory before using it as a workdir
   (lab/node-143945/gw-ab.py avoided this only because its workdir was built from `REPO`, an absolute
   path, and had the same bug latent for any `--out` someone passed as a relative path).
9. **A leaked gateway makes an A/B lie.** The first measured A/B (`with e9c81733c1196d61… / without
   2fb475bdc69e24b7…`) had to be thrown away: an earlier arm run had failed its readiness check and
   exited *without killing its gateway*, so a stale listener still held `127.0.0.1:8897` and the new
   arm measured against it. `gw-ab.py` now refuses to start when the port is already accepting
   (`port_open()` before `Popen`) and terminates the child on every failure path (`try/except` around
   the readiness poll, `try/finally` around the probes); the digest chain in the manifest records the
   discard. This is the friction-108 class - a command that exits 0 having measured the wrong thing -
   and `lab/node-143945/gw-ab.py` still carries the un-cleaned-up version.

10. **Appending an entry after `CVE-2026-143945` broke *that* lane's generator.**
   `lab/node-143945/gen_store_entry.py` ended its block at the next `  - id:` line, so this lane's
   banner comment became part of node's block and `bin/store-sync.py` reported node as drift in this
   worktree while the same command on main reported in-sync (its `check_store` compares the store text
   from node's header to EOF when node is the last entry, and only the header-to-header form once
   something follows). The rule every lane should implement - stated in `lab/micollab-155111`
   `entry_block` - is to walk the end back over the comments written at the *following* entry's
   indentation; node and this lane's generator now both do, and node's block hash is unchanged
   (`1908e3ad739bce7b…`).

11. **`source_address` is a tuple, not an address.** `http.client.HTTPConnection(source_address=...)`
   wants `("127.0.0.61", 0)`; handing it the bare address a probe file stores raises
   `TypeError: bind(): AF_INET address must be tuple, not str` on the first probe. `poc.probe()` now
   normalises a string to `(ip, 0)`. Same family as friction-107 (a harness that dies on its first
   probe while looking like a measurement).

12. **A published document may not cite a `var/` path.** The first version of the corpus row said
    "the listener this host serves now is `var/deploy/policy.toml` rendered from this store" and
    `tests/unit/test_export_policy.py::InternalBookkeepingTest::test_no_published_document_cites_an_
    unpublished_path` refused it (`('docs/EXPLOIT-CORPUS.md', 3103, 'var/deploy/policy.toml')`) - `var/`
    is this host's runtime and the export does not ship it, and the rule is that backticks are what turn
    a mention into a promise (the same rule the test's own docstring states, and the reason `var/` is in
    `bin/exploit-regress.py`'s EPHEMERAL_PREFIX list). Write the fact instead of the path: "the
    behind-lb-plain render of this store (`d1e66981b6f5dfe9…`)", and leave the path to the manifest's
    `deployment` block, which is allowed to name it.

13. **A store change strands the three shipped topology policies.**
    `deploy/topologies/{behind-lb-plain,behind-lb-tls,edge-tls}/policy.toml` embed
    `# store_sha256: …` and `tests/unit/test_topologies.py` re-renders each one and compares, so
    landing an entry without re-rendering them fails 6 subtests with "… is stale; re-render it" while
    main is green. Re-render all three with the arguments `tests/unit/test_topologies.py`
    `EXAMPLE_INPUTS` records (the same ones the README documents) and `--source-commit $(git rev-parse
    HEAD)`; the earlier session in this lane left them stale and this commit carries the fix.

14. **Appending an entry after `CVE-2026-156441` broke *that* lane's generator too, one class over.**
    `lab/catdv-156441/gen_store_entry.py`'s `locate()` computed the end of a block as
    `sum(len(line) + 1 …)` over lines *starting at the entry* and then used that **length** as an
    absolute byte offset (`text[start:end]`), so any entry with a successor read as "(0 vs 7447
    bytes)": `bin/store-sync.py --lane catdv-156441` failed in this worktree and passed on main,
    because on main catdv is the store's last entry and takes the correct `return start, len(text)`
    branch. The same friction-105 class as wall 10, seen from the other side (there the block was too
    long by the following banner; here the offset was short by `start`). Fixed with this lane's
    rebase by making the end absolute (`start + sum(…)`), verified against main's store and the
    merged one (`OK entry matches the render`, and `tests/unit/test_store_sync.py` 13/13).

15. **The entry comment described an enforcement model the shipped gateway does not run, and a
    store hash that no commit ever had after the rebase.** The v2_list comment claimed "the gateway
    enforces a rule by prefix AND regex together, so a mount prefix cannot widen the claim" - the
    shipped binary matches the case-folded literal prefix only (`match_detection`,
    `gateway/src/main.rs:1526`; regex matching is Bundle S and no regex crate is linked, :180-182),
    and the comment cited a `match_gateway` that does not exist. A generator comment that renders
    into the store *is* product text: the PR #199 reviewer read it as a claim about enforcement and
    correctly called it false. Same session, same class as wall 12's citation rot: corrections n=1
    had said "the store this commit ships is 91ce40a6..." - true of `edeaf268`, false of every
    post-rebase commit (the merged store re-hashes to `05e7af85...`, and to yet another hash in the
    exported tree). Record the correction (`correction 2`), fix the generator text, regenerate,
    re-render - and remember that any doc sentence naming a hash or a function name must be
    re-derived after a rebase, not carried over.

## Review loop (PR #199)

- Verdict cycle: three rounds to pass. Round 1 (head `bbc9ef95`) FAILed on six record findings
  (store hash claim, enforcement comment, no test pinning the enforcement model, corpus wall
  count, the "A/B has no such row" sentence, the "discards it" log wording); all six were
  verified against the files before fixing, `correction 2` recorded, the entry regenerated
  (block now `7c2a00af9fbb447e82a830c4740eb0c35bd714464a6c4257cffae4fefbf5aa81`), and the
  corpus/victims wording fixed. Round 2 (head `88d390a5`) FAILed again on three survivors of the
  same class - the corpus count the fix itself wrote (fourteen, falsified by the wall the same
  commit added), a `match_gateway` mention left at :61 outside the rewritten text, and a
  never-re-derived "seven walls" in the provenance - each verified, fixed in `4d9198d7` and
  recorded as `correction 3`. Round 3 (head `82202d0b`) PASSED with no findings; the reviewer
  re-derived the whole hash chain byte-exact and found no surviving stale count or name. The PR
  was merged and the lane recorded published.
- The lesson the rounds beat into this file: a doc sentence that quotes a hash, a count, or a
  function name must be re-derived from the shipped tree at every commit, not carried over - the
  fix commit that corrected the wall count was itself falsified by the wall it added (correction
  3).
- The reviewer's standing suggestion - one reordered probe
  (`/mt/mt-data-api.cgi?blog_id=1&__mode=list&type=entry`) that discriminates prefix-matching from
  regex-matching - is not measured here: the fix corrected the claim instead of re-measuring, and
  a future run that re-arms the victim pair should add it.


## Measured results (the numbers the store quotes)

| run | what it says |
|---|---|
| `data/lab/poc-runs/CVE-2026-144980-20261224T002724Z` | vuln arm **EXPLOITED** 75/75 rows matched; patched arm **NOT-VULNERABLE** 75/75 matched; exploit request `GET /mt/mt-data-api.cgi/v2/entries?blog_id=1` answers 200/2338 B/`ccf9de0d1241…` on 9.3.2 and 200/749 B/`b239e6b220de…` on 9.3.3 |
| the same directory's `gateway-ab.json` | with the entry: 65 inline answers, 65 claims, policy `1cec09514e6b1dc1…`; without it: 0 inline, 0 claims, policy `e882ec8838e1e88e…`; every proxied row's body sha256 equals `app/arms/vuln.json` (per group: baseline 1 inline / 10 proxied, `data_api_v2_list` 43 inline, `data_api_legacy_query` 21 inline) |
| `data/lab/sessions/cve-2026-144980-gw-20261224T002724Z` | the deployed listener replaying the same probe file: 75 requests, 65 inline, 65 spool claims, policy `d1e66981b6f5dfe9…`, store `91ce40a6bf631fa4…`, git_head `68663145` (dirty) |
| `lab/mt-144980/measurements.json` | the single document `gen_store_entry.py` renders `verify:` from — run dir, both arms, and the A/B's six fields |

The 65-vs-64 asymmetry is worth understanding before it looks like a bug: the probe file declares every
row the entry declares, and one v2 row is also a control row of the tier-2 variant, so the with-arm
answers it inline (correctly) while the baseline group counts it as a control. The A/B's claim is "every
row the tier-1 regex matches is answered inline, and the ten it does not are proxied byte-identically" —
not "64 rows".

## Negative control

* The patched arm answers a hidden record and a genuinely absent record with the *same* body
  (`{"code":404,"message":"Does not exist, or insufficient permissions.","request":"GET /v2/…"}`),
  so the fix removes the oracle rather than only the field values. `/v2/entries/9999` answers 404
  on both arms — that row is the shared baseline that proves the difference is the arm, not the box.
* The v2 and legacy fixture sets are cross-declared: each variant lists the other's positives among
  its negatives, so a regex widening over a sibling's surface fails `tests/unit/test_signatures.py`
  instead of quietly over-claiming. A row the *variant's own* regex matches can never be its
  negative fixture (`/v2/entries/9999` is a positive of `data_api_v2_list`, not a negative).
* For the gateway A/B: one distinct `127.0.0.x` source address per probe row (the gateway memoises
  the peer address; a shared address turns every row after the first detection into a 403 quarantine
  answer — the lesson recorded in lab/apps/pingam.md and lab/apps/node.md).

## One anomaly the lane has not explained

In the recorded session, one `data_api_v2_list` probe answered `404` with **0 bytes after 30.005 s**,
where every other inline row answered 404 with the 155-byte `exploit-probe` body in ~2.6 s. The A/B
run has the same row and the same 404 with a 0-byte body but records no timing or curl error, so the
wait and the truncated answer (`curl_exit 18`, 155 bytes missing) are visible only in the session -
it is a property of that recording, not of the rule. The full pytest suite was
running on the same host at the time (its summary line printed while the session was being written),
which is the obvious suspect and unverified. Re-record the session once the host is quiet before
reusing this lane's timings as a baseline.

## Still ahead in this lane

Done since the last row: `bin/release-cve.sh --cve CVE-2026-144980 --open-only` merged the branch to
main and published PR #199; the first adversarial review returned FAIL (see *Review loop* above);
this commit carries the fixes. Remaining: republish the export so PR #199's head carries this
commit, a second review to `pass`, and `bin/publish-review.py --pr 199 --merge-only`.
