# The Nu Html Checker (vnu) runbook

Runbook for building and testing vnu victims, not a CVE write-up. The CVE row is
[../exploits/CVE-2026-161211/manifest.json](../exploits/CVE-2026-161211/manifest.json) and the corpus
entry is in [../../docs/EXPLOIT-CORPUS.md](../../docs/EXPLOIT-CORPUS.md); this file is the runnable
version of the same work, plus the walls.

## Versions

| version | role | how it is represented in the lab |
|---|---|---|
| 26.12.21 | vulnerable | last release before the fix; `arbitrary_schema_urls: true`, `bundled_saxon: 9.1`; `ghcr.io/validator/validator` publishes **no** `26.12.21` tag (`docker manifest inspect` → `manifest unknown`), so the service is the lane's own `app/vnu.py` |
| 26.12.22 | patched | the fix release; `arbitrary_schema_urls: false`, every non-preloaded schema refused with `Only built-in schemas are supported.` |

`ghcr.io/validator/validator` ships `21.7.10`, `23.4.10`, `23.4.11`, `24.10.17` and `latest`;
`docker.io/library/vnu` exists but requires a login the fleet does not have. So neither side of the
version boundary is an image the lab can pull, which is why this lane follows the
`app/<product>.py` + `gen_store_entry.py` pattern of `lab/mt-139968`, `lab/catdv-156441` and
`lab/trendnet-155980` instead of vendoring a Java tree. `app/vnu.py`'s docstring records which half of
its answer is executed (`id`, `/etc/passwd`) and which half is a table.

## Preconditions the advisory assumes and a plain alpine image does not ship

| precondition | value | why it has to be written down |
|---|---|---|
| built-in presets | `html5`, `xhtml1`, `html5withruby`, `current` — all → `/opt/app/schemas/html5.rnc` | the fix refuses everything *except* these, so a victim that does not know its own preset list cannot model the fix |
| built-in schema URLs | `http://s.validator.nu:8080/html5/rnc.rnc`, `https://s.validator.nu/html5/rnc.rnc` | answered from the preloaded file on **both** arms; these are the negatives of the query variant |
| schema file shipped | `app/schemas/html5.rnc` (889 bytes, sha256 `e80f376d47512906...`) | hashed and served, so a preset answer is a measurement of a file, not a string |
| attacker schema | `app/schemas/evil.sch` (Schematron, 1522 bytes compiled `schematron/xslt`) | the file whose `java.lang.Runtime.exec('id')` the bundled Saxon evaluates |
| disclosure file | `/etc/passwd` only (702 bytes, sha256 `31a94f06f17bc3b9...`) | alpine's `/etc/passwd` is byte-identical under the work host's docker and ff-apache02's podman, so it can be captured and re-verified at build time; `/etc/hostname` is generated per container and jar contents are not deterministic, so both were dropped from the declared table |
| executed command | `MEASURED_COMMANDS['id']` = the **podman** spelling of alpine's `id` | docker prints a duplicated `0(root)` group, podman does not; the recorded string is the podman one, so `docker run alpine:3.20 id` fails `--verify-runtime` by design (see Walls) |

## Where the victims live

`ff-apache02` (10.20.0.226, reached as `ssh -i ~/.ssh/fleet_dispatch_key operator@10.20.0.226`,
passwordless sudo from `/etc/sudoers.d/90-fleet-nopasswd`; no DNS name, no ssh-config alias).
Fleet containers run **rootful**, so every podman call here is `sudo -n podman` — a plain `podman` on
that host is rootless and reports `no container with name or ID` for containers that are up
(`lab/apps/iis.md`, friction-112).

| container | image | port |
|---|---|---|
| `ff-vnu-161211-vuln` | `localhost/ff-vnu-161211:26.12.21-vuln` (id `758f32d70aa4…`) | 8194 |
| `ff-vnu-161211-patched` | `localhost/ff-vnu-161211:26.12.22-patched` (id `bdc61dff51f6…`) | 8195 |

Ports 8170-8193 on that host are taken by other lanes, 8199 is a stray container (`jolly_hopper`), and
every other worktree's `arms.tsv` was read before 8194/8195 were claimed.

The image ids above are the rebuild from the final app tree (`04ba3822`).
`data/lab/poc-runs/CVE-2026-161211-20261230T062720Z` measured the earlier pair
(`f7a336ccbe71…` vuln, `f125361c144f…` patched, built 06:18); `app/vnu.py` is identical between the two
builds — only `app/arms/*.json` (the embedded `entry_sha256`) and `app/routes.json` changed — so the
served bytes are the same, and both images ran `--self-test` and `--execute` at build time. The
manifest records both pairs rather than quietly overwriting the measured one.

## The exact commands that built it (in order, because the order is load-bearing)

```bash
cd tmp/worktrees/CVE-2026-161211

# 1. every generated file is checked before anything is built (provision.sh runs these itself):
.venv/bin/python lab/vnu-161211/gen_store_entry.py --check-sync --check-app --check-arms \
    --check-probes --check-render                  # each prints store sha256 + rendered entry sha256

# 2. build both images on ff-apache02 and start both containers; appends to provision.log
./lab/vnu-161211/provision.sh                      # --build-only / --vuln-only / --patched-only

# 3. measure both arms -> data/lab/poc-runs/CVE-2026-161211-<UTC>Z/
.venv/bin/python lab/vnu-161211/poc.py --mode both  # check-{vuln,patched}.txt, exploit-{vuln,patched}.txt,
                                                     # arms.json, run-command.txt, measurements.json

# 4. the store entry, AFTER the poc run whose numbers its verify block quotes
.venv/bin/python lab/vnu-161211/gen_store_entry.py --write-store
.venv/bin/python bin/store-sync.py --lane vnu-161211

# 5. gateway A/B into the same run directory (its own listeners on 8884/8885, stops them itself)
GATEWAY=<repository>/dist/fleet-filter-gateway \
  .venv/bin/python lab/vnu-161211/gw-ab.py --direct \
    --out data/lab/poc-runs/CVE-2026-161211-<UTC>Z

# 6. re-render the entry with the A/B numbers, then the arm files with the new entry digest
.venv/bin/python lab/vnu-161211/gen_store_entry.py --write-store --write-app

# 7. rebuild the images so the containers carry the app/ the store now cites
./lab/vnu-161211/provision.sh --build-only         # then recreate the containers

# 8. deploy this host's listener (done 2026-12-30T08:08:24Z; the manifest's deployment
#    block carries the hashes and the reload line)
mkdir -p var/deploy
bin/render-topology.py --topology behind-lb-plain --host build01.lab \
  --backend http://10.20.0.226:8194 --trusted-proxy 10.20.0.0/24 \
  --bind 127.0.0.1:8806 --spool-dir var/deploy/spool --map var/deploy/quarantine.map \
  --source-commit $(git rev-parse HEAD) --out var/deploy/policy.toml   # sha256 ed4adeebe103…
sudo -n systemd-run --unit=fleet-filter-gateway --uid=operator \
  --property=WorkingDirectory=$PWD \
  --property=StandardOutput=append:$PWD/var/deploy/gateway.log \
  --property=StandardError=append:$PWD/var/deploy/gateway.log \
  <repository>/dist/fleet-filter-gateway --policy $PWD/var/deploy/policy.toml
echo "$(systemctl show -p MainPID --value fleet-filter-gateway)" > var/deploy/gateway.pid
bash bin/gateway-reload.sh --pid var/deploy/gateway.pid --log var/deploy/gateway.log
<repository>/.venv/bin/python bin/lab-session.py \
  --name cve-2026-161211-deploy-$(date -u +%Y%m%dT%H%M%SZ) \
  --probes lab/vnu-161211/session-probes.json --url http://127.0.0.1:8806 \
  --policy var/deploy/policy.toml --gateway <repository>/dist/fleet-filter-gateway \
  --no-victim-log --drain --settle 32                    # -> data/lab/sessions/cve-2026-161211-deploy-20261230T080952Z

# 9. the release: the page the ledger renders, then the merge and the PR
.venv/bin/python bin/render-site-ticker.py             # site/index.html; --check is the gate that
                                                       # fails when a manifest is added and the page is not
bin/release-cve.sh --cve CVE-2026-161211 --open-only   # re-runs bin/check.sh --all, fast-forwards main,
                                                       # publishes and opens the PR
bin/review-packet.sh --pr <N> --out tmp/review-<N>     # then an adversarial review, then publish-review.py
```

No listener existed when the deployment session started (the transient unit from the CVE-2026-139968
policy had been stopped 2026-12-29T08:01:37Z; the lane's own 8884/8885 A/B listeners were stopped by
their harness), so `systemd-run` *created* the shared unit instead of the usual stop-then-run; an
active unit must be stopped before `systemd-run` will recreate it. 8806 is the shared bind every lane
on this node uses (the vnu 147577/156441/139968 records all name it); pick the port by reading every
other worktree's `arms.tsv` and `ss -tln` before inventing one.

Step 6 before 7 is the order that matters: `entry_sha256` lives in `app/arms/*.json`, which the image
copies, and the entry text quotes the A/B, which is measured from the running container. The three
files form a fixed point that has to be written in one direction — measures, then entry, then arms, then
image — and every lane that has reordered it has shipped an image whose arm file disagrees with the
store.

## The request that proved it, and its negative control

| request | vuln arm (8194) | patched arm (8195) |
|---|---|---|
| `GET /?schema=file:///opt/app/schemas/evil.sch` (the reference request) | `200`, 797 bytes, sha256 `f79a806661aef1c2…` — a schematron `info` message whose text is the container's own `id` stdout | `400`, 195 bytes, sha256 `cbc7158f1ec2d200…` — `Only built-in schemas are supported.` |
| `GET /?schema=http://s.validator.nu:8080/html5/rnc.rnc` (the built-in URL) | `200`, answered from the preloaded schema | `200` — this is the fix's own allow-list, so it must **not** be claimed |
| `GET /` | `200` index page | `200` index page |
| `GET /?schema=../../../etc/passwd`, `…?schema=data:application/xml,…`, `…?preset=file:///etc/passwd` | 200 + executed `id` | 400 refusal |

Through the gateway (`lab/vnu-161211/gw-ab.py --direct`, both arms fronting 8194): **with** this entry
19 of 39 probes answered inline and 18 spool claims filed; **without** it 0 of 39 and 0 claims, and all
39 proxied rows returned exactly the body the arm file declares. The `with` arm's own
`after` group is the quarantine proof: the two probes re-sent from addresses the map already holds are
answered inline, the bystander address nobody claimed is still proxied.

## The gateway's own limits on this shape

- the gateway compares **literal prefixes** and lowercases the path before comparing, so every
  `gateway_prefixes` entry is declared in lower case (`/?SCHEMA=FILE:` can never match — the
  `dotnet-142748` finding, and the reason `gen_store_entry.py` renders 9 lowercase prefixes);
- the gateway can read a body only as a literal substring, so the urlencoded spelling
  `schema=file%3A%2F%2F%2Fetc%2fpasswd` in a `POST /` is invisible to a `name="schema"` marker: that
  row is carried as an unclaimed negative and named in the entry's `next` list instead of being quietly
  dropped;
- two `POST /` rows share a target with different bodies, so `gw-ab.py`'s `answer_map` keys by method,
  target **and body** — `lab/mt-139968/gw-ab.py`, from which it was copied, keys by method and target
  and would check five of the six against another row's answer (fixed in `8a3f6819`).

## Walls that looked like the bug but were not

1. **`provision.sh: nothing listening on operator@10.20.0.226:8194`** for a container that was
   serving. The `wait_for` remote probe opened a single quote around `:${PORT[$arm]}` and never closed
   it, so every poll died with `unexpected EOF while looking for matching '`; a failing poll looked
   exactly like a dead victim (`a0673cf7`).
2. **`./provision.sh: line 121: SSHPIPE: unbound variable`** — a patch had deleted the `SSHPIPE`
   variable while the piped staging tar still called `"$SSHPIPE"`; and the log header hashed
   `$HERE/../controller/signatures/signatures.yaml`, which is empty from a lane directory, so it
   recorded an empty store hash while exiting 0 (`0ef9abd5`). Both were invisible without
   `provision.log`, which is why every command's output and `## exit <status>` line goes there.
3. **a commit message that ate itself**: `git commit -m "...`backticks`..."` ran command substitution,
   executed the fragments between the backticks, and committed a silently blanked body while exiting 0.
   Messages are now written to a file and passed with `-F`.
4. **`bin/gateway-stop.sh` does not run** in this tree (`SyntaxError: closing parenthesis ')' does not
   match opening parenthesis '['` at line 42), so the skill's sanctioned way to stop the transient
   gateway unit is unavailable; stop it with `systemctl stop fleet-filter-gateway` (or kill the pid in
   `var/deploy/gateway.pid`), and never a `check.sh` process belonging to another lane.
5. **`--dump-arm` truncated its own input**: redirecting into `app/arms/<arm>.json` truncates that file
   before the process opens it, so `--dump-arm` raised `JSONDecodeError` reading the file it was about to
   write; it takes `--entry-sha256` instead of reading the digest back.
6. **`answer_for_error` lost its `return`** in a patch script, so the function returned `None` and every
   error route rendered `body: None` (`AttributeError` in `render_arm`).
7. **`self_test` unpacked the old 5-tuple `ROUTES` rows** after the table became dicts
   (`ValueError: too many values to unpack`).
8. **a multi-edit `edit()` call is atomic**: one non-matching `oldText` leaves the file completely
   unchanged while still reporting success — several `vnu.py` fixes silently no-opped this way. Confirm
   with `mtime`/`grep`/`git status`, or patch through a script and verify with `ast.parse`.
9. **`--write-store` does not refuse to run without `measurements.json`** (unlike
   `lab/mt-139968/gen_store_entry.py`, which raises): it renders a `PENDING …` verify paragraph, so an
   entry can be committed while its evidence is only promised. Check the verify text before believing an
   entry, and re-run the generator once the measurements exist.
10. **`measurements.json`'s `store_sha256` is a snapshot** taken at measurement time and is expected to
    stop matching the on-disk store once the entry is rewritten; no gate requires them to agree.
11. **the stale gateway binary**: the default `GATEWAY` path
    (`~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway`) is dated 2026-12-19 and
    predates the last `gateway/src` change (2026-12-22). The A/B and the deployment used
    `<repository>/dist/fleet-filter-gateway` (0.1.0, built from `3693db9`), which is
    an ancestor of this branch; `gw-ab.py` records the binary it used in `gw-ab-command.txt` so a stale
    binary is at least attributable.
12. **`bin/store-sync.py` read the lane as `no-check` while its `--check-sync` passes**. The tool finds a
    lane's comparison flag by grepping the generator source for the quoted literal `"--check-sync"`
    (`bin/store-sync.py:225`), and this generator had built every flag with
    `"--" + kind.replace("_", "-")`, so no literal existed to find — and a lane with no flag and no
    `DECLARED` row is a finding, exit 1. The flag set is now written out as quoted literals;
    the rendering is byte-identical (store `bf3ff789…`, entry `4fd4e8a2…`), which is the reason the fix is
    a parsing change and not a `DECLARED` entry — declaring the lane would have hidden a real gap behind a
    claim that it has no check. Filed as friction-251 before the fix, because the adder runs the repro and
    refuses a report whose repro now exits 0.
13. **a new manifest without a re-rendered page**: `bin/render-site-ticker.py --check`
    (`check.sh`'s `site:` step) compares `site/index.html` against the render of every manifest, so adding
    `lab/exploits/CVE-2026-161211/manifest.json` and not re-rendering fails the release gate — the page
    still listed the ten older controls. The pipeline skill never names the tool (friction-252); the
    convention lives in main's `7c607898` (`chore(deploy): CVE-2026-139968 re-render the shipped
    topologies and site`) and in `bin/check.sh:473`. Render the page in the same breath as the manifest.
14. **a transcript row the arms never declared**: `poc.py`'s hand-written `EXPLOIT_TARGETS` listed
    `GET /?schema=data:application/xml,%3Cschema/%3E`, but the arm table declares the `data:` route as
    `…%3Cgrammar%20xmlns%3D%22http%3A%2F%2Frelaxng.org%2Fns%2F2001%2Fdatatypes%22%2F%3E`, so both shipped
    transcripts printed `not declared by app/arms/<arm>.json` beside that row (`poc.py:168`). The table now
    names the declared route and the ledger carries the correction; the transcripts are left as measured,
    because regenerating them would move `entry_sha256` out of `app/arms/*.json`, the images and the
    deployed policy. Anything hand-written in a lane must be generated from the table it cites.
15. **every probe needs its own source address**: `bin/lab-session.py` passes `probe["source"]` to
    `curl --interface`, and the gateway memoises per source (`map_memo_ttl 300`), so probes from one
    address collapse into one detection plus cache hits. 36 of the 39 generated rows had no source
    (`a89f848f`); the `after` group is the only place a source may repeat, because its whole point is to
    ask from an address the map already holds.

## Still open

- The vnu lane's `reference_poc.py` convention (vendor code vendored verbatim and executed by the
  victim's `--self-test`, `lab/*/reference_poc.py = E501` in ruff) is not satisfied: vnu's fix is a Java
  change in three commits and no standalone PoC script exists in the queue item, so the lane emulates and
  cites the commits instead. A captured exploit request would let the query variant narrow from nine
  prefixes to the one that was actually sent.
- The rendering policy for every host is a fleet-wide step a release does not perform; this lane's
  deployment rendered `behind-lb-plain` into its own `var/deploy` and created the shared transient
  listener on 127.0.0.1:8806 (recorded in the manifest's `deployment` block and in the command list
  above); the per-host rendering for the *other* hosts of the fleet is still the fleet-wide step.
- `bin/gateway-stop.sh` needs the fix in item 4 above before it can be the sanctioned stop path again.
- The `schema_multipart_body` variant renders the two **preset** multipart posts (the honest `html5` form
  and the `file:///etc/passwd` exploit) inside the *schema* variant's negative list, together with the
  urlencoded gap fixture and empty-string rows; they belong to `preset_multipart_body`. Fixing it means
  re-rendering the entry, which moves `entry_sha256` (`4fd4e8a2…`) into `app/arms/*.json`, the images and
  the deployed policy `ed4adebe…` — a redeploy and a new session for a fixture list the verdict does not
  depend on, so it is recorded here instead.
