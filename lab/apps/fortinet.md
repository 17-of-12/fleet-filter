# Fortinet — FortiManager / FortiAnalyzer

Runbook for the Fortinet lanes. First entry: CVE-2026-147577 (`lab/fortinet-147577/`,
FG-IR-26-290, the FortiManager/FortiAnalyzer authentication bypass, KEV, CVSS 9.6). The rule that
applies to every future Fortinet lane is in the first section: the appliance has no installable
artefact, so the victim is always an emulator built from the signature itself, and the emulator is
where the honesty of the claim lives.

## Why the victim is built, and what "built from the entry" means in practice

Fortinet ships FortiManager and FortiAnalyzer as closed appliances (a VM image or a Cloud tenant);
there is no package, no container image, no way to run 7.6.8 and 7.6.9 side by side on a Linux host.
So — as for F5 BIG-IP (`lab/apps/f5.md`), Azure APIM Classic (`apim.md`), SharePoint SE
(`sharepoint.md`) and Acronis for cPanel (`acronis.md`) — the victim is an nginx listener whose
answer table is *generated from the signature under test* rather than hand-written:

    controller/signatures/signatures.yaml
      -> lab/fortinet-147577/build-vhost.py        (one generator, two arms)
      -> lab/fortinet-147577/conf.d/vuln.conf      (ARM=vuln)     -> Containerfile -> :8132
      -> lab/fortinet-147577/conf.d/patched.conf   (ARM=patched)  -> Containerfile -> :8133

Three consequences, all of which cost time on the earlier appliance lanes and are enforced here
rather than remembered:

* `build-vhost.py --check` compares the staged `conf.d/*.conf` with what the generator would write
  today, so `provision.sh` cannot stage a vhost that drifted from the store. An image built from a
  hand-edited vhost proves nothing about the signature it is supposed to be the victim of.
* `build-vhost.py` refuses two routes that would collapse to the same nginx `location` name, and
  `poc.py --self-test` re-derives the answer table from the built files and checks all 24 routes
  (`self-test OK: 24 route(s) classified, 0 problem(s)`) before a single probe is sent.
* every path the store's `tests:` blocks declare has to exist in *both* vhosts, or a fixture is
  tested against a 404 that the signature never claimed. That is why `/jsonrpc.bak`, `/JSONRPC` and
  `/JsonRpc` are each their own `location` block: nginx `location = /jsonrpc` matches only the exact
  string, and a gateway that folds case would happily match `/JSONRPC` while the victim 404s it.

## The versions that matter, and what the queue actually said

| fact | value | where it came from |
|---|---|---|
| affected | FortiManager + FortiAnalyzer **7.6.8**, **8.0.1**, **8.0.2** (and the Cloud variants) | FG-IR-26-290; OstorLab's table adds the Cloud rows and says 7.4 and 7.2 are **not** affected |
| fixed | **7.6.9** and **8.0.3**; "No virtual patch is available at this time" | same advisory + BleepingComputer |
| not affected | the 7.4 and 7.2 branches | OstorLab — the reason the lane does not build a 7.4 arm as a "third control" |
| queue string | `"An improper authentication vulnerability in Fortinet FortiAnalyzer 8.0.1 through 8.0.2, FortiAnalyzer 7.6.8, F"` | the workqueue `description` field is **truncated mid-word**; don't read it as the whole product set (Wall 8) |

The lane builds the **7.6.8 / 7.6.9** pair: the adjacent affected→fixed pair on the branch the
advisory names, which is the strongest version claim an emulator can support (a 7.4 arm would be a
*second* unaffected box, not a control for this CVE). The emulated build string is `1.0.0-vuln` /
`1.0.0-patched` (the image tag) while the HTTP header the emulator serves is
`X-FortiManager-Version: 7.6.8` / `7.6.9` — the manifest says which is which, because a reviewer
who confuses them will conclude the pair is fake.

## Build (the commands that worked, 2026-12-11T07:25:46Z)

    cd lab/fortinet-147577
    PYTHON=<repository>/.venv/bin/python ./provision.sh

which runs, in order: `build-vhost.py` (writes `tmp/conf.d/{vuln,patched}.conf`) → `build-vhost.py
--check` → `ssh -i ~/.ssh/fleet_dispatch_key operator@10.20.0.226` + `tar` staging to
`/tmp/ff-forti-147577-stage` (the host has podman and **no rsync**, so `tar | ssh tar` is the
transport) → `sudo -n podman build --build-arg ARM=vuln` and `--build-arg ARM=patched` → `sudo -n
podman run -p 8132:80` / `-p 8133:80` → a probe of both. The transcript is
`lab/fortinet-147577/provision.log` (copied into the run directory as `provision.log`); the two
image ids are in it:

    localhost/ff-forti-147577:1.0.0-vuln     fe4f3b3afd3fe482bc42348574f3fc8d2572d61c34b4d2c6fdfe5ad0b465aa64
    localhost/ff-forti-147577:1.0.0-patched  71c9bcdf189e064882a0ef926ea7be596cc8145bc89514972da9395900a6379b

**Port allocation.** `sudo -n podman ps` on the *container host* (10.20.0.226) ended at 8131
(`ff-iis-145705-patched`), so 8132/8133 are the next free pair — check the host, not only
`lab/manifest.json`, which lags unmerged lanes. The dispatch node (10.20.1.148) also has an
unrelated Apache listening on 8132/8133; that is a different machine and is not a conflict, but it
is the kind of coincidence that wastes ten minutes if you check the wrong host. A/B listeners on the
dispatch node are 8832/8833 (the shared deploy listener is 8806; every other lane keeps its A/B pair
off that port).

## The request that proves it, and the negative control

The published rule (Sable Research, `CVE-2026-147577-Private-Module`) asks three questions — URL
contains `/jsonrpc`, method `POST`, `APSCOOKIE` header absent — and Fortinet's own API docs give the
request line (`POST https://<fmg_ip>/jsonrpc`). The emulator's answer to that one request *is* the
CVE:

    vuln    POST /jsonrpc  -> 200, X-FortiManager-Version: 7.6.8
            {"id":1,"result":[{"status":{"code":0,"message":"OK"},"url":"sys/login/user"}],
             "session":"y5I9dOaJyotAoco6nY3VfUcgTwp7Alk7jib3tX5ECEv4WabzSllv9umEzfAFVJxI4azqZE9xEh3lEWLi1AOYbw=="}

    patched POST /jsonrpc  -> 401, X-FortiManager-Version: 7.6.9
            {"id":1,"result":[{"status":{"code":-20,"message":"Authentication failed"},"url":"sys/login/user"}]}

The first is the vulnerability (an administrative call answered, and a session handed out, to a
caller with no credentials); the second is what the same release line does after the fix. Everything
else in the vhost is the control surface: `GET /` and `POST /` answer the same 385-byte console page
on both arms, and `provision.sh` prints a **parity table** — sha256 of the response body for each of
the six paths the signature rejects, compared between the arms, all six `identical`. If a future
edit makes any *other* route differ between the arms, the vhost drifted and the A/B is comparing two
websites instead of one vulnerability.

Run it (all four files land in the run directory, and the store is the source of the probe list):

    P=<repository>/.venv/bin/python
    D=data/lab/poc-runs/CVE-2026-147577-<ts>
    $P lab/fortinet-147577/poc.py --self-test > $D/self-test.txt   # records, does not stdout
    $P lab/fortinet-147577/poc.py --target http://10.20.0.226:8132 --arm vuln    --out $D
    $P lab/fortinet-147577/poc.py --target http://10.20.0.226:8132 --arm vuln    --out $D --exploit-only
    $P lab/fortinet-147577/poc.py --target http://10.20.0.226:8133 --arm patched --out $D
    $P lab/fortinet-147577/poc.py --target http://10.20.0.226:8133 --arm patched --out $D --exploit-only
    $P lab/fortinet-147577/gw-ab.py --repo $PWD --run $D --backend http://10.20.0.226:8132 \
        --port-with 8832 --port-without 8833

Expected shapes (from `.../CVE-2026-147577-20261211T083555Z`; `self-test.txt` first, then the four
matrices, then `arms.json` and the two arms): `check-vuln.txt` 20 rows / 7
`bypass-session(y5I9dOaJ)`; `exploit-direct-vuln.txt` → `verdict: EXPLOITED (9/9 …)`;
`check-patched.txt` 20 rows / 7 `auth-required(-20)`; `exploit-direct-patched.txt` → `verdict:
NOT-EXPLOITABLE (9/9 …)`; `arms.json` → `with`: 20 probes / 9 inline / 11 proxied / 9 spool claims /
`not_the_vhost_answer: 0`, `without`: 20 / 0 / 20 / 0 / 0.

## Walls — each of these looked like the bug, or like a passing run, and was not

1. **`/p/forticloud_jsonrpc_login/` also returns a `session` field.** The FortiCloud form of the
   API is `/p/forticloud_jsonrpc_login/` followed by `/jsonrpc` at the root, and its answer contains
   `"session":"/cl0oZgK..."`. A `grep 'session"'` over the vhost "finds" the bypass on a route the
   signature does not claim. `poc.classify()` excludes that path from the `bypass-session` class on
   purpose (`cloud-login-session(...)` is its own class) — the fix is to name the route, not to
   widen the matcher.
2. **HEAD responses have no body, so a body comparison always fails.** `check-*.txt` originally
   marked every HEAD row `[NOT-THE-VHOST-ANSWER]`. `poc.answer_matches()` now compares the *status*
   for HEAD (curl records 0 bytes by definition) and the bytes otherwise; before you "fix" a
   not-the-vhost-answer row, look at the verb.
3. **`store_probes()` rows and `probe()` rows use different field names** (`target` vs `path`).
   `verdict()` reading `r["target"]` from a `probe()` row is a `KeyError` *after* `check-vuln.txt`
   was written, so the run looks half-recorded. Worse, the friction report for it was refused ("the
   reproduction command exited 0") because the fix had already landed when the report was filed — file
   the obstacle, *then* fix it.
4. **`sha256()` inherited from `lab/f5-145717/gw-ab.py` opens files in text mode** and raises
   `UnicodeDecodeError` on the gateway ELF (friction 109). The A/B hashes the *binary* as well as the
   policy — that is the stale-binary mitigation — so any lane that copies the helper inherits the
   bug. Reading bytes changes nothing for a UTF-8 file, so hashes older lanes recorded still verify.
5. **`--exploit-only` writes `exploit-direct-<arm>.txt`, not `check-<arm>.txt`.** Reusing a stale run
   directory and running only the exploit-only form leaves a `check-*.txt` from a *previous* build
   next to a fresh `exploit-direct-*.txt`; the run directory then lies about which vhost was probed.
   Make the directory, then run both forms into it.
6. **`/jsonrpc.bak` is a positive fixture here, not a negative.** The enforceable form of a URI rule
   is a prefix, the reference evidence for this CVE is itself a `.bak` file (`a_auth_keys.bak` +
   `BEGIN RSA PRIVATE KEY` in Sable's YARA rule), and `gen_store_entry.py` refuses to write an
   enforced variant whose regex allows a `.bak` sibling while the fixture list files it as `negative`
   (the CVE-2026-142748 review lesson). If you "clean up" the fixture list, the generator will stop
   you — read its `validate()` before editing `tests:`.
7. **The gateway's projection drops the method.** Two variants over one path set (`POST` t1,
   `GET|HEAD` t2) fold into one prefix `/jsonrpc`, so the tier-1 rule answers GET and HEAD too — four
   of the nine inline rows in the `with` arm are `jsonrpc_get` fixtures, whose own variant is
   log-only. This is not a bug in the lane: it is the projection, and the entry, the manifest and the
   corpus row all say so. The `next` list holds the two ways to remove the disagreement.
8. **The queue's `description` field is truncated** (`"...8.0.2, FortiAnalyzer 7.6.8, F"`). The
   affected range comes from the advisory, cve.org and OstorLab, and the store header cites each. A
   lane built on "8.0.1 through 8.0.2" alone would have built the wrong pair.
9. **Fortinet is not in `config/estate.yaml`** (four products: apache, php, wordpress, openssl) and
   that does not block the lane: the queue's `matched_via: candidate-review` is what satisfies the
   estate-product guardrail. Do not add an estate row to quiet a checker — 145705's and 145717's
   rows are the precedent for recording it in `next` instead ("add `Fortinet FortiManager` to
   estate.yaml when a real host joins").
10. **An HTTP 404 from the gateway is not a victim 404.** `check-with.txt` rows say `404 155B
    gateway-inline(exploit-probe;drip_ms=2550;chunks=52)` — the deception profile's status — while
    the same request on the without arm is `200 180B bypass-session(...)`. The class column is what
    distinguishes them; `gw-ab.py` also writes every response body to `<arm>/bodies/` so a hash in
    the table can be re-checked, and it `sys.exit`s if an arm declares zero probes rather than
    reporting "0 inline, 0 proxied" and exiting 0.

## Fixing a Fortinet lane without breaking the record

* Regenerate, don't hand-edit: `gen_store_entry.py --allow-patch --write` (or `--write-major` if the
  entry itself grows) rewrites only the `# ==== CVE-2026-147577 ... ====` block, refuses if any other
  entry's bytes would move, and stamps `@sha256` on the block.
* Then `build-vhost.py --check` must pass, `poc.py --self-test` must pass, and the *evidence* has to
  be re-run into a **new** timestamped run directory (an `arms.json` whose `source_commit` predates
  the entry it rendered from is the thing a reviewer catches first — this lane's first run directory
  was rebuilt for exactly that reason: commit first, then run the A/B, then commit the run).
* If a claim in the entry or the manifest turns out to be wrong, `bin/correction.py CVE-2026-147577
  --was ... --what ... --why ...` — a correction recorded in a commit message only is invisible to
  the ledger (the CVE-2026-142748 and CVE-2026-145705 corrections are the pattern).
