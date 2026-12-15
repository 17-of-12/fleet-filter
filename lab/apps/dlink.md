# D-Link DIR-820LW (the ncc2 web app) — runbook

The estate's only D-Link product is a router whose software ships as a firmware image, and the
revision this CVE names (rev A1, firmware through 1.01ALB12) is End of Support: D-Link's own
SAP10264 tells owners to retire the device, and the VulnCheck advisory says proof-of-concept
material and reproduction steps are withheld at this stage. So there is no package to install, no
vendor container to pull, and no fixed firmware to put on the other side of the victim pair.
Everything below is what the lab built instead, and what each of the two arms can and cannot prove.

Related: `lab/exploits/CVE-2026-151073/manifest.json` (the ledger entry),
`lab/dlink-151073/` (the lab directory), `docs/EXPLOIT-CORPUS.md` (the corpus section).

## Where the victims live

| container | host | ports | image | arm |
| --- | --- | --- | --- | --- |
| `ff-dlink-151073-vuln` | ff-apache02 (10.20.0.226) | 8136 | `localhost/ff-dlink-151073:1.01ALB12-vuln` @ `sha256:6ca57085…a34479` | `ncc2/1.01ALB12`, quoting off |
| `ff-dlink-151073-patched` | ff-apache02 (10.20.0.226) | 8137 | `localhost/ff-dlink-151073:1.01ALB12-patched` @ `sha256:59e94638…134af7` | `ncc2/1.01ALB12`, quoting on |

One Containerfile, one `ARM` build arg, and an arm spec generated from the store entry — the pattern
`lab/dotnet-142748`, `lab/apim-139934` and `lab/panos-0342` use when the vulnerable thing is a program
that cannot be installed here. The port pair comes from `lab/manifest.json`, the only place that says
which port belongs to which CVE (8134/8135 are CVE-2026-105519; 8136/8137 were the next free).

## The exact commands that built it

```bash
# 1. the app and the arm specs, both generated from the store entry
python3 lab/dlink-151073/build-vhost.py             # app/routes.json, app/arms/{vuln,patched}.json
python3 lab/dlink-151073/gen_store_entry.py --check # generator must equal the committed entry

# 2. build both images and start both containers on ff-apache02 (ssh + podman), print the parity table
cd lab/dlink-151073 && ./provision.sh               # writes provision.log; --build-only skips restart

# 3. the four transcripts, in the shape bin/check.sh --all expects (one run directory per CVE)
.venv/bin/python lab/dlink-151073/gw-ab.py \
    --run data/lab/poc-runs/CVE-2026-151073-20261214T232922Z \
    --backend http://10.20.0.226:8136 --direct
# also writes check-vuln.txt / check-patched.txt / exploit-direct-{vuln,patched}.txt and arms.json
# gw-ab.py starts its own two gateway listeners (8834 with, 8835 without) and stops them itself;
# if a stale one is left behind: bin/gateway-stop.sh --port 8834

# 4. the two container logs, which is where the effect is observable (ssh + podman, not a local path)
ssh -i ~/.ssh/fleet_dispatch_key operator@10.20.0.226 \
    "sudo -n podman exec ff-dlink-151073-vuln cat /var/log/mydlink_api.log" \
    > data/lab/poc-runs/<run>/victim-log-vuln.log          # and -patched for the other arm
```

`poc.py --arm vuln check --url http://10.20.0.226:8136` and `poc.py --arm vuln exploit …` are the
same two things `gw-ab.py --direct` writes; run them directly when you want the transcript without an
A/B. `--url` matters: the default is the address in `gen_store_entry.py`, and the A/B wants the *vuln*
arm in both gateway arms.

## What the advisory assumes and nothing ships

The advisory describes a *program*: `ncc2` authorises a request by `api_name` and then builds a
logging command out of the separately supplied `api_page` value and hands it to `system()`. A web
server cannot stand in for that. The first cut of this victim was an Apache vhost with a generated
document root containing `/mydlink/mydlink_api.asp`: it answered the path the entry declares, and it
proved nothing, because a static file cannot run a command and a 200 looks the same whether or not
`api_page` reached a shell. The victim is `app/ncc2.py`, generated from the entry by
`build-vhost.py`, and it calls the real `/bin/sh`:

```
vuln    api_page=x;id   -> command built: echo x;id >> /var/log/mydlink_api.log
                           <command_stdout> in the answer: "x"
                           the container's /var/log/mydlink_api.log gains: uid=0(root) …
patched api_page=x;id   -> command built: echo 'x;id' >> /var/log/mydlink_api.log
                           <command_stdout> is empty; the log has no `uid=` line
```

That pair is the whole claim, and it is why the control arm is required evidence rather than an
optional extra: `exploit-direct-vuln.txt` ends `verdict: EXPLOITED (10 of 24 responses carried the
output of the command built from api_page)` and `exploit-direct-patched.txt` ends
`verdict: NOT-VULNERABLE (0 of 24 …)` — the verdict lines are computed by `poc.py` from the responses,
not written by hand, and both arms serve the same 58 declared routes (`check-*.txt`: *58 declared
routes …, 0 mismatches*).

The patched arm is a **mitigation twin**, not a release: D-Link publishes no fixed firmware, so
`app/arms/patched.json` is the same 1.01ALB12 build with `api_page` quoted before interpolation —
the quoting switch is the one field the two arm specs differ on. (PR #140 removed the
`^[A-Za-z0-9_.-]{1,64}$` validator and the `X-Ncc2-Api-Validation: on/off` header this runbook and
the ledger used to advertise: `app/ncc2.py` implements neither, and emits only `Server`,
`Content-Type` and `X-Frame-Options` on both arms.) The pair therefore proves the fix-shaped
counterfactual; the ledger entry says so instead of leaving `1.01ALB12-patched` to be read as a
firmware version (the same treatment `lab/acronis-87887` records for a vendor that ships one build).

## The request that proved it, and the negative control

```
GET /mydlink/mydlink_api.asp?api_name=login&api_page=%22;id%3B      → victim 200, stdout `x`, log gains uid
GET /mydlink/mydlink_api.asp?api_name=setconfig&api_page=x;id       → auth-required page, nothing runs
GET /                                                                → the site page, byte-identical on both arms
```

Through the gateway, the same three shapes plus the body-marker POST are in
`lab/dlink-151073/session-probes.json`; the A/B in
`data/lab/poc-runs/CVE-2026-151073-20261214T232922Z` answers 36 of 38 probes inline with 18 spool
claims with this entry and proxies all 36 with none without it, both fronting the same `:8136`
container. The deployment session (`data/lab/sessions/cve-2026-151073-deploy-20261214T233719Z`)
records the trigger answered `404 exploit-probe;drip_ms=2550;chunks=52`, the drain filing
`prefix:/mydlink/mydlink_api.asp?api_name=login&api_page=` and `body:api_name=login&api_page=`, and a
bystander address still served the origin's 421-byte `/` in 2.8 ms — the half an A/B on one listener
cannot show, because of wall 5 below.

## Walls that looked like the bug and were not

1. **An Apache vhost that answers is not a victim that executes.** The static doc root gave a 200 for
   `/mydlink/mydlink_api.asp` and no way to distinguish vulnerable from fixed. Anything that runs the
   CVE's *effect* has to actually run something: here, `/bin/sh`, with the captured stdout returned in
   the answer and written to a log file the harness can read back.
2. **The PoC's own quoting is not sendable.** `api_page=";id;"` — the spelling the older public
   research on this function used — is a fine string to log and an invalid request target to send: the
   gateway's request-line parser answers `400` before detection runs, so the A/B records those two
   fixtures as `not_the_vhost_answer`, not as a pass. The sendable spelling is the percent-encoded
   `%22;id%3B`, which the variant also declares and which does answer inline. Both spellings are kept;
   the entry's `over_matched` text names which one reached the rule.
3. **`arms.json` labelled every one of its 38 rows `control`.** `gw-ab.py` built its fixture index from
   the arm spec's `body` field, which holds the *response* body, while the probes carry the *request*
   body — so no probe ever matched and everything fell through to the default group. The file existed
   and its numbers were real; it answered a different question. Fixed by `poc.probe_groups()`, which is
   now the single source both `store_probes()` and `gw-ab.py` read (the same one-list-two-consumers rule
   `lab/CVE-2026-63030` records).
4. **A whitespace-only line in a generator fails the repo's ruff gate.** An edit to `gen_store_entry.py`
   left eight spaces on a blank line inside a string concatenation; `bin/check.sh --all` runs ruff over
   the tree, so the entry was fine and the branch was red (`W293`). Run
   `.venv/bin/ruff check <changed files>` before the full gate, not after.
5. **A loopback listener cannot show prefix matches and map hits apart.** On this host every probe
   arrives from `127.0.0.1`, and with `on_quarantined = "inline"` and `map_memo_ttl = 300` the first
   claim makes the gateway answer *everything* that address sends — so the with-arm's 36 inline answers
   include the declared negatives and `/` itself. The multi-homed lanes avoid this by sending each probe
   from a fresh address; here the workaround is (a) the direct pair, which needs no gateway, and (b)
   `session-probes.json` using three addresses (127.0.0.1 for the A/B, 127.0.0.3 for the signature
   group, 127.0.0.2 for bystanders), which is what produced the clean separated session above.
6. **`python bin/gateway-reload.sh` is a Python SyntaxError.** It is a bash script; the gate line is
   `bash bin/gateway-reload.sh --pid var/deploy/gateway.pid --log var/deploy/gateway.log`. Recorded in
   `lab/apps/iis.md` too, and the venv-quoted gate commands in the task prompt lead you into it again.
7. **`pkill` is banned on this host** (a wrapper refuses it), so a listener you started by hand is
   stopped with `bin/gateway-stop.sh --port <port>`, not with `pkill -f fleet-filter-gateway`.
8. **The victim's log is not a local path.** It lives in a podman container on ff-apache02, so
   `bin/lab-session.py` is run with `--no-victim-log` and both logs are copied into the run directory
   over ssh (`sudo -n podman exec … cat …`). The sibling `victim-log-*.log` files are what make the
   patched arm's silence observable rather than asserted.
9. **Any store text change moves the store sha, and three more files quote it.** `app/routes.json` and
   `app/arms/{vuln,patched}.json` embed `store_sha256`, `provision.log` embeds their hashes, and
   `deploy/topologies/*/policy.toml` embeds the detection render — so filling `MEASURED` means
   re-running `build-vhost.py` and re-rendering the three shipped topologies in the same branch
   (`tests/unit/test_topologies.py` fails otherwise), and the A/B's own policy shas are then those of
   the *previous* render, which is what the entry's `verify` text quotes.

## Deploys from this worktree

```bash
bin/render-topology.py --topology behind-lb-plain --host build01.lab \
    --backend http://10.20.0.226:8136 --trusted-proxy 10.20.0.0/24 --bind 127.0.0.1:8806 \
    --spool-dir var/deploy/spool --map var/deploy/quarantine.map --source-commit <head> \
    --out var/deploy/policy.toml                       # sha256 ef480996a1de9b8f… on 1e368c1
sudo -n systemd-run --unit=fleet-filter-gateway --uid=operator \
    --property=WorkingDirectory=$PWD \
    --property=StandardOutput=append:$PWD/var/deploy/gateway.log \
    --property=StandardError=append:$PWD/var/deploy/gateway.log \
    /home/operator/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway \
    --policy $PWD/var/deploy/policy.toml               # transient unit; systemd-run refuses an active one
systemctl show -p MainPID --value fleet-filter-gateway > var/deploy/gateway.pid
bash bin/gateway-reload.sh --pid var/deploy/gateway.pid --log var/deploy/gateway.log
# gateway-reload: confirmed: policy reload: unchanged ( … sha256=ef480996a1de9b8f… )
```

`unchanged` is the right answer when the process was started from that exact file minutes earlier; the
manifest quotes the sha the reload line prints and compares it to `sha256sum var/deploy/policy.toml`
rather than trusting the word `confirmed`. The host clock is EST, so journal lines print five hours
behind the UTC timestamp the manifest records (the trap every lane on this node records).
