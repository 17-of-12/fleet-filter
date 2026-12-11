# lab/iis-145705 - the CVE-2026-145705 (IIS2BLEED) victim and its harnesses

One directory, six tools, one evidence run. The ledger entry is
[../exploits/CVE-2026-145705/manifest.json](../exploits/CVE-2026-145705/manifest.json), the runbook that
carries across the next IIS CVE is [../apps/iis.md](../apps/iis.md), and the measured session is
[data/lab/poc-runs/CVE-2026-145705-20261211T003711Z/](../../data/lab/poc-runs/CVE-2026-145705-20261211T003711Z).
Also recorded, from the deployed listener:
[data/lab/sessions/cve-2026-145705-deploy-20261211T033023Z/](../../data/lab/sessions/cve-2026-145705-deploy-20261211T033023Z).
This file says what each piece here is for and which claim in the ledger each one supports.

| file | what it is | what it proves |
|---|---|---|
| `reference_poc.py` | the upstream PoC (caveeroo/IIS2BLEED) vendored, unmodified but for the import surface the lab needs | the definition of "vulnerable" is the reference's, not ours: `parse_multipart` + `find_stale_part` decide the response shape, `scan_secrets` + `verify_viewstate_mac` turn the leaked bytes into a verified `validationKey` |
| `gen_store_entry.py` | the signature entry, generated (all three variants, every fixture, every `verify:` sentence) from `reference_poc.py` plus a `MEASURED` block | the store cannot drift from the reference, and `--check` refuses an entry that is not what the generator writes; `MEASURED.run` pins the run directory the numbers came from |
| `build-vhost.py` | renders `app/routes.json`, `app/files/*` and `app/arms/{vuln,patched}.json` from the store entry; `--check` compares the tree with the render | the site the tests hit is the site the ledger describes (142748's corrected fixtures and 145717's dead prefixes are why it exists) |
| `app/iis_httpsys.py` | the victim: one IIS 10.0 site whose answer table is imported by `build-vhost.py`, so the container and the report share one implementation of every response | `--self-test` answers every declared fixture without a socket; the Containerfile runs it at build time, so a hand-edited `app/` fails the image |
| `Containerfile` | one image, `ARG ARM=vuln|patched`; the arm selects only `behaviour.range_mode` and `behaviour.reject_tilde` | the vuln/patched pair is one build arg apart, so the difference in their answers cannot be attributed to a different container |
| `provision.sh` | builds both images on the victim host and starts them on 8130/8131, staging `tmp/` with ssh+tar (no rsync there) | `provision.log` in the run directory is the transcript, with both image digests at its tail |
| `poc.py` | the probe harness: `check` (33 requests) and `exploit` (the 15 declared fixtures) against `--arm vuln|patched|with|without`, with `classify()` calling the reference's validators | `check-{vuln,patched}.txt` and `exploit-direct-{vuln,patched}.txt`, each ending in the verdict block `main()` prints; `classify()` covers the reports and the A/B, while the Containerfile's `--self-test` asks the reference directly - both agree because both ask it (PR #124 round 3 caught this cell claiming one classifier fed all three) |
| `gw-ab.py` | the A/B: renders both policies from the store, starts one gateway per arm on a free port pair, replays 42 probes from fresh source addresses, refuses a port already accepting | `arms.json`, `check-{with,without}.txt`, `{with,without}/policy.toml`, `{with,without}/gateway.log`, `{with,without}/bodies/`, `{with,without}/spool/`, `renders/` |
| `session-probes.json` | the probe list `bin/lab-session.py` replays when the shipped session is recorded from the live listener | the deployment session's requests are the same bytes the A/B replayed |

## The two claims this directory has to keep straight

1. **What the emulation proves.** The response bytes for a multi-range `GET` are produced by code we
   wrote to match the reference's own accepted shape, on both arms, and the arm difference is one flag.
   That proves the *detection* (the gateway's rule and the ledger's claim) against a server whose
   responses are byte-identical to the published exploit's, and it proves the fix (a correct parser and
   the vendor `~` rule) changes the answer set while the pages still serve.
2. **What it cannot prove.** That a real Windows HTTP.sys returns those bytes - there is no Linux image
   containing HTTP.sys, and the listener here speaks HTTP/1.1 while the CVE's parser is reached over
   h2/h3 on the real host. The manifest says so in `verification.why`; `lab/apps/iis.md` repeats it, and
   `lab/f5-145717` and `lab/panos-0342` record the same class of boundary for their victims.

## Reproducing the recorded run

```bash
cd lab/iis-145705
<repository>/.venv/bin/python gen_store_entry.py --check
<repository>/.venv/bin/python build-vhost.py --check
SSH=operator@10.20.0.226 ./provision.sh                       # -> images + containers 8130/8131
<repository>/.venv/bin/python poc.py check   --target http://10.20.0.226:8130 --arm vuln
<repository>/.venv/bin/python poc.py exploit --target http://10.20.0.226:8130 --arm vuln
<repository>/.venv/bin/python poc.py check   --target http://10.20.0.226:8131 --arm patched
<repository>/.venv/bin/python poc.py exploit --target http://10.20.0.226:8131 --arm patched
<repository>/.venv/bin/python gw-ab.py --run \
    ../data/lab/poc-runs/CVE-2026-145705-20261211T003711Z --backend http://10.20.0.226:8130
```

The run directory's own `run-command.txt` records which of these produced which artefact and when,
including the two harness fixes (friction 106, 107) that the first A/B attempt needed.
