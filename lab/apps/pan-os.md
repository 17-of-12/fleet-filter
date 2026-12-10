# PAN-OS runbook

One file per application (`lab/apps/README.md`). This one carries what the generic pipeline cannot
know about PAN-OS victims: the affected-set reading, the fact that there is no vendor image, the
appliance emulator the lab ships, the paths that are and are not sourced, and the walls that cost
time on CVE-2026-0342 (SAML authentication bypass, CVSS 4.0 8.3, CWE-347).

## Versions

- **The affected set is a list of builds, not a range.** Read the advisory's CPE set, not the prose
  and not the queue summary. On the 11.2.16 line the CPE list carries `11.2.16-h1` and `11.2.16-h3`
  and stops there, so `11.2.16-h4` is the fix for that line. An earlier draft of this lane claimed
  "fixed in 11.2.4-h13 / 11.2.4-h14": `11.2.4-h14` **is** in the affected list, so half that claim
  was a version that is still vulnerable. Recorded as correction 1 of CVE-2026-0342 with
  `bin/correction.py`; check the CPE list before picking a pair, and record the pairing in
  `lab/manifest.json` because `bin/exploit-regress.py` validates the (host, version) pair against it.
- `Server:` is part of the version story. The victim advertises `PAN-OS/11.2.16-h3` (or `-h4`) from
  its arm spec; `lab/manifest.json`'s `version` field and the header have to agree, which is why the
  image tags are `:11.2.16-h3` / `:11.2.16-h4` and not a lab-internal `1.0.0` like the dotnet lane's.
- Other CVEs on this application will need their own pair. Do not reuse 11.2.16-h3 as a generic
  "vulnerable PAN-OS" for a CVE whose range says otherwise.
- Sources agree on the CVE but not on every metadata field: the queue item says KEV-listed, the
  OpenCVE mirror of the same CVE says "KEV · Not listed", and a third source (cybersixt) wrongly
  includes Cloud NGFW, which the advisory excludes. Argue from the vendor advisory plus the queue
  item and say so in the entry rather than picking silently.

## Build

PAN-OS is an appliance OS: there is no vendor container to run, so the victim is built. The lab's
answer is `lab/panos-0342/` — one Containerfile, one `ARG ARM`, and a stdlib HTTP server that
behaves like the appliance's SAML front door.

```bash
cd lab/panos-0342
<repository>/.venv/bin/python build-vhost.py          # -> app/expected-answers.json + tmp/arms/{vuln,patched}.json
<repository>/.venv/bin/python build-vhost.py --check  # and fail if the tree drifts from the store
SSH=operator@10.20.0.226 ./provision.sh                                 # podman build x2 on ff-apache02, run 8128 (vuln) + 8129 (patched)
```

Variants of the same command, all exercised:

```bash
SSH= RUNTIME=docker ./provision.sh            # build and run on the machine you are on
SSH= RUNTIME=none   ./provision.sh            # serve this checkout's app/panos.py on 8128/8129, no image
./provision.sh --build-only                   # build the two images and stop
VULN_PORT=18128 PATCHED_PORT=18129 SSH= RUNTIME=none ./provision.sh   # side-by-side trial ports
```

- **Use the project venv interpreter for anything that imports YAML.** `build-vhost.py`,
  `gen_store_entry.py` and `poc.py` all read `controller/signatures/signatures.yaml`; on hosts whose
  system python lacks PyYAML the same command fails with `ModuleNotFoundError: yaml`, and a
  half-provisioned tree is worse than a failed one. `provision.sh` sets `PYTHON` to
  `<repository>/.venv/bin/python` when it exists for exactly this reason.
- The image pair comes from **one** Containerfile and `ARG ARM=vuln|patched`; the two arm specs are
  generated from the store and copied in (`app/arms/vuln.json`, `app/arms/patched.json`), so the
  twins differ by the SAML decision and the advertised version and nothing else. `app/panos.py
  --self-test` runs at build time and answers every fixture, so a spec the app cannot serve fails the
  build rather than the A/B.
- ff-apache02 (10.20.0.226) is reached with `ssh -i ~/.ssh/fleet_dispatch_key` and `sudo -n`
  (podman there is rootful); the build stages `/tmp/ff-panos-0342-stage` from a tar of the local
  context. Port map on that host: 8124/8125 CVE-2026-142748, 8126/8127 CVE-2026-145717, **8128/8129
  this CVE**. `pkill -f` in `provision.sh` kills the sibling, never both.
- The entry itself is generated too (`gen_store_entry.py --write`): `uri_regex` must be a
  single-quoted YAML scalar (see `tests/unit/test_render_rules.py`), stay under the 256-char ceiling
  `bin/render-signature-rules.py` enforces, have every positive fixture match its own regex, no
  negative fixture match, and every declared `gateway_prefixes` entry be a real prefix of a positive.
  Hand-writing the YAML block is how earlier lanes got a store entry the tests rejected.

## Preconditions

Things the advisory assumes and a fresh "PAN-OS container" does not have:

- **An interface that actually answers SAML.** The bypass is in the ACS handling; a path that the
  appliance does not serve as a SAML endpoint returns a page, not an auth decision. The emulator
  therefore answers SAML only for the paths the store declares (`app/routes.json` derived from the
  variants) and serves the portal page for everything else. A portal page on a path you invented is
  information about your path, not about the CVE.
- **A signed document to compare against.** `saml/assertion.xml`, `saml/response_signed.xml` and
  `saml/response_forged.xml` plus the IdP key in the arm spec (`idp_key_b64`, currently
  `panos-0342-idp-key-v1`) are what make the patched arm's `400` mean "the signature is wrong" and
  not "the body is unparsable". Regenerate with `saml/sign.py --check` after touching either file.
- **The `verify_signature` flag is the bug**, not a separate knob: `ARM=vuln` ships
  `verify_signature: false`, `ARM=patched` ships `true`, and that single field is the whole
  difference in behaviour. If a test result changes when something else changes, the arm pair is wrong.
- For the gateway half, **both arms front the vulnerable victim**: the control under test is the
  gateway rule, and putting the patched twin behind the without-arm would turn "the rule stopped it"
  into "the container was fixed" (the dotnet and f5 lanes state the same rule).
- `/global-protect/login.esp` is deliberately **not** declared by this entry even though operators
  type it: no named source states it, and the named sources (`dlenski/gp-saml-gui` #6,
  `dlenski/openconnect`'s protocol doc, `arthepsy/pan-globalprotect-okta`, pandevice's
  `test-globalprotect-login.py`) give `/SAML20/SP/ACS`, `/saml/acs.esp`,
  `/unauth/php/DualLogin.php` and the `prelogin/getconfig/hipreport/login` `.esp` set. Adding an
  unsourced path is how an entry becomes unfalsifiable.

## Verification

The request that proves the victim is vulnerable, and its negative control. The emulator answers only
the bodies the entry declares, and those bodies are generated into
`lab/panos-0342/app/expected-answers.json` under `saml_responses` (`forged_raw`, `forged_b64`,
`forged_encoded`, `signed_raw`, `signed_encoded`), so the request body comes from that file rather
than from a hand-written string (a body the file does not name is answered with the portal page on
both arms, which looks like a miss and is not one):

```bash
cd lab/panos-0342
body() { python3 -c "import json,sys;sys.stdout.write(json.load(open('app/expected-answers.json'))['saml_responses'][sys.argv[1]])" "$1"; }

# the exploit request: the response the IdP key never signed, on the vulnerable twin
body forged_encoded | curl -s -X POST --data-binary @- http://10.20.0.226:8128/SAML20/SP/ACS
#   auth-status=authenticated@total=612                       <- 200: a session for a user never verified
body forged_encoded | curl -s -X POST --data-binary @- http://10.20.0.226:8129/SAML20/SP/ACS
#   SAMLResponse is invalid                                   <- 400 on the fixed twin

# the negative control: the response the lab IdP key really signed still authenticates on the fix,
# so the 400 above is a fix and not a dead container
body signed_encoded | curl -s -X POST --data-binary @- http://10.20.0.226:8129/SAML20/SP/ACS
#   auth-status=authenticated@total=612                       <- 200 on both arms
curl -s -o /dev/null -w '%{http_code} %{size_download}B\n' http://10.20.0.226:8129/
#   200 225B                                                  <- the portal page, both arms
```

All four of those were run against the containers on ff-apache02 and their output is quoted from the
run, not from the generator's expectation.

- Harness, in this order: `poc.py check|exploit --target http://10.20.0.226:8128 --arm vuln
  --out <run>/...`, same for `--arm patched` on 8129, then `gw-ab.py --run <run> --backend
  http://10.20.0.226:8128 --port-with 8810 --port-without 8811`, then `bin/lab-session.py` against
  the deployed listener with `lab/panos-0342/session-probes.json`. Everything lands in **one** run
  directory with a `run-command.txt` that quotes the commands (that file is what `--require-deploy`
  and `bin/exploit-upstream.py` read).
- `check-without.txt`'s class census must equal `check-vuln.txt`'s. That equality is the proof that
  the without arm is the pre-signature front door; if it differs, the wrong victim or a stale gateway
  is on the port. The harness refuses a port it did not itself see listening for this reason.
- Every `with`-arm probe needs a **fresh source address**: the gateway quarantines per source, so one
  claimed address answers every later request from its map (dotnet's note; this lane has 128 probes).

## Walls

Things on CVE-2026-0342 that looked like the bug but were not:

- **A portal page for a body the emulator does not know.** `app/panos.py` answers declared bodies
  from `app/expected-answers.json`; a body you make up (`SAMLResponse=Zm9yZ2Vk`) gets the 225-byte
  portal page even on the vulnerable twin, which reads exactly like an unauthenticated-but-not-vulnerable
  answer. Use the shipped documents, or add the body to the store and regenerate.
- **The `/SAML2O/SP/ACS` spelling** (letter O where the regex allows `(?:0|O|o)`) is proxied in the
  with arm while six of the variant's declared *negatives* (`/SAML20/SP/ACS.bak`,
  `/SAML20/SP/ACS/`, `/saml20/sp/acsx`) are answered inline. That is the gateway's literal-prefix
  projection, not a wrong fixture: the same asymmetry CVE-2026-142748 and CVE-2026-139934 record. A
  prefix cannot carry an alternation, so a spelling is either declared or missed.
- **The DoS half of the advisory cannot be shown by a container.** "Repeated crafted responses reboot
  the firewall into maintenance mode" is an appliance property; proving the bypass does not prove it,
  and putting it in the title from a container run overstates the evidence.
- **A transcript that under-counts its own rows.** `poc.py`'s check files pad their columns and append
  `want <status> <class>`; a regex that does not strip that suffix counted 119 of 128 rows in this
  lane and made the two matrices look different. Split on runs of two or more spaces, or strip the
  suffix before matching.
- **The A/B ran before the commit existed**, so `arms.json` recorded a `source_commit` that did not
  contain the entry. Commit the store + lab work first, then run the A/B, or say in the manifest what
  the render's `store_sha256` is and why the commit it names is the parent.
- **`var/` is gitignored**: the deployed policy cannot be committed, so the deployment is recorded by
  path + sha256 + the reload line. On this host `bin/gateway-reload.sh` needs `--pid`/`--log` when the
  gateway was started with `systemd-run` rather than by the unit (already recorded for
  CVE-2026-145717 and CVE-2026-139934); the flagless form there can exit 0 having done nothing.
- **`systemd-run` on this host does not take `--now`.** `sudo systemd-run --now --unit=...` exits 1 with
  `systemd-run: unrecognized option '--now'`; the form the other lanes use (no `--now`) starts the
  transient unit and prints `Running as unit: fleet-filter-gateway.service`.

## Deploy (the commands, as run)

```bash
cd <repository>/tmp/worktrees/CVE-2026-0342   # the worktree, so the policy carries this store
mkdir -p var/deploy
python3 bin/render-topology.py --topology behind-lb-plain --host build01.lab \
    --backend http://10.20.0.226:8128 --trusted-proxy 10.20.0.0/24 --bind 127.0.0.1:8806 \
    --spool-dir var/deploy/spool --map var/deploy/quarantine.map \
    --source-commit "$(git rev-parse HEAD)" --out var/deploy/policy.toml
# -> var/deploy/policy.toml, sha256 295d32e83ed86d36e1eb598ba7296a9b3abecdba733a00242b62bae4c8602657

sudo -n systemd-run --unit=fleet-filter-gateway --uid=operator \
    --property=WorkingDirectory=$PWD \
    --property=StandardOutput=append:$PWD/var/deploy/gateway.log \
    --property=StandardError=append:$PWD/var/deploy/gateway.log \
    /home/operator/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway \
    --policy $PWD/var/deploy/policy.toml
# -> "Running as unit: fleet-filter-gateway.service"; ss shows 127.0.0.1:8806 LISTEN
#    the log's first line carries sha256=295d32e8..., i.e. the file just rendered, not an old one
echo "$(systemctl show -p MainPID --value fleet-filter-gateway)" > var/deploy/gateway.pid

bin/gateway-reload.sh --pid var/deploy/gateway.pid --log var/deploy/gateway.log
# -> gateway-reload: sent SIGHUP
# -> gateway-reload: confirmed: policy reload: unchanged (policy version=behind-lb-plain-build01.lab
#    ... sha256=295d32e83ed86d36e1eb598ba7296a9b3abecdba733a00242b62bae4c8602657)
journalctl -u fleet-filter-gateway -n 4 --no-pager   # the 'Started fleet-filter-gateway.service' line

python3 bin/lab-session.py --name cve-2026-0342-deploy-$(date -u +%Y%m%dT%H%M%SZ) \
    --url http://127.0.0.1:8806 --probes lab/panos-0342/session-probes.json --no-victim-log \
    --policy var/deploy/policy.toml \
    --gateway /home/operator/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway \
    --gateway-log var/deploy/gateway.log --spool var/deploy/spool --map var/deploy/quarantine.map --drain
# -> 28 requests, groups baseline/signature/exploit/after, "claims recorded: 2 (spool now holds 0) ... wire mismatches: none"
```

Three things that bit here, in order. (1) The port is **8806**, the host's standing listener, whose
policy is replaced per release — 8806's policy came from CVE-2026-142748's worktree before this, and
the 88xx-per-CVE idea in the earlier notes (8810 for this CVE) is wrong for the deployed listener,
though 8810/8811 are this lane's A/B ports. (2) `systemd-run --now` is not supported on this host (see
Walls). (3) `session.json` writes `git_head` from the worktree, so render and record **after** the
commit that adds the entry — otherwise the session names a commit without the store it used, which is
what correction 2 in the manifest is about.

## Gotchas

- `bin/exploit-status.py CVE-2026-0342` prints the command for every unfinished step; run it first and
  last, and `--require-deploy` after the deployment or it will not be clean.
- The gateway binary on this host is the cached release build
  `/home/operator/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway` (0.1.0); a
  worktree has no `target/`, so `gw-ab.py --gateway` defaults to that path and `--port-with 8810
  --port-without 8811` is this CVE's A/B pair while 8806 is the deployed listener (the per-CVE
  listener port convention).
- `app/routes.json` and `app/expected-answers.json` are generated files: if you edit the store, run
  `build-vhost.py` in the same commit, otherwise `build-vhost.py --check` fails the provision and the
  A/B measures a stale spec.
- Response profiles must be real names (`slow_400`, `slow_404_app_shaped`) — this entry uses the
  header default `slow_404_app_shaped` and `slow_400` on the body variant; inline answers on the
  listener come back as `exploit-probe;drip_ms=2550;chunks=52`.
- Keep one claim per inline answer in the record (this lane: 37 inline / 37 claims). The dotnet lane's
  39 inline / 27 claims is a different bug (long prefix names exceed the spool file-name limit) and
  should not be copied as an expectation.
