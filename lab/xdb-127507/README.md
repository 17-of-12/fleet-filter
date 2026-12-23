# CVE-2026-127507 lane - Oracle XML DB (XDB) `aws` Authorization pre-auth RCE

The lane for one CVE: the store entry, the victim pair it was measured against, the harness that
produced the numbers, and the vendored upstream PoC they were derived from. The measured verdict and
its evidence links live in [../exploits/CVE-2026-127507/manifest.json](../exploits/CVE-2026-127507/manifest.json);
the operational knowledge for the next XDB CVE lives in [../apps/oracle.md](../apps/oracle.md).

| file | what it is | what it proves |
|---|---|---|
| `gen_store_entry.py` | the single source of truth: every route, response body, auth row, variant and measured number in the lane | that the store entry, the vhost and the harness are one table - `--check` fails if the committed entry is not exactly this render (`--rendered-entry-sha256` is the digest the gate quotes) |
| `controller/signatures/signatures.yaml` (our block) | the shipped entry: `xdb_aws_style_authorization` (tier 1+2, `header`/`header_value` `":`) and `xdb_http_presentation_surface` (tier 2, the enumerated path set) | what the gateway enforces, and which half of the entry it cannot enforce (the regex is a projection; the gateway pins no regex crate) |
| `app/xdbserver.py` | a table-driven HTTP/1.1 responder with no response text of its own; emulates `qmhParseAuth` (balanced vs unterminated quoted tag) and resolves a request in XDB's order - method, credential, route | that the answer to the exploit request is the arm's declared answer, not something the harness remembers; `--self-test` re-resolves all 26 declared requests, `--execute` runs the arm's payload for real |
| `app/routes.json`, `app/arms/vuln.json`, `app/arms/patched.json` | generated: the route table and the two arm specs (`app_sha256` binds each spec to the server that loads it) | that the two arms differ in exactly the one thing the CVE is about - the vuln arm's `auth.empty_identity_token.verdict` is `credential_corrupted` and carries a payload; the patched arm's is `credential_rejected` with `payload: null` |
| `Containerfile` | one image per arm (`ARG ARM=vuln\|patched`), built on `ff-apache02` | the build itself asserts the arm spec (the version, the verdict, the presence/absence of the payload), runs `--self-test` and `--execute`, and removes `/tmp/pwned` in the same layer so the image does not ship its own proof |
| `check_containerfile.py` | compiles every inline `python3 -c` snippet in the Containerfile | that a lost quote in an arm assertion fails here in 0.1 s instead of 40 s into a remote `podman build` (the bug it caught, and the family-wide copy-paste behind it, are in `../apps/iis.md`) |
| `arms.tsv` | generated: role, product, version, image, container, port, host, ip, base image per arm | where the arms live, so `poc.py` and `provision.sh` cannot disagree about a port |
| `provision.sh`, `provision.log` | builds and starts both arms over ssh, then probes them; every build is appended to the log with its exit status | the exact commands that produced the images the manifest names (`9051221221ab…` vuln, `c7d839924637…` patched), and the live answers of both arms to the exploit, the Basic credential and the anonymous request |
| `poc.py` | the lane's harness: `check`, `exploit`, `all` against `--target`/`--arm vuln\|patched\|with\|without`, writing a `data/lab/poc-runs/<CVE>-<ts>/` directory | the per-arm transcript: every declared request answered as the arm spec says, and - for the exploit - the payload file removed, the request sent, the file read back (`absent` → `uid=54321(oracle) …` on vuln, `absent` → `absent` on patched) |
| `gw-ab.py` | renders the with/without policies with `bin/render-gateway-detection.py --only/--exclude CVE-2026-127507`, runs one gateway per arm on its own port with its own spool and map, and replays the probes from fresh loopback sources | the counterfactual in one file: same victim, same requests - with the entry the exploit request is answered `404 exploit-probe` and nothing runs; without it the request is proxied, the origin answers, and the payload appears |
| `session-probes.json` | generated: the probe list `bin/lab-session.py` replays (baseline, signature, auth, after - each with its own source address) | that the recorded deploy session is the same request set the entry declares, not a hand-written list |
| `reference_poc.py`, `reference_README.md` | the upstream PoC, vendored **byte-identical**: `reference_poc.py` sha256 `14f47e958b3c2eead11773d0cc4058c13d03c86d3cf974f75284b0353590879c`, `reference_README.md` sha256 `2148dd2d299e058b4f830e5c87b932fa0dcd2cde9681d99138c98ceb4dd29009` (from `https://github.com/dinosn/CVE-2026-127507`, the "Adjusted PoC" of the original `ProbiusOfficial/CVE-2026-127507`) | the request shape the entry matches on, without restyling it: the header value `aws ":x` and the command `touch /tmp/pwned` are its own defaults. Note the upstream README documents `--public-folder` and `--list`, which `poc.py` does not implement - recorded rather than fixed, because editing the file invalidates the cited hash |

## What this directory proves, and what it does not

It proves, as far as an emulation can: that the rule the store ships matches the request the published
exploit sends (and only that shape - the six negative fixtures include `aws "SYSTEM"`, which the
literal correctly refuses, and every other real `Authorization` scheme), that the fixed arm answers
that request differently in the way the vendor's fix describes (a credential-length refusal, no
`Not a recovery appliance servlet.` page, nothing executed), and that with the entry in front of the
vulnerable victim the same request stops producing its effect.

It does not prove that a real Oracle Database 23.26.3 build behaves this way. There is no Oracle
container in the lab and the ROP chain is specific to one x86-64 binary, so the *execution* half is an
arm-declared command rather than the ROP landing; the exploit's own reliability (the real bug lands
roughly 1 connection in 32) is not reproducible here at all, which is the skill's rule for
race-class CVEs rather than a flaw in this pair. The `23.26.3.0.0` string the vuln arm prints is a
documented fudge: the real PoC learns the version from the TNS NA fingerprint on port 1521, which an
HTTP-only victim does not have.
