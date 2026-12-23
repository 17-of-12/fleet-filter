# Oracle Database / XML DB (XDB) runbook

Applies to any CVE whose affected product is **Oracle Database Server - Oracle XML DB**. The HTTP
surface XDB exposes (the `Oracle XML DB/...` banner, the `/oradb/` tree, the `aws`-style
`Authorization` value) is the same surface for every XDB bug, so this file carries what the next XDB
lane will need and cannot get from `apache.md` or `iis.md`. First entry: CVE-2026-127507
("Oracle24Shell", a pre-auth RCE in the `aws` Authorization parser). Its per-CVE evidence is in
[../exploits/CVE-2026-127507/manifest.json](../exploits/CVE-2026-127507/manifest.json) and
[../xdb-127507/README.md](../xdb-127507/README.md).

## CVE-2026-127507 (pre-auth RCE in `qmhParseAuth`, December 2026 CSPU)

Vendor facts, kept separate from what the lab measured:

* NVD: affected **19.3-19.32**, **21.3-21.24**, **23.4.0-23.26.3**; `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
  (9.8); CWE-284; `sourceIdentifier` is `secalert_us@oracle.com`; the only reference is the CSPU page
  `https://www.oracle.com/security-alerts/cspudec2026.html`; `vulnStatus` is still *Awaiting Analysis*,
  so the vendor prose is the advisory, not an NVD write-up.
* The mechanism (from the PoC README, not from NVD): a 16-bit length **underflow** while parsing the
  quoted tag of an `aws`-style `Authorization` value writes a single NUL one byte out of bounds; the
  exploit turns it into RCE with a ROP chain built per binary version. Fixed in 19.33, 21.25 and
  23.26.4. Credited to Xint/Theori (`https://xint.io/blog/oracle24shell-remote-code-execution`,
  ZDI-26-1268); PoC `github.com/ProbiusOfficial/CVE-2026-127507`, the vendored copy here is the
  `github.com/dinosn/` variant.
* The exploit's own probe pair is two requests to `GET /`: benign `Authorization: aws "A":x` and
  malformed `Authorization: aws ":x`. That pair, not a path, is the detection surface - which is why
  the entry is a `header_value` variant and not a URI rule.

The request that proves the vulnerability, and its answer on each arm:

```text
GET / HTTP/1.1
Host: ff-apache02
Authorization: aws ":x

vuln arm    401  Server: Oracle XML DB/Oracle Database  WWW-Authenticate: aws realm="XDB"
                 body 216 B, sha256 7b2fd02b909dc880...  contains the "Not a recovery appliance
                 servlet." marker inside an HTML comment; the arm also writes /tmp/pwned
                 (`uid=54321(oracle) gid=54321(oinstall) groups=54321(oinstall)`)
patched arm 401  same headers, body 129 B, sha256 70b35e6c6da096e5...  `invalid authorization
                 credential`, no marker, and nothing runs - /tmp/pwned absent before and after
```

## Versions

| arm | version | where the number comes from |
|---|---|---|
| vuln | `23.26.3.0.0` | NVD's upper bound of the 23.x affected range, and the only free-installable version the reference PoC's `BUILTIN_PROFILES` carries (so the lane's vuln arm is a *built-in* profile, not a `--derive` from a binary) |
| patched | `23.26.4.0.0` | the CSPU's fixed version for the 23.x line |

Fidelity fudge, stated once and repeated in the entry: the reference PoC learns the version from the
**TNS NA fingerprint on port 1521**, which an HTTP-only emulation cannot reproduce, so the vuln arm
prints `23.26.3.0.0` inside the XML it serves (`<Version>` on `/`) and the patched arm prints
`23.26.4.0.0`. Nothing in the entry matches on a version string; the `Server:` header the emulator
sends is the generic `Oracle XML DB/Oracle Database`, exactly as a real XDB answers.

## Build (the shape that works)

Oracle ships no container image for the database, so both arms are built from
[../xdb-127507/Containerfile](../xdb-127507/Containerfile) on `ff-apache02` (10.20.0.226) - the
exact commands, from `lab/xdb-127507/provision.sh` (which is the only supported way to run them):

```sh
cd lab/xdb-127507
./provision.sh                      # validates the tree, stages tmp/, builds BOTH arms, starts both
./provision.sh --build-only         # rebuild images but does NOT recreate containers (see Walls)
```

It first runs `gen_store_entry.py --check` and `--check-app`, so a Containerfile, an arm spec and the
store entry that have drifted apart fail before a build rather than after. Ports **8180** (vuln) and
**8181** (patched) are free on that host; the images are
`localhost/ff-xdb-127507:23.26.3.0.0-vuln` (`9051221221ab...`) and
`localhost/ff-xdb-127507:23.26.4.0.0-patched` (`c7d839924637...`).

Three things in the Containerfile are not stylistic:

* the app user is created with **busybox** syntax - `adduser -D -u 54321 -G oinstall -h /home/oracle
  -s /bin/sh oracle`. `-d` (shadow-utils) does not exist on `python:3.12-alpine` and the build dies
  with `adduser: unrecognized option: d`. The family-wide copy-paste bug and its fix are in
  [apache.md](apache.md).
* every arm assertion is a **single-line** `python3 -c` (a backslash continuation inside a quoted
  shell argument loses the closing quote of the version literal, and the failure is a Python
  `SyntaxError` 40 seconds into a remote build). `lab/xdb-127507/check_containerfile.py` now
  extracts every `python3 -c` snippet in the file and compiles it locally in ~0.1 s.
* the vuln layer runs `xdbserver.py --execute` at **build time** and then `rm -f /tmp/pwned` in the
  same layer, so the image proves its own payload fires without shipping the proof file.

## Deploy (the control node's shared listener)

Same procedure as every other lane on this node: `bin/render-topology.py --topology behind-lb-plain
--host ff-apache02 --backend http://10.20.0.226:8180 --trusted-proxy 127.0.0.1/32 --bind
127.0.0.1:8806 --spool-dir var/deploy/spool --map var/deploy/quarantine.map --source-commit <head>
--out var/deploy/policy.toml`, a transient unit via `sudo -n systemd-run --unit=fleet-filter-gateway
--uid=operator --property=StandardOutput=append:.../var/deploy/gateway.log ... --policy ...`, the pid
read back with `systemctl show -p MainPID --value` into `var/deploy/gateway.pid`, then
`bin/gateway-reload.sh --pid var/deploy/gateway.pid --log var/deploy/gateway.log` (with a transient
unit there is no persistent unit file, so the `--pid/--log` form is the one that finds the reload
line; a bare `bin/gateway-reload.sh` only works where the unit exists).

The shared listener is **one policy for every lane**, so a lane's own rules cannot be tested by
editing `var/deploy/policy.toml`; `lab/xdb-127507/gw-ab.py` renders the with/without pair with
`bin/render-gateway-detection.py --only/--exclude CVE-2026-127507` and runs each arm on its own port
(8895/8896) with its own spool and map, and the shared listener gets the full store render.

## Preconditions the advisory assumes and the image does not ship

* **The ROP chain needs the exact binary.** The PoC carries built-in gadgets for the 23.26.3.0.0
  x86-64 Linux build and an `oracle19c-local` strategy for 19.3; anything else needs `--derive
  <binary>`. The emulator runs `id > /tmp/pwned` as the declared arm effect instead of executing a
  chain, which is the only honest way to show "the vulnerable path ran something" from a Python
  emulation - recorded as a fidelity gap, not as a proof about ROP.
* **A credential.** The exploit needs none (that is the point), but the site does: the lane declares
  `oracle:oracle` → `Basic b3JhY2xlOm9yYWNsZQ==`, computed in `gen_store_entry.py` rather than typed
  (a hand-written `b3JhY2xlOm9yYWxl=` in an early draft is 17 characters and not valid base64).
* **`/tmp/pwned` must be absent before the exploit request.** `--execute` and `poc.py` both remove the
  file first; the first live run reported `executed: yes` while `exec_before` and `exec_after` were
  identical, because a provisioning probe had already created the file.
* **TNS/1521** - the port the PoC actually talks to. An HTTP-only victim has no listener there, so
  `--probe` against the emulation is not how this lane measures anything; the entry is HTTP-side.

## Verification: the request that proves it, and the negative controls

The lane's whole matrix is 26 declared requests per arm, derived from `gen_store_entry.py` (so the
entry, the vhost and the harness cannot disagree), and `poc.py check --arm vuln|patched` compares
every answer with `app/arms/<arm>.json`. Measured in
`data/lab/poc-runs/CVE-2026-127507-20261223T014803Z`: **26/26** on each arm, `exploit` verdict
`EXPLOITED` on vuln (payload written) and `NOT-VULNERABLE` on patched.

| request | vuln arm | patched arm | why it is in the set |
|---|---|---|---|
| `GET /` with `Authorization: aws ":x` | 401, 216 B marker page, runs the payload | 401, 129 B, no marker, nothing runs | the CVE's own probe |
| `GET /` with `Authorization: AWS ":x` | same | same | case matters: the header row is keyed by the exact value |
| `GET /` with `Authorization: aws "A":x` | 401 marker page | 401 marker page | the *well-formed* value: both arms reject it, so it cannot be the benign control |
| `GET /` with `Authorization: aws "SYSTEM"` | 400, 127 B | same | the signature's own negative: the quote is not followed by a colon |
| `GET /` with `Authorization: Basic b3JhY2xlOm9yYWNsZQ==` | 200, 470 B | 200 | the header-level benign control |
| `GET /` with `Basic dGVzdDp0ZXN0` | 401 | 401 | wrong password, answered by the origin |
| `Bearer`, `Digest username="oracle", realm="XDB"`, `OCI-SHA256 credential=...` | 400 | 400 | every other real scheme, and none of them can match `":` |
| `GET /oradb/`, `/oradb/home/`, `/oradb/home/welcome.html`, `/i/` | 200 | 200 | the tier-2 surface, and the folder spellings (see Walls) |
| `GET /favicon.ico`, `/nope`, `/apex/`, `/robots.txt`, `/.env` | 404 (ORA-31001) | 404 | the paths that do not exist; the document omits the path so one response covers all five |
| `POST /`, and each undeclared method | 405 (`Allow: GET, HEAD, PROPFIND`) / 400 | same | method-side answers, declared so a 405 is never a surprise |

Gateway side (same directory): with the entry, the exploit request is answered `404
exploit-probe;drip_ms=2550;chunks=52` by `Server: fleet-filter-gateway 0.1.0` and **/tmp/pwned stays
absent**; without it, the same request is proxied, answered `401` by the origin, and the payload
appears. The three honest requests (Basic, anonymous, off-site path) are proxied in both arms, which
is the half that shows the rule is not simply refusing everything.

## Walls

Every one of these looked like a bug in the victim or in the entry and was not:

1. **`adduser -d` vs `-h`** - the alpine base is busybox; the family-wide copy-paste (friction-154).
2. **A missing closing quote in a multi-line `python3 -c`** - not a shell-quoting mystery; guarded by
   `check_containerfile.py` now.
3. **A bodiless response ending in one CRLF** - `curl` tolerates it, `http.client` waits forever, so
   the first harness run reported 21/26 with every HEAD row timing out. Always end the header block
   with CRLF CRLF (`lab/iis-145705/app/iis_httpsys.py` appends `b"\r\n\r\n"` for exactly this reason).
4. **`send_response` injecting its own `Server:` and `Date:`** - the response carried two `Server:`
   headers. Write the answer bytes to the socket (the `QuietHandler` pattern) if the header set is
   part of the claim; the same rewrite also fixed 501-instead-of-405 for undeclared methods
   (`protocol_version`/`do_*`).
5. **`posixpath.normpath` eating the trailing slash** - `/i/`, `/oradb/`, `/oradb/home/` became
   unreachable and their lookups fell through to the 404, which *passes* the missing-path checks
   silently. Re-append the slash after normalising.
6. **`headers.get('authorization')` vs an `Authorization` dict key** - every auth row silently fell
   through to the anonymous answer; fold header names to lower case at the entry point.
7. **Splicing a header value into a remote `bash -c` string** - `aws ":x` needs single-quoting on the
   remote side, or the command dies with `unexpected EOF` *after* printing the first arm and still
   exits with the images built. Use an argument array locally, quote on the remote side, and never let
   `podman exec` stderr into a measured value (`sh -c 'if [ -f ... ]; then cat ...; else echo absent;
   fi'`).
8. **An A/B that does not bind its source address** - the gateway quarantines per source, so four
   requests from `127.0.0.1` produce one inline answer and three `403 generic` answers from the memo.
   The first `gw-ab.py` computed fresh addresses and never used them (friction-162).

## Gotchas

* The upstream `README.md` documents `--public-folder` and `--list`; `poc.py` implements neither, and
  only ever requests `GET /`. The vendored pair is byte-identical to upstream (hashes in the lane
  README) - do not "fix" it, or the cited `reference_code` digests break.
* `BUILTIN_PROFILES` has exactly two keys (`23.26.3.0.0`, `19.0.0.0.0`); `--profile` takes a built-in
  version id. A new XDB CVE on another version needs `--derive <binary>` before the lane can claim
  execution rather than detection.
* Execution here is **deterministic emulation of a probabilistic bug**: the real heap-alignment
  landing is ~1/32 per connection (64 connections in the reference), so a real "no pwned file" run
  proves nothing, which is the skill's rule for race-class exploits. The lane therefore proves the
  *rule* (matched → deceived → nothing runs) and the *fix* (the patched arm refuses the credential)
  rather than the exploit's reliability.
