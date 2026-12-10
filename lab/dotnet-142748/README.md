# CVE-2026-142748 (NemesIIS) - the lab lane

One CVE, two victims, one signature entry. The application-wide notes live in
[../apps/dotnet.md](../apps/dotnet.md); the ledger entry is
[../exploits/CVE-2026-142748/manifest.json](../exploits/CVE-2026-142748/manifest.json); this file
answers one question only: **where did every path and every response body in this lane come from**,
so nothing in it was typed by the agent who built it.

| artefact | generated from | never edited by hand because |
|---|---|---|
| `controller/signatures/signatures.yaml` entry | `gen_store_entry.py`, which imports `reference_poc.py` | a retyped 380-char path matches the regex but not the exploit |
| `tmp/conf.d/vuln.conf`, `tmp/conf.d/patched.conf` | `build-vhost.py`, which reads that entry | a vhost that answers a different path set than the entry claims makes the A/B measure the vhost |
| `poc.py` probe list | `store_probes()`, which reads the same entry | the ledger cannot cite a fixture that was never measured |
| `session-probes.json` | hand-picked, but every `path` is a fixture string taken from the entry | a deploy session that invents paths proves the session, not the signature |
| the two images | `Containerfile` + one `ARG ARM` | twins must differ by the vulnerability and nothing else |

## The three source strings the whole lane is built on

`reference_poc.py` (vendored from the public PoC, `reference_poc.py` in this directory, header
records which) carries the constants the exploit is made of:

* `_UNIVERSAL_BODY` / `RCE_MARKER` - the injected `Shared Sub New` writes `NEMESIIS-RCE:` then the
  machine name, and the PoC greps the response for `NEMESIIS-RCE:<host>`;
* `WINSXS_DIRS` - 46 `x86_netfx4-aspnet_webadmin_...` directory names, one per affected .NET
  Framework build and architecture; the carrier file is always `default.aspx`;
* `path_universal(dir, nonce)` - the request target that carries the injection: a cookieless session
  token (`(X(A))` or `(S(<8 hex>))`), then a file name whose quote closes ASP.NET's
  `#ExternalSource("...")` pragma, then the `.../default.aspx/<padding>/..` spelling that pushes the
  name past `MAX_PATH`.

`gen_store_entry.py` turns those constants into the three variants (the file documents why the entry
is three variants and not one regex), checks every positive against its own `uri_regex` before
writing, and `build-vhost.py --check` then refuses to build a vhost that has drifted from it.

## What the two victims answer

| request | `ff-dotnet-142748-vuln` (:8124) | `ff-dotnet-142748-patched` (:8125) |
|---|---|---|
| an exploit path (a path `cookieless_vb_injection` declares) | `200`, body `NEMESIIS-RCE:ff-dotnet-142748-vuln`, `X-NemesIIS: <the nonce in the path>`, `X-AspNet-Version: 4.8.4161.0` | `400`, body `Bad Request` (11 bytes), `X-AspNet-Version: 4.8.4813.0` |
| a quoted-name path with no session token | `200` `Default Page` / `ASP.NET Web Site Administration Tool` | identical |
| `GET /` | `200` the IIS 10.0 home page, 387 B | identical |

The vuln row is what .NET does when it compiles the injected source; the patched row is
`reference_poc.who_sent_400()`'s *"IIS with a bare Bad Request, as the patched build answers"* -
exactly 11 bytes, because the fixed build refuses the traversal instead of compiling the name. The
third row is the benign control: a normal request to a site whose exploit paths are being argued
about still gets a normal site.

## Commands, in order

```bash
P=<repository>/.venv/bin/python      # has PyYAML; bare python3 may not
cd lab/dotnet-142748
$P build-vhost.py && $P build-vhost.py --check           # -> tmp/conf.d/{vuln,patched}.conf
./provision.sh                                           # podman build x2 + run x2 on ff-apache02
TS=$(date -u +%Y%m%dT%H%M%SZ); D=../../data/lab/poc-runs/CVE-2026-142748-$TS; mkdir -p $D
$P poc.py check   --target http://10.20.0.226:8124 --arm vuln    --out $D/check-vuln.txt
$P poc.py exploit --target http://10.20.0.226:8124 --arm vuln    --out $D/exploit-direct-vuln.txt
$P poc.py check   --target http://10.20.0.226:8125 --arm patched --out $D/check-patched.txt
$P poc.py exploit --target http://10.20.0.226:8125 --arm patched --out $D/exploit-direct-patched.txt
$P gw-ab.py --run $D --backend http://10.20.0.226:8124             # arms.json + with/ + without/
```

`provision.sh` prints the four answers above as its last act, so provisioning and the recorded
evidence are the same strings; it also stages `tmp/` to the host with `ssh + tar` because the host
has podman and no rsync, and it quotes and `--path-as-is` every URL for the reasons in its header.
