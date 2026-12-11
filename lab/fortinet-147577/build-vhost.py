#!/usr/bin/env python3
r"""Render the CVE-2026-147577 victims: conf.d/vuln.conf and conf.d/patched.conf, from the store.

Fortinet ships FortiManager/FortiAnalyzer as firmware - there is no package and no vendor container,
which is the position lab/f5-145717 (BIG-IP), lab/apim-139934 (APIM) and lab/spse-130196
(SharePoint SE) are in, so this is an emulated console: an nginx vhost whose URL space is the
appliance's, with one behaviour per route and the two arms differing by exactly the thing the CVE is
about. What the image can and cannot reproduce is stated in the Containerfile and repeated in
lab/exploits/CVE-2026-147577/manifest.json; this file is where the answers are actually written.

Route table, and where each row comes from
------------------------------------------
Every path the signature declares is here, and every path here is a path the entry or its
documentation names - `--check` proves the two lists agree, and the Containerfile's build greps
`location = "` 11 times so a hand-edited vhost cannot be built silently (the same class of failure as
142748's stale vhost and 145717's 13-location gate).

    path                             7.6.8 (vuln)                7.6.9 (patched)   source
    /jsonrpc                         200 + a session             401, code -20     the endpoint; the only
    /JSONRPC, /JsonRpc                                                                 route whose answer the
    /jsonrpc/, /jsonrpc.bak                                                            two arms differ on
    /p/forticloud_jsonrpc_login/      200 + a Cloud session       identical         Fortinet's Cloud API
                                                                                     form, at its own prefix
    /json-rpc, /json                  404 + a status envelope     identical         spellings the entry's
                                                                                     regex rejects
    /api/v2/monitor/system/status     404 + a status envelope     identical         the FortiGate REST path,
                                                                                     reached via /sys/proxy/json
    /, /login                         200 + the console HTML      identical         the GUI, claimed by no
                                                                                     variant of this entry
    location / (prefix)               404 (see "a catch-all that 404s")  identical  every other path

The columns are collapsed into this shape rather than a markdown table because a table wide enough to
hold the three answers is wider than the 120-character line limit ruff enforces here; the content is
the same, and `--check` is what proves it rather than this prose.

The one difference between the arms, and the half the image cannot reproduce
---------------------------------------------------------------------------
On 7.6.8 a request to `/jsonrpc` that presents no credentials is answered with the response the
documentation shows for a *successful* `sys/login/user`: `{"id":1,"result":[{"status":{"code":0,
"message":"OK"},"url":"sys/login/user"}],"session":"y5I9dOaJ..."}` - quoted byte for byte from
`https://how-to-fortimanager-api.readthedocs.io/en/latest/001_fmg_json_api_introduction.html`. That
is the closest published artefact of the bypass's effect, "you asked with no session and you are
being answered as though you had one"; Sable Research's rule for the same CVE is exactly
`RequestURL contains "/jsonrpc"` + `RequestMethod == "POST"` + no `APSCOOKIE` header, and their IOC
(`a_auth_keys.bak`, an RSA private key) says what the bypassed call returned on the exploited
boxes - a copy of the appliance's authentication keys, which a lab vhost cannot serve.

On 7.6.9 the same request is refused: 401 with the same envelope and `{"code":-20,
"message":"Authentication failed"}`. The *shape* is Fortinet's (the same document's
`result[].status{code,message}` pair); the code/message pair itself is the lab's - Fortinet
publishes no failure envelope for this CVE, so unlike lab/f5-145717's patched arm, which quotes
F5's own audit code `01070734: 0114`, this one has to say so rather than cite it.

What the image does not reproduce, stated where it is true rather than discovered by a reviewer:
  * the bypass's real effect is code execution as root; the vhost answers with a JSON body, which is
    the same substitution lab/f5-145717 makes when its vulnerable arm answers with the `uid=0(root)`
    output instead of running a command, and for the same reason - the effect is rendered, not run;
  * the console is HTTPS with a device certificate; both arms speak HTTP/1.1 on 8080, as every other
    lab victim does (the gateway listener is `alpn = ["http/1.1"]` for the same reason);
  * the endpoint really answers POST only (`405` for the rest), but a plain `return` cannot branch on
    the method without nesting `if` blocks, so the arms answer every method the same way at these
    paths. This lines up with the gateway rather than fighting it: the prefix projection for a URI
    variant carries no method either (`render-gateway-detection.py` drops `match.method` when it
    renders `prefixes`, which is why lab/f5-145717 declares `method: [GET, POST]` on a variant whose
    rule cannot distinguish them), so a `GET /jsonrpc` is answered inline by `jsonrpc_post`'s rule in
    the `with` arm whatever this file says;
  * `match.header: APSCOOKIE` absence - the third predicate of the published rule - is not
    reproducible by any nginx vhost either, for the reason gen_store_entry.py records: the matcher has
    no "header is absent" predicate, so the entry records the gap in `next` instead of a variant.

Usage:
    ./build-vhost.py                  # print both configs to stdout
    ./build-vhost.py --write          # write conf.d/{vuln,patched}.conf (the build context)
    ./build-vhost.py --check          # exit 1 if the files on disk differ from this rendering
"""

import json
import os
import sys

try:
    import yaml
except ImportError:  # pragma: no cover - the project venv has it
    yaml = None

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
STORE = os.path.join(REPO_ROOT, "controller", "signatures", "signatures.yaml")
GEN = os.path.join(HERE, "gen_store_entry.py")
CVE = "CVE-2026-147577"

# The build each arm stands for, from the advisory's own table (FG-IR-26-290: 7.6.8 affected, 7.6.9
# fixed). `lab/apps/*.md` rule, and the reason lab/exploits/*/manifest.json can answer step 0 ("is
# the victim in the affected range") from a recorded header instead of from an assertion.
ARMS = {"vuln": "7.6.8", "patched": "7.6.9"}

# --- bodies -----------------------------------------------------------------------------
# Quoted byte for byte from Fortinet's own API documentation, the response block of the
# `sys/login/user` example: the answer a *logged-in* API call gets. The vulnerable arm answers a
# credential-free request with it, which is the bypass rendered as a response.
DOC_LOGIN_RESPONSE = ('{"id":1,"result":[{"status":{"code":0,"message":"OK"},"url":"sys/login/user"}],'
                      '"session":"y5I9dOaJyotAoco6nY3VfUcgTwp7Alk7jib3tX5ECEv4WabzSllv9umEzfAFVJxI4azq'
                      'ZE9xEh3lEWLi1AOYbw=="}')
# Same envelope, the failure status the fixed build returns. Shape from the same document; the
# code/message pair is the lab's, because no failure envelope is published for this CVE.
AUTH_FAILED_RESPONSE = ('{"id":1,"result":[{"status":{"code":-20,"message":"Authentication failed"},'
                        '"url":"sys/login/user"}]}')
# The FortiManager Cloud login response, from the same documentation set (022_fmg_cloud.html):
# `{"session":"/cl0oZgKn3trxIIkRJEqV09+0pqk8TwfOVz2x9wB0Vjk5Bgs+ADpIo1aREDACTEDF23qAjP+LaZg6iM19ia85w=="}`
CLOUD_LOGIN_RESPONSE = ('{"session":"/cl0oZgKn3trxIIkRJEqV09+0pqk8TwfOVz2x9wB0Vjk5Bgs+ADpIo1aREDACTED'
                        'F23qAjP+LaZg6iM19ia85w=="}')
# The generic Fortinet JSON-RPC error envelope, for paths that are not in the URL space at all.
NOT_FOUND_RESPONSE = '{"result":[{"status":{"code":-1,"message":"Not Found"}}]}'
# The console page. Deliberately identical in both arms, so the only body that differs anywhere in the
# image is the one the CVE changes (lab/apps/php.md: the control arm is required evidence).
GUI_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>FortiManager</title>
<meta name="generator" content="FortiManager admin console"></head>
<body>
<h1>FortiManager</h1>
<p>HTML5 administrative console. This build serves the JSON-RPC API at <code>/jsonrpc</code>.</p>
<!-- lab/fortinet-147577: a lab console for CVE-2026-147577, not the Fortinet UI. -->
</body>
</html>"""

# (path, vuln(status, body), patched(status, body), why this path exists)
JSONRPC_ROUTES = ["/jsonrpc", "/JSONRPC", "/JsonRpc", "/jsonrpc/", "/jsonrpc.bak"]
ROUTES = (
    [(path, (200, DOC_LOGIN_RESPONSE), (401, AUTH_FAILED_RESPONSE),
      "the endpoint the CVE is exploited through") for path in JSONRPC_ROUTES]
    + [("/p/forticloud_jsonrpc_login/", (200, CLOUD_LOGIN_RESPONSE), (200, CLOUD_LOGIN_RESPONSE),
        "the Cloud login path the advisory's Cloud variant uses")]
    + [(path, (404, NOT_FOUND_RESPONSE), (404, NOT_FOUND_RESPONSE),
        "a path the entry's regex rejects, served so the A/B can show it proxied")
       for path in ("/json-rpc", "/json", "/api/v2/monitor/system/status")]
    + [(path, (200, GUI_HTML), (200, GUI_HTML), "the GUI: the A/B's benign control")
       for path in ("/", "/login")]
)

# The `[detection]` prefixes this entry's variants declare, so the vhost and the rule can be diffed
# by eye: every claim the gateway can make about this entry has a route behind it here.
def store_variants():
    if yaml is None:
        sys.exit("build-vhost.py: PyYAML is required (use the project .venv)")
    with open(STORE) as handle:
        store = yaml.safe_load(handle.read())
    entry = next(e for e in store["signatures"] if e["id"] == CVE)
    return entry["variants"]


def cross_check_store():
    """Every fixture the entry declares must have a route; every route must have a reason.

    This is the check the dotnet-142748 lane learned from (`build-vhost.py --check` "refuses a
    vhost that does not match what the store was rendered from"), and here it runs against the real
    store rather than against a copy of the route list.
    """
    declared = []
    for variant in store_variants():
        tests = variant.get("tests", {}) or {}
        declared.extend(tests.get("positive", []))
        declared.extend(tests.get("negative", []))
    missing = sorted(set(declared) - {path for path, _, _, _ in ROUTES})
    if missing:
        sys.exit("build-vhost.py: %s declares fixtures with no route in this file: %s"
                 % (CVE, ", ".join(missing)))
    extra = sorted({path for path, _, _, _ in ROUTES} - set(declared) - {"/"})
    if extra:
        sys.exit("build-vhost.py: routes here are not fixtures of %s: %s - either the store gained a "
                 "path or this file invented one" % (CVE, ", ".join(extra)))
    # `gateway_prefixes` is the second thing the entry declares; the vhost has to answer everything it
    # can be asked for, and every declared prefix must be one of the routes' own prefixes.
    for variant in store_variants():
        for prefix in variant.get("gateway_prefixes", []):
            if not any(path.startswith(prefix.rstrip("/")[:4]) for path, _, _, _ in ROUTES):
                sys.exit("build-vhost.py: variant %s declares prefix %r with no route under it"
                         % (variant["name"], prefix))


def render(arm):
    version = ARMS[arm]
    lines = [
        "# CVE-2026-147577 %s arm - FortiManager/FortiAnalyzer %s." % (arm, version),
        "# FG-IR-26-290: 7.6.8 and 8.0.1-8.0.2 are the affected releases and 7.6.9/8.0.3 fix them;",
        "# this arm is the %s one - %s." % ("vulnerable" if arm == "vuln" else "fixed",
                                            "the release the advisory lists as affected"
                                            if arm == "vuln" else "the first release the advisory lists as fixed"),
        "# Generated by lab/fortinet-147577/build-vhost.py from controller/signatures/signatures.yaml;"
        " do not hand-edit.",
        "# Installed as /etc/nginx/nginx.conf by lab/fortinet-147577/Containerfile.",
        "worker_processes 1;",
        "events { worker_connections 64; }",
        "http {",
        "    access_log off;",
        "    default_type text/plain;",
        "    server {",
        "        listen 8080;",
        "        server_name ff-forti-147577-%s;" % arm,
        "        # The arm's identity on every response, the way lab/f5-145717 answers with",
        "        # `X-BIG-IP-Version` and lab/iis-145705 with `Server:`: the recorded bytes carry the",
        "        # version the manifest claims, so \"the victim is 7.6.8\" is read off the capture.",
        '        add_header X-FortiManager-Version "%s" always;' % version,
        '        add_header X-Fortinet-Product "FortiManager" always;',
        "",
    ]
    for path, vuln, patched, why in ROUTES:
        status, body = vuln if arm == "vuln" else patched
        lines.append("        # %s - %s" % (path, why))
        # `/` gets BOTH forms, the way lab/f5-145717's vhost does: `location = "/"` is the fixture the
        # entry's negative list names (and the GUI page), while `location /` below is the catch-all
        # every other path falls through to. nginx prefers the exact match, so the two never fight.
        lines.append('        location = "%s" {' % path)
        if path in JSONRPC_ROUTES or path == "/p/forticloud_jsonrpc_login/":
            lines.append("            default_type application/json;")
        elif path in ("/", "/login"):
            lines.append("            default_type text/html;")
        # Single quotes, always: every body here contains `"` (JSON, HTML attributes) and none
        # contains an apostrophe, so this is the quoting form that survives a copy-paste into nginx.
        lines.append("            return %d '%s';" % (status, body.replace("\n", " ").strip()))
        lines.append("        }")
    lines.append("")
    lines.append("        # Everything the console does not serve. The A/B counts this as `proxied`")
    lines.append("        # too, so a rule that over-claims shows up as a victim answer rather than as")
    lines.append("        # silence (lab/apim-139934/gw-ab.py's reasoning for the same choice).")
    lines.append("        location / {")
    lines.append("            default_type application/json;")
    lines.append("            return 404 '%s';" % NOT_FOUND_RESPONSE)
    lines.append("        }")
    lines.append("    }")
    lines.append("}")
    return "\n".join(lines) + "\n"


def main(argv):
    cross_check_store()
    if "--check" in argv:
        status = 0
        for arm in ("vuln", "patched"):
            path = os.path.join(HERE, "conf.d", "%s.conf" % arm)
            want = render(arm)
            if not os.path.isfile(path):
                print("FAIL %s is missing" % path)
                status = 1
                continue
            with open(path) as handle:
                have = handle.read()
            if have != want:
                print("FAIL %s differs from build-vhost.py's rendering (re-run --write)" % path)
                status = 1
            else:
                print("OK %s (%d bytes, arm %s = FortiManager %s)"
                      % (path, len(want), arm, ARMS[arm]))
        return status

    if "--write" in argv:
        for arm in ("vuln", "patched"):
            path = os.path.join(HERE, "conf.d", "%s.conf" % arm)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as handle:
                handle.write(render(arm))
            print("wrote %s (%d bytes)" % (path, len(render(arm))))
        return 0

    if "--routes" in argv:
        print(json.dumps([{"path": path, "vuln": vuln[0], "patched": patched[0], "why": why}
                          for path, vuln, patched, why in ROUTES], indent=1))
        return 0

    for arm in ("vuln", "patched"):
        print("########## conf.d/%s.conf ##########" % arm)
        print(render(arm))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
