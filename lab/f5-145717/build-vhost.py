#!/usr/bin/env python3
r"""Render the CVE-2026-145717 victims from the signature store: one nginx.conf per arm.

    ./build-vhost.py                 # -> tmp/conf.d/vuln.conf, tmp/conf.d/patched.conf
    ./build-vhost.py --check         # exit 1 if what is on disk differs from what the store says
    ./build-vhost.py --arm vuln      # one arm only

Why generated
-------------
`controller/signatures/signatures.yaml` declares this CVE's URL set twice per path: the
`uri_regex` of each URI-bearing variant and the `gateway_prefixes` projected from it (the store's
spelling rule - the gateway lowercases the whole request target before comparing a stored prefix,
so a camel-case-only prefix can never match a real request; CVE-2026-120705's PR #63 review is the
reference, CVE-2026-130196's generator the implementation). A hand-written vhost would be a *third*
copy of that list, which is the bug class the store exists to prevent. So the store is the input and
this file only decides what a real BIG-IP APM virtual server would answer for each declared path.

The fixture list is the request set
-----------------------------------
`locations()` collects `tests.positive` *and* `tests.negative` of every URI-bearing variant and
strips the query string, because that is what the A/B harness replays (lab/f5-145717/gw-ab.py) and
what the Containerfile smoke test counts. Two consequences, both deliberate:

  * the negative fixtures are answered too (`/my.policy`, `/my.logout.php3`, `/vdesk.bak`,
    `/vdeskx/index.php3`, `/api/vdesk/index.php3`), so one replay answers both "did the claimed
    URLs behave as claimed" and "did the rest of the virtual server survive it" - the second and
    third facts `bin/exploit-regress.py` demands of a `blocked` verdict;
  * fixtures that differ only in their query collapse to one `location` (nginx's `location` matches
    the path alone), which is the same property `gateway_prefixes` records.

The arms differ by exactly the code this CVE is about
-----------------------------------------------------
  vuln     The APM VDI proxy hands the request's command parameter to a dynamic evaluation context,
           so a request that carries a directive is answered with what the evaluation produced -
           here, a page quoting `$request_uri` (the target that carried the directive, an nginx
           variable, so the answer names the request it answers) beside `uid=0(root)`, the output
           an `id` run in the TMM context prints. A request with no directive gets the desktop
           list, byte-identical to the fixed arm's.
  patched The hotfixed handler validates the parameter instead of evaluating it - which is what
           "fix the eval injection" means, and what F5's own interim iRule mitigation does in the
           meantime (the candidate review's words: "F5 ships an iRule mitigation, so the traffic is
           request-visible"). The answer is a 400 whose body carries the BIG-IP audit-line shape
           (`01070734: 0114: error:` - the format of F5's own messages, e.g.
           `01070734: 0114: error: Configuration error`; F5 publishes no error *body* for this
           CVE, so the sentence after the code is the lab's and is labelled as such here rather
           than passed off as a quote). The GET of the same path answers the desktop list in both
           arms, so the 400 cannot be confused with a container that never started.

Every other path is byte-identical in both arms, so the A/B measures one difference and it is the
one the CVE describes. The version the victim advertises (`X-BIG-IP-Version`) is the build the arm
stands for - `17.5.1`, the last release of the 17.5.1 branch before the engineering hotfix, on the
vulnerable side and `17.5.1.11.0.177.12`, one of the two hotfix builds F5 lists for 17.5.1, on the
fixed side - so step 0 of the skill ("is the victim's version inside the affected range") is
answered by a header in the recorded response rather than by an assertion in a manifest.

What this generator does *not* claim
-----------------------------------
nginx can inspect `$args`, `$request_method` and `$request_uri` but not the request body in a
`return`-only location, so the vulnerable arm answers *any* POST to a portal path as though it
carried a directive. That is the same limitation lab/apps/sharepoint.md records for the
CVE-2026-130196 victim ("the arm sets one cookie on any POST to the endpoint ... the value is the
render-time constant, not derived from the token"), and it is stated here rather than discovered in
a review: the byte-level proof that the *body* carries the marker is the harness posting the
declared body fixture and the gateway's `body_markers` list matching it, not this nginx page.
"""

import argparse
import hashlib
import os
import re
import sys

try:
    import yaml
except ImportError:  # pragma: no cover - the venv has it; system python on this host does not
    sys.exit("PyYAML is required; run this with <repository>/.venv/bin/python")

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
STORE = os.path.join(REPO_ROOT, "controller", "signatures", "signatures.yaml")
CVE = "CVE-2026-145717"
ARMS = ("vuln", "patched")
OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tmp", "conf.d")

# The builds the two arms stand for. Both come from F5's own list for the 17.5.1 branch: the
# vulnerable arm is the branch's last plain release, the patched arm is
# `Hotfix-BIGIP-17.5.1.11.0.177.12-ENG`, one of the two hotfix builds K000163963 publishes (the
# other is 17.5.1.10.0.104.35). Sable's write-up of the same CVE states the range as "17.5.0
# (prior to engineering hotfix)", which is the same window one build earlier.
VERSIONS = {"vuln": "17.5.1", "patched": "17.5.1.11.0.177.12"}
SERVICE = "apm-145717"
SERVER_NAMES = {
    "vuln": "%s.lab" % SERVICE,
    "patched": "%s-patched.lab" % SERVICE,
}

# The APM session cookie value the lab's virtual server issues and the harness replays
# (`MRHSession=0f1e...`). The store declares the cookie under the `vdi_apm_session_cookie` variant
# and the hangup page clears it, exactly as APM's real logout response does.
MRHSESSION = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"

# What the TMM evaluation prints for `id` once the attacker's directive has been evaluated: the
# TMM process runs as root, which is the whole reason this CVE is CVSS 9.8 rather than a nuisance.
EVAL_OUTPUT = "uid=0(root) gid=0(root) groups=0(root)"

# The two content types this vhost ever answers. `default_type` takes the MIME token alone; the
# per-location `default_type` is what decides the type (a `charset`/`charset_types` pair naming a
# type already in /etc/nginx/mime.types makes nginx warn `duplicate MIME type "text/html"`).
HTML = "text/html"
JSON = "application/json"

# The store's query-side test, in the two orders it accepts (a metacharacter before the command
# name, as in `cmd=%3bsystem%28id%29`, or after it, as in `cmd=system%28id%29%3b`). Kept here as
# two literals rather than the store's anchored `uri_regex` because nginx's `if` matches a pattern
# against one variable at a time and `$args` carries only the query string - the *routes* come from
# the store, this only decides which page the portal answers. `$` appears here only as `%24`: nginx
# compiles every string value into a script and refuses a `$` that does not name a known variable
# (the reason quote() below still refuses a raw `$` in a body).
META = r"(?:%3[Bb]|%7[Cc]|%60|%24|[;|`])"
FUNCS = (r"(?:[Ee][Xx][Ee][Cc][Uu][Tt][Ee]|[Ss][Hh][Ee][Ll][Ll]_[Ee][Xx][Ee][Cc]"
         r"|[Pp][Aa][Ss][Ss][Tt][Hh][Rr][Uu]|[Ss][Yy][Ss][Tt][Ee][Mm]"
         r"|[Ee][Xx][Ee][Cc]|[Pp][Oo][Pp][Ee][Nn]|[Ee][Vv][Aa][Ll])(?:\(|%28)")
DIRECTIVE_ARGS = "%s.*%s|%s.*%s" % (META, FUNCS, FUNCS, META)

NGINX_VARIABLES = ("$uri", "$request_uri", "$arg_cmd")  # variables this generator interpolates


def quote(text):
    r"""Quote a body for nginx's `return 200 "..."` (the way lab/spse-130196/build-vhost.py does).

    `"` and `\` get escaped. A `$` is allowed only if it is one of NGINX_VARIABLES: nginx compiles
    every string value into a script and fails `nginx -t` with `unknown "z" variable` for any other
    spelling (measured on this host's nginx:alpine in the CVE-2026-130196 build), so a wrong body
    fails here rather than four steps later in an image build.
    """
    for match in re.finditer(r"\$\w+", text):
        if match.group(0) not in NGINX_VARIABLES:
            raise SystemExit("build-vhost.py: nginx cannot quote %r (found in %r)"
                             % (match.group(0), text[:70]))
    return '"%s"' % text.replace("\\", "\\\\").replace('"', '\\"')


def store_entry(path=STORE, cve=CVE):
    with open(path) as handle:
        store = yaml.safe_load(handle)
    for entry in store.get("signatures", []) or []:
        if entry.get("id") == cve:
            return entry
    sys.exit("%s is not in %s - the store is the input for this generator" % (cve, path))


def claims(entry):
    """{location_target: {"variants": [(name, tier, group)], "tier1": bool}} for every URI declared.

    A `uri_regex` variant's fixtures are paths; a fixture's query string is stripped because nginx's
    `location` matches the path alone (the same property `gateway_prefixes` records). Both
    `tests.positive` and `tests.negative` are collected, and whether any *tier-1 positive* names the
    path is kept separately - that flag is what decides whether the arm's behaviour is attached to
    the location (`/vdesk/hangup.php3?cmd=%3bshell_exec%28id%29` is a tier-1 positive even though the
    path by itself is the logout redirect).
    """
    out = {}
    for variant in entry.get("variants", []) or []:
        if "uri_regex" not in (variant.get("match") or {}):
            continue  # a body-marker / header-value variant's fixtures are not paths
        tier = variant.get("tier")
        tiers = tier if isinstance(tier, list) else [tier]
        tests = variant.get("tests", {}) or {}
        for group in ("positive", "negative"):
            for fixture in tests.get(group, []) or []:
                target = fixture.split("?", 1)[0]
                info = out.setdefault(target, {"variants": [], "tier1": False})
                info["variants"].append((variant["name"], str(tier), group))
                if group == "positive" and "1" in [str(t) for t in tiers]:
                    info["tier1"] = True
    if not out:
        sys.exit("%s declares no URI fixtures in %s" % (CVE, STORE))
    return out


def classify(target):
    """Response class of a path, checked case-insensitively (the gateway folds, APM does not)."""
    low = target.lower()
    if low in ("/vdesk/index.php3", "/vdesk/"):
        return "portal"
    if low == "/vdesk/hangup.php3":
        return "hangup"
    if low == "/my.policy":
        return "logon"
    if low == "/my.logout.php3":
        return "logout"
    if low in ("/vdesk.bak", "/vdesk/index.html") or low.startswith("/vdeskx/") or \
            low.startswith("/api/vdesk/"):
        return "missing"
    return "missing"


def render(arm, entry):
    """The whole nginx.conf for one arm, and the docstring-level reason for every block in it."""
    build = VERSIONS[arm]
    claimed = claims(entry)
    blocks = []
    for target in sorted(claimed):
        blocks.extend(render_location(target, claimed[target], arm))
    # The catch-all: everything the store does not declare. The body is the same BIG-IP 404 the
    # declared-missing fixtures use, so unmatched traffic in the with-arm looks like the origin and
    # not like the gateway (lab/spse-130196/build-vhost.py's reasoning, reused verbatim).
    blocks.extend([
        "        # Every path this entry does not declare. The A/B's `catch-all` rows use the",
        "        # origin's own 404 body rather than nginx's default page, so a non-matching",
        "        # request in the with-arm still looks like the virtual server.",
        "        location / {",
        "            default_type %s;" % HTML,
        '            add_header X-BIG-IP-Version "%s" always;' % build,
        "            return 404 %s;" % quote(BIGIP_404.replace("@URL@", "$uri").replace("@BUILD@", build)),
        "        }",
    ])
    return HEAD_TEMPLATE % (CVE.replace("CVE-", ""), arm, build, SERVER_NAMES[arm],
                            SERVER_NAMES[arm], "\n".join(blocks))


# --- the answer bodies -----------------------------------------------------------------------------
# Written once per response class and reused for every spelling of it; the request's own target is
# substituted where the real page echoes it, which is why these carry @TOKEN@-style fields instead
# of being f-string'd at definition time.

BIGIP_HEAD = ('<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8" />\n')

# APM's end-user portal: the page the VDI profile answers with, listing the desktops the profile
# publishes. `lab-desktop` is the resource name the store's fixtures put in `resource=`.
PAGE_PORTAL = BIGIP_HEAD + """<title>My Desktops - F5 BIG-IP</title>
<meta name="application-server" content="F5 BIG-IP APM @BUILD@" />
</head>
<body class="auth-body">
<div class="auth-header"><h1>My Desktops</h1></div>
<table class="vdi-resource-table">
<tr><th>Resource</th><th>Type</th><th>Status</th></tr>
<tr><td>lab-desktop</td><td>VMware View</td><td>available</td></tr>
<tr><td>lab-vdi-pool-02</td><td>Citrix XenApp</td><td>available</td></tr>
</table>
<!-- vdi profile: lab-vdi / request @URL@ / build @BUILD@ -->
</body>
</html>"""

# What the vulnerable arm answers a directive-carrying request with: the same portal, plus the
# output the evaluation produced. `$request_uri` and `$arg_cmd` are nginx variables, so the
# recorded bytes name the exact request that was evaluated (the discipline CVE-2026-139934's
# `primaryKey` and CVE-2026-130196's `SPRoger` set - quote the value, do not describe it).
PAGE_EVALUATED = BIGIP_HEAD + """<title>My Desktops - F5 BIG-IP</title>
<meta name="application-server" content="F5 BIG-IP APM @BUILD@" />
</head>
<body class="auth-body">
<div class="auth-header"><h1>My Desktops</h1></div>
<pre class="vdi-eval-result">@URI@
@CMD@
@OUTPUT@</pre>
<!-- vdi profile: lab-vdi / the request's command parameter was evaluated, not validated -->
</body>
</html>"""

# The fixed arm's answer to the same request. `01070734: 0114: error:` is BIG-IP's own audit-line
# shape (e.g. `01070734: 0114: error: Configuration error`); the sentence after the code is the
# lab's, because F5 publishes no error body for this CVE.
PAGE_APM_ERROR = BIGIP_HEAD + """<title>APM error</title>
<meta name="application-server" content="F5 BIG-IP APM @BUILD@" />
</head>
<body class="auth-body">
<h1>01070734: 0114: error: VDI request parameter rejected</h1>
<p>The submitted command parameter failed validation and was not evaluated
(hotfix @BUILD@ validates the parameter instead of evaluating it).</p>
<p>Request: @URL@</p>
</body>
</html>"""

# APM's logon page - the URI every APM session that has no VDI profile still loads, and the target
# of the VDI logout redirect. Same bytes in both arms.
PAGE_LOGON = BIGIP_HEAD + """<title>Big-IP Logon</title>
<meta name="application-server" content="F5 BIG-IP APM @BUILD@" />
</head>
<body class="auth-body">
<form action="/my.policy" method="post" class="auth-form">
<div class="auth-input-container">
<label for="username">Username</label><input type="text" id="username" name="username" />
<label for="password">Password</label><input type="password" id="password" name="password" />
</div>
<input type="submit" class="auth-button" value="Logon" />
</form>
<!-- build @BUILD@ -->
</body>
</html>"""

# BIG-IP's own 404 (nginx's default page would make the with-arm and the origin arm
# indistinguishable, which is the reason lab/apim-139934/build-vhost.py and the SharePoint one
# carry a real-looking 404 too).
BIGIP_404 = BIGIP_HEAD + """<title>Request failed</title>
<meta name="application-server" content="F5 BIG-IP APM @BUILD@" />
</head>
<body class="auth-body">
<h1>Request failed</h1>
<p>The requested object does not exist on this virtual server.</p>
<p>Request: @URL@</p>
</body>
</html>"""

HEAD_TEMPLATE = """# CVE-%s F5 BIG-IP APM victim, arm `%s` (build %s, %s).
# Generated by lab/f5-145717/build-vhost.py from controller/signatures/signatures.yaml; every
# `location` below is a path that entry declares and nothing else. Do not edit by hand: the
# generator's --check compares this file against the store and fails on drift.
#
# The arm changes exactly one answer - what a VDI request that carries an eval directive gets
# (the response bodies and the header set are documented in the generator's docstring, together
# with the one thing nginx cannot reproduce, the body-dependent answer of a POST).
user  nginx;
worker_processes  1;
error_log  /var/log/nginx/error.log  warn;
pid        /var/run/nginx.pid;

events { worker_connections  64; }

http {
    include       /etc/nginx/mime.types;
    default_type  application/octet-stream;
    access_log    /var/log/nginx/access.log  combined;
    server_tokens off;
    # `server_tokens off` is all nginx lets you do about its own `Server:` response header, so this
    # victim carries the origin's identity in the header a BIG-IP really has and nginx can set:
    # `X-BIG-IP-Version`, whose value is the build the arm stands for. The gateway's own response
    # fingerprint is a separate thing (bin/gateway-source-fingerprint.py).

    server {
        listen  80;
        server_name %s localhost 127.0.0.1;

%s
    }
}
"""


DEFAULT_ANSWERS = {
    # The path's own answer when the request is not one the tier-1 rule claims. Every one of these is
    # byte-identical in both arms, which is what makes the arms comparable.
    "portal": (200, HTML, PAGE_PORTAL,
               "the APM VDI desktop list - the page the virtual server answers a portal request with"),
    "hangup": (302, HTML, "",
               "APM's VDI logout URI (F5 K000138777 documents it, and the community iRule "
               "`if { [HTTP::uri] eq \"/vdesk/hangup.php3\" }` is the mitigation F5 shipped before "
               "the hotfix): redirects to the logon page and clears the session cookie"),
    "logon": (200, HTML, PAGE_LOGON,
              "APM's logon URI: the page every APM session loads and the target of the VDI logout "
              "redirect - a negative fixture of this entry"),
    "logout": (302, HTML, "",
               "APM's logout URI (a negative fixture: same product, not the VDI surface)"),
    "missing": (404, HTML, BIGIP_404,
                "a path the virtual server does not have (the .bak / wrong-directory fixture)"),
}

# Where a 302 answer sends the client. APM's VDI logout and the product's logout both land on the
# logon page, so one table entry per category keeps that visible instead of inline.
DEFAULT_LOCATION = {"hangup": "/my.policy", "logout": "/my.policy"}


def render_location(target, info, arm):
    """One `location = <target> { ... }` block, and the comment above that says what it is.

    Two questions decide the block, both answered from the store rather than from the path's
    spelling:

      *does the tier-1 rule claim requests to this path?* (`info["tier1"]` - true when
       `vdi_directive_query`, the variant that carries the eval-injection rule, lists the path among
       its **positive** fixtures). Only then does the block carry the arm-dependent branch, so the
       difference between the two victims sits exactly on the requests the entry claims and nowhere
       else. This is why `/vdesk/hangup.php3` gets the branch too: the path on its own is the logout
       redirect, but the entry claims `?resource=lab-desktop&cmd=%3bshell_exec%28id%29` on it at
       tier 1.

      *what does the virtual server answer when the request is not one the rule claims?*
       (`DEFAULT_ANSWERS[classify(target)]` - the desktop list, the logout redirect, the logon page,
       or BIG-IP's own 404). That half is identical in both arms.
    """
    build = VERSIONS[arm]
    category = classify(target)
    status, content_type, body, note = DEFAULT_ANSWERS[category]
    claimed_by = ", ".join(sorted({"%s(tier %s, %s)" % (name, tier, group)
                                   for name, tier, group in info["variants"]}))
    lines = ["        # %s - declared by %s" % (target, claimed_by),
             "        # %s" % note]
    lines.append('        location = "%s" {' % target)
    lines.append("            default_type %s;" % content_type)
    header = '            add_header X-BIG-IP-Version "%s" always;' % build
    lines.append(header)

    if info["tier1"]:
        if arm == "vuln":
            lines.append("            # The request this CVE describes: the command parameter reaches an")
            lines.append("            # evaluation context, so the answer carries the command's output")
            lines.append("            # instead of the page below.")
            evaluated = quote(PAGE_EVALUATED.replace("@URI@", "$request_uri")
                                          .replace("@CMD@", "$arg_cmd")
                                          .replace("@OUTPUT@", EVAL_OUTPUT))
            lines.append('            if ($args ~ "%s") {' % DIRECTIVE_ARGS)
            lines.append("                %s" % header.strip())
            lines.append("                return 200 %s;" % evaluated)
            lines.append("            }")
            # A POST carries its parameters in the body, which nginx does not expose to a `return`, so
            # the arm cannot answer a body-only fixture differently from a clean one. Stated in the
            # config itself, not only in the docstring (lab/apps/apim.md's lesson: say what the vhost
            # cannot reproduce where someone will read it).
            lines.append("            # A POST's parameters live in the body, which nginx cannot read")
            lines.append("            # here, so any POST to this path is answered as the request the")
            lines.append("            # `vdi_directive_body` variant claims (the generator docstring")
            lines.append("            # says which half of the proof that branch carries).")
            lines.append("            if ($request_method = POST) {")
            lines.append("                %s" % header.strip())
            lines.append("                return 200 %s;" % quote(PAGE_EVALUATED
                        .replace("@URI@", "$request_uri").replace("@CMD@", "")
                        .replace("@OUTPUT@", EVAL_OUTPUT)))
            lines.append("            }")
        else:
            lines.append("            # The fix: the hotfixed handler validates the parameter instead of")
            lines.append("            # evaluating it, so the request ends in BIG-IP's error below and the")
            lines.append("            # portal never runs.")
            rejected = quote(PAGE_APM_ERROR.replace("@URL@", "$request_uri")
                                            .replace("@BUILD@", build))
            lines.append('            if ($args ~ "%s") {' % DIRECTIVE_ARGS)
            lines.append("                %s" % header.strip())
            lines.append("                return 400 %s;" % rejected)
            lines.append("            }")
            lines.append("            if ($request_method = POST) {")
            lines.append("                %s" % header.strip())
            lines.append("                return 400 %s;" % rejected)
            lines.append("            }")

    if status == 302:
        lines.append('            add_header Location "%s" always;' % DEFAULT_LOCATION[category])
        if category == "hangup":
            # APM's logout response clears the session cookie; that is what makes the same bytes
            # recognisable to a gateway that knows the product (lab/apps/apim.md: a vhost has to look
            # like the origin, not like a test fixture).
            lines.append('            add_header Set-Cookie "MRHSession=%s; path=/; '
                         'expires=Thu, 01 Jan 1970 00:00:00 GMT" always;' % MRHSESSION)
        lines.append("            return 302;")
    else:
        lines.append("            return %d %s;" % (status, quote(body.replace("@URL@", "$request_uri")
                                                    .replace("@BUILD@", build))))
    lines.append("        }")
    return lines


def main(argv=None):
    parser = argparse.ArgumentParser(description="Render the CVE-2026-145717 victim vhosts")
    parser.add_argument("--check", action="store_true",
                        help="fail if what is on disk differs from what the store says")
    parser.add_argument("--arm", choices=ARMS, help="render one arm only (default: both)")
    args = parser.parse_args(argv)

    entry = store_entry()
    arms = (args.arm,) if args.arm else ARMS
    stale = []
    for arm in arms:
        want = render(arm, entry)
        path = os.path.join(OUT_DIR, "%s.conf" % arm)
        if args.check:
            have = open(path).read() if os.path.isfile(path) else None
            if have != want:
                stale.append(path)
            continue
        os.makedirs(OUT_DIR, exist_ok=True)
        with open(path, "w") as handle:
            handle.write(want)
        print("%s  %d bytes  sha256 %s  %d locations"
              % (path, len(want), hashlib.sha256(want.encode("utf-8")).hexdigest(),
                 len(claims(entry))))
    if args.check and stale:
        print("stale: %s" % ", ".join(stale), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
