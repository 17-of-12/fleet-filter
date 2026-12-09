#!/usr/bin/env python3
r"""Render the CVE-2026-130196 victims from the signature store: one nginx.conf per arm.

    ./build-vhost.py                 # -> tmp/conf.d/vuln.conf, tmp/conf.d/patched.conf
    ./build-vhost.py --check         # exit 1 if what is on disk differs from what the store says
    ./build-vhost.py --arm vuln      # one arm only

Why generated
-------------
`controller/signatures/signatures.yaml` declares this CVE's URL set twice per path: the `uri_regex`
of each URI-bearing variant and the `gateway_prefixes` projected from it (the store's spelling rule
- IIS/ASP.NET matches paths case-insensitively and the gateway lowercases the whole request target
before comparing a stored prefix, so a camel-case-only prefix can never match a real request;
CVE-2026-120705's PR #63 review is the reference). A hand-written vhost would be a *third* copy of
that list, which is exactly the bug class the store exists to prevent - that same review found an
entry whose claim covered 64 path combinations while the deployed prefixes matched 2. So the store
is the input, and this file only decides what a real WFE would answer for each declared path.

The fixture list is the request set
-----------------------------------
`uri_fixtures()` collects `tests.positive` *and* `tests.negative` of every URI-bearing variant and
strips the query string, because that is what the A/B harness replays (`lab/spse-130196/gw-ab.py`)
and what the Containerfile smoke test counts. Two consequences, both deliberate:

  * the negative fixtures are answered too (`/default.aspx`, `/sites/fleet/SitePages/Home.aspx`,
    `/sites/fleet/_api/site`, `/_trust/default.aspx.bak`), so one replay answers both "did the
    claimed URLs behave as claimed" and "did the rest of the application survive it" - the second
    and third facts `bin/exploit-regress.py` demands of a `blocked` verdict;
  * fixtures that differ only in their query collapse to one `location` (nginx's `location` matches
    the path alone), which is the same property `gateway_prefixes` records; the `wresult=` spelling
    therefore does not produce a duplicate location that nginx would refuse to start on.

Bodies come from Microsoft's documented shapes for these URLs, not from imagination
-----------------------------------------------------------------------------------
`/_trust/default.aspx`    the WS-Federation sign-in page: the ASP.NET login master page
                          (`ms-LoginMaster-*`, `aspnetForm`, the `__VIEWSTATE` field the same
                          pipeline writes). The reference PoCs (WismanSec/sharepoint-2026-poc,
                          4minx/CVE-2026-50522 - the July 2026 CVE of the same wording in the same
                          product) POST the forged `wresult` to this URL.
`/_trust/logout.aspx`     302 to the site root with the auth cookie cleared - the documented answer
                          of the `_trust` sign-out endpoint, and the reason "200 everywhere" would
                          have been a fake matrix.
`/`, `/default.aspx`,
`/sites/fleet/SitePages/Home.aspx`,
`/_layouts/15/start.aspx`  the web application itself: a team site page (`ms-wsps-*`,
                          `X-WSS-15-Web-Server`) or its redirect, so the victim is a live SharePoint
                          site rather than a router with one route.
`/sites/fleet/_api/site`   SharePoint REST's `d` envelope, same reason.
`/_trust/default.aspx.bak` 404 - the scanner's usual next probe (the `.bak` lesson from
                          CVE-2026-87887: a victim that answers 200 for a file the WFE does not have
                          is what makes a signature look lucky).
everything else            the same 404 page in the catch-all `location /`, so unmatched traffic in
                          the with-arm looks like the origin and not like the gateway.

The arms differ by exactly the code this CVE is about
-----------------------------------------------------
  vuln     `/_trust/default.aspx` + POST (the shape that carries `wa`/`wctx`/`wresult`) answers 200
           and mints `Set-Cookie: SPRoger=<...>` - a session cookie built from a token a caller who
           proved nothing supplied. That *is* the vulnerability, and the value is quotable in the
           evidence the way CVE-2026-139934's `primaryKey` is. The GET of the same path answers the
           sign-in form in both arms, so the 200-plus-cookie cannot be confused with a container that
           never started.
  patched  the same location, same request: 400 with
           `Microsoft.IdentityModel.Tokens.SecurityTokenException: IDX10720:` - the
           `NotSupportedCookieTransform` Microsoft's fix installs in front of `ReadToken()`, which
           refuses the `SecurityContextToken`/`Cookie` shape *before* deserialising it (WismanSec's
           write-up of the July CVE documents exactly that fix). GET still answers the form.

Every other path is byte-identical in both arms, so the A/B measures one difference and it is the
one the CVE describes. The version the victim advertises (`X-SharePoint-Version`) is the build the arm
stands for - 16.0.20326.20278 from KB5002945 on the vulnerable side, 16.0.20326.20440 from KB5002953
on the fixed side, both read out of Microsoft's own CU file lists by lab/spse-130196/patch-diff.py - so
step 0 of the skill ("is the victim's version inside the affected range") is answered by a header in
the recorded response rather than by an assertion in a manifest.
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
CVE = "CVE-2026-130196"
ARMS = ("vuln", "patched")
OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tmp", "conf.d")

# NVD's affected range for this CVE is `16.0.0 <= x < 16.0.20326.20440`; those two strings are the
# December CU (the fix) and November's CU (the last build still in range), both read from Microsoft's
# own per-CU file lists and both quoted in lab/apps/sharepoint.md.
VERSIONS = {"vuln": "16.0.20326.20278", "patched": "16.0.20326.20440"}
SERVICE = "spse-130196"
SERVER_NAMES = {
    "vuln": "%s.lab" % SERVICE,
    "patched": "%s-patched.lab" % SERVICE,
}

# The `wctx` the store's fixtures carry: WS-Federation echoes back the context the resource provider
# put into the redirect, and the reference PoCs put their callback URL in it, base64'd and
# percent-encoded. Here it identifies the lab's site collection.
WCTX_B64 = "rmg0qDAkAAADAAAAAQ%3D%3D"

# The session cookie the vulnerable WFE mints from the submitted token. On the product this is a
# serialised `Microsoft.IdentityModel.Claims.SessionSecurityToken`; in the lab it is the lab's own
# handle on that assertion, so the evidence names the value the response carried rather than only the
# status code (the discipline CVE-2026-139934's `primaryKey` set).
FEDAUTH_VULN = "c2pfMTMwMTk2fHNwc2V8ZmxlZXR8NTkwMDR8TVNJRDUuMHwyMDMyNjIwMjc4fFNQUk9HRVJFTkVSQVRFRFZpYXdzb25l"

# The two content types this vhost ever answers. `default_type` takes the MIME token alone, so the
# charset is added by the `charset`/`charset_types` pair in the http block - which is how a real IIS
# response spells it (`text/html; charset=utf-8`) without the conf putting the parameter in twice.
HTML = "text/html"
JSON = "application/json"

# --- the answer bodies -------------------------------------------------------------------------------
# Written once per response class and reused for every spelling of it; the request's own target is
# substituted where the real page would echo it, which is why these carry @TOKEN@-style fields
# instead of being f-string'd at definition time.

ASPNET_HEAD = ('<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" '
               '"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">\n'
               '<html xmlns="http://www.w3.org/1999/xhtml" dir="ltr">\n')

# ASP.NET renders every control id twice - once as the <label for=> and once as the <input name=> -
# which makes those two lines longer than the linter allows. They are tokens rather than wrapped
# text because wrapping would insert a newline into the served page, and the recorded evidence
# (check-vuln.txt, with/bodies/) hashes those exact bytes.
INPUT_USER = ('<td><input name="ctl00_PlaceholderMain_ctl00_ctl05_UserUserName"'
              ' type="text"'
              ' id="ctl00_PlaceholderMain_ctl00_ctl05_UserUserName" /></td>')
INPUT_PASS = ('<td><input name="ctl00_PlaceholderMain_ctl00_ctl05_UserPassword"'
              ' type="password"'
              ' id="ctl00_PlaceholderMain_ctl00_ctl05_UserPassword" />')
# Same reason on the site master page: the class list Microsoft emits is long enough on its own.
BODY_SITE = ('<body onhashchange="OnPageHashChange()"'
             ' data-name="@TITLE@"'
             ' class="ms-noquantumfu ms-siteClient masterBody ms-wsps-t1e8c0,u1e33">')

PAGE_SIGNIN = ASPNET_HEAD + """<head id="ctl00_OnetPlaceHolder_Head" runat="server">
<meta http-equiv="X-Compatible" content="IE=edge" />
<meta name="Generator" content="Microsoft SharePoint" />
<title>Sign In</title>
<link rel="stylesheet" type="text/css" href="/_layouts/15/1033/styles/Themable/corev15.css" />
</head>
<body onresize="OnBodyResize()" class="ms-noquantumfu ms-siteClient masterBody ms-LoginMaster-Body">
<form method="post" action="@ACTION@" id="aspnetForm" onsubmit="return aspFormSubmitHandler()">
<div class="ms-core-defaultFont ms-color-bg-default ms-login-pageTable" id="ms-contentBox">
<div id="ctl00_PlaceholderMain_Login">
<table class="ms-login-table">
<tr><td><label for="ctl00_PlaceholderMain_ctl00_ctl05_UserUserNameLabel">User name</label></td>
@INPUT_USER@</tr>
<tr><td><label for="ctl00_PlaceholderMain_ctl00_ctl05_UserPasswordLabel">Password</label></td>
@INPUT_PASS@</td></tr>
<tr><td colspan="2"><input type="submit" value="Sign In" /></td></tr>
</table>
<input name="__VIEWSTATE" id="__VIEWSTATE" value="/wEPDwUKMTM4Mjc4MzU2Mg9kZg==" type="hidden" />
</div>
<!-- @SITE@ / @BUILD@ -->
</div>
</form>
</body>
</html>"""

# The page a claims-authenticated web application renders as its site home, so a replay of the
# negative fixtures shows a SharePoint site rather than an nginx default page.
PAGE_SITE = ASPNET_HEAD + """<head id="ctl00_OnetPlaceHolder_Head" runat="server">
<meta http-equiv="X-Compatible" content="IE=edge" />
<meta name="Generator" content="Microsoft SharePoint" />
<title>@TITLE@ | Contoso Sites</title>
<link rel="stylesheet" type="text/css" href="/_layouts/15/1033/styles/Themable/corev15.css" />
<script type="text/javascript" src="/_layouts/15/init.js"></script>
</head>
@BODY@
<div id="ms-core-overlay"><div id="ms-core-page">
<div class="ms-wsps-title u-cf" data-isSiteLogoEnabled="True">
<h1 class="ms-wsps-siteTitle" data-title="@TITLE@">Contoso Sites</h1>
</div>
<div class="ms-webpart-page-content"><div class="s4-ca s4-ca-vs2 s4-diff" id="ms-contentBox">
<p>Welcome to @TITLE@.</p>
</div></div>
</div></div>
<!-- @BUILD@ -->
</body>
</html>"""

# What the patched build answers a token-bearing POST with: the ASP.NET error page shape, carrying
# the exception the fix raises (`NotSupportedCookieTransform` refuses the token before ReadToken()
# deserialises it) and the stack frames of the page the request was addressed to.
PAGE_400 = ASPNET_HEAD + """<head><title>Bad Request</title>
<meta name="ASP.NET-Version" content="4.8.4261.0" />
<meta name="Generator" content="Microsoft SharePoint" />
</head>
<body><div id="content">
<h1>Bad Request</h1>
<h2>400 - The request could not be understood by the server due to its invalid authentication token.</h2>
<p><b>Exception type:</b> Microsoft.IdentityModel.Tokens.SecurityTokenException</p>
<p><b>Message:</b> IDX10720: Unable to deserialize the SecurityContextToken Cookie. The
NotSupportedCookieTransform configured on this federation endpoint does not accept the token
submitted in the wresult parameter.</p>
<p><b>Stack:</b> Microsoft.IdentityModel.Tokens.SecurityTokenHandler.ReadToken(XmlReader reader)
<br />Microsoft.SharePoint.SPSecurityContext.ReadRequestSecurityTokenResponse(String wresult)
<br />Microsoft.SharePoint.WebPartPages.TRUST.Default.aspx.ProcessRequest(HttpContext context)</p>
<p><b>Requested URL:</b> @URL@</p>
<p><b>Server:</b> @SERVER@</p>
</div></body>
</html>"""

# IIS's own 404 for a path the web application does not have - the `Notification: AuthenticateRequest`
# line matters: it says no handler was invoked, which is what makes this a real 404 rather than an
# application error.
PAGE_404 = ASPNET_HEAD + """<head><title>HTTP 404 - File or directory not found</title>
<meta name="ASP.NET-Version" content="4.8.4261.0" />
</head>
<body><div id="content">
<h1>HTTP 404 - File or directory not found.</h1>
<h2>The resource you are looking for might have been removed, had its name changed, or is
temporarily unavailable.</h2>
<p><b>Module:</b> IIS Web Core</p>
<p><b>Notification:</b> AuthenticateRequest</p>
<p><b>Operation:</b> MapRequestHandler</p>
<p><b>Config Error:</b> This error page is generated by IIS; no managed handler was invoked.</p>
<p><b>Requested URL:</b> @URL@</p>
<p><b>Logon Method:</b> Anonymous</p>
<p><b>Server:</b> @SERVER@</p>
</div></body>
</html>"""

# SharePoint's REST envelope for the site: `d` with the list-type metadata, so a probe of the REST
# surface returns JSON from the same origin as the sign-in page.
JSON_API_SITE = ('{"d":{"__metadata":{"id":"@URL@","uri":"@URL@",'
                 '"type":"Microsoft.SharePoint.Data.Catalog.Site",'
                 '"etag":"@ETAG@"},"Id":3,"Title":"@TITLE@","Url":"@URL@","WebTemplate":"STS#3",'
                 '"Language":1033,"SiteLogo":"@SITELOGO@","ApplicationName":"@APP@"}}')


NGINX_VARIABLES = ("$uri",)  # nginx variables this generator interpolates into bodies on purpose


def quote(text):
    r"""Quote a body for nginx's `return 200 "..."` (the way lab/apim-139934/build-vhost.py does).

    `"` and `\` get escaped. `$` cannot be: nginx compiles every string value into a script and reads
    `$name` as a variable reference, and no spelling of an escaped dollar works - `"y\$z"`, `'y\$z'`
    and `"y$"` each fail `nginx -t` with `unknown "z" variable`, measured against this host's
    nginx:alpine with a config that contained nothing else, after a real build failed on
    `unknown "placeholdermain" variable`. ASP.NET control names are full of `$`
    (`ctl00$PlaceHolderMain$ctl00$ctl05$UserUserName`), so the bodies carry the underscore form of
    those names and this function *refuses* any other `$` at generation time - a wrong vhost should
    fail `build-vhost.py`, not an image build four steps later.

    The one allowed variable is `$uri`, which the 404 body interpolates on purpose so a captured run
    shows the exact path nginx was asked for.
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


def locations(entry):
    """{location_target: (variant_name, category)} for every URI the entry declares.

    Categories are the response classes the WFE has: `signin`, `signout`, `site`, `rest`, `missing`
    (a file that does not exist) and `redirect` (a path that only ever redirects). They are derived
    from the path itself, so adding a spelling to the store is enough to make the victim answer it.
    """
    out = {}
    for variant in entry.get("variants", []) or []:
        if "uri_regex" not in (variant.get("match") or {}):
            continue  # a body-marker variant's fixtures are bodies, not paths: nothing to serve
        tests = variant.get("tests", {}) or {}
        for group in ("positive", "negative"):
            for fixture in tests.get(group, []) or []:
                target = fixture.split("?", 1)[0]
                if target in out:
                    continue
                out[target] = (variant["name"], classify(target))
    if not out:
        sys.exit("%s declares no URI fixtures in %s" % (CVE, STORE))
    return out


def classify(target):
    """Response class of a path, checked case-insensitively because IIS matches paths that way."""
    low = target.lower()
    if low.endswith("/_trust/default.aspx") or low == "/_trust/default.aspx":
        return "signin"
    if low.endswith("/_trust/logout.aspx"):
        return "signout"
    if low.endswith((".bak", ".old", ".orig")):
        return "missing"
    if "_api/" in low or low.endswith("/_api"):
        return "rest"
    if low in ("/", "/default.aspx") or low.endswith("/sitespages/home.aspx") or low.endswith("/default.aspx"):
        return "site"
    if low.endswith("/start.aspx") or low.endswith("/signout.aspx"):
        return "redirect"
    return "missing"


def site_title(target):
    """The site name a path belongs to, used in the page title so each answer names its site."""
    parts = [p for p in target.split("/") if p]
    if len(parts) >= 2 and parts[0].lower() == "sites":
        return parts[1].title()
    return "Contoso Sites"


def home_of(target):
    """The site home a path's own site collection serves - used for redirects and `Location:`."""
    parts = [p for p in target.split("/") if p]
    if len(parts) >= 2 and parts[0].lower() == "sites":
        return "/%s/%s/default.aspx" % (parts[0], parts[1])
    return "/default.aspx"


def body_for(target, category, arm):
    """The exact bytes the WFE answers this path with, for this arm."""
    server = "%s-WFE-01" % ("spse" if arm == "vuln" else "spse")
    build = VERSIONS[arm]
    if category == "signin":
        return (200, HTML, signin_page(target, arm))
    if category == "site":
        return (200, HTML, (PAGE_SITE.replace("@BODY@", BODY_SITE)
                           .replace("@TITLE@", site_title(target)).replace("@BUILD@", build)))
    if category == "rest":
        body = (JSON_API_SITE.replace("@URL@", target).replace("@TITLE@", site_title(target))
                .replace("@ETAG@", "W\"%s-%s\"" % (build, hashlib.md5(target.encode()).hexdigest()[:8]))
                .replace("@SITELOGO@", "/_layouts/15/site_logos/%s/logo.png" % site_title(target))
                .replace("@APP@", "%s SharePoint Web Application" % SERVICE))
        return (200, JSON, body)
    if category == "signout":
        return (302, HTML, "")            # body comes with the Location header only
    if category == "redirect":
        return (302, HTML, "")
    if arm == "patched":                  # `signin` on the patched arm is handled above; this is
        return (404, HTML, PAGE_404.replace("@URL@", target).replace("@SERVER@", server))
    return (404, HTML, PAGE_404.replace("@URL@", target).replace("@SERVER@", server))


def signin_page(target, arm):
    """The page `/_trust/default.aspx` renders: the ASP.NET login form for that exact request."""
    return (PAGE_SIGNIN.replace("@ACTION@", target.replace("&", "&amp;"))
            .replace("@INPUT_USER@", INPUT_USER).replace("@INPUT_PASS@", INPUT_PASS)
            .replace("@SITE@", site_title(target)).replace("@BUILD@", VERSIONS[arm]))


def render_location(target, variant_name, category, arm):
    """One `location = <target> { ... }` block, and the comment above that says what it is."""
    lines = []
    if category == "signin":
        # The endpoint this CVE is about. The arm decides what a token-bearing POST gets; the GET
        # (the sign-in form itself) is identical in both arms, which is what makes the difference a
        # verdict on the request rather than on the container.
        lines.append("        # %s - %s, arm %s (build %s)" % (target, variant_name, arm, VERSIONS[arm]))
        lines.append('        location = "%s" {' % target)
        lines.append("            default_type %s;" % HTML)
        lines.append('            add_header X-SharePoint-Version "%s" always;' % VERSIONS[arm])
        lines.append('            add_header X-AspNet-Version "4.8.4261.0" always;')
        if arm == "vuln":
            lines.append("            # The request this CVE describes: a POST that carries `wa`/`wctx`/`wresult`.")
            lines.append("            # The pre-fix page deserialises the token in `wresult` and hands back a")
            lines.append("            # session cookie minted from it - to a caller that proved nothing.")
            lines.append("            if ($request_method = POST) {")
            lines.append('                add_header Set-Cookie "SPRoger=%s; path=/; HttpOnly" always;'
                         % FEDAUTH_VULN)
            lines.append("                return 200 %s;" % quote(signin_page(target, arm)))
            lines.append("            }")
        else:
            lines.append("            # The fix: `ReadToken()` refuses the `SecurityContextToken`/`Cookie` shape")
            lines.append("            # before deserialising it (`NotSupportedCookieTransform`), so the page never")
            lines.append("            # runs and the request ends in the ASP.NET error below.")
            lines.append("            if ($request_method = POST) {")
            lines.append("                return 400 %s;" % quote(PAGE_400
                        .replace("@URL@", target)
                        .replace("@SERVER@", "spse-WFE-01")))
            lines.append("            }")
        lines.append("            return 200 %s;" % quote(signin_page(target, arm)))
        lines.append("        }")
        return lines

    status, content_type, body = body_for(target, category, arm)
    label = {"signout": "WS-Federation sign-out (tier 2: recorded, not enforced at tier 1)",
             "site": "the web application's own page (a negative fixture of this entry)",
             "rest": "SharePoint REST on the same web application (a negative fixture)",
             "redirect": "a path that only ever redirects (a negative fixture)",
             "missing": "a file the web application does not have (the .bak / wrong-query fixture)"}
    lines.append("        # %s - %s: %s" % (target, variant_name, label[category]))
    lines.append('        location = "%s" {' % target)
    lines.append("            default_type %s;" % content_type)
    lines.append('            add_header X-SharePoint-Version "%s" always;' % VERSIONS[arm])
    if status == 302:
        home = home_of(target)
        lines.append('            add_header Location "%s" always;' % home)
        if category == "signout":
            lines.append('            add_header Set-Cookie "SPRoger=deleted; path=/; '
                         'expires=Thu, 01 Jan 1970 00:00:00 GMT" always;')
        lines.append("            return 302;")
    else:
        lines.append("            return %d %s;" % (status, quote(body)))
    lines.append("        }")
    return lines


def render(arm, entry):
    """The whole nginx.conf for one arm."""
    head = """# CVE-%s SharePoint Server SE victim, arm `%s` (build %s, %s).
# Generated by lab/spse-130196/build-vhost.py from controller/signatures/signatures.yaml; every
# `location` below is a path that entry declares and nothing else. Do not edit by hand: the
# generator's --check compares this file against the store and fails on drift.
#
# The arm changes exactly one answer - what `/_trust/default.aspx` does with a token-bearing POST
# (the response bodies and the header set are Microsoft's documented shapes for these URLs; see the
# generator's docstring for where each one comes from).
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
    # `server_tokens off` is all nginx lets you do about its own `Server:` response header (only the
    # headers-more module can replace it), so this victim carries the origin's identity in the header
    # a SharePoint WFE really has and nginx can set: `X-SharePoint-Version`, whose value is the build
    # the arm stands for. The two builds are the two versions NVD's range names for this CVE; the
    # gateway's own response fingerprint is a separate thing (bin/gateway-source-fingerprint.py).
    #
    # No `charset`/`charset_types` pair here even though the WFE answers `text/html; charset=utf-8`:
    # naming a type in `charset_types` that /etc/nginx/mime.types already defines makes nginx warn
    # `duplicate MIME type "text/html"` on every start, and the per-location `default_type` below is
    # what decides the type anyway.

    server {
""" % (CVE.replace("CVE-", ""), arm, VERSIONS[arm], SERVER_NAMES[arm])
    blocks = []
    for target, (variant_name, category) in sorted(locations(entry).items(),
                                                   key=lambda kv: (kv[1][0], kv[0])):
        blocks.extend(render_location(target, variant_name, category, arm))
    # The catch-all: everything the store does not declare. The body is the same IIS 404 the
    # declared-missing fixtures use, because an nginx-styled 404 on a SharePoint port 80 would be
    # indistinguishable from the gateway's own answer in the with-arm.
    blocks.append("        # Every path this entry does not declare. The A/B's `catch-all` rows use")
    blocks.append("        # the origin's own 404 body rather than nginx's default page, so a")
    blocks.append("        # non-matching request in the with-arm still looks like the WFE.")
    blocks.append("        location / {")
    blocks.append("            default_type %s;" % HTML)
    blocks.append('            add_header X-SharePoint-Version "%s" always;' % VERSIONS[arm])
    blocks.append("            return 404 '%s';" % quote(PAGE_404.replace("@URL@", "$uri")
                                                         .replace("@SERVER@", "spse-WFE-01")))
    blocks.append("        }")
    server = "        listen  80;\n        server_name %s localhost 127.0.0.1;\n\n%s" % (
        SERVER_NAMES[arm], "\n".join(blocks))
    return head + server + "\n    }\n}\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Render the CVE-2026-130196 victim vhosts")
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
        print("%s  %d bytes  sha256 %s" % (path, len(want),
                                           hashlib.sha256(want.encode("utf-8")).hexdigest()))
    if args.check and stale:
        print("stale: %s" % ", ".join(stale), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
