#!/usr/bin/env python3
"""Render the CVE-2026-142748 victim vhosts from the signature store, one per arm.

    ./build-vhost.py                       # -> tmp/conf.d/{vuln,patched}.conf
    ./build-vhost.py --check               # exit 1 if the rendered files are stale

Why the route set is generated and never written by hand (63030's rule, and the reason
lab/apim-139934/build-vhost.py exists): the A/B harness walks the strings the store declares, and a
vhost that answers a different set of paths than the entry claims makes the evidence measure the
vhost instead of the signature. `lab/dotnet-142748/gen_store_entry.py` writes the entry out of the
reference PoC's own constants; this file reads the entry back and turns it into nginx.

What the two arms answer
------------------------
`vuln`    Every exploit path (the request targets the store's `cookieless_vb_injection` variant
          declares) returns `200` with body `NEMESIIS-RCE:ff-dotnet-142748-vuln` and header
          `X-NemesIIS: <the nonce from the path>` - what the injected `Shared Sub New` does on a
          real 4.8 box before ASP.NET raises its own error. Everything else serves the file.
`patched` The same route set, but those same paths return `400 Bad Request` (the 11-byte body a
          fixed .NET writes when it refuses the `..` traversal instead of compiling the name), and
          `X-AspNet-Version: 4.8.4813.0`, the build the reference's FIXED_BUILDS table gives for
          4.8. That single difference is the counterfactual the manifest records.

Two representations of the same paths, because the store and nginx disagree about what a path is:
a `location =` block in the shape nginx matches (percent-decoded, `.`/`..` segments resolved -
`/defaultpages/(S(a1b2c3d4))/a%22b.aspx` and `/a"b.aspx` both reach a real location instead of the
catch-all), and a `map` key in the shape the store declares (the raw request target, the same bytes
the gateway compares). The location decides the answer; the map supplies `$ff_nonce`, which lives
inside the raw request line and would be normalised away before a location could read it.

nginx lowercases the string keys of a `map` before storing them - two keys that differ only by case
are rejected with `[emerg] conflicting parameter`, which is how the first build of this vhost died -
so the map carries one key per case-folded request target while the location blocks keep every
spelling the entry declares. The fixture list in the store stays the source of truth.
"""
import argparse
import os
import re
import sys
import urllib.parse

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("PyYAML is required to render the vhost (use the project .venv)")

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
STORE = os.path.join(REPO_ROOT, "controller", "signatures", "signatures.yaml")
OUT_DIR = os.path.join(HERE, "tmp", "conf.d")
CVE = "CVE-2026-142748"

# The two arms, and the one ASP.NET version string each one prints. The vuln arm's build is the
# in-box .NET Framework 4.8 of Windows Server 2022, the pair the reference PoC labels "lab tested"
# (lab/dotnet-142748/reference_poc.py describes 4.0.15806.0 as Server 2022's); the patched arm's is
# the fixed 4.8 build from that file's FIXED_BUILDS table, 4.8.4813.0. Both arms answer
# `Server: Microsoft-IIS/10.0`-shaped traffic; nginx cannot rewrite its own Server header without
# headers-more, so the fingerprint the entry argues from is the ASP.NET one.
ARMS = {
    "vuln": {
        "host": "ff-dotnet-142748-vuln",
        "aspnet_version": "4.8.4161.0",
    },
    "patched": {
        "host": "ff-dotnet-142748-patched",
        "aspnet_version": "4.8.4813.0",
    },
}

# The page a Windows Server 2022 IIS root answers with, trimmed to what the box actually returns
# (no marketing chrome). No apostrophe anywhere: nginx cannot quote one in a single-quoted string
# and lab/apim-139934/build-vhost.py:225 fails the build instead of guessing.
IIS_HOME = (
    "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\" "
    "\"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional\">"
    "<html xmlns=\"http://www.w3.org/1999/xhtml\"><head><title>IIS 10.0 Detailed Error - "
    "Welcome</title></head><body><h1>Home</h1><h2>IIS 10.0</h2>"
    "<p>You are currently viewing this static content because a default document is not configured "
    "for this Web site.</p></body></html>"
)
# What the ASP.NET Web Administration Tool page renders as once compiled - the file every one of
# the 46 WinSxS carrier paths in the entry is a copy of.
WEBADMIN_PAGE = (
    "<html><head><title>ASP.NET Web Site Administration Tool</title></head><body>"
    "<h1>ASP.NET Web Administration Tool</h1>"
    "<p>Use this page to manage the ASP.NET application configuration.</p>"
    "<p>Providers &gt; Security &gt; Application Settings</p></body></html>"
)
# A plain compiled .aspx page: what any other .aspx name on the box answers with, quoted-name
# variants included (the injection needs the path, not the page, so these serve content on both
# arms even on the vulnerable one).
ASPNET_PAGE = (
    "<html><head><title>Default Page</title></head><body><h1>Default Page</h1>"
    "<p>Content from the ASP.NET application root.</p></body></html>"
)
BAD_REQUEST = "Bad Request"   # exactly the 11 bytes a fixed .NET writes; the reference PoC reads
                              # this body to decide who answered (who_sent_400).


def quote(text):
    """An nginx single-quoted string; an apostrophe in a body is a build error, not a surprise."""
    if "'" in text:
        raise SystemExit("a response body contains an apostrophe, which nginx cannot quote: %r"
                         % text[:60])
    return "'%s'" % text


def nq(path):
    """An nginx double-quoted location path (paths carry apostrophes and quotes, bodies cannot)."""
    return '"%s"' % path.replace('\\', '\\\\').replace('"', '\\"')


def normalise(raw):
    """The path nginx will match on: percent-decode the path half, then resolve . and .. segments.

    `$request_uri` keeps the raw bytes, but `location =` compares the normalised URI, so a location
    has to be written in the shape nginx derives. Only the part before the first `?` is decoded:
    the PoC's path ends in `?...`, and decoding the query half would change what the location
    matches (nginx leaves the query out of r->uri entirely).

    Why this is not `posixpath.normpath`, measured on the running container (nginx:alpine, the same
    image the victims are built from) rather than argued from a man page:

        GET /defaultpages/(S(a1b2c3d4))/a%22b.aspx          -> 34B  the exploit location
        GET /defaultpages/(S(a1b2c3d4))/x/../a%22b.aspx     -> 34B  `x/..` collapses mid-path
        GET /defaultpages/./(S(a1b2c3d4))/a%22b.aspx        -> 34B  `./` collapses mid-path
        GET /defaultpages/(S(a1b2c3d4))/a%22b.aspx/..       -> 387B the landing page, NOT the route
        GET /defaultpages/(S(a1b2c3d4))/a%22b.aspx/.        -> 387B ditto

    Removing a dot segment leaves the *parent directory*, and a directory name keeps its trailing
    slash: `/a/b/.` is `/a/b/`, not `/a/b`. `posixpath.normpath` strips that slash, so every path the
    entry declares with a trailing `/..` - which is 12 of the 16 `cookieless_vb_injection` positives,
    because the reference PoC's own path ends in `/ssss.../..` to push the name past MAX_PATH -
    rendered a location nginx could never answer, and the vulnerable victim replied with its landing
    page to the very request the CVE is about. The four paths that did answer were the four with no
    dot segments. Same class of mistake as the `--path-as-is` note in provision.sh: the request the
    harness sends and the path the server matches have to be derived by the same rule, not by an
    approximation of it.
    """
    path = urllib.parse.unquote(raw.split("?", 1)[0])
    if not path.startswith("/"):
        path = "/" + path
    segments, trailing_slash = [], False
    for segment in path.split("/"):
        if segment == "":
            trailing_slash = path != "/"          # `//` collapses; a real trailing slash is kept
            continue
        if segment == ".":
            trailing_slash = True                 # `/a/.` is `/a/`
            continue
        if segment == "..":
            if segments:
                segments.pop()
            trailing_slash = True                 # `/a/b/..` is `/a/`, slash included
            continue
        segments.append(segment)
        trailing_slash = False
    normalised = "/" + "/".join(segments)
    if trailing_slash and normalised != "/":
        normalised += "/"
    return normalised


def store_entry(path=STORE, cve=CVE):
    with open(path) as handle:
        store = yaml.safe_load(handle)
    for entry in store.get("signatures", []) or []:
        if entry.get("id") == cve:
            return entry
    sys.exit("%s is not in %s" % (cve, path))


def routes(entry):
    """[(normalised_location, raw_request_target, variant, kind)] for every path the entry declares.

    kind is `exploit` (the request carries the injected source, so the vulnerable arm answers with
    the marker) or `page` (a file on disk, served identically by both arms). A path declared by
    `cookieless_vb_injection` is always `exploit`, whichever other variant also declares it, because
    that is the variant whose fixtures are the reference PoC's own requests.
    """
    exploit_raw = set()
    for variant in entry["variants"]:
        if variant["name"] == "cookieless_vb_injection":
            exploit_raw |= {p for p in variant["tests"]["positive"]}
    routes_out, seen = [], set()
    for variant in entry["variants"]:
        for raw in variant["tests"]["positive"]:
            location = normalise(raw)
            kind = "exploit" if raw in exploit_raw else "page"
            if location in seen:
                # A location already claimed as an exploit path stays an exploit path: the same
                # file reached as `/a"b.aspx` and as `/a%22b.aspx` must not answer twice, and the
                # PoC's own spelling is the one the A/B sends.
                for index, existing in enumerate(routes_out):
                    if existing[0] == location and existing[3] != kind and kind == "exploit":
                        routes_out[index] = (location, raw, variant["name"], kind)
                continue
            seen.add(location)
            routes_out.append((location, raw, variant["name"], kind))
    return sorted(routes_out)


def body_for(location, kind, arm):
    """(status, content_type, body) one arm serves for one route."""
    if kind == "exploit" and arm == "vuln":
        return 200, "text/plain", "NEMESIIS-RCE:%s" % ARMS[arm]["host"]
    if kind == "exploit":                       # patched arm, the exploit path
        return 400, "text/html", BAD_REQUEST
    if location.endswith("/web.config") or location.endswith("/Web.Config"):
        return 200, "application/xml", "<?xml version=\"1.0\"?><configuration/>"
    if "/aspnet" in location.lower() or "/defaultpages/" in location.lower():
        return 200, "text/html", WEBADMIN_PAGE
    return 200, "text/html", ASPNET_PAGE


def map_rows(rows):
    """{folded request target: nonce} for the two `map` blocks - one row per fold class.

    nginx stores map keys lowercased, so `(S(a1b2c3d4))` and `(s(a1b2c3d4))` cannot both be keys in
    the same map. One spelling per folded target is kept (the lexicographically first, so the choice
    is deterministic), preferring a spelling whose nonce is readable.
    """
    fold = {}
    for location, raw, variant, kind in rows:
        if kind != "exploit":
            continue
        key, nonce = raw.lower(), nonce_of(raw)
        if key not in fold or (not fold[key] and nonce):
            fold[key] = nonce
    return fold


def render(arm, entry):
    """One complete nginx configuration for one arm."""
    if arm not in ARMS:
        raise SystemExit("arm must be vuln or patched, not %s" % arm)
    version = ARMS[arm]["aspnet_version"]
    rows = routes(entry)
    entries = map_rows(rows)
    lines = [
        "user  nginx;",
        "worker_processes  1;",
        "error_log  /var/log/nginx/error.log  warn;",
        "pid        /var/run/nginx.pid;",
        "events { worker_connections  64; }",
        "http {",
        "    include       /etc/nginx/mime.types;",
        "    default_type  application/octet-stream;",
        "    access_log  /var/log/nginx/access.log;",
        "",
        "    # The map keys below are whole request targets, some of them ~300 bytes long (the",
        "    # injected source is in the path), which is wider than the 64-byte default bucket.",
        "    map_hash_max_size     8192;",
        "    map_hash_bucket_size  1024;",
        "",
        "# CVE-2026-142748 (NemesIIS) victim, arm %r, .NET Framework %s." % (arm, version),
        "# Generated by lab/dotnet-142748/build-vhost.py from controller/signatures/signatures.yaml;",
        "# every location and every map key below is a request target that entry declares and",
        "# nothing else. Do not edit by hand: build-vhost.py --check compares this file with the",
        "# store and fails on drift.",
        "",
        "    # $ff_exploit is 1 exactly when the raw request target is one of the exploit shapes.",
        "    # Matched on $request_uri (the raw request line) rather than on the normalised URI,",
        "    # because the exploit path is built out of `..` segments nginx would otherwise resolve",
        "    # away, and because the gateway compares the same raw string.",
        "    map $request_uri $ff_exploit {",
        "        default 0;",
    ]
    for raw in sorted(entries):
        lines.append("        %-74s 1;" % nq(raw))
    lines += [
        "    }",
        "",
        "    # The nonce the injected `Response.Headers(\"X-NemesIIS\")=<nonce>` echoes back. The",
        "    # reference PoC puts it in the path, so the vhost reads it back out of the same string;",
        "    # matching it is what proves the response came from the compiled page and not a proxy.",
        "    map $request_uri $ff_nonce {",
        "        default \"\";",
    ]
    for raw in sorted(entries):
        lines.append("        %-74s %s;" % (nq(raw), nq(entries[raw])))
    lines += [
        "    }",
        "",
        "    server {",
        "        listen       80;",
        "        server_name  %s localhost 127.0.0.1;" % ARMS[arm]["host"],
        "        server_tokens off;",
        "",
    ]
    for location, raw, variant, kind in rows:
        status, content_type, body = body_for(location, kind, arm)
        lines.append("        # ---- %s" % variant)
        lines.append("        location = %s {" % nq(location))
        lines.append("            add_header X-AspNet-Version %s always;" % nq(version))
        if kind == "exploit" and arm == "vuln":
            lines.append("            add_header X-NemesIIS %s always;" % "$ff_nonce")
        elif kind == "exploit":
            lines.append("            add_header X-AspNet-Error %s always;" % nq("System.Web.HttpException"))
        lines.append("            add_header Cache-Control %s always;" % nq("no-store"))
        lines.append("            default_type %s;" % content_type)
        lines.append("            return %s %s;" % (status, quote(body)))
        lines.append("        }")
    lines += [
        "",
        "        # Every request target the entry does not declare. The IIS landing page answers `/`",
        "        # itself (a default document is not configured, which is the sentence the real page",
        "        # prints); everything else is IIS/ASP.NET's own 404 body rather than nginx's HTML",
        "        # page, so a with-arm response is never mistaken for the gateway answering.",
        "        location / {",
        "            add_header X-AspNet-Version %s always;" % nq(version),
        "            add_header Cache-Control %s always;" % nq("no-store"),
        "            default_type text/html;",
        "            return 200 %s;" % quote(IIS_HOME),
        "        }",
        "    }",
        "}",
    ]
    return "\n".join(lines) + "\n"


def nonce_of(raw):
    """The nonce a vulnerable server echoes back for this request target, or "".

    The reference PoC puts the nonce it chose into the injected source
    (`r.Headers(X-NemesIIS)=<nonce>`), so it is readable from the request line itself -
    `%3D%22<hex>` (or `%3D%E2%80%9C<hex>`, the Unicode quote the injection uses) - and the
    cookieless spelling carries it as the token `(S(<hex>))`. Matching the header by name *and*
    exact value is what proves the answer came from the compiled page rather than a proxy that
    echoes the URL, which is the reference\'s own argument for the header channel.
    """
    for pattern in (r"=%22([0-9a-fA-F]{6,32})",
                    r"=%[Ee]2%80%9[Cc]([0-9a-fA-F]{6,32})",
                    r"\([Ss]\(([0-9A-Fa-f]{6,32})\)\)"):
        match = re.search(pattern, raw.split("?", 1)[0])
        if match:
            return match.group(1)
    return ""


def main(argv=None):
    parser = argparse.ArgumentParser(description="Render the CVE-2026-142748 victim vhosts")
    parser.add_argument("--check", action="store_true",
                        help="fail if the files on disk differ from what the store renders")
    parser.add_argument("--print-exploit", action="store_true",
                        help="print one exploit request target (the reference PoC's own shape) and "
                             "exit - how provision.sh and lab-ab.py ask the store for a probe path "
                             "instead of each keeping its own copy")
    args = parser.parse_args(argv)
    entry = store_entry()
    if args.print_exploit:
        for location, raw, variant, kind in routes(entry):
            if kind == "exploit" and "WinSxS" in raw and "?" in raw:
                print(raw)
                return 0
        sys.exit("the entry declares no exploitable WinSxS request target")
    drift = []
    for arm in ("vuln", "patched"):
        rendered = render(arm, entry)
        target = os.path.join(OUT_DIR, "%s.conf" % arm)
        if args.check:
            if not os.path.isfile(target):
                drift.append(target + " is missing")
            elif open(target).read() != rendered:
                drift.append(target + " differs from what the store renders")
            continue
        os.makedirs(OUT_DIR, exist_ok=True)
        with open(target, "w") as handle:
            handle.write(rendered)
        print("%s -> %s (%d locations)" % (arm, target, len(routes(entry))))
    if drift:
        for line in drift:
            sys.stderr.write("stale: %s\n" % line)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
