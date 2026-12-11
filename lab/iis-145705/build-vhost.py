#!/usr/bin/env python3
r"""Generate the CVE-2026-145705 victim from the store entry, and prove the tree matches the entry.

    ./build-vhost.py                 # write app/files/*, app/routes.json, app/arms/{vuln,patched}.json
    ./build-vhost.py --check         # same render in memory; exit 1 if the tree differs (provision.sh)
    ./build-vhost.py --print-exploit # the request target the PoC attacks (a store fixture)
    ./build-vhost.py --print-trigger # the exact Range value that triggers it (a store fixture)

Why generated (lab/dotnet-145708's and lab/panos-0342's answer, re-derived for this layout): the entry
in controller/signatures/signatures.yaml is the thing under test, so the site the tests hit has to be
rendered from it. Two files that both list the site's paths drift, and the drift is invisible until an
A/B credits a rule for a path the victim never served (CVE-2021-41773) or a fixture that matches the
regex but not the exploit (142748's friction-97). Here the chain is one direction only:

    controller/signatures/signatures.yaml         (the entry; written by gen_store_entry.py)
        -> app/routes.json                        (this file: path -> file, content-type, ranges)
        -> app/files/*                            (the bytes behind those paths)
        -> app/arms/{vuln,patched}.json           (arm specs, whose answer tables come from
                                                  app/iis_httpsys.py itself, imported below)
        -> the two containers, and every probe lab/iis-145705/poc.py and gw-ab.py replays.

Cross-checks this file performs while rendering, because "generated" only helps if the generation
refuses bad combinations:

* every `app/files` byte count equals the size the entry's Range values name (`gen_store_entry.VEHICLE_SIZE`),
  so `bytes=13338-,256-` cannot be sent to a file of another size;
* every path in `app/routes.json` is a fixture of the entry (and every tier-1 URI fixture is a route),
  so the vhost and the entry are one list - 63030's rule, applied here to paths *and* to header values;
* the two arm specs' answers are computed by `Site.answer_table()`, the same function the container
  runs, so a spec cannot promise an answer its own code does not produce (lab/dotnet-142748 asserts
  that with `nginx -t` plus a grep for its marker; the grep is replaced here by the code).
"""
import argparse
import hashlib
import json
import os
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import gen_store_entry as gen  # noqa: E402  the entry's own constants (VEHICLE_SIZE, fixtures, ...)
from app import iis_httpsys     # noqa: E402  the app whose answers the specs record

CVE = "CVE-2026-145705"
STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")
APP = os.path.join(HERE, "app")

# The site's identity, identical in both arms: IIS 10.0 is what Windows Server 2019/2022/2025 ship and
# the header set ASP.NET adds. The arm is *not* encoded here - the fix for this CVE is in HTTP.sys,
# which is not a header, and 142748's fixed-build version belongs to that CVE's product line.
SERVER = {
    "server": "Microsoft-IIS/10.0",
    "extra_headers": {"X-Powered-By": "ASP.NET", "X-AspNet-Version": "4.8.4161.0"},
}
# One timestamp for the whole web root: the site was deployed once, and per-file timestamps would be
# another set of strings nobody can verify. ETags are content hashes (what IIS's static handler sends).
LAST_MODIFIED = "Tue, 03 Nov 2026 08:14:52 GMT"

# The two arms, and the only two differences between them. `reject_tilde` is the vendor *workaround*
# (a request-filtering rule denying `~`), `range_mode` picks the buggy or the RFC-correct response
# assembly. The fix Microsoft shipped is the range parser, so `patched` = range_mode "correct" and the
# workaround left on (as a patched 2022 box ships it); `vuln` = range_mode "wrapped" and the workaround
# not yet applied, which is the state the PoC was written against. See lab/apps/iis.md for why the
# workaround is what the entry's second variant matches.
ARMS = {
    "vuln": {"reject_tilde": False, "range_mode": "wrapped"},
    "patched": {"reject_tilde": True, "range_mode": "correct"},
}

CONTENT_TYPES = {
    "html": "text/html; charset=utf-8",
    "htm": "text/html; charset=utf-8",
    "aspx": "text/html; charset=utf-8",
    "png": "image/png",
    "ico": "image/x-icon",
    "config": "application/xml",
    # `WEB~1.CON` is web.config's 8.3 name, so the extension in the URL carries web.config's type.
    # The route is `hidden` and answers 404, so this string is never actually sent; it is declared so
    # every route in the table has a type instead of the app inventing one at request time.
    "con": "application/xml",
}


def asset_bytes(rel):
    """The deterministic bytes of one web-root file. No randomness, no clock, no network."""
    digest = hashlib.sha256(("ff-iis-145705:" + rel).encode("utf-8")).digest()
    if rel.endswith(".png") or rel.endswith(".ico"):
        # A real header (so `file` says what the site claims) plus filler from a hash chain, sized to
        # exactly what the entry's Range values assert for the PNG. Neither file is a decodable image:
        # the exploit needs the length and the stability of the bytes, and lab/apps/iis.md says so.
        header = b"\x89PNG\r\n\x1a\n" if rel.endswith(".png") else b"\x00\x00\x01\x00\x01\x00\x00\x00"
        size = gen.VEHICLE_SIZE if rel.endswith(".png") else 1150
        filler = b"".join(hashlib.sha256(header + digest + bytes([i % 256])).digest()
                          for i in range(size // 32 + 1))
        return (header + filler)[:size]
    raise KeyError(rel)


def index_html():
    return (b"<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" "
            b"\"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\r\n"
            b"<html xmlns=\"http://www.w3.org/1999/xhtml\">\r\n<head>\r\n"
            b"<title>IIS Web Site</title>\r\n"
            b"<meta http-equiv=\"Content-Type\" content=\"text/html; charset=utf-8\" />\r\n</head>\r\n"
            b"<body>\r\n<div id=\"container\">\r\n"
            b"<h1>You have successfully created an IIS Web site.</h1>\r\n"
            b"<p>This site is served from the Default Web Site. You have not yet configured "
            b"a default document for this site.</p>\r\n</div>\r\n</body>\r\n</html>\r\n")


def iisstart_htm():
    return index_html().replace(b"IIS Web Site", b"Default Web Site")


def aspx_template():
    """The WebForms page whose `__VIEWSTATE` the app fills with a MAC from the arm's validation key.

    The two hidden fields are what ASP.NET always emits; the reference reads `__VIEWSTATE` and
    `__VIEWSTATEGENERATOR` out of the page to verify a leaked key (its step 5), so the field names and
    the `class="aspNetHidden"` wrapper are the shapes that have to be right for `fetch_page()`'s
    regexes to find them.
    """
    return (b"<!DOCTYPE html>\r\n<html lang=\"en\">\r\n<head><title>Default</title></head>\r\n<body>\r\n"
            b"<form method=\"post\" action=\"default.aspx\" id=\"aspnetForm\">\r\n"
            b"<div class=\"aspNetHidden\">\r\n"
            b"<input type=\"hidden\" name=\"__VIEWSTATE\" id=\"__VIEWSTATE\" value=\"@@VIEWSTATE@@\" />\r\n"
            b"</div>\r\n"
            b"<div class=\"aspNetHidden\">\r\n"
            b"<input type=\"hidden\" name=\"__VIEWSTATEGENERATOR\" id=\"__VIEWSTATEGENERATOR\" "
            b"value=\"@@GENERATOR@@\" />\r\n</div>\r\n"
            b"<h1>Default</h1>\r\n<p>Served by the lab site for CVE-2026-145705.</p>\r\n"
            b"</form>\r\n</body>\r\n</html>\r\n")


def web_config(machine_key):
    """The web.config whose bytes the over-read returns - a stock ASP.NET 4.8 site config.

    Why the shape matters more than the prose: `reference_poc.SECRETS` finds the `validationKey` with a
    regex that needs the whole attribute value (`validationKey="([0-9a-fA-F]{40,300})"`), and a request
    for `bytes=13338-,256-` leaks only 256 bytes of the neighbour, so `<machineKey .../>` has to sit in
    the first 256 bytes of the file for the smallest N to be enough. It does (offset 60 here), which is
    what the file's ordering is decided by - not by taste. The `requestFiltering` block below is also
    the reason `/web.config` answers 404 while `/WEB~1.CON` is the path the exploit asks for.
    """
    body = """<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.web>
    <machineKey validationMethod="HMACSHA256" validationKey="@@VALIDATION@@"
                decryptionMethod="AES" decryptionKey="@@DECRYPTION@@" />
    <compilation debug="false" targetFramework="4.8" optimizeCompilations="false">
      <assemblies>
        <add assembly="System.Web, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a" />
        <add assembly="System.Web.Extensions, Version=4.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35" />
      </assemblies>
    </compilation>
    <authentication mode="Forms">
      <forms name=".ASPXAUTH" loginUrl="~/login.aspx" protection="All" timeout="30" path="/"
             requireSSL="false" slidingExpiration="true" cookieless="UseDeviceProfile"
             enableCookieMac="true" />
    </authentication>
    <sessionState mode="InProc" timeout="20" cookieless="false" regenerateExpiredSessionId="true" />
    <httpRuntime targetFramework="4.8" enableVersionHeader="true" maxRequestLength="4096"
                 executionTimeout="110" enableCompressedResponse="false" />
    <globalization culture="en-US" uiCulture="en" requestEncoding="utf-8" responseEncoding="utf-8" />
    <trust level="Medium" originUrl="" legacyCasModel="false" />
    <customErrors mode="RemoteOnly" defaultRedirect="~/error.aspx">
      <error statusCode="404" redirect="~/404.aspx" />
    </customErrors>
    <trace enabled="false" requestLimit="10" pageOutput="false" traceMode="SortByTime" localOnly="true" />
    <profile enabled="false" defaultProvider="AspNetSqlProfileProvider" inherits="" automaticSaveEnabled="true" />
  </system.web>
  <connectionStrings>
    <add name="DefaultConnection" providerName="System.Data.SqlClient"
         connectionString="Data Source=FFSQL01\\SQLEXPRESS;Initial Catalog=ffweb;User ID=ffweb_ro;Pwd=Lab-R0" />
    <add name="aspnetServices" providerName="System.Data.SqlClient"
         connectionString="Data Source=FFSQL01\\SQLEXPRESS;Initial Catalog=aspnetdb" />
  </connectionStrings>
  <appSettings>
    <add key="webpages:Version" value="3.0.0.0" />
    <add key="webpages:Enabled" value="false" />
    <add key="PreserveLoginUrl" value="true" />
    <add key="ClientValidationEnabled" value="true" />
    <add key="UnobtrusiveJavaScriptEnabled" value="true" />
    <add key="Smtp:Host" value="smtp.internal.example" />
    <add key="Smtp:Port" value="587" />
  </appSettings>
  <system.webServer>
    <validation validateIntegratedModeConfiguration="false" />
    <modules runAllManagedModulesForAllRequests="true" runManagedModuleWhenApplicationIsNotManaged="false" />
    <handlers>
      <add name="ASP.NET-4.8-Integrated" path="*" verb="*" modules="IsapiModule"
           scriptProcessor="%%windir%%\\Microsoft.NET\\Framework64\\v4.0.30319\\aspnet_isapi.dll"
           resourceType="Unspecified" preCondition="classicMode,runtimeVersionv4.0,bitness64" />
      <add name="StaticFile" path="*" verb="GET,HEAD" modules="StaticFileModule" resourceType="Either" />
    </handlers>
    <httpErrors errorMode="Server" existingResponse="AutoResponse" allowCustomErrorsAboveStatusCode404="false" />
    <staticContent>
      <clientCache cacheControlMode="UseMaxAge" cacheControlMaxAge="7.00:00:00" cacheControlCustom="public" />
      <remove fileExtension=".png" /><mimeMap fileExtension=".png" mimeType="image/png" />
      <remove fileExtension=".ico" /><mimeMap fileExtension=".ico" mimeType="image/x-icon" />
    </staticContent>
    <security>
      <authentication>
        <anonymousAuthentication enabled="true" userName="IUSR" />
        <windowsAuthentication enabled="false" useKernelMode="true" extendedProtection="Allow" />
      </authentication>
      <requestFiltering removeServerHeader="false" maxUrl="4096" maxQueryString="8192">
        <fileExtensions allowUnlisted="true" applyToWebDAV="true">
          <add fileExtension=".config" allowed="false" />
          <add fileExtension=".cs" allowed="false" />
          <add fileExtension=".vb" allowed="false" />
          <add fileExtension=".master" allowed="false" />
        </fileExtensions>
        <verbs allowUnlisted="true" applyToWebDAV="true" />
        <hiddenSegments applyToWebDAV="true">
          <add segment="bin" /><add segment="App_Code" /><add segment="App_Data" />
        </hiddenSegments>
      </requestFiltering>
    </security>
    <httpCompression directory="%SystemDrive%\\inetpub\\temp\\IIS Temporary Compressed Files">
      <scheme name="http/1.1/gzip" dynamicCompressionEnabled="false" />
    </httpCompression>
    <urlCompression doStaticCompression="false" doDynamicCompression="false" dynamicCompressionBeforeCache="false" />
    <caching enabled="true" enableKernelCache="true" maxCacheSize="0" maxAgeField="">
      <profiles>
        <add location="" cacheFor="00:05:00" varyByHeaders="" varyByQueryParams="" varyByContentEncoding="" />
      </profiles>
    </caching>
  </system.webServer>
</configuration>
"""
    body = body.replace("@@VALIDATION@@", machine_key["validation"])
    body = body.replace("@@DECRYPTION@@", machine_key["decryption"])
    return body.encode("utf-8")


def machine_key():
    """The site's `<machineKey>`, derived from a label so the same key is everywhere it is quoted.

    The value is also what the lab's leak proof is checked against (reference_poc.verify_viewstate_mac
    recomputes the page MAC from it), and the same string the manifest and the store entry quote as
    `leaked_validation_key` - one derivation, three consumers.
    """
    digest = hashlib.sha256(b"ff-iis-145705:machineKey").digest()
    return {
        "validation_algorithm": "HMACSHA256",
        "validation": digest.hex(),
        "decryption_algorithm": "AES",
        "decryption": hashlib.sha256(b"ff-iis-145705:decryptionKey").hexdigest(),
        # ASP.NET's 4-byte generated hash, hex-printed: reference_poc._GENERATOR_RE accepts at most
        # 8 hex characters here, and the Framework20 verification path needs it to be that width.
        "viewstate_generator": hashlib.sha256(b"ff-iis-145705:generator").hexdigest()[:8].upper(),
    }


def render_files():
    """`app/files/**` as {relative path: bytes}, from the entry's route list and nothing else."""
    key = machine_key()
    out = {}
    for path in gen.SERVED_PATHS:
        if path == "/":
            continue                       # `/` is answered by files/index.html, recorded in routes
        rel = "files" + path
        if path == "/iisstart.png" or path == "/favicon.ico":
            out[rel] = asset_bytes(rel)
        elif path == "/asp.net_form/default.aspx":
            out[rel] = aspx_template()
        else:
            out[rel] = index_html() if path == "/index.html" else iisstart_htm()
    out["files/web.config"] = web_config(key)
    return out


def render_routes():
    """`app/routes.json`: the entry's URI fixtures as the site's route table.

    `gen.SERVED_PATHS` (the tier-2 variant's positives) become servable routes, the two short names
    (the tier-1 `webconfig_short_name` positives, both spellings each) become `hidden` routes - a file
    that exists and answers 404, which is exactly the state the exploit reads it out of - and the
    entry's `header_positive`/`header_negative` Range values attach to the route they are valid for.
    """
    files = render_files()
    key = machine_key()

    def route(path, mode, rel, ranges=(), leak_behind=None):
        body = files[rel]
        # Content type from the served file's extension: `/` has no extension, and its type is whatever
        # files/index.html is (IIS serves the directory's default document, not a type of its own).
        leaf = path.rsplit("/", 1)[-1]
        ext = leaf.rsplit(".", 1)[-1].lower() if "." in leaf else "html"
        content_type = CONTENT_TYPES[ext]
        return {"file": rel, "mode": mode,
                # The class the app reports for a plain GET of this route (the variants are
                # `full-200`/`page-200`/`hidden-404`; range and filtering answers carry their own
                # classes and are not route properties). Declared here so the answer table's `class`
                # column is part of the route table the entry generates, not a string the app invents.
                "answer_class": {"static": "full-200", "viewstate": "page-200",
                                 "hidden": "hidden-404"}[mode],
                "content_type": content_type,
                "sha256": hashlib.sha256(body).hexdigest(),
                "last_modified": LAST_MODIFIED,
                "ranges": list(ranges),
                "leak_behind": leak_behind}

    routes = {}
    vehicle = gen.PAGES[3]                          # "/iisstart.png", the route the entry's vehicle is
    for path in gen.SERVED_PATHS:
        rel = "files" + path
        mode = "viewstate" if path.endswith(".aspx") else "static"
        if path == "/":
            # `/` is served from files/index.html (a site root has no filename in a URL), so the
            # mapping is explicit rather than a second file named "".
            routes[path] = route(path, "static", "files/index.html")
            continue
        # The Range values the entry declares attach to the file they are valid for: a Range value
        # names an offset *in a file*, so `bytes=13338-,256-` is only the exploit's request when it is
        # sent with the 13338-byte vehicle (142748's correction is the precedent for saying so).
        ranges = tuple(gen.RANGE_POSITIVES + gen.RANGE_NEGATIVES) if path == vehicle else ()
        routes[path] = route(path, mode, rel, ranges,
                             leak_behind="/web.config" if path == vehicle else None)
    # The names the entry's tier-1 variant declares as its exploit targets: /web.config plus the two 8.3
    # spellings reference_poc.file_request_candidates() produces for it, each in the casing the entry
    # uses and its fold (IIS paths are case-insensitive, the gateway's matcher is not - 142748's
    # friction-97). They are routes because the exploit's whole premise is that the file exists and
    # cannot be read directly; /iisstart.png names these bytes as its `leak_behind` partner.
    for name in gen.SHORT_NAMES:
        for spelling in sorted({name, name.lower(), name.upper()}):
            if spelling in routes:
                continue
            routes[spelling] = route(spelling, "hidden", "files/web.config")
    return {"cve": CVE, "generated_by": "lab/iis-145705/build-vhost.py",
            "store": "controller/signatures/signatures.yaml",
            "source": "https://github.com/caveeroo/IIS2BLEED",
            "server": SERVER, "machine_key": key,
            "multipart_boundary": hashlib.sha256(b"ff-iis-145705:boundary").hexdigest()[:32],
            "trigger": {"path": gen.PAGES[3],
                        "range": gen.RANGE_POSITIVES[0],
                        "requested_start": 256,
                        "note": "reference_poc.over_read() sends `bytes={len(vehicle)}-,{n}-`; this is "
                                "the entry's first header_positive and the request the lab evidence "
                                "records for both arms"},
            "routes": routes}


def render_arm(arm, routes, dest=None):
    """One arm spec: the shared routes plus this arm's behaviour, plus the answer table the app gives.

    The table comes from `app/iis_httpsys.py`, the file the container runs, so a spec cannot promise an
    answer its own code does not give - lab/dotnet-142748 asserts the same property by grepping the
    generated nginx config for its `NEMESIIS-RCE` marker; here the code itself is the source.
    """
    spec = dict(routes)
    spec["arm"] = arm
    spec["behaviour"] = dict(ARMS[arm])
    spec["label"] = "ff-iis-145705-%s" % arm
    site = iis_httpsys.Site(spec, root=dest or APP)
    spec["answers"] = site.answer_table()
    # What the vendored reference's validators must say about the trigger answer. `find_stale_part`
    # accepts it only on the vulnerable arm; `scan_secrets` recovers the validation key only when the
    # answer contains the neighbour's bytes, which only the vulnerable arm's answer does. The page MAC
    # verifies on both arms (same site, same key) - that pair is what makes the patched arm a control
    # rather than a second victim.
    spec["expect_reference"] = {
        "viewstate_path": "/asp.net_form/default.aspx",
        "validation_key": spec["machine_key"]["validation"],
        "stale_part_accepted": ARMS[arm]["range_mode"] == "wrapped",
        "scan_secrets_finds_key": ARMS[arm]["range_mode"] == "wrapped",
        "viewstate_mac_verifies": True,
    }
    return spec


def render_all(dest=None):
    """Render (and, unless `dest` is a staging directory, write) everything this file owns.

    The order is not arbitrary: the web-root files go to disk first, then the routes and the arm specs
    are rendered against that tree, because `Site.answer_table()` reads the files. Deriving the answers
    from an in-memory overlay instead would let a spec describe bytes the image does not contain - the
    139934 "a --check that compared nothing" shape, avoided by construction.
    """
    files = render_files()
    write_files(files, dest=dest)
    routes = render_routes()
    arms = {arm: render_arm(arm, routes, dest=dest) for arm in ARMS}
    # Cross-checks. Each of these has a real failure behind it in the ledger: a fixture that matched a
    # regex but not the exploit (142748), a declared prefix the victim did not serve (145717), and an
    # answer table that was written by hand instead of by the code (139934's "--check that compared
    # nothing"). They cost nothing here and every one of them is a claim the entry makes.
    assert files["files/iisstart.png"] == asset_bytes("files/iisstart.png")
    assert len(files["files/iisstart.png"]) == gen.VEHICLE_SIZE, "the entry quotes a size the file denies"
    site = iis_httpsys.Site(arms["vuln"], root=dest or APP)
    for path in routes["routes"]:
        assert site.route_for(path) is not None, path
    entry = yaml.safe_load(open(STORE).read())
    store_paths = set()
    for variant in next(e for e in entry["signatures"] if e["id"] == CVE)["variants"]:
        store_paths |= set(variant.get("tests", {}).get("positive", []))
        store_paths |= set(variant.get("tests", {}).get("header_positive", []))
    declared = set(routes["routes"])
    for value in store_paths:
        if value.startswith("/") and "=" not in value:
            assert value in declared or value in ("",), "%s is a store fixture with no route" % value
    write_routes(routes, dest=dest)
    write_arms(arms, dest=dest)
    return routes, files, arms


def write_files(files, dest=None):
    """Write the web-root files - the part `Site` reads - and nothing else."""
    app = dest or APP
    for rel, data in sorted(files.items()):
        path = os.path.join(app, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(data)


def write_routes(routes, dest=None):
    app = dest or APP
    with open(os.path.join(app, "routes.json"), "w") as handle:
        handle.write(json.dumps(routes, indent=1, sort_keys=True) + "\n")


def write_arms(arms, dest=None):
    app = dest or APP
    os.makedirs(os.path.join(app, "arms"), exist_ok=True)
    for arm, spec in sorted(arms.items()):
        with open(os.path.join(app, "arms", "%s.json" % arm), "w") as handle:
            handle.write(json.dumps(spec, indent=1, sort_keys=True) + "\n")


def owned_paths(dest, routes, files, arms):
    """{relative path: sha256} for exactly the artifacts a render produces, read from `dest`.

    The list comes from the render (routes.json, every web-root file, both arm specs) rather than from
    walking `app/`: the directory also holds iis_httpsys.py and reference_poc.py, which are sources and
    not artifacts, and a walk would call them drift on every run (and would report the ignored
    __pycache__/). Listing them also turns "an artifact is missing" into a difference instead of a
    silent pass - the failure mode lab/apim-139934 hit with a --check that compared nothing.
    """
    paths = ["routes.json"] + sorted(files) + ["arms/%s.json" % arm for arm in sorted(arms)]
    out = {}
    for rel in paths:
        path = os.path.join(dest, rel)
        if os.path.exists(path):
            with open(path, "rb") as handle:
                out[rel] = hashlib.sha256(handle.read()).hexdigest()
        else:
            out[rel] = None
    return out


def main():
    parser = argparse.ArgumentParser(description="render the CVE-2026-145705 victim from the store")
    parser.add_argument("--check", action="store_true",
                        help="fail if app/ is not what this generator writes")
    parser.add_argument("--print-exploit", action="store_true",
                        help="print the request target the PoC attacks (from the store)")
    parser.add_argument("--print-trigger", action="store_true",
                        help="print the Range value that triggers it (from the store)")
    args = parser.parse_args()

    if args.print_exploit or args.print_trigger:
        # Answered from the store's own words: the request the entry says is the exploit, so a probe in
        # provision.sh or the A/B harness cannot disagree with the ledger about what was sent.
        routes = render_routes()
        print(routes["trigger"]["path"] if args.print_exploit else routes["trigger"]["range"])
        return

    if args.check:
        # Render into a throwaway tree and compare hashes against the committed one. Comparing in memory
        # would prove nothing about what is on disk - which is the point (lab/dotnet-142748's --check,
        # and the reason lab/apim-139934 needed a spec that could fail).
        import shutil
        import tempfile
        staging = os.path.join(tempfile.mkdtemp(prefix="ff-iis-145705-"), "app")
        try:
            routes, files, arms = render_all(dest=staging)
            want = owned_paths(staging, routes, files, arms)
            have = owned_paths(APP, routes, files, arms)
            stale = sorted(p for p in set(want) | set(have) if want.get(p) != have.get(p))
            for path in stale[:20]:
                print("drift: %s %s" % (path, "absent" if have.get(path) is None else "changed"))
            if stale:
                raise SystemExit("app/ is not what build-vhost.py renders from the store (%d files)"
                                 % len(stale))
            print("app/ matches the store: %d files, %d routes, %d answer rows per arm"
                  % (len(have), len(routes["routes"]), len(arms["vuln"]["answers"])))
        finally:
            shutil.rmtree(os.path.dirname(staging), ignore_errors=True)
        return

    routes, files, arms = render_all()
    print("wrote app/routes.json (%d routes), %d files, app/arms/vuln.json and "
          "app/arms/patched.json (%d rows each)"
          % (len(routes["routes"]), len(files), len(arms["vuln"]["answers"])))
    if os.environ.get("FF_STAGE"):
        # provision.sh sets FF_STAGE to the container build context so the image is assembled from the
        # same render, not from a copy someone forgot to refresh.
        stage = os.environ["FF_STAGE"]
        os.makedirs(stage, exist_ok=True)
        staged_routes, staged_files, staged_arms = render_all(dest=os.path.join(stage, "app"))
        print("staged a second render into %s/app (%d files)" % (stage, len(staged_files)))


if __name__ == "__main__":
    main()
