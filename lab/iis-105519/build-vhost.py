#!/usr/bin/env python3
r"""Generate lab/iis-105519/app/ from the store entry, and check that what is on disk is what we ship.

The rule this file exists to enforce is lab/apim-139934's: *a victim whose route set is written by
hand drifts from the entry it is supposed to be the victim of, and every check downstream of it is
then measuring a different site.* ("a `--check` that compared nothing".) For CVE-2026-105519 there are
two artefacts that must agree, and the entry alone does not tell us the file contents:

    controller/signatures/signatures.yaml   the entry: 67 positive request targets across 5 variants
    lab/iis-105519/app/                     the victim: 11 files, the same 67 targets, two arm specs

`lab/iis-105519/gen_store_entry.py` is the single source of the *strings* (it builds them by calling
`reference_poc.attack_path`, see its docstring), so this file imports it rather than copying tables,
and the two arms' expectations are computed by importing `app/iis_patheq.py` and asking the resolver
itself - the reason `--check` can say something true about `app/arms/patched.json` instead of
restating it (the failure mode lab/dotnet-142748 fixed by grepping its generated nginx config for
`NEMESIIS-RCE:`).

    ./build-vhost.py --write   # write files/, routes.json, arms/{vuln,patched}.json
    ./build-vhost.py --check   # fail if anything on disk differs; print the hashes it compared

Both verbs also run `app/iis_patheq.py --self-test` for each arm, so a generated tree cannot be
committed without the code having agreed to it in this process. `--check` prints the sha256 of every
artefact it compared even when everything passes (friction-105: a CVE-2026-0342 `--check` printed a
store hash no command had produced; a check that prints nothing cannot be quoted later).

What is in the site, and where each byte comes from
---------------------------------------------------
Every file is generated from `gen_store_entry.SITE` - the same table the entry's `site_surface` variant
lists - so there is exactly one list of paths. Contents are written here because the store cannot hold
them (only the entry's *paths* are in the store) and because the reference's judgement is a hash
comparison: `disclosure()` reports VULNERABLE only when the served body's sha256 equals the sha256 of
the file it claims to have read, so the bytes are evidence and belong in the repo.

    web.config / docs/web.config / sites/fleet/web.config
        ASP.NET configuration for three applications on the site. They are written so
        `reference_poc.machine_key()` accepts them - root element `configuration`, exactly one
        `system.web/machineKey`, `validation` and `validationKey` both present, no DOCTYPE, under
        1 MiB - because that is the function the PoC uses to decide it really read a machineKey, and
        the key it recovers is what the `--rce` half of the PoC signs a ViewState payload with. The
        `<authentication mode="Forms">` and `<authorization><deny users="?"/>` sections are the
        "configuration-based anonymous-user restriction" the PoC's README names as the precondition
        that makes `web.config` a protected file at all.
    default.aspx / classified.aspx / Account/Login.aspx / docs/default.aspx / sites/fleet/default.aspx
        the pages themselves (`*.aspx`, compiled by ASP.NET) - two representations on purpose: the
        *source* (what the managed static-file handler hands back when the file is reached through an
        equivalence spelling, which is the disclosed thing) and the *rendered* page (what executing the
        page produces, which is what a normal request to `/default.aspx` gets, and which carries the
        `__VIEWSTATE` the PoC's ViewState chain reads).
    iisstart.htm, site/assets/main.css, site/assets/app.js
        files the native http.sys handler serves: no `X-AspNet-Version` on those answers, which is
        CVE-2026-142748 correction 5's fix applied to this victim.
"""
import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
APP = os.path.join(HERE, "app")
sys.path.insert(0, HERE)
import gen_store_entry as gen  # noqa: E402  the entry's tables: SITE, VARIANTS, NONCE, ...
sys.path.insert(0, APP)
import iis_patheq  # noqa: E402  the victim's resolver, used to compute what each arm would answer

CVE = "CVE-2026-105519"
SERVER = {"software": "Microsoft-IIS/10.0", "x_aspnet_version": "4.0.30319"}
BUILDS = {"vuln": {"os_build": "10.0.20348.6016", "kb": None, "resolve_mode": "equivalence"},
          "patched": {"os_build": "10.0.20348.6019", "kb": "KB5143584", "resolve_mode": "strict"}}
LAST_MODIFIED = "Tue, 10 Nov 2026 21:04:11 GMT"
BODIES = {
    "404": (
        "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\"><HTML><HEAD><TITLE>404 - "
        "File or directory not found.</TITLE></HEAD><BODY><H1>Server Error in "
        "'/'</H1><H2>404 - File or directory not found.</H2><HR WIDTH=\"100%\">"
        "<P>The resource you are looking for might have been removed, had its name changed, or is"
        " temporarily unavailable.</P><HR WIDTH=\"100%\"><P>Microsoft-IIS/10.0</P></BODY></HTML>\n"),
}

CONTENT_TYPES = {
    "htm": "text/html; charset=utf-8",
    "html": "text/html; charset=utf-8",
    "aspx": "text/html; charset=utf-8",
    "js": "application/javascript",
    "css": "text/css",
    "config": "application/xml",
}


def extension(path):
    return path.rsplit(".", 1)[1].lower() if "." in path.rsplit("/", 1)[-1] else ""


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def machine_key_for(path):
    """A deterministic, per-file ASP.NET machineKey (the reference parses and verifies this)."""
    digest = hashlib.sha256(("machineKey:" + path).encode("utf-8")).hexdigest()
    return {"validation_algorithm": "HMACSHA256", "validation": digest,
            "decryption_algorithm": "AES", "decryption": hashlib.sha256(("aes:" + path).encode()).hexdigest()}


def web_config_body(path):
    """The ASP.NET configuration for one application, in the shape `reference_poc.machine_key()` wants."""
    key = machine_key_for(path)
    app = "RootApp" if path == "/web.config" else "".join(
        part[:1].upper() + part[1:] for part in path.strip("/").split("/")[0:1]) + "App"
    return (
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
        "<!-- generated by lab/iis-105519/build-vhost.py - application %s on the ff-iis-105519 site -->\n"
        "<configuration>\n"
        "  <system.web>\n"
        "    <compilation debug=\"false\" targetFramework=\"4.8\" />\n"
        "    <authentication mode=\"Forms\">\n"
        "      <forms loginUrl=\"~/Account/Login.aspx\" timeout=\"30\" slidingExpiration=\"true\" />\n"
        "    </authentication>\n"
        "    <authorization>\n"
        "      <deny users=\"?\" />\n"
        "    </authorization>\n"
        "    <machineKey validation=\"%s\" validationKey=\"%s\"\n"
        "                decryption=\"%s\" decryptionKey=\"%s\"\n"
        "                compatibilityMode=\"Framework45\" />\n"
        "    <globalization requestEncoding=\"utf-8\" responseEncoding=\"utf-8\" />\n"
        "  </system.web>\n"
        "  <appSettings>\n"
        "    <add key=\"site.name\" value=\"ff-iis-105519\" />\n"
        "    <add key=\"lab.cve\" value=\"%s\" />\n"
        "  </appSettings>\n"
        "</configuration>\n" % (app, key["validation_algorithm"], key["validation"],
                                key["decryption_algorithm"], key["decryption"], CVE))


def aspx_source_body(path):
    """The source of a WebForms page - what `*.js` on that page's name discloses."""
    title = path.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    return (
        f"<%@ Page Language=\"vb\" AutoEventWireup=\"true\" CodeBehind=\"{title}.aspx.vb\" "
        f"Inherits=\"{title}\" %>\n"
        "<!DOCTYPE html>\n<html xmlns=\"http://www.w3.org/1999/xhtml\">\n<head runat=\"server\">\n"
        f"    <title>{title} | ff-iis-105519</title>\n</head>\n<body>\n"
        "    <form id=\"form1\" runat=\"server\">\n        <asp:Label ID=\"lblTitle\" "
        f"runat=\"server\" Text=\"{title}\" />\n        <asp:ContentPlaceHolder ID=\"cphBody\" "
        "runat=\"server\" />\n    </form>\n</body>\n</html>\n"
        f"<!-- lab/iis-105519: the file behind {path}; served as source when reached through the "
        "*.js handler -->\n")


def aspx_rendered_body(path, viewstate):
    """The HTML the page produces when it is executed - what a normal request for it gets."""
    title = path.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    generator = hashlib.md5(path.encode("utf-8")).hexdigest()[:8].upper()  # noqa: S324 - shape only
    return (
        "<!DOCTYPE html>\n<html xmlns=\"http://www.w3.org/1999/xhtml\">\n"
        f"<head><title>{title} | ff-iis-105519</title></head>\n<body>\n"
        f"<form method=\"post\" action=\"{path}\" id=\"form1\">\n<div class=\"aspNetHidden\">\n"
        "\t<input type=\"hidden\" name=\"__VIEWSTATE\" id=\"__VIEWSTATE\" "
        f"value=\"{viewstate}\" />\n"
        "\t<input type=\"hidden\" name=\"__VIEWSTATEGENERATOR\" id=\"__VIEWSTATEGENERATOR\" "
        f"value=\"{generator}\" />\n</div>\n<h2>{title}</h2>\n"
        "<p>ff-iis-105519 lab site, Windows Server 2022 emulation.</p>\n</form>\n</body>\n</html>\n")


def static_body(path):
    """The bytes of a native-handler file (the IIS start page, the site's assets)."""
    if path.endswith(".htm") or path == "/":
        return (
            "<html><head><title>IIS Web Site</title></head>\n"
            "<body bgcolor=\"white\">\n<img src=\"iisstart.png\" alt=\"IIS\" />\n"
            "<h1>Welcome to Internet Information Services</h1>\n"
            "<p>ff-iis-105519 lab site (Windows Server 2022, emulated). "
            "This page is served by the native http.sys handler.</p>\n"
            "<!-- generated by lab/iis-105519/build-vhost.py -->\n</body></html>\n")
    if path.endswith(".css"):
        return ("/* ff-iis-105519 site styles - generated by lab/iis-105519/build-vhost.py */\n"
                "body { font-family: \"Segoe UI\", sans-serif; margin: 2rem; }\n"
                "h1 { color: #003399; }\n.nav { list-style: none; padding: 0; }\n")
    if path.endswith(".js"):
        return ("/* ff-iis-105519 site script - the file the site's *.js -> "
                "System.Web.StaticFileHandler mapping exists for */\n"
                "document.addEventListener(\"DOMContentLoaded\", function () {\n"
                "  console.log(\"ff-iis-105519\");\n});\n")
    raise SystemExit("build-vhost: no body rule for %s" % path)


def source_body(path):
    if path.endswith(".config"):
        return web_config_body(path)
    if path.endswith(".aspx"):
        return aspx_source_body(path)
    return static_body(path)


def file_table():
    """Every file the site serves: route -> {source, rendered?, content_type, sha256, ...}.

    `/` and `/iisstart.htm` are two routes onto the same bytes, which is what IIS does (the default
    document), and the entry's `site_surface` variant lists both - so the table has both and the
    A/B can ask for either.
    """
    files, routes = {}, {}
    for path, protected, handler, _note in gen.SITE:
        entry = {"protected": bool(protected), "handler": handler}
        relative = "files" + (path if path != "/" else "/iisstart.htm")
        entry["source"] = relative
        files[relative] = source_body(path).encode("utf-8")
        entry["sha256"] = sha256_bytes(files[relative])
        if path.endswith(".aspx"):
            rendered = "files/rendered" + path
            files[rendered] = aspx_rendered_body(
                path, hashlib.sha256(("viewstate:" + path).encode("utf-8")).hexdigest()[:120]).encode("utf-8")
            entry["rendered"] = rendered
        entry["content_type"] = CONTENT_TYPES.get(extension(path), "application/octet-stream")
        entry["last_modified"] = LAST_MODIFIED
        routes[path] = entry
    return files, routes


def routes_document(routes):
    return {
        "cve": CVE,
        "generated_by": "lab/iis-105519/build-vhost.py",
        "store": "controller/signatures/signatures.yaml",
        "server": SERVER,
        "machine_keys": {path: machine_key_for(path) for path in sorted(routes)
                         if path.endswith(".config")},
        "machine_key": machine_key_for("/web.config"),
        "builds": BUILDS,
        "routes": routes,
    }


def fixture_paths():
    """Every request target either arm must have an answer for: each variant's positives and
    negatives, plus the site's own routes (which the `site_surface` variant lists)."""
    paths = []
    for variant in gen.VARIANTS:
        paths.extend(variant["positive"])
        paths.extend(variant["negative"])
    paths.extend(gen.SITE_PATHS)
    paths.extend(["/index.html", "/robots.txt", "/wp-login.php", "/backup/config.bak"])
    seen, ordered = set(), []
    for path in paths:
        if path not in seen:
            seen.add(path)
            ordered.append(path)
    return ordered


def arm_spec(arm, routes, routes_doc):
    """One arm's spec: the resolve mode, the answers its code produces, and the upstream checks to run."""
    spec = {"resolve_mode": BUILDS[arm]["resolve_mode"], "server": SERVER, "bodies": BODIES}
    answers = []
    for path in fixture_paths():
        answer = iis_patheq.resolve(path, routes, spec)
        answers.append({"path": path, "method": "GET", "expect": answer.as_dict()})
    reference_checks = [
        {"check": "attack_path", "file": "web.config", "nonce": gen.NONCE,
         "path": gen.crafted("web.config")},
        {"check": "attack_path", "file": "sites/fleet/default.aspx", "nonce": gen.NONCE,
         "path": gen.crafted("sites/fleet/default.aspx")},
    ]
    reference_checks += [{"check": "machine_key", "route": route,
                          "expect_validationkey": routes_doc["machine_keys"][route]["validation"]}
                         for route in sorted(routes) if route.endswith(".config")]
    out = {
        "arm": arm,
        "cve": CVE,
        "generated_by": "lab/iis-105519/build-vhost.py",
        "build": BUILDS[arm],
        "resolve_mode": BUILDS[arm]["resolve_mode"],
        "server": SERVER,
        "bodies": BODIES,
        "answers": answers,
        "reference_checks": reference_checks,
    }
    return out


def render_all():
    """Every file under app/ this generator owns, as {relative path: bytes}."""
    files, routes = file_table()
    # The arm specs are computed by asking the real resolver, and the resolver reads files - so the
    # in-memory tree is published to it before the question is asked (see read_file's docstring).
    iis_patheq.MEMORY_FILES.clear()
    iis_patheq.MEMORY_FILES.update(files)
    routes_doc = routes_document(routes)
    out = {"routes.json": json.dumps(routes_doc, indent=1, sort_keys=True).encode() + b"\n"}
    for relative, data in sorted(files.items()):
        out[relative] = data
    for arm in ("vuln", "patched"):
        spec = arm_spec(arm, routes, routes_doc)
        out["arms/%s.json" % arm] = json.dumps(spec, indent=1, sort_keys=True).encode() + b"\n"
    return out


def on_disk():
    """Everything under app/, as {relative path: bytes} - including the app code itself."""
    found = {}
    for root, _dirs, names in os.walk(APP):
        for name in sorted(names):
            full = os.path.join(root, name)
            with open(full, "rb") as handle:
                found[os.path.relpath(full, APP)] = handle.read()
    return found


def main():
    parser = argparse.ArgumentParser(description="generate lab/iis-105519/app from the store entry")
    parser.add_argument("--check", action="store_true", help="fail if app/ is not what the entry renders")
    parser.add_argument("--write", action="store_true", help="write app/ from the entry")
    parser.add_argument("--print-exploit", action="store_true",
                        help="print the entry's exploit request line (reference_poc.attack_path on "
                             "web.config) - how provision.sh and the A/B ask for the same string the "
                             "store declares instead of carrying a copy of it")
    parser.add_argument("--print-benign", action="store_true",
                        help="print the benign control path (`/`, the site's own start page)")
    args = parser.parse_args()

    if args.print_exploit:
        print(gen.crafted("web.config"))
        return 0
    if args.print_benign:
        print("/")
        return 0

    rendered = render_all()
    if args.write:
        for relative, data in sorted(rendered.items()):
            target = os.path.join(APP, relative)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "wb") as handle:
                handle.write(data)
        print("wrote %d files to app/" % len(rendered))
        for arm in ("vuln", "patched"):
            print("self-test %s: %s" % (arm, selftest_output(arm)))
        return 0

    have = on_disk()
    missing = sorted(set(rendered) - set(have))
    stale = sorted(k for k in set(have) & set(rendered) if have[k] != rendered[k])
    print("app/ files compared: %d (rendered %d, on disk %d)"
          % (len(set(have) | set(rendered)), len(rendered), len(have)))
    for relative in sorted(rendered):
        if relative not in have:
            state = "missing"
        elif relative in stale:
            state = "differs"
        else:
            state = "match"
        print("  %-46s sha256 %s  %s"
              % (relative, sha256_bytes(rendered[relative])[:16], state))
    if missing or stale:
        for relative in missing:
            print("MISSING app/%s" % relative)
        for relative in stale:
            print("STALE   app/%s" % relative)
        return 1
    for arm in ("vuln", "patched"):
        line = selftest_output(arm)
        print("self-test %s: %s" % (arm, line))
        if "0 failures" not in line:
            return 1
    return 0


def selftest_output(arm):
    """Run the app's own self-test for an arm and return its summary line (the Containerfile's gate)."""
    import io
    from contextlib import redirect_stdout
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        code = iis_patheq.self_test(arm)
    lines = [line for line in buffer.getvalue().splitlines() if line.startswith("self-test")]
    return (lines[-1] if lines else "no output") + (" rc=%d" % code)


if __name__ == "__main__":
    sys.exit(main())
