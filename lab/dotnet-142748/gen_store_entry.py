#!/usr/bin/env python3
"""Build and validate the CVE-2026-142748 store entry from the reference PoC's own literals.

Why a generator and not a hand-written block:

* every URI in the entry has to be a string the reference tool can actually send, and the reference
  tool builds its path from constants (`_UNIVERSAL_BODY`, `WINSXS_DIRS`, `path_universal()`);
  retyping a 380-character path by hand is how a fixture ends up matching the regex but not the
  exploit;
* `lab/dotnet-142748/build-vhost.py` renders the victim's nginx locations out of the *same* store
  entry (63030's rule - the entry and the vhost have to be one list, or the vhost serves paths the
  entry does not claim and the entry claims paths the vhost does not answer), so the entry is the
  source of truth for both consumers;
* the regexes get checked before the file is touched (the same check
  `tests/unit/test_signatures.py` runs), so a typo fails here instead of in `bin/check.sh --all`.

Usage:  python3 lab/dotnet-142748/gen_store_entry.py [--write]
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")
sys.path.insert(0, HERE)
import reference_poc as poc  # noqa: E402  (vendored upstream PoC, see its header)

CVE = "CVE-2026-142748"
NONCE = "1a2b3c4d"                       # the reference PoC's default is random; fixtures pin one
APP_PREFIXES = ("", "/sites/fleet", "/docs")
# One directory per affected .NET Framework line and architecture, from WINSXS_DIRS: the four x86
# lines the two .NET Framework victims in lab/manifest.json stand for, plus the amd64/arm64
# spellings of the two builds whose non-x86 copies the reference names. The remaining 38 spellings
# the reference lists stay covered by V1's regex, which matches any `*aspnet*` directory name.
LAB_DIRS = (
    # One path per line, the .NET build each directory belongs to on the line above it: ruff's
    # 120-column limit rules, and the comment is a fact the fixture list is read for.
    # 4.6.2 x86
    "/Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.10608.17020_none_6659cc18553657c6/default.aspx",
    # 4.7 x86
    "/Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14320.17035_none_b49003d23d027f4f/default.aspx",
    # 4.7.2 x86
    "/Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_ed855a5f1b45acc8/default.aspx",
    # 4.8 x86 (Server 2022, the reference PoC's "lab tested" directory)
    "/Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_ef6ed2fb18694515/default.aspx",
    # 4.8 amd64, the same build on the other architecture
    "/Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_a7c19c2403ed1c0f/default.aspx",
    # 4.8.1 x86 (Server 2025 / Windows 11)
    "/Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_f151494915932ca3/default.aspx",
)
LAB_DIR_NAMES = tuple(d.split("/")[3] for d in LAB_DIRS)

for name in LAB_DIR_NAMES:
    assert name in poc.WINSXS_DIRS, "lab directory %s is not in the reference list" % name

# --- variant 1: the file the CVE compiles, in every path spelling that reaches it ----------------
# The carrier is `aspnet_webadmin`'s default.aspx in the lab's two .NET lines plus the four
# non-WinSxS roots Microsoft ships the same tool under, in both cases (Apache's REQUEST_URI is
# byte-exact, so a case-folded pair is two facts, not one - 120705's PR #63 rule).
V1_RE = (
    r'^/'
    r'(?:'
    r'[Ww][Ii][Nn][Dd][Oo][Ww][Ss]/[Ww][Ii][Nn][Ss][Xx][Ss]/[A-Za-z0-9._~-]*[Aa][Ss][Pp][Nn][Ee][Tt][A-Za-z0-9._~-]*'
    r'|[Aa][Ss][Pp][Nn][Ee][Tt][A-Za-z0-9._~-]*'
    r'|[Dd][Ee][Ff][Aa][Uu][Ll][Tt][Pp][Aa][Gg][Ee][Ss]'
    r')(?:/[A-Za-z0-9._~-]+)*/[Dd]efault\.[Aa][Ss][Pp][Xx](?:[/\\.][A-Za-z0-9._~/\\-]*)?(?:\?.*)?$'
)


def v1_fixtures():
    positive = ["/Windows/WinSxS/%s/default.aspx" % d for d in poc.WINSXS_DIRS]
    positive += [
        "/aspnet_webadmin/default.aspx",
        "/ASPNET_WEBADMIN/Default.ASPX",
        "/aspnet_webframework/default.aspx",
        "/ASPNET_WebFramework/Default.aspx",
        "/aspnetwebadministration/default.aspx",
        "/ASPNET_WebAdministration/Default.aspx",
        "/aspnet_client/system_web/4_0_30319/default.aspx",
        "/ASPNET_Client/System_Web/4_0_30319/Default.aspx",
        "/defaultpages/default.aspx",
        "/DefaultPages/Default.aspx",
    ]
    # The folded spelling of the six directories the lab pair answers (the two .NET lines each ship
    # an x86 and an amd64 copy, which is why the reference calls the x86 name a fallback on 64-bit).
    positive += [d.lower() for d in LAB_DIRS]
    negative = [
        "/",
        "/index.html",
        "/default.htm",
        "/site/assets/main.css",
        "/aspnet_client/system_web/4_0_30319/web.config",
        "/ASPNET_Client/System_Web/4_0_30319/Web.Config",
        "/Windows/WinSxS/x86_microsoft-windows-shell32_31bf3856ad364e35_6.3.9600.16384_none_1234567890abcdef/app.ico",
        LAB_DIRS[3].replace("default.aspx", "web.config"),
        LAB_DIRS[3].replace("default.aspx", "default.asax"),       # .asax is a different file type
        "/sites/fleet/SitePages/Home.aspx",
        "/_layouts/15/start.aspx",
        "/a%22b.aspx",                                              # a quoted name: variant 3's surface
    ]
    return positive, negative


# --- variant 2: the exploit request - a cookieless token carrying the injected source -------------
V2_RE = (
    r'^(?:[A-Za-z0-9._~/-]*/)?(?:\(X\(A\)\)|\([Ss]\([0-9A-Fa-f]{8}\)\))[/:]'
    r'[^\?]*(?:%22|%2522|"|%[Ee]2%80%9[CcDd]|%[Ee]2%80%[Aa]8)[^\?]*(?:\?.*)?$'
)


def v2_fixtures():
    positive = []
    for prefix in APP_PREFIXES:
        for directory in LAB_DIR_NAMES[:4]:
            positive.append(prefix + poc.path_universal(directory, NONCE))
    positive += [
        "/defaultpages/(S(a1b2c3d4))/a%22b.aspx",
        "/defaultpages/(S(deadbeef))/a%22b.aspx",
        "/defaultpages/(s(a1b2c3d4))/a%22b.aspx",                   # the folded spelling
        '/defaultpages/(S(a1b2c3d4))/a"b.aspx',
    ]
    negative = [
        "/",
        "/default.aspx",
        "/aspnet_webadmin/default.aspx",
        "/a%22b.aspx",                                               # no token: variant 3's surface
        LAB_DIRS[3],
        "/defaultpages/(S(a1b2c3d4))/web.config",                    # a .config, not the page
        "/defaultpages/(Z(A))/a%22b.aspx",                           # not a cookieless token shape
        "/defaultpages/S(A)/a%22b.aspx",                             # unbalanced parentheses
        "/sites/fleet/SitePages/Home.aspx",
    ]
    return positive, negative


# --- variant 3: any .aspx whose file name carries a quote or a line separator ---------------------
MARKER = r'(?:%22|%2522|"|%[Ee]2%80%9[CcDd]|%[Ee]2%80%[Aa]8)'
STEM = r'[A-Za-z0-9._~%-]*'
# The quote sits inside the file name (`a%22b.aspx`) or straight after the extension
# (`/a.aspx%22`, which is what a DCS-compressed request looks like on the wire). A bare
# `/default.aspx` and `/main.css%22` are the two shapes that must not match: only .aspx
# reaches the compiler that the CVE needs.
V3_RE = (
    r'^(?:'
    + r'[A-Za-z0-9._~%/-]*' + MARKER + STEM + r'\.[Aa][Ss][Pp][Xx]'
    + r'|'
    + r'[A-Za-z0-9._~%/-]*\.[Aa][Ss][Pp][Xx]' + MARKER
    + r')(?:[/\\.][A-Za-z0-9._~/\\-]*)?(?:\?.*)?$'
)


def v3_fixtures():
    positive = [
        "/a%22b.aspx", '/a"b.aspx', "/a%2522b.aspx", "/a%E2%80%9Cb.aspx", "/a%E2%80%9Db.aspx",
        "/a%e2%80%9cb.aspx", "/a%e2%80%9db.aspx", "/a%E2%80%9C%E2%80%A8b.aspx",
        "/%E2%80%9C.aspx", "/%E2%80%9D.aspx", "/%E2%80%A8.aspx", "/%e2%80%9d.aspx",
        "/defaultpages/a%E2%80%9Db.aspx", "/DefaultPages/A%E2%80%9Db.aspx", "/AAAA%E2%80%9D.aspx",
        "/a%E2%80%9Db.aspx?x=1", "/a.aspx%22", '/a.aspx"', "/a.aspx%2522",
        "/Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.10608.17020_none_6659cc18553657c6/default.aspx%22",
    ]
    negative = [
        "/", "/default.aspx", "/index.html", "/site/assets/main.css", "/main.css%22",
        "/aspnet_client/system_web/4_0_30319/web.config",
        LAB_DIRS[3],
        "/sites/fleet/SitePages/Home.aspx",
        "/a_b.aspx", "/a%20b.aspx", "/aspnet_webadmin/default.aspx",
        "/defaultpages/(S(a1b2c3d4))/a%22b.aspx",                    # variant 2's, matched there
    ]
    return positive, negative


VARIANTS = (
    ("aspnet_webadmin_vb_page", V1_RE, v1_fixtures, "[2]", (
        "The carrier: the file the CVE compiles, in every path spelling that reaches it. The 46",
        "WinSxS directory names come from the reference PoC's list (the file version inside the name",
        "is what its FIXED_BUILDS table compares against); the four non-WinSxS roots are the same",
        "tool shipped under other names, each in both casings, because Apache's REQUEST_URI is",
        "byte-exact and a case-folded pair is two facts (120705's PR #63 rule).",
        "",
        "tier 2 only, deliberately: on a patched host this file exists and is served, so claiming it",
        "inline would answer a legitimate request with a deception (87887's .aspx/.ashx lesson). The",
        "lab answers it from disk on both arms; the detection is the log line, not the block.",
    )),
    ("cookieless_vb_injection", V2_RE, v2_fixtures, "[1, 2]", (
        "The request: a cookieless session token - `(X(A))` or `(S<'8 hex'>)` - carrying the injected",
        "VB source between the token and the carrier path. The token is what makes the payload",
        "survive: ASP.NET honours a path token in place of a cookie, so the injected name is the page",
        "it resolves. `/sites/fleet/` and `/docs/` are the same request under an application path,",
        "the way CVE-2026-130196 declares `/sites/fleet/_trust/default.aspx` next to the root form.",
        "",
        "The negative set is the part that took the work: `(Z(A))` and `S(A)` are not token shapes,",
        "`/defaultpages/(S(a1b2c3d4))/web.config` is a config file (no compiler, so the marker is",
        "absent - the reference's own false-positive control), and the bare carrier path has no",
        "token in it at all.",
    )),
    ("quoted_aspx_filename", V3_RE, v3_fixtures, "[1, 3]", (
        "The general rule, published by Akamai for this CVE and wider than the PoC: any .aspx whose",
        "file name carries a quote (raw, `%22`, or double-encoded `%2522`) or one of the Unicode",
        "marks the injection needs (U+201C, U+201D, U+2028), before the extension or right after it",
        "(`/a.aspx\"` is what a DCS-compressed request looks like on the wire).",
        "",
        "tier 1 because it is cheap and nothing legitimate asks for it; tier 3 as well because it is",
        "a superset of variant 2 and the candidate for the nftables set if the fingerprint churns.",
        "/main.css%22 is served by both arms and claimed by neither: only .aspx reaches a compiler.",
    )),
)


def q(value):
    """YAML-quote one URI as a single-quoted scalar (internal apostrophes doubled).

    Double quotes would need every backslash in `/a.aspx%22\\..\\..` escaped, and the store's own
    entries (CVE-2026-139934, CVE-2026-130196) are written that way for the same reason.
    """
    return "'%s'" % value.replace("'", "''")


def entry_text():
    lines = []
    add = lines.append
    for line in open(os.path.join(HERE, "entry-header.yml")).read().splitlines():
        add(line)
    for name, regex, builder, tier, comment in VARIANTS:
        positive, negative = builder()
        add("")
        add("      # " + "-" * 74)
        add("      - name: %s" % name)
        for line in comment:
            add("        # %s" % line.rstrip())
        add("        tier: %s" % tier)
        add("        match:")
        # Every pattern in the store is a single-quoted scalar (all 26 on main are, and
        # tests/unit/test_render_rules.py:266 extracts with `uri_regex:\s*\"?([^\"'\n]+)\"?`, which is
        # written for that format). This line used to quote only when the pattern contained a `'`, so
        # our three bare scalars became the only entries whose real pattern the rule ever looked at -
        # and it was right to look: v2 and v3 carry a raw `"`, which truncates the capture
        # (`^(?:[A-Za-z0-9._~%/-]*(?:%22|%2522|`) and the remainder fails to compile, and v1 is 297
        # characters, over the 256-char ceiling bin/render-signature-rules.py:92 states. Quote always;
        # double an embedded `'`, which is YAML's own escape in that context.
        add("          uri_regex: '%s'" % regex.replace("'", "''"))
        prefixes = sorted(set(positive))
        add("        # bin/render-gateway-detection.py:188 requires every declared prefix to be a")
        add("        # literal prefix of a positive fixture of this variant, so the list is the")
        add("        # fixture list, deduplicated and sorted (the way CVE-2026-139934's reads).")
        add("        gateway_prefixes:")
        for prefix in prefixes:
            add("          - %s" % q(prefix))
        add("        response_profile: slow_404_app_shaped")
        add("        verdict_to_report: vulnerable")
        if name != "aspnet_webadmin_vb_page":
            add("        inline_deception:")
            add("          verdict: vulnerable")
            add("          ttl: 604800")
        add("        tests:")
        add("          negative:")
        for value in negative:
            add("            - %s" % q(value))
        add("          positive:")
        for value in positive:
            add("            - %s" % q(value))
    return "\n".join(lines).rstrip() + "\n"


def main():
    bad = 0
    for name, regex, builder, _tier, _comment in VARIANTS:
        try:
            compiled = re.compile(regex)
        except re.error as exc:
            print("UNCOMPILABLE %s: %s" % (name, exc))
            return 1
        positive, negative = builder()
        for value in positive:
            if compiled.fullmatch(value) is None:
                bad += 1
                print("MISS positive %s: %s" % (name, value[:110]))
        for value in negative:
            if compiled.fullmatch(value) is not None:
                bad += 1
                print("MISS negative %s: %s" % (name, value[:110]))
        print("%-24s %2d positive, %2d negative" % (name, len(positive), len(negative)))
    if bad:
        return 1
    text = entry_text()
    if "--write" not in sys.argv:
        print("\n--- would write %d bytes (use --write) ---" % len(text))
        print("\n".join(text.splitlines()[:12]))
        return 0
    with open(STORE, "a") as handle:
        handle.write("\n" + text)
    print("appended %d bytes to %s" % (len(text), STORE))
    return 0


if __name__ == "__main__":
    sys.exit(main())
