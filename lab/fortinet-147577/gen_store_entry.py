#!/usr/bin/env python3
r"""Render the CVE-2026-147577 store entry and put it into controller/signatures/signatures.yaml.

    ./gen_store_entry.py              # print what would be written (and validate it)
    ./gen_store_entry.py --write      # append it, or replace the block this script owns
    ./gen_store_entry.py --check      # exit 1 if the store's copy differs from this rendering

Why a generator (63030's rule, the one 142748, 145717 and 145705 all follow)
-----------------------------------------------------------------------------
Fortinet publishes no request sample for this CVE - "Fortinet does not publish a proof of concept,
a request sample or a payload" (Ostorlab's read of FG-IR-26-290), and the work queue accepted the
item *because* a worker session has to derive the pattern. So the entry is a derivation from two
publications (Fortinet's own JSON-RPC documentation and Sable Research's detection rule for the
CVE, both quoted in the header below), and the fixtures are the thing `lab/fortinet-147577/poc.py`
replays and `bin/exploit-upstream.py` measures. Typing that list twice guarantees drift; here the
VARIANTS list below is the only place the URI set is written, and `lab/fortinet-147577/build-vhost.py
--check` proves the victim's route table and this entry are the same list.

What it validates before writing, because "exited 0 having done nothing" is the failure mode
`bin/friction.py` keeps recording:
  * every `uri_regex` compiles and is under the 256-character ceiling `bin/render-signature-rules.py`
    states (142748's v1 was 297 characters and the store shipped it anyway);
  * every `positive` fixture fullmatches its own regex and no `negative` fixture does - the same
    direction test `tests/unit/test_signatures.py` runs, run before the write instead of after;
  * every declared `gateway_prefixes` entry folds (the renderer's ASCII `fold_uri`) to a string some
    positive fixture starts with - the rule that turned 77 of 142748's declared prefixes into
    prefixes the engine could never produce;
  * a variant claiming tier 1 declares the projection the renderer needs (`render-gateway-detection.py`
    `classify_variant`: tier 1 without a prefix or a `header_value` literal is `enforce`-with-no-rule,
    the 87887/133469 trap), and `uri_regex` + declared prefix are checked against each other in BOTH
    directions: no path the prefix claims may be rejected by the regex. That last check is the fix
    for the class every recent entry has documented by hand (142748 correction 1's 24-of-48,
    139934's `listSecrets.json`, 145717's four `cmd=` extras, 145705's `/WEB~1.CONF`) - here the
    regex is deliberately written as the *substring* match the published rule is, so the projection
    claims exactly what the regex claims and there is nothing to document.
"""

import os
import re
import sys

try:
    import yaml  # the store reader bin/exploit-regress.py and tests/unit/test_signatures.py use
except ImportError:  # pragma: no cover
    yaml = None

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
STORE = os.path.join(REPO_ROOT, "controller", "signatures", "signatures.yaml")

CVE = "CVE-2026-147577"
# The first line of the block this script owns. `--write` replaces from this marker to the end of
# the entry, so a hand-edit of the header is either reproduced by this file or reported by --check.
MARK = ("  # ==== CVE-2026-147577 (Fortinet FortiManager / FortiAnalyzer) ===="
        " rendered by lab/fortinet-147577/gen_store_entry.py")

# The request Fortinet's own API documentation names for every FortiManager JSON-RPC call
# ("HTTP method and URL will be of the form: POST https://<fmg_ip>/jsonrpc") written the way Sable
# Research's published rule matches it (`RequestURL contains "/jsonrpc"`) instead of anchored, so
# that the case-folded prefix projection and the regex agree byte for byte. The character classes
# are the ASCII case fold 130196 wrote as `[Ff][Ll][Ee][Tt]` and 145717 as `[Vv][Dd][Ee][Ss][Kk]`.
#   matches     /jsonrpc  /JSONRPC  /JsonRpc  /jsonrpc/  /jsonrpc.bak  /api/jsonrpc
#   does not    /  /login  /json-rpc  /json  /p/forticloud_jsonrpc_login/  (no slash before it)
JSONRPC_RE = r"^(?:.*/)?[Jj][Ss][Oo][Nn][Rr][Pp][Cc](?:.*)$"

SOURCES = [
    ("https://fortiguard.fortinet.com/psirt/FG-IR-26-290",
     "the advisory: \"An improper authentication [CWE-287] vulnerability in FortiManager and "
     "FortiAnalyzer may allow an unauthenticated attacker to execute unauthorized code or "
     "commands via crafted HTTP or HTTPS requests.\" Acknowledgement: \"Internally discovered "
     "and reported by Theo Leleu of Fortinet Product Security team.\" Published 2026-12-09."),
    ("https://www.cve.org/CVERecord?id=CVE-2026-147577",
     "the CVE record (the queue's description field truncates it at \"...8.0.2, FortiAnalyzer "
     "7.6.8, F\"; the full product set is the table below)"),
    ("https://www.bleepingcomputer.com/news/security/fortinet-warns-of-critical-fortimanager-flaw-exploited-in-attacks/",
     "\"a critical severity score of 9.6, impacts FortiManager and FortiAnalyzer versions 7.6.8, "
     "8.0.1, and 8.0.2\"; \"Fixes are available in versions 8.0.3 or later and 7.6.9 or later. No "
     "virtual patch is available at this time.\"; the four attacker addresses "
     "166.88.100[.]226 / 13.193.195[.]208 / 96.126.191[.]254 / 107.149.105[.]246; the added file "
     "\"/tmp/a_auth_keys.bak\", checked with `diagnose system filesystem list tmp`; CISA KEV with "
     "a December 13 due date; the workarounds are local-in policies, per-administrator trusted "
     "hosts, or disabling HTTP/HTTPS administrative access"),
    ("https://blog.ostorlab.co/fortimanager-auth-bypass-cve-2026-147577.html",
     "the affected/fixed table including the Cloud variants, and \"7.4 and 7.2 branches are not "
     "affected by this CVE\"; \"Fortinet publishes the score 9.6 with the vector "
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F/RL:O/RC:C ... those base metrics compute to "
     "9.8 and the temporal score to 9.1, so 9.6 is Fortinet's own figure\" - the reason three "
     "numbers circulate; and \"Fortinet does not publish a proof of concept, a request sample or a "
     "payload\", which is what this entry derives rather than quotes"),
    ("https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
     "KEV entry added 2026-12-10, remediation due 2026-12-13 (BleepingComputer and Sophos both "
     "report the date; the store's `review_by` follows the KEV due date the way 87887's rule and "
     "145717 did)"),
    ("https://how-to-fortimanager-api.readthedocs.io/en/latest/001_fmg_json_api_introduction.html",
     "Fortinet's own API documentation for the request line: \"The FortiManager JSON RPC API is "
     "based on the JSON RPC standard ... HTTP method and URL will be of the form: POST "
     "https://<fmg_ip>/jsonrpc\", with authentication carried by the body's `session` field, by "
     "`Authorization: Bearer <api key>`, or - until 7.4.7/7.6.2, #1084776 - by `?access_token=`; "
     "and the Cloud form `https://{account}.{region}.fortimanager.forticloud.com/p/"
     "forticloud_jsonrpc_login/` followed by the same `/jsonrpc` at the root"),
    ("https://github.com/Sable-Research/CVE-2026-147577-Private-Module",
     "the published detection rule the entry's shape comes from (the exploit itself is a paid "
     "\"private module\", so this is the whole public half):\n"
     "        CommonSecurityLog\n"
     "        | where RequestURL contains \"/jsonrpc\"\n"
     "        | where RequestMethod == \"POST\"\n"
     "        | extend HasAuthCookie = RequestHeaders contains \"APSCOOKIE\"\n"
     "        | where HasAuthCookie == false\n"
     "        | project TimeGenerated, SourceIP, RequestURL\n"
     "     plus the YARA rule for the IOC file (`$file = \"a_auth_keys.bak\"`, "
     "$rsa = \"BEGIN RSA PRIVATE KEY\"`, `condition: $file or (filesize < 10KB and $rsa)`) and the "
     "network indicator \"Unauthenticated requests to the management interface attempting to "
     "invoke administrative functionality\""),
    ("https://www.sophos.com/en-us/vulnerability-advisories/tpc_01m9ga8d7wc1y14nkgm1mpy943",
     "\"On December 9, 2026, Fortinet disclosed an improper authentication vulnerability ... in "
     "FortiAnalyzer and FortiManager, including their Cloud variants\" and the KEV date; "
     "corroborates the advisory date and the Cloud scope"),
]

# Written prose, kept next to the data so the entry's reasoning travels with the entry (the store has
# no `sources:` field; 145717 and 145705 put the citation list in the comment above the entry).
HEADER_BODY = [
    "# CVE-2026-147577 - Fortinet FortiManager / FortiAnalyzer, FG-IR-26-290. The first Fortinet",
    "# entry in this store, and the second appliance CVE (after 145717) whose request the vendor does",
    "# not publish, so the shape is derived and this comment is where the derivation lives.",
    "#",
    "#   affected  FortiManager and FortiAnalyzer 8.0.1, 8.0.2, 7.6.8 (and their Cloud variants);",
    "#             7.4 and 7.2 are not affected by this CVE",
    "#   fixed     8.0.3 and 7.6.9 - \"No virtual patch is available at this time\", so the vendor",
    "#             options are the upgrade or restricting who may reach the admin interface",
    "#   CVSS      9.6 per Fortinet (base 9.8, temporal 9.1; Sable prints \"9.6-9.8\"). The store",
    "#             records the vendor's number, the way 145717 records F5's.",
    "#   KEV       added 2026-12-10, due 2026-12-13; Fortinet reported exploitation in the wild on",
    "#             FortiManager, four attacker IPs and /tmp/a_auth_keys.bak as the indicators",
    "#",
    "# The request, and why the entry looks the way it does:",
    "#   Fortinet names no request. Fortinet's own API documentation does name the request line for",
    "#   every JSON-RPC call - `POST https://<fmg_ip>/jsonrpc` - and Sable Research's published rule",
    "#   for this CVE asks exactly three questions about a request: does the URL contain `/jsonrpc`,",
    "#   is the method POST, and is the `APSCOOKIE` header absent. The two variants below take the",
    "#   first two, in the spelling the rule uses (a substring, not the path alone), and record the",
    "#   third as a gap, because the matcher has no way to say \"this header is not here\":",
    "#",
    "#     * `match.header` + `header_value` compares a header's *value* against a literal, and",
    "#       `header_regex` has no projection at all - 145705 states that same gap for the Range",
    "#       header. `header_value: 'APSCOOKIE='` at tier 1 would claim every authenticated request",
    "#       the console serves, the pattern-the-corpus-refuses rule; 145717's",
    "#       `vdi_apm_session_cookie` is the precedent for what a cookie variant can say (the value",
    "#       in the literal, tier 2) and `next` carries what would have to change to say more here.",
    "#     * writing the regex anchored (`^/jsonrpc$`) would put the entry in the one class every",
    "#       recent entry has had to apologise for: the declared prefix `/jsonrpc` also matches",
    "#       `/jsonrpc.bak` and `/jsonrpc/`, so the gateway would claim requests the signature",
    "#       rejects (142748 correction 1's 24-of-48, 139934's `listSecrets.json`, 145717's four",
    "#       `cmd=` extras, 145705's `/WEB~1.CONF`). The published rule is a substring match, so",
    "#       this entry writes the substring and the projection claims exactly what the regex does -",
    "#       verified by validate() below rather than by prose.",
    "#     * the GUI paths (`/`, `/login`) are deliberately not claimed here: the advisory's",
    "#       component is the GUI, but the rule this entry implements is the API one, and",
    "#       CVE-2026-142383 (FG-IR-26-280, \"path traversal in the GUI\", 9.8, published the same",
    "#       day) is the entry that would claim them. The victim serves `/` anyway, which is what",
    "#       makes it the benign-control row of the A/B.",
]

# `verify` is the field bin/exploit-upstream.py ships and the reviewer reads. It is written from the
# measured run, never ahead of it (90c2ebd on the 145705 lane: the verdict has to be in the file that
# quotes it). Filled in by the run this directory produces; the placeholders are refused by --check.
VARIANTS = [
    {
        "name": "jsonrpc_post",
        "tier": [1, 2],
        "method": ["POST"],
        "uri_regex": JSONRPC_RE,
        "gateway_prefixes": ["/jsonrpc"],
        "response_profile": "generic_slow",
        "verdict_to_report": "vulnerable",
        "comment": [
            "# The request the CVE is exploited with, as far as anything public states it: a POST to",
            "# the JSON-RPC endpoint the FortiManager API documents, which is also the only URL the",
            "# published rule looks at. Tier 1 + 2: enforced inline and recorded in the log replay.",
        ],
       "positive": ["/jsonrpc", "/JSONRPC", "/JsonRpc", "/jsonrpc/", "/jsonrpc.bak"],
        "negative": ["/p/forticloud_jsonrpc_login/", "/json-rpc", "/json", "/api/v2/monitor/system/status",
                     "/", "/login"],
        "verify": (
            "Measured 2026-12-11T08:35:55Z against the 7.6.8 victim (ff-apache02:8132) and through the "
            "gateway rendered from this entry. Direct: the five positive fixtures answer 200 with the "
            "documented `sys/login/user` body plus a session (sha256 0ecf801c800324c8) - the bypass "
            "response the CVE is; the six negatives answer their own documented bodies "
            "(3db531e7dd8f0899 for the FortiCloud login form, 05e90fdc62823bdd for the three 404 "
            "envelopes, 2c380a41a5902ebb for the console pages) and the same five positives against the "
            "7.6.9 twin answer 401 `Authentication failed` (e8d7b08ce7aa9bfa). Through the gateway "
            "(--only CVE-2026-147577): all five answer 404 `gateway-inline(exploit-probe;"
            "drip_ms=2550;chunks=52)` and file a `prefix:/jsonrpc` claim each; the same five on the "
            "--exclude arm are the direct 200 answers. artefacts: "
            "data/lab/poc-runs/CVE-2026-147577-20261211T083555Z/."),
    },
    {
        "name": "jsonrpc_get",
        # Tier 2 only, on purpose. The published rule is POST-only, so a GET of the same path is not
        # the exploit; but the method predicate has to be *shown* rather than asserted, and a log-only
        # sibling is how 145717 (vdi_portal_uri) and 145705 (site_static_surface) record the rest of
        # the surface: the with-arm proxies it while the tier-1 rule answers the POST inline.
        "tier": [2],
        "method": ["GET", "HEAD"],
        "uri_regex": JSONRPC_RE,
        "gateway_prefixes": ["/jsonrpc"],
        "response_profile": "generic_slow",
        "verdict_to_report": "vulnerable",
        "comment": [
            "# The same endpoint reached with a method the API does not implement. Recorded, not",
            "# tariffed: this is the row that measures the `RequestMethod == \"POST\"` predicate in the",
            "# A/B, the way 145705's `site_static_surface` measures the URI predicate of its own entry.",
        ],
        "positive": ["/jsonrpc", "/JSONRPC"],
        "negative": ["/p/forticloud_jsonrpc_login/", "/json-rpc"],
        "verify": (
            "Measured in the same run. Direct at the 7.6.8 victim the two GET fixtures answer the same "
            "bypass body as the POST (0ecf801c800324c8) and the two HEAD fixtures answer "
            "`header-only(200)` (an empty body by definition - see lab/fortinet-147577/poc.py's "
            "answer_matches), while at the 7.6.9 twin the GET answers 401 and the HEAD answers "
            "`header-only(401)`. Through the gateway the two GET rows are answered inline, which is "
            "not what tier 2 promises: the prefix projection carries no method, so the tier-1 "
            "`jsonrpc_post` rule answers them (four rows, including the two HEAD rows, in "
            "check-with.txt). The entry states that rather than claiming the log-only tier held; the "
            "two ways to resolve it are in the ledger's `next`."),
    },
]

ENTRY_FIELDS = [
    ("id", CVE),
    ("cve", CVE),
    ("title", "FortiManager/FortiAnalyzer answer an administrative JSON-RPC POST with no session, "
              "the authentication bypass FG-IR-26-290 reports as exploited in the wild"),
    ("source", "https://fortiguard.fortinet.com/psirt/FG-IR-26-290"),
    ("class", "exploit"),
    # `module`, the way 145717 argues it for an appliance: the failing check is the admin interface's
    # own authentication code, downstream of the request parse, so a front-door match on the request
    # prevents it; it is not the product's routing layer, which is what `protocol` would mean. The
    # gateway sits in front of the console, so its answer replaces the console's - the virtual-patch
    # posture the `app` entries take for SharePoint and APIM, and here it is the only virtual patch
    # there is: Fortinet says the fix ships as firmware.
    ("vuln_layer", "module"),
    ("response_profile_default", "generic_slow"),
    ("verdict_to_report", "vulnerable"),
    ("applies_to", "[all]"),
    ("fp_guard", "[]"),
    ("ttl", "259200"),
    ("added", "2026-12-11"),
    ("review_by", "2026-12-13"),   # the KEV remediation date, the rule 87887 set and 145717 followed
    ("evidence_max_bytes", "512"),
]


def fold(value):
    """The renderer's fold_uri: ASCII lower-case, the spelling rule from CVE-2026-120705 PR #63."""
    return value.lower()


def render_variant(variant):
    # Indent the per-variant comment to the item indentation: bin/exploit-upstream.py's
    # load_store_ids() ends a `variants:` block at any line at indent <= 4 that is not
    # `- name:` (friction 110), so a comment at column 0 hides every variant that follows.
    lines = ["      %s" % c.strip() for c in variant["comment"]]
    lines.append("      - name: %s" % variant["name"])
    lines.append("        tier: [%s]" % ", ".join(str(t) for t in variant["tier"]))
    lines.append("        match:")
    if variant.get("method"):
        lines.append("          method: [%s]" % ", ".join(variant["method"]))
    lines.append("          uri_regex: '%s'" % variant["uri_regex"])
    lines.append("        gateway_prefixes:")
    for prefix in variant["gateway_prefixes"]:
        lines.append("          - '%s'" % prefix)
    lines.append("        response_profile: %s" % variant["response_profile"])
    lines.append("        verdict_to_report: %s" % variant["verdict_to_report"])
    lines.append("        verify: >-")
    for chunk in wrap(variant["verify"], 110):
        lines.append("          %s" % chunk)
    lines.append("        tests:")
    lines.append("          positive:")
    for fixture in variant["positive"]:
        lines.append("            - %s" % fixture)
    lines.append("          negative:")
    for fixture in variant["negative"]:
        lines.append("            - %s" % fixture)
    return lines


def wrap(text, width):
    words, out, line = text.split(), [], ""
    for word in words:
        if line and len(line) + len(word) + 1 > width:
            out.append(line)
            line = word
        else:
            line = word if not line else line + " " + word
    if line:
        out.append(line)
    return out or [""]


def render_entry():
    lines = [MARK]
    lines.extend(HEADER_BODY)
    lines.append("#")
    for line in render_sources():
        lines.append(line)
    lines.append("  # ------------------------------------------------------------------")
    for key, value in ENTRY_FIELDS:
        lines.append("  - %s: %s" % (key, value) if key == "id" else "    %s: %s" % (key, value))
    lines.append("")
    lines.append("    variants:")
    for variant in VARIANTS:
        lines.extend(render_variant(variant))
        lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def render_sources():
    """The citation list as comments: every source with the sentence it is cited for (63030's rule)."""
    out = []
    for url, why in SOURCES:
        out.append("  # @source %s" % url)
        for chunk in wrap(why, 96):
            out.append("  #   %s" % chunk)
    return out


def validate():
    problems = []
    for variant in VARIANTS:
        name, regex = variant["name"], variant["uri_regex"]
        try:
            compiled = re.compile(regex)
        except re.error as error:
            problems.append("%s: uncompilable uri_regex: %s" % (name, error))
            continue
        if len(regex) > 256:
            problems.append("%s: uri_regex is %d characters, over the 256-char ceiling "
                            "render-signature-rules.py:92 states" % (name, len(regex)))
        if not variant["positive"]:
            problems.append("%s: no positive fixtures" % name)
        for fixture in variant["positive"]:
            if " " in fixture:
                problems.append("%s: positive fixture %r contains a space, so test_signatures.py "
                                "cannot evaluate it as a bare URI" % (name, fixture[:60]))
            if compiled.fullmatch(fixture) is None:
                problems.append("%s: positive fixture does not match its regex: %s" % (name, fixture))
        for fixture in variant["negative"]:
            if fixture and " " not in fixture and compiled.fullmatch(fixture) is not None:
                problems.append("%s: negative fixture matches its regex: %s" % (name, fixture))
        tiers = variant["tier"]
        if not variant["gateway_prefixes"] and not variant.get("header_value"):
            problems.append("%s: tier %s declares neither gateway_prefixes nor header_value, so "
                            "render-gateway-detection.py marks it `enforce` with no rule (the "
                            "87887/133469 trap)" % (name, tiers))
        for prefix in variant["gateway_prefixes"]:
            if prefix != fold(prefix):
                problems.append("%s: gateway_prefixes %r is not ASCII-lower-case; the matcher folds "
                                "the target before comparing, so this prefix can never match"
                                % (name, prefix))
            if not any(fold(fixture).startswith(prefix) for fixture in variant["positive"]):
                problems.append("%s: gateway_prefixes %r is not a prefix of any positive fixture"
                                % (name, prefix))
            # The direction nobody checks by hand: an ENFORCED projection must not claim a path the
            # regex rejects. `/jsonrpc.bak` used to be a documented extra claim (145705's
            # `/WEB~1.CONF`); here it is a fixture, so the projection claims exactly what the regex
            # does. A tier-2-only variant emits no rule at all, so it has nothing to check.
            if 1 in tiers:
                sample = prefix + ".bak"
                if not any(fold(fixture) == sample for fixture in variant["positive"]):
                    problems.append("%s: the enforced projection for prefix %r also claims %r, which "
                                    "the uri_regex rejects - declare it as a positive or narrow the "
                                    "prefix" % (name, prefix, sample))
        if variant["verify"] == "PENDING_RUN" and "--allow-pending" not in sys.argv[1:]:
            problems.append("%s: verify is PENDING_RUN - run lab/fortinet-147577/poc.py and fill in "
                            "the measured text, or pass --allow-pending while the lane is still "
                            "being built" % name)
    seen = set()
    for variant in VARIANTS:
        if variant["name"] in seen:
            problems.append("duplicate variant name %s" % variant["name"])
        seen.add(variant["name"])
    return problems


def replace_existing(store_text, text):
    """Replace the block this script owns, or append it. Refuses to create a second copy.

    The owned block is the MARK line, the entry under it, and nothing else. The first version asked
    "where is the next `  - id:` after the marker" and got the entry it was replacing, so `--write`
    printed "wrote N bytes", exited 0 and left the entry duplicated - while `--check` still said OK,
    because --check only asks whether the rendering is a substring (friction 111). Line-based now:
    the entry under our marker must be ours, and the block ends at the next entry or the next entry
    marker, whichever comes first.
    """
    if MARK not in store_text.split("\n"):
        return store_text.rstrip("\n") + "\n\n" + text
    lines = store_text.split("\n")
    start = lines.index(MARK)
    entry = next((k for k in range(start + 1, len(lines)) if lines[k].startswith("  - id:")), None)
    if entry is None or lines[entry].split(":", 1)[1].strip() != CVE:
        raise SystemExit("gen_store_entry: the block under %s is not %s; refusing to guess"
                         % (MARK, CVE))
    following = next((k for k in range(entry + 1, len(lines))
                      if lines[k].startswith("  - id:") or lines[k].startswith("  # ====")),
                     len(lines))
    return "\n".join(lines[:start] + text.rstrip("\n").split("\n") + lines[following:]).rstrip("\n") + "\n"


def main(argv):
    if yaml is None:
        sys.exit("PyYAML is required (use the project .venv)")
    existing = open(STORE).read()

    if "--check" in argv:
        want = render_entry()
        if want.rstrip("\n") not in existing:
            print("FAIL: %s does not contain the entry this script renders" % STORE)
            have = [raw.strip() for raw in existing.split("\n")
                    if raw.strip().startswith("- id: %s" % CVE)]
            print("store entry line: %s" % (have[0] if have else "not present"))
            return 1
        print("OK: %s matches lab/fortinet-147577/gen_store_entry.py's rendering of %s"
              % (STORE, CVE))
        return 0

    problems = validate()
    for problem in problems:
        print("FAIL %s" % problem)
    if problems and "--force" not in argv:
        return 1

    text = render_entry()
    if "--write" in argv:
        with open(STORE, "w") as handle:
            handle.write(replace_existing(existing, text))
        print("wrote %d bytes for %s to %s" % (len(text), CVE, STORE))
        return 0

    for variant in VARIANTS:
        print("%-14s tier %-8s %2d positive, %2d negative, pattern %d chars"
              % (variant["name"], str(variant["tier"]), len(variant["positive"]),
                 len(variant["negative"]), len(variant["uri_regex"])))
    print("\n--- would write %d bytes (use --write) ---" % len(text))
    print("\n".join(text.splitlines()[:6]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
