#!/usr/bin/env python3
r"""Render the CVE-2026-0342 store entry and append it to controller/signatures/signatures.yaml.

    ./gen_store_entry.py                # print what would be written (and validate it)
    ./gen_store_entry.py --write        # append it to the store
    ./gen_store_entry.py --check        # exit 1 unless the store contains this rendering; prints
                                        # the store's sha256 and the rendered entry's sha256

Why a generator instead of a typed entry (63030's rule, and the reason CVE-2026-142748 has
`gen_store_entry.py` too): the entry's fixtures are the thing the A/B harness walks and the thing
`bin/exploit-upstream.py` measures, so retyping them by hand from an advisory that names no URL
guarantees a drift between what the store claims and what the victim answers. Here the two sources
of truth are files - `saml/response_signed.xml`, `saml/response_forged.xml` and the endpoint list
below, each named in `entry-header.yml` with the publication it came from - and the store entry is
their rendering.

What it validates before writing, because "exited 0 having done nothing" is this project's most
expensive failure mode:
  * every uri_regex compiles AND is under the 256-character ceiling render-signature-rules.py:92
    states (CVE-2026-142748's v1 was 297 characters and the store shipped it anyway);
  * every `positive` fixture fullmatches its own regex, and no `negative` fixture does - the same
    direction test_signatures.py runs, run *before* the write rather than after it;
  * every declared `gateway_prefixes` entry folds (render-gateway-detection.py's `fold_uri`, ASCII
    lower-case) to something a positive fixture starts with - the rule that turned 77 of 142748's
    98 declared prefixes into prefixes the engine could never produce;
  * a body_marker variant declares a match block of exactly `{body_marker}`, which is the only
    shape render-gateway-detection.py:155 projects into the policy's `body_markers` list.

What `--check` says, and why it now names two digests (friction-105)
--------------------------------------------------------------------
`--check` is a containment test over the rendered entry, and it used to answer with a word
(`OK: <store> matches ...`) and no number. The ledger entry then recorded the store hash as
"reproducible with lab/panos-0342/gen_store_entry.py --check" - a value attributed to a command
that computes no hash, and the value written down (b2057232...) was the working-tree store the A/B
had used, while the store the same release publishes (d22384df) hashes 931193e5... A command quoted
as the source of a number has to print that number, so `--check` now prints both:

  * `store_sha256` - the sha256 of the store file's bytes, which is the same definition
    render-gateway-detection.py:393 stamps into every policy it renders and bin/lab-session.py
    records in session.json, so the two tools and the ledger cannot disagree about what "the store
    hash" means (and `sha256sum controller/signatures/signatures.yaml` gives the same answer);
  * `rendered_entry_sha256` - the sha256 of the text this script renders, the way
    lab/iis-145705/gen_store_entry.py:369 hashes its own render.

Both are printed on the failing path too, so a refusal still names the store's hash instead of
leaving it to be remembered. The verdict itself is unchanged: containment of the rendered entry.
(Everything else `--check` cannot see - a store that carries the entry twice, a store whose other
entries changed - is friction-111's and lab/fortinet-147577/_selfcheck.py's problem, not this one.)
"""
import base64
import hashlib
import os
import re
import sys
import urllib.parse

try:
    import yaml  # PyYAML: the store reader bin/exploit-regress.py and tests/unit/test_signatures.py use
except ImportError:  # pragma: no cover - the venv and the system Pythons the gate runs both ship it
    yaml = None

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
# `FF_STORE` points the script at another copy of the store, which is how
# tests/unit/test_gen_store_entry.py audits a store that does not contain this entry. It deliberately
# does not read FLEET_FILTER_REPO: dispatch sets that to the main checkout, so a worktree's generator
# would then audit the main tree's store instead of the one beside it (the wall lab/apps/apim.md:193
# records), and lab scripts take their own override instead (`lab/iis-145705/build-vhost.py`'s
# FF_STAGE is the same shape).
STORE = os.environ.get("FF_STORE") or os.path.join(REPO_ROOT, "controller", "signatures",
                                                   "signatures.yaml")
HEADER = os.path.join(HERE, "entry-header.yml")
SAML_DIR = os.path.join(HERE, "saml")
CVE = "CVE-2026-0342"

sys.path.insert(0, SAML_DIR)
import sign  # noqa: E402  (lab/panos-0342/saml/sign.py - the lab's one SAML signing rule)

# One rule, one file: `saml/sign.py` states how a signature is produced, renders the two response
# documents from their template, and is what `app/panos.py`'s patched arm implements. Asking it for
# the key instead of restating it here is the fix for the drift this lane actually hit - the committed
# response_signed.xml carried a value no expression in the repo reproduces, and two copies of the
# recipe were how it happened.
IDP_KEY = sign.IDP_KEY


def saml_document(name):
    path = os.path.join(SAML_DIR, name)
    if not os.path.isfile(path):
        sys.exit("missing %s - the two SAML responses are the entry's fixtures" % path)
    rendered = sign.render(name)
    if open(path).read() != rendered:
        sys.exit("%s is stale: it does not match what saml/sign.py renders from its template "
                 "(run saml/sign.py --write before regenerating the entry)" % path)
    return path


def body_for(document, encode=True):
    """The exact `application/x-www-form-urlencoded` body an SP POST to the ACS URL with `document`."""
    raw = open(saml_document(document), "rb").read()
    value = base64.b64encode(raw).decode("ascii")
    if encode:
        value = urllib.parse.quote(value, safe="")
    return "SAMLResponse=%s&RelayState=%%2F" % value


def raw_document_body(document):
    """The same POST with the assertion left in the clear (the `curl -d 'SAMLResponse=<xml>'` shape)."""
    return "SAMLResponse=%s&RelayState=/" % open(saml_document(document)).read().strip()


# --- the path set, from the sources named in entry-header.yml -------------------------------------
# Bishop Fox's table (GP portal rewrites /SAML20/SP/ACS -> /saml/acs.esp; management interface ->
# /unauth/php/DualLogin.php) plus the documented GlobalProtect endpoints. Spelled as character
# classes so the fold the gateway applies cannot miss a spelling the vendor documents in caps
# (142748's friction-97 lesson applied at authoring time instead of at render time).
ACS_URI = r"^/[Ss][Aa][Mm][Ll]2(?:0|O|o)/[Ss][Pp]/[Aa][Cc][Ss](?:\?[^\s]*)?$"
REWRITE_URI = (r"^/(?:[Ss][Aa][Mm][Ll]/[Aa][Cc][Ss]\.[Ee][Ss][Pp]"
               r"|[Uu][Nn][Aa][Uu][Tt][Hh]/[Pp][Hh][Pp]/[Dd][Uu][Aa][Ll][Ll][Oo][Gg][Ii][Nn]\.[Pp][Hh][Pp])"
               r"(?:\?[^\s]*)?$")
GP_URI = (r"^/(?:[Gg][Ll][Oo][Bb][Aa][Ll]-[Pp][Rr][Oo][Tt][Ee][Cc][Tt]|[Ss][Ss][Ll]-[Vv][Pp][Nn])"
          r"/(?:[Pp][Rr][Ee][Ll][Oo][Gg][Ii][Nn]|[Gg][Ee][Tt][Cc][Oo][Nn][Ff][Ii][Gg]"
          r"|[Ll][Oo][Gg][Ii][Nn]|[Hh][Ii][Pp][Rr][Ee][Pp][Oo][Rr][Tt])\.[Ee][Ss][Pp](?:\?[^\s]*)?$")

SHORT_RESPONSE_B64 = base64.b64encode(b"<samlp:Response/>").decode("ascii")      # 'PHNhbWxwOlJlc3BvbnNlLz4='
SHORT_REQUEST_B64 = base64.b64encode(b"<samlp:AuthnRequest/>").decode("ascii")   # an SP-initiated request
SHORT_ASSERTION_B64 = base64.b64encode(b"<saml:Response/>").decode("ascii")

# The SAML response bodies this entry declares, each with the name the store, the victim and the PoC
# all use for it. One table, read by render_variant() (which writes them into the store) and by
# build-vhost.py (which puts the same bytes in the container), so the request the A/B sends, the
# request the entry claims and the request the victim answers are the same bytes by construction - the
# 142748 `--check`-that-compared-nothing problem solved by not having a second copy to check.
SAML_BODY_FIXTURES = (
    ("forged_encoded", body_for("response_forged.xml", encode=True)),   # the exploit's own request,
    ("forged_b64", body_for("response_forged.xml", encode=False)),      # in the three spellings an
    ("forged_raw", raw_document_body("response_forged.xml")),            # SP posts the HTTP-POST
    ("signed_encoded", body_for("response_signed.xml", encode=True)),   # binding: percent-encoded,
    ("signed_raw", raw_document_body("response_signed.xml")),            # base64, and in the clear
)

VARIANTS = (
    {
        "name": "saml_acs_endpoint",
        "tier": [1, 2],
        "match": {"method": ["GET", "POST"], "uri_regex": ACS_URI},
        "response_profile": "slow_404_app_shaped",
        "inline_deception": {"verdict": "vulnerable", "ttl": 604800},
        "comment": [
            "The SP Assertion Consumer Service URL the IdP redirects the browser back to, in every",
            "spelling the sources document (Bishop Fox's table, gp-saml-gui issue 6). GET is the",
            "redirect the client follows, POST is the HTTP-POST binding the exploit uses; the",
            "gateway's matcher folds case, so one class regex covers the 16 x 4 x 8 spellings",
            "instead of the five 130196 lists by hand.",
        ],
        "positive": [
            "/SAML20/SP/ACS",
            "/saml20/sp/acs",
            "/Saml20/Sp/Acs",
            "/SAML2O/SP/ACS",
            "/SAML20/SP/acs",
            "/sAmL20/Sp/aCs",
            "/SAML20/SP/ACS?RelayState=%2Fglobal-protect%2Fgetconfig.esp",
            "/SAML20/SP/ACS?SAMLResponse=%s" % SHORT_RESPONSE_B64,
            "/saml20/sp/acs?relaystate=%2f",
        ],
        "negative": [
            "/",
            "/index.html",
            "/SAML20/SP/Metadata",          # same directory, different endpoint (not an ACS)
            "/SAML20/SP/ACS.bak",           # 87887's `.bak` lesson, applied to this path
            "/SAML20/SP/ACS/",
            "/SAML2/SP/ACS",                # the version token is `20`, not `2`
            "/SAML200/SP/ACS",
            "/SAML20/SP",
            "/saml20/sp/acsx",
            "/saml/acs.esp",                # the rewrite target: variant saml_acs_rewrite_target
            "/unauth/php/DualLogin.php",    # the rewrite target, not the ACS URL
            "/global-protect/prelogin.esp",  # variant gp_unauthenticated_api
        ],
        "gateway_prefixes": ["/SAML20/SP/ACS", "/saml20/sp/acs", "/Saml20/Sp/Acs"],
    },
    {
        "name": "saml_response_body",
        "tier": [1],
        "match": {"body_marker": "SAMLResponse"},
        "response_profile": "slow_400",
        "inline_deception": {"verdict": "vulnerable", "ttl": 604800},
        "comment": [
            "The POST field that carries the assertion. It is the only part of a SAML response a",
            "plaintext matcher can see - the assertion is base64 inside this field, so",
            "`saml:Assertion` and `ds:SignatureValue` are invisible unless the sender left the XML",
            "in the clear, and a marker naming them would be a signature over a request the",
            "exploit does not have to send (the CVE-2026-115560 correction's rule). Both spellings",
            "are fixtures: percent-encoded, as a browser posts it, and raw, as `curl -d` posts it -",
            "142748 carries `%22` and `\"` for the same reason. The gateway's matcher is",
            "case-folded, so the lowercase `samlresponse=` also matches; only the exact-case form",
            "is a fixture here because tests/unit/test_signatures.py compares body markers",
            "case-sensitively.",
        ],
        # Filled in by `build_tests()` - the bodies come from saml/*.xml, not from a copy.
        "positive": None,
        "negative": [
            "",                                          # GET/HEAD: there is no body to mark
            "a=1&b=2",
            "SAMLRequest=%s" % SHORT_REQUEST_B64,        # the SP-initiated request, not a response
            "ca=0a4f1c9b8e2d4f6a&clientVer=610&clientos=Mac",   # /global-protect/prelogin.esp body
            "op=adminLogin&user=admin&password=Ch4ngeMe",        # /ssl-vpn/login.esp body
            "wa=wsignin1.0&wctx=rp%3A%2F%2Fsharepoint&wresult=PHNhbWw6UmVzcG9uc2UvPg==",  # 130196's body
        ],
        "gateway_prefixes": None,
    },
    {
        "name": "saml_acs_rewrite_target",
        "tier": [2],
        "match": {"method": ["GET", "POST"], "uri_regex": REWRITE_URI},
        "response_profile": "slow_404_app_shaped",
        "inline_deception": None,
        "comment": [
            "The two internal paths the appliance's own nginx server blocks rewrite the ACS URL to:",
            "/saml/acs.esp on the GlobalProtect portal (served by gpsvc) and /unauth/php/",
            "DualLogin.php on the management interface - both from Bishop Fox's table. Recorded and",
            "not enforced: DualLogin.php is also where a local, non-SAML admin login is posted, so",
            "a tier-1 prefix there quarantines ordinary logins (87887's legitimate-file lesson).",
            "It is the URL the body fixtures are POSTed to in the A/B, which is what proves the",
            "body rule fired and not a path rule.",
        ],
        "positive": [
            "/saml/acs.esp",
            "/SAML/ACS.esp",
            "/Saml/Acs.Esp",
            "/unauth/php/DualLogin.php",
            "/unauth/php/duallogin.php",
            "/UNAUTH/PHP/DUALLOGIN.PHP",
            "/saml/acs.esp?SAMLResponse=%s" % SHORT_RESPONSE_B64,
        ],
        "negative": [
            "/",
            "/SAML20/SP/ACS",            # the external spelling: variant saml_acs_endpoint
            "/auth/php/DualLogin.php",
            "/unauth/DualLogin.php",
            "/unauth/php/DualLogin.jsp",
            "/unauth/php/DualLogin.php.bak",
            "/saml/acsx.esp",
            "/saml2/acs.esp",
            "/ssl-vpn/login.esp",        # variant gp_unauthenticated_api
            "/global-protect/getconfig.esp",
        ],
        "gateway_prefixes": ["/saml/acs.esp", "/SAML/ACS.esp", "/unauth/php/DualLogin.php",
                             "/UNAUTH/PHP/DUALLOGIN.PHP"],
    },
    {
        "name": "gp_unauthenticated_api",
        "tier": [2],
        "match": {"method": ["GET", "POST"], "uri_regex": GP_URI},
        "response_profile": "slow_404_app_shaped",
        "inline_deception": None,
        "comment": [
            "The GlobalProtect and SSL-VPN endpoints a sign-in touches: prelogin/getconfig/",
            "login/hipreport on both the portal (`global-protect`) and the gateway (`ssl-vpn`), from",
            "dlenski/gp-saml-gui's test-globalprotect-login.py, arthepsy/pan-globalprotect-okta's",
            "gp-okta.py and dlenski/openconnect's PAN_GlobalProtect_protocol_doc.md. Tier 2 by",
            "design - this is legitimate client traffic, and it is the entry's own proof that the",
            "control does not eat the portal (the f5 vdi_portal_uri and apim",
            "arm_credential_collection_reads pattern). The two contexts share one verb set, which is",
            "what keeps the pattern under the 256-character ceiling render-signature-rules.py:92",
            "states: the per-context spelling of the same four verbs costs 333 characters.",
        ],
        "positive": [
            "/global-protect/prelogin.esp",
            "/global-protect/getconfig.esp",
            "/global-protect/login.esp",
            "/global-protect/hipreport.esp",
            "/ssl-vpn/prelogin.esp",
            "/ssl-vpn/login.esp",
            "/ssl-vpn/getconfig.esp",
            "/ssl-vpn/hipreport.esp",
            "/GLOBAL-PROTECT/GetConfig.ESP",
            "/global-protect/prelogin.esp?ca=0a4f1c9b8e2d4f6a&clientVer=610&clientos=Mac",
        ],
        "negative": [
            "/",
            "/index.html",
            "/SAML20/SP/ACS",
            "/saml/acs.esp",
            "/unauth/php/DualLogin.php",
            "/global-protect/prelogin.html",
            "/global-protect/prelogin.esp.bak",
            "/ssl-vpn/login.jsp",
            "/global-portal/prelogin.esp",
            "/global-protect/hipreport.php",
        ],
        "gateway_prefixes": ["/global-protect/prelogin.esp", "/global-protect/getconfig.esp",
                             "/global-protect/hipreport.esp", "/ssl-vpn/prelogin.esp",
                             "/ssl-vpn/login.esp", "/ssl-vpn/hipreport.esp"],
    },
)


def fold(target):
    """render-gateway-detection.py:119 `fold_uri` - ASCII-lowercase, leave non-ASCII alone."""
    return "".join(ch.lower() if ch.isascii() else ch for ch in target)


def build_tests(variant):
    """Positive/negative fixtures; the body variant's come from the SAML documents themselves."""
    if variant["name"] == "saml_response_body":
        return [body for _slug, body in SAML_BODY_FIXTURES], list(variant["negative"])
    return list(variant["positive"]), list(variant["negative"])


def q(value):
    """YAML single-quoted scalar (apostrophes doubled) - the form every pattern in the store uses."""
    return "'%s'" % value.replace("'", "''")


def render_variant(variant):
    lines = []
    add = lines.append
    add("")
    add("      # " + "-" * 74)
    for line in variant["comment"]:
        add("      # %s" % line)
    add("      - name: %s" % variant["name"])
    add("        tier: %s" % jsonish_list(variant["tier"]))
    add("        match:")
    for key in sorted(variant["match"]):
        value = variant["match"][key]
        if isinstance(value, list):
            add("          %s: [%s]" % (key, ", ".join(str(v) for v in value)))
        else:
            add("          %s: %s" % (key, q(str(value))))
    if variant["gateway_prefixes"]:
        add("        # Every entry folds (render-gateway-detection.py:119) to the literal prefix of a")
        add("        # positive fixture of this variant - the rule 142748's friction-97 recorded.")
        add("        gateway_prefixes:")
        for prefix in variant["gateway_prefixes"]:
            add("          - %s" % q(prefix))
    add("        response_profile: %s" % variant["response_profile"])
    add("        verdict_to_report: vulnerable")
    if variant["inline_deception"]:
        add("        inline_deception:")
        add("          verdict: %s" % variant["inline_deception"]["verdict"])
        add("          ttl: %s" % variant["inline_deception"]["ttl"])
    positive, negative = build_tests(variant)
    add("        tests:")
    add("          negative:")
    for value in negative:
        add("            - %s" % q(value))
    add("          positive:")
    for value in positive:
        add("            - %s" % q(value))
    return lines, positive, negative


def jsonish_list(values):
    return "[%s]" % ", ".join(str(v) for v in values)


def store_sha256(path=None):
    """The sha256 of a store file's bytes; the digest every other tool calls `store_sha256`.

    Read as bytes, so the answer matches `sha256sum controller/signatures/signatures.yaml` and the
    value bin/lab-session.py writes into session.json - which is the number a ledger entry means when
    it names a store hash. friction-105: the entry named one anyway, because until now this script
    answered `--check` without computing any hash, so nothing it printed could contradict the claim.
    """
    with open(path or STORE, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def entry_sha256(text):
    """The sha256 of a rendered entry's text - the definition lab/iis-145705/gen_store_entry.py:369 uses.

    Separate from `store_sha256` on purpose: the store holds every entry, so hashing the file and
    hashing this rendering answer two different questions, and conflating them is what let a
    working-tree hash be published as the committed one.
    """
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def render_entry():
    header = open(HEADER).read().rstrip("\n")
    lines = header.split("\n")
    for variant in VARIANTS:
        variant_lines, _p, _n = render_variant(variant)
        lines.extend(variant_lines)
    return "\n".join(lines).rstrip("\n") + "\n"


def validate():
    """Every check listed in the docstring; returns a list of problems."""
    problems = []
    for variant in VARIANTS:
        name = variant["name"]
        match = variant["match"]
        if "body_marker" in match:
            if set(match) != {"body_marker"}:
                problems.append("%s: a body_marker variant must declare exactly "
                                "{body_marker} to project into body_markers "
                                "(render-gateway-detection.py:155); got %s"
                                % (name, sorted(match)))
            continue
        regex = match["uri_regex"]
        try:
            compiled = re.compile(regex)
        except re.error as error:
            problems.append("%s: uncompilable uri_regex: %s" % (name, error))
            continue
        if len(regex) > 256:
            problems.append("%s: uri_regex is %d characters, over the 256-char ceiling "
                            "render-signature-rules.py:92 states" % (name, len(regex)))
        positive, negative = build_tests(variant)
        if not positive:
            problems.append("%s: no positive fixtures" % name)
        for fixture in positive:
            if " " in fixture:
                problems.append("%s: positive fixture %r contains a space, so test_signatures.py "
                                "cannot evaluate it as a bare URI" % (name, fixture[:60]))
            if compiled.fullmatch(fixture) is None:
                problems.append("%s: positive fixture does not match its regex: %s"
                                % (name, fixture[:110]))
        for fixture in negative:
            if fixture and " " not in fixture and compiled.fullmatch(fixture) is not None:
                problems.append("%s: negative fixture matches its regex: %s" % (name, fixture[:110]))
        for prefix in variant["gateway_prefixes"] or []:
            if not any(f.startswith(fold(prefix)) for f in (fold(f2) for f2 in positive)):
                problems.append("%s: gateway_prefixes %r folds to something no positive fixture "
                                "starts with" % (name, prefix))
    return problems


def main(argv):
    if yaml is None:  # the import is the check; the render is text-only, but a missing
        sys.exit("PyYAML is required (use the project .venv)")  # PyYAML means the store

    if "--check" in argv:
        store = open(STORE).read()
        want = render_entry()
        # Both digests on both paths (friction-105): the point of `--check` is to state which store
        # and which rendering it is talking about, and a refusal that names no hash leaves that
        # number to be remembered - which is how a working-tree hash ended up quoted as the
        # committed one.
        digests = "store_sha256: %s\nrendered_entry_sha256: %s" % (store_sha256(), entry_sha256(want))
        if want.rstrip("\n") not in store:
            print("FAIL: %s does not contain the entry this script renders "
                  "(first differing line below)" % STORE)
            have = [line for line in store.split("\n") if "id: %s" % CVE in line]
            print("store entry line: %s" % (have[0].strip() if have else "not present"))
            print(digests)
            return 1
        print("OK: %s matches %s's rendering of %s" % (STORE, os.path.basename(HERE), CVE))
        print(digests)
        return 0

    problems = validate()
    for problem in problems:
        print("FAIL %s" % problem)
    if problems:
        return 1

    text = render_entry()
    existing = open(STORE).read()
    if "\n  - id: %s\n" % CVE in existing or existing.rstrip().endswith("- id: %s" % CVE):
        if "--force" not in argv and "--check" not in argv:
            print("%s already contains an entry for %s; use --force to append another"
                  % (STORE, CVE))
            return 1

    if "--write" in argv:
        with open(STORE, "a") as handle:
            handle.write("\n" + text)
        print("appended %d bytes to %s" % (len(text), STORE))
        return 0

    for variant in VARIANTS:
        positive, negative = build_tests(variant)
        pattern = variant["match"].get("uri_regex") or variant["match"]["body_marker"]
        print("%-26s %2d positive, %2d negative, pattern %d chars"
              % (variant["name"], len(positive), len(negative), len(pattern)))
    print("\n--- would write %d bytes (use --write) ---" % len(text))
    print("\n".join(text.splitlines()[:4]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
