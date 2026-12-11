#!/usr/bin/env python3
r"""Build the CVE-2026-105519 store entry from the reference PoC's own request builder.

Why a generator and not a hand-written block. The rule lab/dotnet-142748/gen_store_entry.py states
and every lane since has repeated, because the failure it prevents keeps happening: every string in
an entry has to be a string the reference tool really puts on the wire, and the entry has to be the
single list the victim is built from. Here that rule has teeth, because this CVE's request is one
expression in the upstream file:

    # lab/iis-105519/reference_poc.py:171
    def attack_path(file_name, nonce):
        return f'/(X(A))/{file_name}.js/ssssss/..?\\\\..\\\\\\\\\\\\?rid={nonce}'

`reference_poc.py` is vendored byte-identical from github.com/dinosn/CVE-2026-105519 at the commit
recorded in lab/exploits/CVE-2026-105519/manifest.json, and that one function builds every attack
target the PoC sends (its `disclosure()` calls it, `rce()` reuses the same disclosure). So every
crafted fixture below is produced by *calling* it rather than by retyping its output. Two mistakes
this closes:

* the shape. The path has a `.js` after the file name, a six-character `s` filler, a `..`, then the
  HTTP `?` and a second query whose text is `\..\\\` - one dot and three backslashes, characters a
  copy-paste loses. A fixture that is 99% right is a fixture the gateway matches and the exploit
  would not, which is CVE-2026-142748's correction 1 ("the entry's projection was a guess about its
  own regex") and correction 3 ("a documented command that exits 0 having done nothing") in one line;
* the nonce. `disclosure()` generates `uuid.uuid4().hex` per run and puts it in the query, and the
  query is part of the string the gateway compares prefixes against. A lane that regenerated the
  nonce per fixture would produce N prefixes for N requests and no way to tell a covered shape from
  an accident, so this entry fixes the nonce to one value (`NONCE`) and the *declared* prefixes are
  the path part of each fixture, so a run with a different nonce is still covered.

What the entry claims beyond the reference's own string, and what each claim costs. The PoC emits
exactly one spelling; an entry that shipped only that spelling would match the proof of concept and
not the vulnerability, which is the pitfall the skill calls *test the generic literal, not the one
you observed*, while an entry that generalized freely would ship regexes nothing answered (the
failure mode the 142748 and 145705 corrections were written about). The compromise, taken from those
corrections, is: every variant's `uri_regex` is an anchored alternation of the fixtures below, each
fixture is answered by the emulated victim, and each generalisation is stated in the variant comment
as a claim with the reason it is allowed to exist.

  cookieless_xa_disclosure [1,2]  the reference's shape for every file on the site, both ASCII case
                                  spellings of `(X(A))` (the gateway ASCII-folds a request before
                                  matching, so `(X(A))` and `(x(a))` are one prefix and 142748's fold
                                  fix requires both in the regex), and three filler lengths.
  cookieless_token_spellings [1,2] the other ASP.NET cookieless segments - the queue's own wording
                                  names `/(A(...))` while the PoC emits `(X(A))`, and a parenthesised
                                  URL segment is application-private by ASP.NET convention: `(S(id))`
                                  sessionful, `(A(id))` anonymous, `(F(id))` profile, `(A(S(id)))`
                                  nested, plus percent-encoded parentheses. Two are placed under an
                                  application directory, the position CVE-2026-142748's PoC used.
  file_extension_equivalence [1,3] the second half of the bypass. The PoC reaches the file through a
                                  `*.js` mapping to `System.Web.StaticFileHandler` (its README lists
                                  that mapping as a precondition), so `<file>.<anything>` is the class
                                  and `.js` is one instance; the other spellings ship at tier 3, the
                                  tier the reference's silence puts them in.
  separator_path_equivalence [1,3] CWE-41's other ways of naming one file - `//`, `/.`, `/x/../`, a
                                  Windows backslash - which the emulator implements as rules, so each
                                  fixture is a path the vulnerable arm resolves and the patched arm
                                  refuses rather than a string someone imagined.
  site_surface [2]                 every path the victim serves, so `app/routes.json` and the entry
                                  are one list instead of two files that drift (63030's rule), and the
                                  row set that shows the control does not tariff honest traffic.

Two verbs, and both are checked by a run rather than by prose:

    ./gen_store_entry.py --print   # the entry text on stdout
    ./gen_store_entry.py --check   # the committed store contains exactly this render (prints its hash)
    ./gen_store_entry.py --write   # append, or replace in place, the rendered entry

`--check` prints the sha256 of what it rendered even when it passes (friction-105: the CVE-2026-0342
entry quoted a store hash a `--check` produced that no command ever printed). `--check` also rebuilds
the fixture tables and runs the store's own validation (tests/unit/test_signatures.py rules: every
positive fullmatches its variant's regex, every negative matches none of them) before comparing text,
so a fixture that does not match its own variant fails here instead of in `bin/check.sh --all`.
"""
import argparse
import hashlib
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
STORE = os.environ.get("FF_STORE") or os.path.join(REPO, "controller", "signatures", "signatures.yaml")
sys.path.insert(0, HERE)
import reference_poc as poc  # noqa: E402  (vendored upstream PoC; see its header for provenance)

CVE = "CVE-2026-105519"
SOURCE = "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519"
TITLE = ("IIS with classic ASP.NET Forms authentication answers a protected file's source to a "
         "crafted cookieless request URI; KB5143584 (Windows Server 2022 build 20348.6019) closes "
         "the path-equivalence resolution")

# The PoC's own constants, fixed so the fixtures and the gateway's prefixes stay one family.
# `NONCE` is what `disclosure()` calls `uuid.uuid4().hex` with; `FILLER` is the literal `ssssss` in
# `attack_path`. The declared prefixes drop the query so a run with a fresh nonce still matches.
NONCE = "7c1f4a9d8e6b3a52f0e4d3c2b1a09876"
FILLER = "ssssss"
TOKEN_XA = "(X(A))"                      # the only token the reference emits
TOKEN_XA_FOLDED = "(x(a))"               # its ASCII-lower-case spelling, what the matcher compares
TOKENS_OTHER = (                          # the rest of the ASP.NET cookieless segment class
    "(A(S(a1b2c3d4)))",                   # nested (A(S(id))) - the shape the queue's wording names
    "(S(a1b2c3d4))",                      # sessionful
    "(s(A1B2C3D4))",                      # sessionful, the other accepted casing
    "(A(7c1f4a9d8e6b3a52))",              # anonymous, 16-hex id
    "(F(a1b2c3d4))",                      # profile-fitting
    "%28X%28A%29%29",                     # percent-encoded parentheses around X(A)
)
FILLERS = ("s" * 6, "s" * 10, "s" * 42)   # the PoC's six, plus the range the entry declares

# Every path the emulated site answers, with what the two arms do with it and what it is. `protected`
# is the "configuration-based anonymous-user restriction" the reference's README names as a
# precondition of the disclosure; `handler` is the IIS handler that answers the path - `managed` for
# anything ASP.NET compiles or serves through a managed handler (`*.aspx`, and `*.js` through the
# `System.Web.StaticFileHandler` mapping the reference requires), `native` for files http.sys hands
# out itself. The handler is not decoration: it is why `X-AspNet-Version` appears on some answers and
# not others (CVE-2026-142748 correction 5: the header on a native 404 is a fingerprint the emulation
# must not invent), and it is the reason the exploit asks for a `.js` name at all.
SITE = (
    ("/",                          False, "native",  "the site root; answers with the start page"),
    ("/iisstart.htm",              False, "native",  "the IIS start page"),
    ("/default.aspx",              False, "managed", "the site's WebForms home page"),
    ("/Account/Login.aspx",        False, "managed", "the Forms login page every denied request redirects to"),
    ("/web.config",                True,  "managed", "the file the disclosure proves the bug reached"),
    ("/classified.aspx",           True,  "managed", "an anonymous-denied WebForms page"),
    ("/site/assets/main.css",      False, "native",  "a static asset the native handler serves"),
    ("/site/assets/app.js",        False, "managed", "the file the site's `*.js` managed handler exists for"),
    ("/docs/web.config",           True,  "managed", "a second ASP.NET application's configuration"),
    ("/docs/default.aspx",         False, "managed", "that application's home page"),
    ("/sites/fleet/web.config",    True,  "managed", "a third ASP.NET application's configuration"),
    ("/sites/fleet/default.aspx",  False, "managed", "that application's home page"),
)
SITE_PATHS = tuple(path for path, _, _, _ in SITE)
CRAFTED_FILES = tuple(path.lstrip("/") for path in SITE_PATHS if path != "/")


def escape_literal(text):
    r"""Escape regex metacharacters so `text` can be used as a literal inside a pattern.

    `bin/render-gateway-detection.py::literal_prefix` treats `()[]{}?*+|^\` as pattern syntax and
    `tests/unit/test_signatures.py` matches a variant's `uri_regex` with Python's `re`, so a path
    like `(X(A))` has to become `\(X\(A\)\)` wherever the entry means the characters themselves.
    `-` is left alone outside a character class, and `%` is not a metacharacter.
    """
    return "".join("\\" + char if char in "()[]{}?*+|^$.\\/" else char for char in text)


def crafted(file_name, token=TOKEN_XA, filler=FILLER, nonce=NONCE):
    r"""The request line the reference sends for `file_name`, with the token and filler varied.

    `attack_path` hard-codes `(X(A))` and `ssssss`, so substituting either is done on its output:
    with the default arguments the result is byte-identical to what the PoC puts on the wire, and the
    substitutions are the only way the entry gets to state the rest of the class without inventing a
    second grammar nobody ran.
    """
    target = poc.attack_path(file_name, nonce)
    if token != TOKEN_XA:
        target = target.replace(TOKEN_XA, token, 1)
    if filler != FILLER:
        target = target.replace("/" + FILLER + "/", "/" + filler + "/", 1)
    return target


def crafted_under(app_path, file_name, token=TOKEN_XA, nonce=NONCE):
    r"""The same request with the token moved below an application path: `/docs/(X(A))/web...`

    The reference always puts the cookieless segment at the site root; CVE-2026-142748's PoC put it
    after the application path (`/asp.net_form/(A(S(...)))/...`), and on a server with several
    ASP.NET applications the segment belongs to whichever application serves it. Both positions are
    in the class, so the class ships both and the comment says which one the reference proved.
    """
    return "/" + app_path.strip("/") + crafted(file_name, token, FILLER, nonce)


# The extension-stack spellings: the file's real name plus one more extension, a bare trailing dot,
# `%2e` and `%20` in place of the dot. The PoC's `.js` is one member; the rest are what the
# `*.js` -> StaticFileHandler mapping generalises to, and every one of them is a path the emulator
# resolves on the vulnerable arm.
V3_POSITIVE = (
    "/web.config.js", "/web.config.xml", "/web.config.aspx", "/web.config.html", "/web.config.",
    "/web.config%2e", "/web.config%20", "/classified.aspx.js", "/classified.aspx.config",
    "/default.aspx.js", "/default.aspx.config", "/iisstart.htm.js", "/iisstart.htm.aspx",
    "/docs/web.config.js", "/docs/default.aspx.js", "/sites/fleet/web.config.js",
    "/sites/fleet/default.aspx.js", "/site/assets/app.js.js", "/site/assets/main.css.js",
)

# CWE-41's separator spellings of the same files: repeated slashes, a dot segment, a `..` segment
# that walks back onto an existing file, and a Windows backslash where a URL slash belongs.
V4_POSITIVE = (
    "//web.config", "///web.config", "/./web.config", "/./classified.aspx",
    "/docs/../web.config", "/docs/./web.config", "/default.aspx/../web.config",
    "/sites/fleet/../classified.aspx", "/iis-site/../web.config", r"\web.config",
    r"/\web.config", r"/site\assets\app.js", r"/docs\default.aspx", r"/Account\Login.aspx",
)


def regex_for(positives, with_query=True):
    r"""An anchored alternation of exactly these request targets, plus the optional query form.

    Deliberately not a invented grammar: 145705's variants list their shapes and 142748's
    correction 1 is what you get when a variant's regex and its measured set disagree. The `?` group
    is added for the fixtures that carry a query so the regex describes the same request the fixture
    is, and the case-folded spelling is already one of the fixtures where the class needs it.
    """
    body = "|".join(escape_literal(path) for path in positives)
    tail = "(?:\\?.*)?$" if with_query else "$"
    return "^(?:%s)%s" % (body, tail)


def prefixes(positives):
    r"""The declared `gateway_prefixes`: the folded, deduplicated path part of each fixture.

    The renderer requires every declared prefix to be the literal prefix of a positive fixture of the
    same variant (bin/render-gateway-detection.py), which is the check that stops a pattern being
    pasted where a literal was asked for. The path part is used rather than the whole fixture because
    the PoC's nonce varies per run: `/ (X(A))/web.config.js/ssssss/..` covers every nonce, while
    declaring the query would cover exactly one. `fold_uri`'s ASCII lower-casing is applied here for
    the same reason - the engine only ever sees the folded request (142748 correction: 77 of the 98
    prefixes that entry declared were upper-case spellings of paths the matcher could never produce).
    """
    seen, out = set(), []
    for fixture in positives:
        folded = "".join(c.lower() if c.isascii() else c for c in fixture.split("?")[0])
        if folded not in seen:
            seen.add(folded)
            out.append(folded)
    return sorted(out)


def sample(others, count=4):
    """A few request targets from other variants, used as negatives (they must not match)."""
    return tuple(others[:count])


# The five variants. Each entry is (name, tiers, positives, extra_negatives, profile, comment).
V1_POSITIVE = (
    tuple(crafted(file) for file in CRAFTED_FILES)
    + (crafted("web.config", token=TOKEN_XA_FOLDED),)
    + tuple(crafted("web.config", filler=filler) for filler in FILLERS[1:])
)
V2_POSITIVE = (
    tuple(crafted("web.config", token=token) for token in TOKENS_OTHER)
    + (crafted_under("docs", "web.config", token="(S(a1b2c3d4))"),
       crafted_under("sites/fleet", "default.aspx", token="(A(7c1f4a9d8e6b3a52))"))
)

VARIANTS = (
    {
        "name": "cookieless_xa_disclosure",
        "tiers": [1, 2],
        "positive": V1_POSITIVE,
        "negative": sample(V3_POSITIVE) + ("/index.html",),
        "profile": "generic_slow",
        "comment": """The request this CVE is exploited with, word for word as the upstream PoC
        builds it (`reference_poc.attack_path`): an ASP.NET cookieless `(X(A))` segment at the site
        root, the protected file's name with `.js` appended, the PoC's `ssssss` filler, a `..`, the
        HTTP `?` and a second query whose text is `\\..\\\\\\`. Every positive is that function's output
        for one file on the victim, so the fixture set *is* the reference's request set and not a
        recollection of it - which is what a `reference_source` with `roles: [signature]` has to mean
        for the contribution gate to be telling the truth. The two extra spellings are the class the
        PoC does not emit: `(x(a))`, the ASCII-lower-case form the gateway's matcher compares against
        after folding (142748's fold fix), and two longer filler runs, the range `[sS]{4,48}` the
        entry settles on instead of the PoC's fixed six - the filler exists to push the request past
        a signature that only looks at short paths, and the emulator accepts any length, so the entry
        declares three and lists them rather than claiming a range it cannot enumerate. Tier 2
        alongside tier 1 because the reference observes these responses (a 200 whose body hashes to
        the protected file) rather than merely implying them.""",
    },
    {
        "name": "cookieless_token_spellings",
        "tiers": [1, 2],
        "positive": V2_POSITIVE,
        "negative": ("/a(s)/web.config.js/ssssss/..?\\..\\\\\\?rid=" + NONCE, "/index.html")
                    + sample(V3_POSITIVE, 3),
        "profile": "generic_slow",
        "comment": """The same request with the cookieless segment spelled the other ways ASP.NET
        accepts. The work queue's wording for this CVE names `/(A(...))` while the PoC emits
        `(X(A))`; ASP.NET's convention is that a parenthesised URL segment is application-private
        (`(S(id))` sessionful, `(A(id))` anonymous, `(F(id))` profile-fitting, `(A(S(id)))` the
        nested form), and CVE-2026-142748 shipped the same set for its own token for the same
        reason. `%28X%28A%29%29` is the percent-encoded parentheses form - a different request line
        for the gateway even though the emulator decodes it back to `(X(A)`. Two of the eight put the
        segment *below* an application path (`/docs/(S(...))/web.config.js/...`), the position
        142748's PoC used, because on a host with several ASP.NET applications the segment belongs to
        whichever application serves the path. The honest gap is `/a(s)/web.config.js/...`: the
        emulator strips any parenthesised segment and answers it, this variant's regex requires a
        known token shape and does not claim it, so it is listed as a negative and proxied - the row
        is stated here so the A/B output is not read as a failure. The emulator's behaviour on that
        path is a documented over-reach of the emulation, not of the entry; `bin/ledger-lint.py` is
        the place it is argued, and lab/apps/iis.md records it.""",
    },
    {
        "name": "file_extension_equivalence",
        "tiers": [1, 3],
        "positive": V3_POSITIVE,
        "negative": ("/web.config", "/docs/web.config", "/site/assets/app.js", "/random.js")
                     + sample(V4_POSITIVE, 3),
        "profile": "generic_slow",
        "comment": """The bypass without the cookieless token. The PoC reaches the protected file
        *through a `*.js` mapping to `System.Web.StaticFileHandler` - its README lists that mapping
        as a precondition of the disclosure configuration - so the class is "the file's name with one
        more extension" and `.js` is the instance the PoC happens to use. This variant ships the
        other spellings the emulator resolves (`web.config.xml`, `web.config.aspx`, a bare trailing
        dot, `%2e`, `%20`) at tier 3 next to tier 1: tier 1 because the gateway can enforce them and
        the vulnerable arm really answers them, tier 3 because the evidence behind them is the
        emulator's resolver and not a published request. That is the same split 142748's
        `quoted_aspx_filename` and 145705's `webconfig_short_name` use when a variant is broader than
        its reference: the tier states how the claim is known, not how confident the author feels.""",
    },
    {
        "name": "separator_path_equivalence",
        "tiers": [1, 3],
        "positive": V4_POSITIVE,
        "negative": ("/web.config", "/web.config.js", "/docs/web.config", "/web.config/")
                     + sample(V3_POSITIVE, 3),
        "profile": "generic_slow",
        "comment": """CWE-41's other ways of naming one file: `//web.config`, `///web.config`,
        `/./web.config`, `/docs/../web.config`, `/default.aspx/../web.config`, and the Windows
        backslash where a URL slash belongs - both `\\web.config` and `/\\web.config`.
        Both are listed because only one of them can be put on the wire: IIS accepts the bare
        `\\web.config` as a file name, but an HTTP/1.1 request target has to be in absolute-path form,
        so the string a client (and `lab/iis-105519/poc.py`, and the gateway's own access log) can
        actually send is `/\\web.config`. The app's `--self-test` proves the arm's answer to the bare
        spelling, the A/B measures the sendable one, and neither is quietly dropped from the fixture
        list - which is the difference between an entry that documents its transport and one that
        silently tests a subset. The emulator implements the collapsing rules in app/iis_patheq.py, so
        each fixture here is a path the vulnerable arm resolves onto a file that exists and the
        patched arm refuses - the pair is measured per arm, which is the only reason the variant may
        be broader than the PoC. `/web.config/` (a trailing slash) is listed as a negative because the
        emulation answers it 404 - IIS reads it as a directory - and the row is named here so it is
        not mistaken for a miss. Tier [1, 3] for the same reason as the variant above.""",
    },
    {
        "name": "site_surface",
        "tiers": [2],
        "positive": sorted(set(SITE_PATHS)),
        "negative": sample(V3_POSITIVE, 3) + ("/wp-login.php",),
        "profile": "generic_slow",
        "comment": """Every path the victim serves, tier 2 (log-replay) only. Same reasoning as
        145705's `site_static_surface` and 142748's route variant: these are the legitimate routes
        any browser or scanner calls on this site, and listing them here is what keeps
        lab/iis-105519/app/routes.json and this entry one list instead of two files that drift
        (63030's rule, and the reason a vhost is *generated* from the store in the first place). It is
        also the row set the A/B replays to show that turning this signature on does not tariff the
        site: on the with arm these are answered from the entry too, so the pair's `answered` count
        includes them and the honest-traffic rows are visible instead of inferred.""",
    },
)


# ---------------------------------------------------------------------------------- measured runs
# Filled from real runs and re-rendered with --write; the store is the only copy an auditor reads, so
# the numbers live here as well as in lab/exploits/CVE-2026-105519/manifest.json. The gate refuses an
# entry that quotes a result no command produced (friction-105, and 142748's correction 3).
MEASURED = {
    "run": "data/lab/poc-runs/CVE-2026-105519-20261211T123111Z",
    "vuln_direct": "data/lab/poc-runs/CVE-2026-105519-20261211T123111Z/exploit-direct-vuln.txt",
    "patched_direct": "data/lab/poc-runs/CVE-2026-105519-20261211T123111Z/exploit-direct-patched.txt",
    # The harness's own verdict line, printed by poc.py and appended to each transcript: `EXPLOITED`
    # for the vuln arm because 32 of the 68 exploit-mode probes answer with the source of a file the
    # same arm serves as `302 auth-redirect-302` when asked for by its real name; `NOT-VULNERABLE` for
    # the patched arm, whose answer to every one of those 68 is a 404 or the same 302.
    "vuln_verdict": "EXPLOITED (68 probes, 32 disclosed-200, 0 answered inline)",
    "patched_verdict": "NOT-VULNERABLE (68 probes, 0 disclosed-200, 0 answered inline)",
    "with_arm": "96 probes, 71 answered inline (54 uri_positive, 17 uri_negative, 0 control), 25 "
                "proxied, 71 spool claims",
    "without_arm": "96 probes, 0 answered inline, 96 proxied, 47 disclosed-200 rows reached the "
                   "origin, 0 spool claims",
    # The two policies shipped in the run directory (the 12:56:22Z re-run from 29577fd), not the ones
    # the first 12:32:44Z A/B rendered (648db722a3a05f3d..., 1843421c16edb9fc...). The store quotes
    # whatever `run:` names, so when the A/B was re-run the hashes had to move with it: an entry that
    # cites a directory and quotes a policy that directory does not contain is the same class of defect
    # as an entry that quotes a result no command produced (friction-105). The re-run is recorded in
    # the run directory's own run-command.txt section 5, which keeps both pairs.
    "with_policy_sha256": "94937435985f912f9fbdd17db124e8330ebb1534e4c3ff9c769b67ed00fa34d7",
    "without_policy_sha256": "36983bf5309dcfc6acd51808d16719afa3f994db4e9af3f62decefbf51e78964",
    # Set once the deployment session exists; `verify_text` does not interpolate it, but the manifest
    # and the store must not disagree about which session is the recorded one.
    "session": "data/lab/sessions/cve-2026-105519-deploy-20261211T124947Z",
}

HEADER = """\
  # ------------------------------------------------------------------
  # CVE-2026-105519 - IIS + classic ASP.NET Forms authentication, path-equivalence source disclosure.
  # Disclosed 2026-12-10 in an out-of-band Microsoft bulletin (CVSS 8.1, CWE-41), on CISA's KEV with
  # the remediation date 2026-12-13, fixed on Windows Server 2022 by KB5143584 / build 20348.6019.
  # The request is one expression in the upstream PoC (`reference_poc.attack_path`) and the fix is in
  # how IIS resolves a path, so the request line is exactly what this proxy can match.
  #
  #   affected   Windows 10 1607/1809/21H2/22H2, Windows 11 24H2/25H2/26H1/26H2, Windows Server
  #              2016/2019/2022/2025 below the patch levels the bulletin lists. The queue carried no
  #              CPE ("product": "(no CPE)"), so there is no deployed-version string in
  #              config/estate.yaml to compare against; the version confirmation is the emulated pair
  #              and the response pair the reference documents for the two builds (README table: the
  #              vulnerable build answers the crafted request with the file source, the fixed build
  #              answers 404 and discloses no key) - lab/apps/iis.md states what that proves and what
  #              it does not.
  #   the bug    `web.config` (and any file an `<authorization>` rule protects) is reachable by
  #              asking for `<file>.js/<filler>/..`: the ASP.NET cookieless segment and the trailing
  #              `..` make IIS resolve the name onto the protected file, the managed `*.js` handler
  #              (mapped to System.Web.StaticFileHandler, which the PoC lists as a precondition)
  #              answers with its source, and the authentication check that would have redirected the
  #              anonymous request never runs. The bulletin's CWE-41 wording - "improper resolution of
  #              path equivalence" - is the class; the `.js` mapping is one route into it.
  #   the fix    KB5143584. The patched build answers the same crafted path with a plain 404 and no
  #              key, which is the negative half of the pair this entry's victim pair reproduces.
  #
  # Rendered by lab/iis-105519/gen_store_entry.py from the vendored reference PoC; the same file
  # builds lab/iis-105519/app/routes.json, so the site's route set and this entry's fixture set
  # cannot disagree (63030's rule).
"""


def verify_text(variant):
    """The `verify:` block: measured numbers for this variant, or an explicit PENDING.

    Written from MEASURED so the store cannot carry a claim no run produced. The reference's own
    judgement is quoted rather than paraphrased: `disclosure()` prints `VERDICT: VULNERABLE` only when
    the response body's sha256 equals the sha256 of the protected file it claims to have read, and it
    prints `CONTROL-FAILED` when the *plain* path already returns it - so the benign control is part
    of the reference's algorithm, not something this lane added for the gate.
    """
    name = variant["name"]
    if MEASURED["run"] == "PENDING":
        return ("PENDING: built from lab/iis-105519/gen_store_entry.py; the A/B run and the direct "
                "exploit runs will be recorded here before the status leaves unverified.")
    if name == "site_surface":
        return ("Not enforceable at tier 1 by design (see the comment): every path on the victim is "
                "listed here so the generated vhost's route set and this entry's fixture set stay one "
                "list, and it is the surface the A/B and the deployment session replay to show that "
                "benign traffic to this site is still served while the tier-1 variants above fire. "
                "Measured at {run}: {with_arm} with the control, {without_arm} without."
                .format(run=MEASURED["run"], with_arm=MEASURED["with_arm"],
                        without_arm=MEASURED["without_arm"]))
    return ("Measured at {run}. Direct against ff-iis-105519-vuln: {vuln_direct} - the reference "
            "reports `{vuln_verdict}`. Direct against ff-iis-105519-patched: {patched_direct} - the "
            "reference reports `{patched_verdict}`. Through the gateway rendered from this entry "
            "(--only {cve}, policy sha256 {sha}): {with_arm}. Through the same listener with this CVE "
            "excluded: {without_arm}. The verdict text is the vendored PoC's own judgement of the "
            "response bytes, not a string match written into this file."
            .format(run=MEASURED["run"], vuln_direct=MEASURED["vuln_direct"],
                    vuln_verdict=MEASURED["vuln_verdict"], patched_direct=MEASURED["patched_direct"],
                    patched_verdict=MEASURED["patched_verdict"], cve=CVE,
                    sha=MEASURED["with_policy_sha256"], with_arm=MEASURED["with_arm"],
                    without_arm=MEASURED["without_arm"]))


def variant_lines(variant):
    lines = []
    for line in textwrap_lines(variant["comment"]):
        # Comment indentation follows 145705: the block sits at the same column as the `- name:` it
        # documents, so the comment reads as part of the variant and not as a stray annotation.
        lines.append("      # " + line if line.strip() else "      #")
    lines.append("      - name: %s" % variant["name"])
    lines.append("        tier: [%s]" % ", ".join(str(t) for t in variant["tiers"]))
    lines.append("        match:")
    lines.append("          uri_regex: '%s'" % regex_for(variant["positive"]))
    lines.append("        gateway_prefixes:")
    for prefix in prefixes(variant["positive"]):
        lines.append("          - %s" % yaml_scalar(prefix))
    lines.append("        response_profile: %s" % variant["profile"])
    lines.append("        verdict_to_report: vulnerable")
    lines.append("        verify: >-")
    for line in textwrap_lines(verify_text(variant)):
        lines.append("          " + line)
    lines.append("        tests:")
    lines.append("          positive:")
    for value in variant["positive"]:
        lines.append("            - %s" % yaml_scalar(value))
    lines.append("          negative:")
    for value in variant["negative"]:
        lines.append("            - %s" % yaml_scalar(value))
    return lines


def textwrap_lines(text, width=112):
    """Re-wrap a paragraph to the store's column without losing the author's wording."""
    words, lines, current = text.split(), [], ""
    for word in words:
        if current and len(current) + len(word) + 1 > width:
            lines.append(current)
            current = word
        else:
            current = word if not current else current + " " + word
    if current:
        lines.append(current)
    return lines


def yaml_scalar(value):
    """Quote a fixture only when YAML would otherwise reinterpret it."""
    if value[0] not in "*&!{@'\"`%>|#" and not value.startswith("-"):
        return value
    return "'%s'" % value.replace("'", "''")


def render():
    """The whole entry: header comment plus the variant blocks."""
    lines = [HEADER.rstrip(), "  - id: %s" % CVE, "    cve: %s" % CVE, "    title: >-"]
    for line in textwrap_lines(TITLE):
        lines.append("      " + line)
    lines.append("    source: %s" % SOURCE)
    lines.append("    class: exploit")
    # `protocol`, as with CVE-2026-145705 where the vulnerable code is HTTP.sys itself: the fix ships
    # in the OS web server's path resolution, so a gateway match cannot fix it, only refuse or
    # deceive the request that would trigger it. The vendor ships no IIS request-filtering rule for
    # this CVE (the fix is the cumulative update), so this entry is the rule the vendor does not
    # publish. lab/apps/iis.md records why the emulation is the only proof available on this host.
    lines.append("    vuln_layer: protocol")
    lines.append("    response_profile_default: generic_slow")
    lines.append("    verdict_to_report: vulnerable")
    lines.append("    applies_to: [all]")
    # Empty, and said so rather than left blank: this host runs emulated surfaces, not a second real
    # IIS, so no local path is legitimately named like one of these exploits. 145705 states the same
    # reason for its empty list; 142748 lists three real benign paths and this lane's `site_surface`
    # variant is where the benign paths live, which is why the list stays empty here.
    lines.append("    fp_guard: []")
    lines.append("    ttl: 259200")
    lines.append("    added: 2026-12-11")
    # The KEV remediation date rather than added+6 months: the bulletin is out-of-band and actively
    # exploited, so the date that governs is the one CISA set (the rule CVE-2026-147577 and
    # CVE-2026-142748 state; 145705, added 2026-12-10 with no KEV entry, uses added+6 months).
    lines.append("    review_by: 2026-12-13")
    lines.append("    evidence_max_bytes: 512")
    lines.append("")
    lines.append("    variants:")
    for variant in VARIANTS:
        lines.append("")
        lines.extend(variant_lines(variant))
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------------------------ validation
def validate():
    """Run the store's own rules over the tables this entry is built from.

    `tests/unit/test_signatures.py` is the authority: every positive must fullmatch its variant's
    `uri_regex` and no other variant's, every negative must match none, and a declared
    `gateway_prefixes` entry must be the literal prefix of a positive fixture (the rule
    bin/render-gateway-detection.py enforces at render time). Running it here means a bad fixture
    fails in the generator that produced it, which is where the fix belongs.
    """
    problems = []
    for variant in VARIANTS:
        own = re.compile(regex_for(variant["positive"]))
        for fixture in variant["positive"]:
            if not own.fullmatch(fixture):
                problems.append("%s: positive does not match its own regex: %s" % (variant["name"], fixture))
        for fixture in variant["negative"]:
            if own.fullmatch(fixture):
                problems.append("%s: negative matches its own regex: %s" % (variant["name"], fixture))
        for other in VARIANTS:
            if other is variant:
                continue
            pattern = re.compile(regex_for(other["positive"]))
            for fixture in variant["positive"]:
                if pattern.fullmatch(fixture):
                    problems.append("%s: positive is also matched by %s: %s"
                                    % (variant["name"], other["name"], fixture))
        for prefix in prefixes(variant["positive"]):
            # The renderer refuses anchors in a declared prefix (`?`, `(` and `*` are legal URI
            # characters, `^` and `$` are not) and requires the prefix to be the literal prefix of a
            # positive fixture of the same variant. Both rules are re-checked here so the failure
            # names this file rather than a render step three gates later.
            if prefix.startswith("^") or prefix.endswith("$"):
                problems.append("%s: gateway prefix looks like a regex, not a literal: %s"
                                % (variant["name"], prefix))
            if not any(f.split("?")[0].lower() == prefix or f.split("?")[0].lower().startswith(prefix)
                       for f in variant["positive"]):
                problems.append("%s: gateway prefix matches no positive fixture: %s"
                                % (variant["name"], prefix))
    names = [variant["name"] for variant in VARIANTS]
    if len(set(names)) != len(names):
        problems.append("duplicate variant names: %s" % names)
    return problems


def block_marker():
    return "  # ------------------------------------------------------------------\n  # CVE-2026-105519"


def replace_in_store(text, dry=False):
    """Write the rendered entry into the store, replacing this entry's own block only."""
    with open(STORE) as handle:
        existing = handle.read()
    marker = block_marker()
    if marker in existing:
        start = existing.index(marker)
        own = existing.find("\n  - id: %s\n" % CVE, start)
        if own == -1:
            raise SystemExit("marker for %s found without its `- id:` line; store is malformed" % CVE)
        if "\n  - id: " in existing[own + 1:]:
            raise SystemExit("%s is not the last entry in %s; refusing to guess the block end"
                             % (CVE, STORE))
        updated = existing[:start] + text
    else:
        updated = existing.rstrip("\n") + "\n\n" + text
    if not dry:
        with open(STORE, "w") as handle:
            handle.write(updated)
    return updated


def store_sha256(path=None):
    """sha256 of the store file's bytes, the same definition bin/render-gateway-detection.py stamps."""
    with open(path or STORE) as handle:
        return hashlib.sha256(handle.read().encode("utf-8", "replace")).hexdigest()


def main():
    parser = argparse.ArgumentParser(description="render the %s store entry" % CVE)
    parser.add_argument("--write", action="store_true", help="append or replace the entry in the store")
    parser.add_argument("--check", action="store_true", help="fail if the store does not contain this render")
    parser.add_argument("--print", action="store_true", help="print the entry")
    parser.add_argument("--validate-only", action="store_true", help="run the fixture rules and exit")
    args = parser.parse_args()

    problems = validate()
    for problem in problems:
        print("FAIL %s" % problem, file=sys.stderr)
    if problems and (args.check or args.write or args.validate_only):
        return 1
    if args.validate_only:
        print("fixtures: %d variants, %d positives, %d negatives; store rules pass"
              % (len(VARIANTS), sum(len(v["positive"]) for v in VARIANTS),
                 sum(len(v["negative"]) for v in VARIANTS)))
        return 0

    text = render()
    rendered = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
    if args.print or not (args.write or args.check):
        sys.stdout.write(text)
    if args.check:
        with open(STORE) as handle:
            current = handle.read()
        start = current.find(block_marker())
        stored = current[start:].rstrip() + "\n" if start != -1 else ""
        ok = bool(stored) and rendered == hashlib.sha256(stored.encode("utf-8", "replace")).hexdigest()
        print("store: %s" % STORE)
        print("store sha256: %s" % store_sha256())
        print("rendered entry sha256: %s" % rendered)
        print("store entry matches generator: %s" % ok)
        return 0 if ok else 1
    if args.write:
        replace_in_store(text)
        print("wrote entry (sha256 %s) to %s (store sha256 %s)"
              % (rendered[:16], STORE, store_sha256()[:16]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
