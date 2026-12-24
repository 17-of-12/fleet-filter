#!/usr/bin/env python3
"""Unit checks for bin/render-gateway-detection.py (code-review finding PTN-05).

The renderer is what makes the signature store the single source of truth for the Stage 2
gateway's matcher set, so these checks cover the two ways it could be wrong in practice:
deriving a prefix the store's pattern does not actually describe, and silently dropping a
variant the gateway cannot express instead of reporting it.
"""

from __future__ import print_function

import hashlib
import importlib.util
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(ROOT, "bin", "render-gateway-detection.py")
STORE = os.path.join(ROOT, "controller", "signatures", "signatures.yaml")

spec = importlib.util.spec_from_file_location("render_gateway_detection", SCRIPT)
rgd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rgd)

PASS = 0
FAIL = 0


def check(condition, label):
    """Record one assertion and print it, so the run reports every failure not just the first."""
    global PASS, FAIL
    if condition:
        PASS += 1
        print("ok   %s" % label)
    else:
        FAIL += 1
        print("FAIL %s" % label)
    return condition


# --- literal_prefix: the derivation that replaces the hand-written `prefixes` list ------------------
check(rgd.literal_prefix("^/h2probe-[0-9]{1,8}$") == "/h2probe-",
      "a digit-class pattern yields its literal prefix")
check(rgd.literal_prefix("^/wp-json/batch/v1$") == "/wp-json/batch/v1",
      "a plain anchored path yields the whole path")
check(rgd.literal_prefix(r"^(?:/|/index\.php)\?rest_route=/batch/v1$") is None,
      "a leading alternation has no single literal, so it yields None")
check(rgd.literal_prefix("^/{2,}wp-json/batch/v1$") is None,
      "a quantified slash would widen to `/`, which is refused rather than shipped")
check(rgd.literal_prefix("/no-anchor.php") is None,
      "an unanchored pattern yields None (a prefix needs an anchored start)")
check(rgd.literal_prefix(r"^/a\?b$") == "/a?b",
      "an escaped literal is unfolded into the character it matches")
check(rgd.literal_prefix("") is None and rgd.literal_prefix("^") is None,
      "empty and anchor-only patterns yield None")

# --- fold_uri: the case form every emitted prefix has to be written in ---------------------------------
# gateway/src/main.rs::fold_for_matching ASCII-lowercases the request target before it tests
# `prefix.starts_with`, and a prefix is otherwise used raw. A mixed-case prefix is a rule that can
# never fire, and every entry in the store used to emit some of them (77 of CVE-2026-142748's 98).
check(rgd.fold_uri("/a%22b.aspx") == "/a%22b.aspx", "an already-lowercase target is unchanged")
check(rgd.fold_uri("/A%2Ephp") == "/a%2ephp", "upper-case ASCII and upper-case percent hex both fold")
check(rgd.fold_uri("/VDESK/INDEX.PHP3?resource=lab-desktop&cmd=") == "/vdesk/index.php3?resource=lab-desktop&cmd=",
      "the upper-case spelling and the lower-case spelling of a path fold to one string (120705's rule)")
check(rgd.fold_uri("/caf\u00e9.aspx") == "/caf\u00e9.aspx",
      "non-ASCII bytes are left alone, exactly as the Rust `to_ascii_lowercase` leaves them")
check(rgd.fold_uri("/a%2") == "/a%2" and rgd.fold_uri("%") == "%",
      "a truncated percent escape at the end of a target is not lost")
check(rgd.classify_variant("CVE-1", {"name": "upper", "tier": [1],
                                     "match": {"uri_regex": "^/WINDOWS/WinSxS$"},
                                     "gateway_prefixes": ["/WINDOWS/WinSxS"],
                                     "tests": {"positive": ["/WINDOWS/WinSxS/Default.aspx"]}})[2]
      == ["/windows/winsxs"],
      "a mixed-case variant is enforced with the folded prefix (the dead-rule case this fixes)")

# --- toml_string: the quoting rule for every value placed in a TOML array ----------------------------
# The `[detection]` lists used to be built with `'%s'`, which is fine until a value contains a
# double quote: CVE-2026-129243's body marker is `service="x/WFS"`, quotes and all, and it
# rendered as `"service="x/WFS""` - not a string TOML can read, so the shipped policy would have
# been rejected by the gateway that loads it.
check(rgd.toml_string("PHP_SESSION_UPLOAD_PROGRESS") == '"PHP_SESSION_UPLOAD_PROGRESS"',
      "a quote-free value renders exactly as the unescaped formatter rendered it")
check(rgd.toml_string('service="x/WFS"') == '"service=\\"x/WFS\\""',
      "a value containing double quotes has them escaped (the marker CVE-2026-129243 ships)")
check(rgd.toml_string("a\\b") == '"a\\\\b"', "a backslash is escaped, or TOML reads it as an escape")
check(rgd.toml_string("a\tb\nc\x01d") == '"a\\tb\\nc\\u0001d"',
      "control characters are escaped (a raw tab or NUL is not a valid TOML basic-string byte)")

# --- classify_variant: every state the renderer can report ------------------------------------------
check(rgd.classify_variant("CVE-1", {"name": "off", "enabled": False,
                                     "disabled_reason": "not ready",
                                     "match": {"uri_regex": "^/x$"}})[1] == "disabled",
      "an enabled:false variant is reported disabled, not dropped")
check(rgd.classify_variant("CVE-1", {"name": "logonly", "tier": [2],
                                     "match": {"uri_regex": "^/x$"}})[1] == "log-only",
      "a tier-2-only variant is reported log-only")
check(rgd.classify_variant("CVE-1", {"name": "no_uri", "tier": [1],
                                     "match": {"method": ["PRI"]}})[1] == "unsupported",
      "a variant with no uri_regex is unsupported (the gateway matches URI prefixes only)")
check(rgd.classify_variant("CVE-1", {"name": "ok", "tier": [1],
                                     "match": {"uri_regex": "^/x$"}})[:2] == ("CVE-1:ok", "enforced"),
      "a plain variant is enforced under its ID:variant reference")
check(rgd.classify_variant("CVE-1", {"name": "bad", "tier": [1],
                                     "match": {"uri_regex": "^/x$"},
                                     "gateway_prefixes": ["^/y$"]})[1] == "unsupported",
      "a declared prefix that is a pasted regex is refused")
check(rgd.classify_variant("CVE-1", {"name": "lie", "tier": [1],
                                     "match": {"uri_regex": "^/x$"},
                                     "gateway_prefixes": ["/not-a-fixture"]})[1] == "unsupported",
      "a declared prefix that matches no positive fixture is refused (the claim is checked)")
check(rgd.classify_variant("CVE-1", {"name": "declared", "tier": [1],
                                     "match": {"uri_regex": r"^(?:/a|/b)\?c$"},
                                     "gateway_prefixes": ["/a?c"],
                                     "tests": {"positive": ["/a?c", "/b?c"]}})[1] == "enforced",
      "a declared prefix that does prefix a fixture is accepted")

# --- header_value: the literal has to survive the gateway's shape tokenizer (friction-182) --------
# `Shape::parse` (gateway/src/policy/mod.rs:433) splits a shape line on whitespace and each token
# on its first `=`, so a header value with a space in it is not one predicate but two. CVE-2026-
# 146879 first declared `Basic bWl0ZWw6bWl0ZWw=`; the renderer called it enforced, emitted
# `... header_value=Authorization=Basic bWl0ZWw6bWl0ZWw=`, and the gateway refused the policy with
# `[detection] shape has unknown predicate "bWl0ZWw6bWl0ZWw"` - the lane's first `gw-ab.py --run`
# died at load, and nothing in the check sweep could see it. The store now declares the credential
# (`bWl0ZWw6bWl0ZWw=`), which the containment matcher also matches, and the renderer refuses
# anything it cannot put in one token instead of reporting it green.
check(rgd.is_header_value_literal("bWl0ZWw6bWl0ZWw=") is True,
      "the credential literal is a renderable value")
check(rgd.is_header_value_literal("Basic bWl0ZWw6bWl0ZWw=") is False,
      "a value with a space is refused (the shape the gateway read as two predicates)")
check(rgd.is_header_value_literal("a\tb") is False and rgd.is_header_value_literal("a\nb") is False,
      "a tab or a newline is whitespace to the Rust tokenizer as well")
check(rgd.is_header_value_literal("") is False and rgd.is_header_value_literal(None) is False
      and rgd.is_header_value_literal(7) is False,
      "empty, None and a non-string are refused (the check that used to be the only one)")
check(rgd.header_value_token({"header": "Authorization", "header_value": "bWl0ZWw6bWl0ZWw="})
      == "header_value=Authorization=bWl0ZWw6bWl0ZWw=",
      "the token is the `header_value=<Field>=<literal>` form the gateway splits back apart")
check(rgd.header_value_token({"header": "Authorization",
                             "header_value": "Basic bWl0ZWw6bWl0ZWw="}) is None,
      "an unrenderable pair yields no token rather than a line the parser rejects")
check(rgd.header_value_token({"header_value": "x"}) is None,
      "a header_value with no header name yields no token (shape_line used to raise KeyError)")
check(rgd.classify_variant("CVE-2026-146879",
                           {"name": "awv_service_account_authorization", "tier": [1, 2],
                            "match": {"header": "Authorization",
                                      "header_value": "Basic bWl0ZWw6bWl0ZWw="}})[1] == "unsupported",
      "the shape the store used to carry is reported unsupported, not enforced")
check("whitespace" in str(rgd.classify_variant(
    "CVE-2026-146879", {"name": "awv_service_account_authorization", "tier": [1, 2],
                        "match": {"header": "Authorization",
                                  "header_value": "Basic bWl0ZWw6bWl0ZWw="}})[3]),
      "and the refusal says why, so the fix is to declare the literal, not to guess")
check(rgd.classify_variant("CVE-2026-146879",
                           {"name": "awv_service_account_authorization", "tier": [1, 2],
                            "match": {"header": "Authorization",
                                      "header_value": "bWl0ZWw6bWl0ZWw="}})[1] == "enforced",
      "the declared form the store carries now is enforced")
check(rgd.shape_line("CVE-2026-146879", {"name": "awv_service_account_authorization",
                                         "tier": [1, 2],
                                         "match": {"header": "Authorization",
                                                   "header_value": "bWl0ZWw6bWl0ZWw="}})
      == "CVE-2026-146879:awv_service_account_authorization header_value=Authorization=bWl0ZWw6bWl0ZWw=",
      "and shape_line renders exactly the line the shipped policy carries")
check(rgd.shape_line("CVE-2026-146879", {"name": "awv_service_account_authorization",
                                         "tier": [1, 2],
                                         "match": {"header": "Authorization",
                                                   "header_value": "Basic bWl0ZWw6bWl0ZWw="}})
      is None,
      "shape_line emits nothing for a value the classifier refuses (the two used to disagree)")
check(rgd.shape_line("CVE-1", {"name": "noheader", "tier": [1],
                              "match": {"header_value": "x"}}) is None,
      "shape_line on a header_value with no header returns None instead of raising KeyError")

# --- render against the real store --------------------------------------------------------------------
store_text = open(STORE).read()
rendered, enforced, rows = rgd.render(store_text, STORE)
check("store_sha256" in rendered, "the render records the store digest it was generated from")
check(all(ref in rendered for ref, _, _, _ in rows),
      "every variant in the store is named in the render, enforced or not")
for prefix in (p for _, prefixes in enforced for p in prefixes):
    # `toml_string`, not '"%s"': a prefix holding a quote or a backslash (`/a"b.aspx`, and the
    # `\..\..` spelling CVE-2026-142748 declares) is emitted escaped, so asking the rendered file
    # for the unescaped form asked for a string it never writes - 15 false failures on that entry
    # while the same check passed on every entry whose prefixes happened to be quote-free.
    check(rgd.toml_string(prefix) in rendered, "enforced prefix is present: %s" % prefix)
check(all(prefix == rgd.fold_uri(prefix) for _, prefixes in enforced for prefix in prefixes),
      "every enforced prefix is emitted in the form the gateway compares against (no dead rule)")
check("header_value=Authorization=bWl0ZWw6bWl0ZWw=" in rendered,
      "CVE-2026-146879's header value is rendered from the credential literal the store declares")

# The contract friction-182 was missing, stated over the store rather than over one variant: every
# shape line the renderer produces has to be a line `Shape::parse` accepts, which means at least one
# predicate token and no token whose key the gateway does not know. Tokenised here the way the Rust
# parser tokenises (`split_whitespace`, i.e. `str.split()`), so an entry that renders a value with a
# space - or any other way the projection and the parser come apart - fails the sweep instead of
# failing a gateway start, which is where the last one was noticed.
GATEWAY_PREDICATES = {"protocol", "method", "ct", "cl", "header_prefix", "header_value",
                      "min_headers"}


def shape_line_parses(line):
    """True when gateway/src/policy/mod.rs::Shape::parse would accept `line`.

    Mirrors the parser: first whitespace-separated token is the claim key, every remaining token
    must be `key=value` with a key it knows, and a line with no predicates is refused because it
    would match everything.
    """
    tokens = line.split()
    if len(tokens) < 2:
        return False
    return all("=" in token and token.split("=", 1)[0] in GATEWAY_PREDICATES
               for token in tokens[1:])


store_variants = [(sig["id"], variant)
                  for sig in rgd.yaml.safe_load(store_text)["signatures"]
                  for variant in (sig.get("variants") or [])]
rendered_shape_lines = [line for line in (rgd.shape_line(sid, variant) for sid, variant in store_variants)
                        if line]
check(rendered_shape_lines,
      "the store projects shape lines at all (so the parseability check below is not vacuous)")
check(all(shape_line_parses(line) for line in rendered_shape_lines),
      "every shape line the renderer emits is parseable by the gateway (%d lines checked)" % len(rendered_shape_lines))
check(sum(1 for line in rendered.split("\n") if line.strip() == "[detection]") == 1,
      "exactly one [detection] table header is emitted")
try:
    import tomllib
except ImportError:  # Python 3.11 and later; the older interpreters in the matrix skip the parse
    tomllib = None
if tomllib is not None:
    parsed = tomllib.loads(rendered)
    check(sorted(parsed["detection"]) == ["body_markers", "prefixes", "shapes", "signatures"],
          "the rendered section parses as TOML (a marker with quotes used to break it)")
    check('service="x/WFS"' in parsed["detection"]["body_markers"],
          "the parsed body_markers carry the quoted marker as a literal, not as an escape sequence")

# --- the CLI contract ---------------------------------------------------------------------------------
work = tempfile.mkdtemp(prefix="pt-render-gw-")
out = os.path.join(work, "detection.toml")
proc = subprocess.run([sys.executable, SCRIPT, "--store", STORE, "--out", out],
                      stdout=subprocess.PIPE, stderr=subprocess.PIPE)
check(proc.returncode == 0 and os.path.isfile(out), "the CLI writes the file it was asked to write")


def without_stamp(text):
    """Drop the `generated_at:` line so two renders made at different times can be compared.

    `render()` stamps the current second into its header, so comparing a render made here with one
    made by the subprocess below compares two clocks, not two strings. That comparison is only
    equal when both land in the same second - measured 2026-11-24 as roughly one failure in six
    runs - which makes a green gate a coin toss rather than a claim about the CLI.
    """
    return "\n".join(line for line in text.split("\n")
                     if "#   generated_at: " not in line)


check(without_stamp(open(out).read()) == without_stamp(rendered),
      "the CLI writes exactly what render() produced (modulo the generation timestamp)")

empty = os.path.join(work, "empty.yaml")
with open(empty, "w") as handle:
    handle.write("signatures: []\n")
proc = subprocess.run([sys.executable, SCRIPT, "--store", empty, "--out", out],
                      stdout=subprocess.PIPE, stderr=subprocess.PIPE)
check(proc.returncode != 0, "an empty store is a refusal, not an empty file written over a good one")

missing = os.path.join(work, "nope.yaml")
proc = subprocess.run([sys.executable, SCRIPT, "--store", missing, "--out", out],
                      stdout=subprocess.PIPE, stderr=subprocess.PIPE)
check(proc.returncode != 0, "a missing store path exits non-zero")

# --- which selections --only can render (friction-210) ----------------------------------------------
# `--only <CVE>` is how an A/B run renders its `with` arm (lab/xdb-127507/gw-ab.py,
# lab/iis-145705/gw-ab.py), and the render used to gate the write on one thing: whether any selected
# variant landed in `prefixes`. A variant whose whole `match` is a body marker is enforced through
# `body_markers` instead (status `body`), so selecting one printed the section it *had* rendered -
# marker included - to stderr, refused to write the file and exited 1. CVE-2026-143945 is the entry
# that reported it; the matrix below is what stops the fix from degrading into "always exit 0", in
# the same file and next to the check that was wrong.
FIXTURES = [
    {"id": "FIX-URI", "code": 0, "why": "a URI-prefix entry renders",
     "variants": [{"name": "page", "tier": [1], "match": {"uri_regex": "^/fixme\\.php$"}}]},
    {"id": "FIX-HEADER", "code": 0, "why": "a header-value entry renders too (friction-182's surface)",
     "variants": [{"name": "token", "tier": [1],
                   "match": {"header": "Authorization", "header_value": "bWl0ZWw6bWl0ZWw="}}]},
    {"id": "FIX-BODY", "code": 0, "why": "a body-marker-only entry renders too (friction-210: it used to exit 1)",
     "variants": [{"name": "marker", "tier": [1], "match": {"body_marker": "FIX_MARKER"}}]},
    {"id": "FIX-LOGONLY", "code": 1, "why": "a tier-2-only entry is still refused (the gate was fixed, not removed)",
     "variants": [{"name": "logged", "tier": [2], "match": {"uri_regex": "^/logged\\.php$"}}]},
    {"id": "FIX-DISABLED", "code": 1, "why": "an enabled:false entry is still refused, for the same reason",
     "variants": [{"name": "off", "enabled": False, "disabled_reason": "fixture",
                   "match": {"uri_regex": "^/off\\.php$"}}]},
    {"id": "FIX-NOPE", "code": 2, "why": "an id the store does not contain is refused, and not silently",
     "variants": []},
]
fixture_store = os.path.join(work, "fixture-store.yaml")
with open(fixture_store, "w") as handle:
    handle.write(rgd.yaml.safe_dump(
        {"signatures": [{"id": fixture["id"], "variants": fixture["variants"]}
                        for fixture in FIXTURES if fixture["variants"]]},
        default_flow_style=False))


def run_cli(*args):
    """Run the CLI and return (code, stdout, stderr), both streams captured.

    The status alone is not the whole claim here: the defect exited 1 while printing a section, and
    a fix could pass a status-only check by writing garbage, so every row below also reads the file
    the run left on disk.
    """
    proc = subprocess.run([sys.executable, SCRIPT] + list(args),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return (proc.returncode, proc.stdout.decode("utf-8", "replace"),
            proc.stderr.decode("utf-8", "replace"))


for fixture in FIXTURES:
    fixture_id, wanted, why = fixture["id"], fixture["code"], fixture["why"]
    fixture_out = os.path.join(work, "only-%s.toml" % fixture_id)
    code, _, _ = run_cli("--store", fixture_store, "--only", fixture_id, "--out", fixture_out)
    check(code == wanted, "--only %s exits %d (%s)" % (fixture_id, wanted, why))
    check((code == 0) == os.path.isfile(fixture_out),
          "--only %s writes a file exactly when it exits 0" % fixture_id)

body_only_path = os.path.join(work, "only-FIX-BODY.toml")
body_only_render = open(body_only_path).read() if os.path.isfile(body_only_path) else ""
check("FIX_MARKER" in body_only_render,
      "the file --only FIX-BODY writes is the render that carries the marker it was asked for")
if tomllib is not None and body_only_render:
    parsed_body_only = tomllib.loads(body_only_render)
    check(parsed_body_only["detection"]["body_markers"] == ["FIX_MARKER"]
          and parsed_body_only["detection"]["prefixes"] == [],
          "that file declares the marker and an empty prefixes list, and still parses as TOML")

# The same question asked of the shipped store without hardcoding which ids qualify: a signature
# whose every variant is `body` is the shape that was reported (CVE-2026-143945), and this stays
# honest if the store grows more of them or retires the ones it has.
shipped_body_only = sorted(
    sig["id"] for sig in rgd.yaml.safe_load(store_text)["signatures"]
    if sig.get("variants")
    and {rgd.classify_variant(sig["id"], variant)[1] for variant in sig["variants"]} == {"body"})
check(bool(shipped_body_only),
      "the shipped store has body-marker-only signatures to check (%s)" % ", ".join(shipped_body_only))
for sig_id in shipped_body_only:
    code, _, _ = run_cli("--store", STORE, "--only", sig_id,
                         "--out", os.path.join(work, "store-%s.toml" % sig_id))
    check(code == 0, "--only %s exits 0 (body-marker-only entry of the shipped store)" % sig_id)


# A signature edit changes the store's sha256, and every shipped topology policy embeds it in its
# [detection] header. This file names the store, so it is one of the tests a session runs after
# touching signatures.yaml; the drift itself is asserted in test_topologies.py, which does not name
# the store - the 150185 review fix edited the store and left the shipped policies stale until the
# whole gate ran (publish-drift failed on 2026-12-19). Checking the hash here makes the cheap sweep
# catch it.
store_digest = hashlib.sha256(open(STORE).read().encode("utf-8")).hexdigest()
for topology in sorted(os.listdir(os.path.join(ROOT, "deploy", "topologies"))):
    policy = os.path.join(ROOT, "deploy", "topologies", topology, "policy.toml")
    if not os.path.exists(policy):
        continue
    check(("#   store_sha256: %s" % store_digest) in open(policy).read(),
          "deploy/topologies/%s/policy.toml carries the current store_sha256 (re-render it)" % topology)


if __name__ == "__main__":
    print("\ntest_render_gateway_detection.py: %d passed, %d failed" % (PASS, FAIL))
    sys.exit(1 if FAIL else 0)
