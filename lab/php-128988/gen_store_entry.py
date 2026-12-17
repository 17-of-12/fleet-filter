#!/usr/bin/env python3
r"""The CVE-2026-128988 fixture table, in one place, and the things generated from it.

Why the table is code and not prose
-----------------------------------

Three artefacts have to agree and have historically not: the signature store's `tests:` fixtures, the
routes the victim image actually serves, and the probes the gateway A/B replays. lab/php-129496 wrote
them out three times; lab/dlink-151073 and lab/asaftd-131524 fixed that by making the table a Python
constant and generating the rest (`gen_store_entry.py` there, `build-vhost.py` + `values.json` here).
This file is that constant, and `poc.py --self-test` fails if the store entry's fixture lists stop
matching it.

What the table is
-----------------

Every row is one *value* the application is asked about, in both spellings the request can carry: the
raw bytes PHP's escaping function will receive, and the percent-encoded form the request target has
to use (in a URI, 0xC1 can only be written `%c1`, which is what makes this CVE's payload matchable by
a gateway that compares literals).

The rows split into two kinds, and the split is the reason the entry's fixture list is worth anything:

  * the rows where the two engines **disagree** - `escapeshellcmd()` on 8.4.26 leaves the trail byte
    unescaped, 8.4.29 escapes it. These are the entry's tier-1 positives, because they are the
    requests that only exist while the bug does;
  * the rows where they **agree** - `id`, a valid multibyte character whose trail byte is not a shell
    metacharacter, a byte pair that is not a valid character at all, the same bytes capitalised.
    These are the entry's negatives: the requests a signature must not claim, and the only proof that
    the rule is "a metacharacter hidden in a multibyte sequence" rather than "any request to a PHP
    file".

Paths are per row, not global: the entry declares `/index.php?cmd=` and `/shell.php?cmd=`, and every
row is testable through both (conf/apache-lab.conf makes index.php the front controller and shell.php
a real file that includes it).

Usage
  ./gen_store_entry.py --dump-values   write src/values.json (what the app and poc.py read)
  ./gen_store_entry.py --dump-tests    print the store entry's tests:/gateway_prefixes: blocks
  ./gen_store_entry.py --check-sync    compare those blocks against controller/signatures
"""
import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))  # lab/php-128988 -> lab -> the repo root
STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")
VALUES_JSON = os.path.join(HERE, "src", "values.json")

CVE = "CVE-2026-128988"
ADVISORY = "GHSA-8w5p-3fr7-83xp"

# The victim pair, as deployed on ff-apache02. The lab follows the fleet's one-victim-pair-per-CVE
# layout (lab/php-129496 = ff-php-129496 + ff-php-129496-patched, lab/asaftd-131524 = ff-asaftd +
# ff-asaftd-patched), so the two arms are two containers on consecutive ports, both from
# lab/php-128988/Containerfile with one build arg changed. `lab-version-check.py` reads the versions
# from IMAGES below and compares them with what the host reports.
VICTIM_HOST = "ff-apache02"
VICTIM_IP = "10.20.0.226"
PORTS = {"vuln": 8140, "patched": 8141}
# Naming follows the newest lanes (`ff-<app>-<CVE>-vuln` / `-patched`, as ff-dlink-151073-vuln,
# ff-asaftd-131524-vuln and ff-iis-105519-vuln are named); the older ff-php-129496 / -mit /
# -patched triple predates it. Ports 8140/8141 are the next free pair after 8139 (measured with
# `podman ps -a` on 2026-12-17: the last published port was ff-asaftd-131524-patched 8139).
CONTAINERS = {"vuln": "ff-php-128988-vuln", "patched": "ff-php-128988-patched"}
IMAGES = {"vuln": "php:8.4.26-apache", "patched": "php:8.4.29-apache"}

# The advisory's own affected set, repeated here so the version check is a fact in the tree and not a
# sentence in a document: 8.4.* < 8.4.29, 8.5.* < 8.5.14, 8.6.* < 8.6.1. The fleet runs 8.4.26
# (config/estate.yaml engines.php.version, and ff-php's own `X-Powered-By: PHP/8.4.26`), which is in
# the first range; the patched twin is 8.4.29, the exact fixed version - the discipline lab/iis-145705
# records as "if a version can be pinned, a manifest that does not pin it is lying".
AFFECTED = ["8.4.0-8.4.28", "8.5.0-8.5.13", "8.6.0"]
FIXED_IN = ["8.4.29", "8.5.14", "8.6.1"]

# The locale the bug needs, and therefore the locale the Containerfile installs and the container runs
# with (ENV LAB_LOCALE). `zh_CN.GBK` is the one the pair below was measured under; zh_CN.GB18030 and
# ja_JP.EUC-JP are also generated, and zh_TW (Big5) is listed in the advisory but not available on
# Debian bookworm - see lab/apps/php.md for what each image actually ships.
LAB_LOCALE = "zh_CN.GBK"

# The paths the entry declares. Both are real files in the image, so neither is an Apache 404 (the
# wall lab/apps/php.md records as "a 404 that was a rewrite, not a missing file").
PHP_PATHS = ["/index.php", "/shell.php"]
STATIC_PATHS = ["/assets/app.css"]

# The entry's variant names, in one place, because three things have to spell them the same way: the
# store entry, poc.py's probe_groups() (which the A/B harness looks variants up by name - the
# dlink-151073 wall) and poc.py --self-test (which fails if a variant exists in the store without a
# probe group).
VARIANT_URI = "cmd_value_legacy_metachar"
VARIANT_BODY = "cmd_body_legacy_metachar"
VARIANT_SURFACE = "php_pages_served"
VARIANTS = (VARIANT_URI, VARIANT_BODY, VARIANT_SURFACE)

# The one literal the body-marker variant enforces (the renderer's body_markers surface takes a single
# literal per variant), and the header names / values the victim's own answers use, kept here so the
# store, the app, poc.py and the README quote one list instead of four.
BODY_MARKER = "cmd=%c1%5c"
VICTIM_HEADERS = {
    "X-Lab-App": "cve-2026-128988",
    "X-Lab-PHP": "8.4.26-apache2handler",
    "X-Lab-Locale": "zh_CN.GBK",
    "X-Lab-Cmd-Esc": "c15c",
    "X-Lab-Arg-Esc": "27c15c27",
}


def variant_names() -> tuple[str, ...]:
    """The entry's variant names, as the store spells them."""
    return VARIANTS

# The shell metacharacters PHP's escapeshellcmd() is documented to escape, as percent-encodings in
# both hex casings the wild uses: 5B `[`  5C `\`  5D `]`  60 `` ` ``  7B `{`  7C `|`  7D `}`  7E `~`.
# Kept as data so the regex, the fixtures and the README quote the same list.
METACHARS = ["5B", "5C", "5D", "60", "7B", "7C", "7D", "7E"]


def pct(hexstr):
    r"""`c15c6964` -> `%c1%5cid`: percent-encode exactly the bytes a URI has to encode.

    Only the bytes outside RFC 3986's unreserved set (`A-Za-z0-9._~-`) are escaped. Encoding `id` as
    `%69%64` would be legal but wrong: no client or PoC sends that, and a fixture nobody sends is a
    fixture nobody attacks with (the 145705 correction's rule - the fixture list has to be the
    requests, not a rendering of them).
    """
    out = []
    for i in range(0, len(hexstr), 2):
        char = chr(int(hexstr[i:i + 2], 16))
        out.append(char if re.match(r"[A-Za-z0-9._~-]", char) else "%%%s" % hexstr[i:i + 2].lower())
    return "".join(out)


# id                     value (hex)   the two arms' `cmd_esc_hex`, measured 2026-12-17   why this row exists
# ---------------------------------------------------------------------------------------------
# `MEASURED` is the reason this lane's fixture list is a claim and not a guess: it is what
# ff-php-128988-vuln (php:8.4.26-apache) and ff-php-128988-patched (php:8.4.29-apache) answered to
# `GET /index.php?cmd=<value>` on 2026-12-17, the same numbers poc.py's arms/vuln.json and
# arms/patched.json carry. The class of a row is *derived* from it, not typed by hand: a row is a
# positive when the two engines answer differently, and a negative when they answer the same. That is
# the whole test for "is this request an instance of the CVE", and it is the fix for the mistake this
# file shipped with - the first draft labelled `gb2312-pipe`, `gb2312-bs` and `big5-bs` as positives
# because they are multibyte-with-metacharacter in the abstract, and the measured answer was that
# both engines escape them identically (those byte pairs are not characters in the locale the image
# installs, so there is nothing for the fix to be wrong about). See lab/apps/php.md, "a multibyte
# sequence the codec rejects is not this CVE".
MEASURED = {
    # id                vulnerable 8.4.26   fixed 8.4.29       the value
    "gbk-pipe-id":    ("c17c6964",          "c127275c7c6964", "c17c6964"),
    "gbk-bs":         ("c15c",              "c127275c5c",     "c15c"),
    "gbk-bs-id":      ("c15c6964",          "c127275c5c6964", "c15c6964"),
    "gbk-tick-id":    ("c1606964",          "c127275c606964", "c1606964"),
    "gbk-tick-id2":   ("c16069645c60",      "c127275c6069645c60", "c160696460"),
    "utf8-as-gbk":    ("e3815c5c",          "e38127275c5c",   "e3815c"),
    "gb2312-pipe":    ("5c7c",              "5c7c",           "a17c"),
    "gb2312-bs":      ("5c5c",              "5c5c",           "a15c"),
    "big5-bs":        ("5c5c",              "5c5c",           "a45c"),
    "id":             ("6964",              "6964",           "6964"),
    "gbk-semi":       ("5c3b",              "5c3b",           "c13b"),
    "gbk-nonmeta":    ("a4a2",              "a4a2",           "a4a2"),
}

# The rows in table order, and the class each one earns from the measurement above.
VALUE_ORDER = tuple(MEASURED)
POSITIVE_VALUES = [k for k in VALUE_ORDER if MEASURED[k][0] != MEASURED[k][1]]
NEGATIVE_VALUES = [k for k in VALUE_ORDER if MEASURED[k][0] == MEASURED[k][1]]

# Values the entry also serves as an extra spelling of a row, so a fixture the store declares is a
# route the app really answers rather than a string the PoC can only assert (145717's rule).
EXTRA_SERVES = {"gbk-bs": ["/index.php?cmd=%C1%5C"]}


def value_by_id():
    """{row id: the raw byte string, as hex} - the value PHP's escaping functions receive."""
    return dict((value_id, MEASURED[value_id][2]) for value_id in VALUE_ORDER)


def variant_regex():
    r"""The tier-1 pattern, built from the measured rows so the list and the pattern cannot drift.

    `^(?:/index\.php|/shell\.php)\?cmd=` then the byte pair the fix is wrong about, then the rest of
    the value, then the following parameters. The pair is written as the alternatives the measurement
    covered, in both hex casings - `%[cC]1` with an escapable trail byte, and `%[eE]3%81` with `5C`.

    Two generalisations are made from the six measured positives, and both are stated instead of
    hidden (the format lab/iis-105519's corrections and lab/dlink-151073's PR #140 note use):

      * after the measured lead byte `C1`, all eight metacharacters escapeshellcmd() is documented to
        escape are claimed, although 5C, 7C and 60 are the measured three. The fix is per byte pair,
        not per codepoint, so a partner byte that forms a character with C1 behaves the same;
      * `%[eE]3%81%5[cC]` is the three-byte UTF-8 spelling of a character that is a GBK pair plus a
        backslash, measured on both arms.

    What is *not* generalised, and why: the lead byte. The first draft of this entry generated
    `[89A-Fa-f][0-9A-Fa-f]`, which claims every lead byte in the multibyte range; the measurement
    showed `A1 5C`, `A1 7C` and `A4 5C` answered identically on both arms (the pair is not a
    character in the container's zh_CN.GBK, so the lead byte is dropped by the escaping on 8.4.26 as
    well as 8.4.29 and there is no fix to be wrong about). A regex that claims bytes the fixed engine
    handles the same way is a rule that fires on requests the advisory does not cover, which is the
    class of mistake lab/php-129496's variant list is written to avoid.
    """
    def encoded(byte_hex):
        """`5B` -> `%5[Bb]`, `60` -> `%60` (both hex casings, the way CVE-2026-142748 writes them)."""
        high, low = byte_hex[0].upper(), byte_hex[1]
        body = "[%s%s]" % (low.upper(), low.lower()) if low.isalpha() else low.upper()
        return "%" + high.upper() + body

    head = "^(?:/index\\.php|/shell\\.php)\\?cmd="   # ^(?:/index\.php|/shell\.php)\?cmd=
    meta = "|".join(encoded(m) for m in METACHARS)          # %5[Bb]|%5[Cc]|%5[Dd]|%60|...
    pairs = f"(?:%[cC]1(?:{meta})|%[eE]3%81%5[cC])"
    rest = "(?:[A-Za-z0-9]|%[0-9A-Fa-f]{2})*(?:&[^\\s]*)?$"   # the value behind the pair, then params
    return head + pairs + rest


def positive_targets():
    """Every request target the entry's tier-1 variant declares, in store order."""
    out = []
    by_id = value_by_id()
    for value_id in POSITIVE_VALUES:
        for path in PHP_PATHS:
            out.append((value_id, "%s?cmd=%s" % (path, pct(by_id[value_id]))))
    # The upper-case percent spelling, which the regex accepts through `[89A-Fa-f]` and which the
    # gateway sees as the same target after folding - declared so a capitalised probe is a fixture
    # rather than an surprise (the /API-import precedent in CVE-2026-129474's fixture list).
    out.append(("gbk-bs-upper", "/index.php?cmd=%C1%5C"))
    return out


def negative_targets():
    """The requests the regex must not match, each one a claim this entry declines to make."""
    out = []
    by_id = value_by_id()
    for value_id in NEGATIVE_VALUES:
        out.append((value_id, "/index.php?cmd=%s" % pct(by_id[value_id])))
    out.extend([
        ("no-cmd-param", "/index.php?x=%c1%5c"),        # the entry names `cmd`; other names are not it
        ("no-query", "/index.php"),                     # the app's page with no value at all
        ("case-spelling", "/SHELL.PHP?cmd=%c1%5c"),     # the store's regex does not fold, the gateway does
        ("static-asset", STATIC_PATHS[0]),              # served by Apache, never by PHP
    ])
    return out


def gateway_prefixes():
    r"""Every declared prefix: the literal prefixes of the positive fixtures, deduplicated, sorted.

    The renderer derives a prefix from an anchored regex only when the regex starts with a literal
    (bin/render-gateway-detection.py:169); with `(?:/index\.php|/shell\.php)` opening with an
    alternation there is no derivable literal, so the prefixes are declared (the batch_route_query
    precedent CVE-2026-63030 documents). Declaring the *whole* set - one prefix per positive fixture -
    rather than the two bare paths is what lets the A/B answer the payload rows and still proxy
    `/index.php?cmd=id`, which is the benign control the with-arm needs.
    """
    prefixes = set()
    for _value_id, target in positive_targets():
        path, _, query = target.partition("?")
        cmd = [p for p in query.split("&") if p.startswith("cmd=")]
        if cmd:
            prefixes.add("%s?%s" % (path, cmd[0]))
    return sorted(prefixes)


def render_tests():
    r"""The `tests:` block, in the layout sigtest reads (one block per class, one comment per row).

    The comment line carries the row id, so a reviewer reading a fixture can trace it to the measured
    row in VALUES (and therefore to the recorded response in evidence/) - the 129496 habit of putting
    `# abraxas lab/poc.py:477-480` above each fixture, applied to a table instead of to prose.
    """
    lines = ["        tests:", "          positive:"]
    for value_id, target in positive_targets():
        lines.append("            - %s   # %s" % (target, value_id))
    lines.append("          negative:")
    for value_id, target in negative_targets():
        lines.append("            - %s   # %s" % (target, value_id))
    return "\n".join(lines)


def render_prefixes():
    lines = ["        gateway_prefixes:"]
    for prefix in gateway_prefixes():
        lines.append("          - %s" % prefix)
    return "\n".join(lines)


def dump_values(path=VALUES_JSON):
    """Write the table the container's app and poc.py both read (the dlink values.json pattern)."""
    rows = []
    for value_id in VALUE_ORDER:
        vuln_esc, patched_esc, hexval = MEASURED[value_id]
        positive = value_id in POSITIVE_VALUES
        serves = ["%s?cmd=%s" % (p, pct(hexval)) for p in (PHP_PATHS if positive else [PHP_PATHS[0]])]
        serves += EXTRA_SERVES.get(value_id, [])
        row = {"id": value_id, "value_hex": hexval, "value_pct": pct(hexval),
               "serves": serves, "klass": "positive" if positive else "negative",
               # The measurement the class is derived from, shipped with the row so the image can
               # answer "what did you record?" without the reader opening a second file.
               "measured": {"vuln_cmd_esc_hex": vuln_esc, "patched_cmd_esc_hex": patched_esc}}
        rows.append(row)
    payload = {"cve": CVE, "generated_by": "lab/php-128988/gen_store_entry.py",
               "locale": LAB_LOCALE, "arms": {"images": IMAGES, "ports": PORTS,
                                              "containers": CONTAINERS},
               "values": rows}
    text = json.dumps(payload, indent=1, sort_keys=True) + "\n"
    if os.path.isfile(path) and open(path, encoding="utf-8").read() == text:
        return path
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    return path


def store_entry_tests():
    """Read this CVE's variant fixture lists back out of the store, as they are committed."""
    text = open(STORE, encoding="utf-8").read()
    match = re.search(r"\n  - id: %s\n" % re.escape(CVE), text)
    if not match:
        raise SystemExit("gen_store_entry: %s is not in %s" % (CVE, STORE))
    block = text[match.start():].split("\n  - id: ")[0]
    variant = block.split("      - name: ")[1]
    found = {"positive": [], "negative": []}
    bucket = None
    for line in variant.splitlines():
        stripped = line.strip()
        if stripped in ("positive:", "negative:"):
            bucket = stripped.rstrip(":")
        elif stripped.startswith("- ") and bucket:
            value = stripped[2:].split("  #")[0].strip()
            found[bucket].append(value)
        elif stripped.startswith("verify:") or stripped.startswith("response_profile:"):
            bucket = None
    return found


def check_sync():
    """Fail if the store's fixtures and this table have drifted apart."""
    try:
        import yaml  # noqa: F401  (the same dependency tests/unit/test_signatures.py uses)
    except ImportError:
        raise SystemExit("gen_store_entry: PyYAML is required to read the store "
                         "(the project venv has it: .venv/bin/python)")
    with open(STORE, encoding="utf-8") as handle:
        store = yaml.safe_load(handle)
    entry = [e for e in store["signatures"] if e.get("id") == CVE]
    if not entry:
        raise SystemExit("gen_store_entry: %s is not in %s" % (CVE, STORE))
    problems = []
    declared = set()
    for variant in entry[0]["variants"]:
        for target in variant.get("tests", {}).get("positive", []):
            declared.add((variant["name"], target))
    expected = set(("cmd_value_legacy_metachar", target) for target in
                   [t for _v, t in positive_targets()])
    missing = sorted(expected - declared)
    extra = sorted(k for k in (declared - expected) if k[0] == "cmd_value_legacy_metachar")
    if missing:
        problems.append("declared in the store but not generated: %s" % ", ".join(m for _n, m in missing))
    if extra:
        problems.append("generated but not declared: %s" % ", ".join(m for _n, m in extra))
    regex = entry[0]["variants"][0]["match"]["uri_regex"]
    if regex != variant_regex():
        problems.append("the store's uri_regex is not the one gen_store_entry.py renders")
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description="CVE-2026-128988 fixture table")
    parser.add_argument("--dump-values", action="store_true", help="write src/values.json")
    parser.add_argument("--dump-tests", action="store_true", help="print the store tests: block")
    parser.add_argument("--dump-prefixes", action="store_true", help="print gateway_prefixes:")
    parser.add_argument("--check-sync", action="store_true", help="compare the store with this table")
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])
    done = False
    if args.dump_values:
        print(dump_values())
        done = True
    if args.dump_tests:
        print(render_tests())
        done = True
    if args.dump_prefixes:
        print(render_prefixes())
        done = True
    if args.check_sync:
        problems = check_sync()
        for problem in problems:
            print("MISMATCH %s" % problem)
        print("sync: %s" % ("OK" if not problems else "%d problem(s)" % len(problems)))
        return 0 if not problems else 1
    if not done:
        parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
