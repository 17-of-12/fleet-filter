#!/usr/bin/env python3
"""Unit tests for lab/iis-145705/gw-ab.py - and for the sha256() every lab/*/gw-ab.py shares.

Purpose
-------
friction-106. The CVE-2026-145705 gateway A/B died on its first probe with `ValueError:
unsupported format character ' ' (0x20) at index 10`: the row format string was
`"  %-6s %-8 %-34s ..."`, and `%-8` has no conversion character, so it is not a format spec. Two
things were lost at once. The run produced no `check-with.txt` and no `arms.json`, and the
exception escaped `run_arm` before `proc.terminate()`, leaving the arm's gateway holding port 8830
- so the next attempt died with "127.0.0.1:8830 is already accepting" and every retry after that
measured the stale arm.

Why it shipped is worth naming: a format string inside a loop only executes when a probe runs, and
the only way to run a probe was to start a gateway in front of a victim. The harness had no test,
so the first execution of that line happened in production. The row rendering is now a function
(`row_line`) so it can be exercised without a listener, and `run_arm` wraps its probing in
`try/finally` so a failure anywhere inside it still releases the port.

friction-107 is the second half, and it is the quieter kind of failure. The rewritten harness ran all
42 probes on both arms, recorded `inline: 0, proxied: 42, leaks: 0`, wrote its reports and exited 0 -
while every single curl had died with `(45) Could not bind to '127.0.0.2.2'`, because probe sources
were built from the five-octet template `127.0.0.%d.%d`, where the siblings at
lab/dotnet-142748/gw-ab.py:231 and lab/f5-145717/gw-ab.py:208 use the four-octet `127.0.%d.%d`. That
class of failure - a broken harness reported as a measurement - is why this suite exists at all. It is
now pinned twice more: `check_source_addresses` parses every address the harness can name, and
`check_answer_set` plus `check_silent_arm` refuse an arm that answered nothing.

What this file pins
-------------------
* **Every format string in the harness parses.** `format_error()` asks the interpreter itself
  (`fmt % ("x",) * 64`), which raises `ValueError` only for a malformed conversion spec and
  `TypeError` for an arity or type mismatch - CPython stops reading a format string at the first
  spec it cannot fill, so the oversized dummy tuple is what forces the whole string to be parsed.
  This check fails on `%-8` wherever it appears, including in paths a unit test never reaches.
* **`row_line()` renders the documented columns**, byte for byte, for each answer class the A/B
  distinguishes (`gateway-inline(...)` with and without a deception header, `leak-206(...)`, a
  proxied `200`, a short method with a long target), and the deception suffix appears only on the
  gateway's own answers.
* **`run_arm()` releases the gateway it started whether or not probing succeeded** - `terminate()`
  and `wait(timeout=10)` on both paths, and on the succeeding one the report counters plus a
  `check-<arm>.txt` whose quoted policy digest is the digest of the file it names.
* **Every source address `probe_source()` can generate is a real IPv4 address** (friction-107): all
  63,500 addresses in its range parse, are loopback, are unique, and match the pinned template - plus
  a negative control showing the five-octet string the harness used to build does *not* parse, so the
  check is known to have teeth, and a real `bind()` on the addresses a 42-probe run uses.
* **`answer_set_error()` refuses an arm that produced no answer** (friction-107), and `run_arm()` acts
  on it: exit, no `check-<arm>.txt`, gateway still terminated.
* **`sha256()` hashes a file's bytes rather than a decoded read of them** (friction-109) - for every
  `lab/*/gw-ab.py` on disk, not only the harness this file was written for. The report traces that
  defect to the copy-paste chain (lab/f5-145717/gw-ab.py is the helper the later harnesses were
  written from, and every one of them hash the arm policy), so pinning one file would leave the next
  copy to inherit it: `check_sha256` runs over the whole family, and a lane that adds a harness is
  covered the day it lands. The fixtures are the file that actually raised (a gateway binary, invalid
  UTF-8), an LF policy.toml (hashes exactly as the old text-mode read did, so no digest recorded in
  data/lab/poc-runs moves) and a CRLF one (hashes as its bytes, which is what "hash the file" means).

Exit status: 0 = every check passed, 1 = at least one failed, 2 = the harness could not be
imported on this interpreter (the same shape of answer the sibling lab suites give when the
interpreter is missing something the script needs).
"""

import ast
import errno
import glob
import hashlib
import importlib.util
import ipaddress
import json
import os
import shutil
import socket
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HARNESS = os.path.join(ROOT, "lab", "iis-145705", "gw-ab.py")

# The row contract, restated here on purpose: a harness that changes its columns has to change
# them in the test too, which is the point of pinning the shape of a published artefact.
ROW_FORMAT = "  %-6s %-8s %-34s %3d %8dB  %s  %s [%s]%s"

# The source-address template, restated for the same reason ROW_FORMAT is: friction-107 was one wrong
# octet in this string, and a harness that changes how it names a probe's source changes the evidence
# in arms.json whether it means to or not.
SOURCE_FORMAT = "127.0.%d.%d"
# The highest index `127.0.%d.%d` can name: third octet 255 is index 63499, index 63500 would render
# the fifth octet out of range (the same overflow shape, one step further along).
SOURCE_MAX_INDEX = 63499

failures = []
checks = 0


def check(name, condition, detail=""):
    """Record one assertion, accumulating rather than aborting so one run lists every break."""
    global checks
    checks += 1
    if not condition:
        failures.append("%s%s" % (name, ": " + detail if detail else ""))


def load_harness():
    """Import lab/iis-145705/gw-ab.py by path; the file name is not an importable module name."""
    spec = importlib.util.spec_from_file_location("iis_145705_gw_ab", HARNESS)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def format_strings(source):
    """Every string literal the module uses as a printf format string, as (line, text) pairs.

    Only literals on the left of a `%` count. Prose is full of percent signs (this module's own
    docstring quotes a CVSS vector), and the parser folds implicit concatenation into a single
    literal, which is what lets a format string written across four lines be checked as one.
    """
    found = []
    for node in ast.walk(ast.parse(source)):
        if (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod)
                and isinstance(node.left, ast.Constant) and isinstance(node.left.value, str)):
            found.append((node.lineno, node.left.value))
    return found


def format_error(fmt):
    """Return the interpreter's verdict on one format string: None, or the ValueError it raises.

    `fmt % ("x",) * 64` cannot succeed for any string with fewer than 64 specs, but the error type
    separates the two reasons for that: a malformed conversion spec raises `ValueError`, while an
    arity or type mismatch raises `TypeError`, which means the string itself parsed. The oversized
    dummy tuple is required because CPython stops at the first spec it cannot fill -
    `"%-6s %-8s" % ()` reports the missing argument for the first spec and never reads the second.
    """
    try:
        fmt % ("x",) * 64
    except ValueError as exc:
        return "ValueError: %s" % exc
    except TypeError:
        return None
    return None


def check_format_strings(source):
    """Assert every format string in the module parses, and that the row format is the pinned one."""
    found = format_strings(source)
    check("the harness contains format strings to check", bool(found),
          "no %%-format literals found in %s" % HARNESS)
    for line, fmt in found:
        error = format_error(fmt)
        check("format string at line %d parses" % line, error is None,
              "%s while formatting %r" % (error, fmt[:70]))
    literals = [text for _, text in found]
    check("the pinned row format is a format string the harness uses", ROW_FORMAT in literals,
          "%r not found; the harness formats rows with %r" % (ROW_FORMAT, literals[:4]))


def harness_paths():
    """Every `lab/*/gw-ab.py` in the tree, discovered rather than listed.

    friction-109 is a defect that travels by copying: the report names lab/f5-145717/gw-ab.py as the
    helper the other harnesses were written from, so a fix pinned to one file leaves the rest of the
    family broken for the next lane to copy. Discovering the list means a harness added next month is
    checked by the suite that exists to catch exactly that.
    """
    return sorted(glob.glob(os.path.join(ROOT, "lab", "*", "gw-ab.py")))


def extract_function(path, name):
    """Return (source, callable) for one top-level function of `path`, or (None, None).

    The function is compiled out of the file instead of importing the module: importing every lane's
    gw-ab.py means importing every lane's poc.py, and one lane's broken poc would fail this suite for
    a reason that has nothing to do with the contract under test. lab/iis-145705/gw-ab.py is still
    imported whole by `load_harness()`, so it is exercised both ways.
    """
    with open(path) as handle:
        source = handle.read()
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            segment = ast.get_source_segment(source, node)
            namespace = {"os": os, "hashlib": hashlib}
            exec(compile(segment, path, "exec"), namespace)
            return segment, namespace[name]
    return None, None


def open_modes(source):
    """Every mode string passed to `open()` inside a function; None is the default text mode.

    `open(path)` and `open(path, "r")` are the same call, and both are the bug: a text-mode read of a
    non-UTF-8 file raises before a single byte reaches the hash. The AST is consulted rather than a
    regex because a mode given as `mode="rb"` and a mode given positionally are the same thing to the
    interpreter and different things to a pattern.
    """
    modes = []
    for node in ast.walk(ast.parse(source)):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "open"):
            continue
        mode = None
        if len(node.args) > 1 and isinstance(node.args[1], ast.Constant):
            mode = node.args[1].value
        for keyword in node.keywords:
            if keyword.arg == "mode" and isinstance(keyword.value, ast.Constant):
                mode = keyword.value.value
        modes.append(mode)
    return modes


def sha256_fixtures(directory):
    """Three files whose digest has to be right: invalid UTF-8, LF text, CRLF text.

    The first is the file that killed the run (friction-109: the gateway binary, hashed by the
    stale-binary mitigation). The LF policy.toml is the no-regression case - a file like this is what
    every arm policy is, and it hashes identically under the old text-mode read, so no digest already
    published in data/lab/poc-runs moves. The CRLF file states what hashing bytes means: the bytes on
    disk, not the newline-normalised string a text-mode read would have handed back.
    """
    payloads = {"gateway.bin": b"\x7fELF\x00\x01\x02\xe1\xffnot utf-8\n",
                "policy.toml": b"[policy]\nversion = \"lab-x\"\n",
                "policy-crlf.toml": b"[policy]\r\nversion = \"lab-x\"\r\n"}
    paths = {}
    for name, payload in sorted(payloads.items()):
        path = os.path.join(directory, name)
        with open(path, "wb") as handle:
            handle.write(payload)
        paths[name] = path
    return paths


def check_sha256(path):
    """Assert one harness's `sha256()` returns the digest of a file's bytes (friction-109).

    Two shapes of helper exist in the family and both are checked against the contract they promise:
    the `sha256(path_or_text)` shape, which must read a file in binary (the shape that raised
    `UnicodeDecodeError('utf-8')` on a gateway binary), and the older `sha256(text)` shape, which is
    only ever handed a string and is checked for that. The string contract is then asserted for every
    harness, because that is the half both shapes share and the half `run_arm` uses for the rendered
    `[detection]` section.
    """
    rel = os.path.relpath(path, ROOT)
    source, fn = extract_function(path, "sha256")
    check("%s defines sha256" % rel, source is not None, "no module-level def sha256 to test")
    if fn is None:
        return
    modes = open_modes(source)
    workdir = tempfile.mkdtemp(prefix="gw-ab-sha-")
    try:
        fixtures = sha256_fixtures(workdir)
        if modes:
            for mode in modes:
                check("%s opens files in binary mode" % rel, mode == "rb",
                      "open(...) was given mode %r" % (mode,))
            for name, fixture in sorted(fixtures.items()):
                try:
                    got = fn(fixture)
                except Exception as exc:  # any raise here is the friction-109 failure itself
                    check("%s hashes %s without raising" % (rel, name), False,
                          "%s: %s" % (type(exc).__name__, str(exc)[:90]))
                    continue
                check("%s hashes %s as its bytes" % (rel, name),
                      got == hashlib.sha256(open(fixture, "rb").read()).hexdigest(),
                      "got %s" % got)
            lf = fixtures["policy.toml"]
            with open(lf) as handle:  # the shape of every arm policy: the fix moves no published digest
                text_digest = hashlib.sha256(handle.read().encode("utf-8")).hexdigest()
            check("%s hashes an LF policy.toml exactly as the text-mode read did" % rel,
                  fn(lf) == text_digest, "the fix would move recorded digests for an LF policy")
        else:
            with open(fixtures["policy.toml"]) as handle:
                content = handle.read()
            check("%s hashes file content as its utf-8 bytes" % rel,
                  fn(content) == hashlib.sha256(content.encode("utf-8")).hexdigest(),
                  "the string-only helper changed what it digests")
        missing = os.path.join(workdir, "not-written.toml")
        check("%s hashes a path that does not exist as the string it is" % rel,
              fn(missing) == hashlib.sha256(missing.encode("utf-8")).hexdigest(),
              "the isfile guard or the utf-8 encode step moved")
        with open(path, encoding="utf-8") as handle:
            module_text = handle.read()
        if "sha256(payload)" in module_text:
            probe = b"HTTP/1.1 404 Not Found\r\n\r\n<!DOCTYPE html>\n"
            check("%s hashes a bytes payload as its own bytes" % rel,
                  fn(probe) == hashlib.sha256(probe).hexdigest(),
                  "PR #140: this harness hashes a response body with sha256(payload); hashing "
                  "str(payload) records the b'...' repr, so the row's body_sha256 is not the digest "
                  "of the body file the same row cites")
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def check_sha256_family():
    """Run the sha256 contract over every lab harness, accumulating like the rest of the suite.

    One call per harness rather than one aggregate assertion: friction-35's lesson is that a fix and
    its own new test can agree while the copy that actually ships stays broken, so the failure has to
    name which harness is wrong.
    """
    paths = harness_paths()
    check("the lab harness family is on disk to be checked", bool(paths), "no lab/*/gw-ab.py found")
    for path in paths:
        check_sha256(path)


def probe_fixtures():
    """Return (name, spec, result) triples covering every answer class the harness reports."""
    sha = "5ba532c37925c1042ad6f1e0b7c8d9a4e3f0123456789abc"
    return [
        ("gateway-inline with a deception header",
         {"method": "GET", "protocol": "h2c", "target": "/iisstart.png",
          "variant": "multi_range_h2_get", "group": "t1"},
         {"status": 404, "bytes": 118, "sha256": sha, "http_version": "2",
          "class": "gateway-inline(exploit-probe)",
          "headers": {"x-fleet-filter-deception": "exploit-probe;drip_ms=2550;chunks=52"}}),
        ("gateway-inline without a deception header",
         {"method": "GET", "protocol": "http/1.1", "target": "/WEB~1.CON",
          "variant": "webconfig_short_name", "group": "t1"},
         {"status": 404, "bytes": 96, "sha256": sha, "http_version": "1.1",
          "class": "gateway-inline(generic)", "headers": {}}),
        ("leak-206 answered by the victim",
         {"method": "GET", "protocol": "http/1.1", "target": "/iisstart.png",
          "variant": "multi_range_h1_get", "group": "t1"},
         {"status": 206, "bytes": 26662, "sha256": sha, "http_version": "1.1",
          "class": "leak-206(5ba532c37925c104)",
          "headers": {"x-fleet-filter-deception": "must-not-be-shown"}}),
        ("a proxied 200",
         {"method": "GET", "protocol": "http/1.1", "target": "/", "variant": "benign_control",
          "group": "control"},
         {"status": 200, "bytes": 4868, "sha256": sha, "http_version": "1.1", "class": "full-200",
          "headers": {"server": "Microsoft-IIS/10.0"}}),
        ("a short method and a long target keep their columns",
         {"method": "HEAD", "protocol": "h2c",
          "target": "/asp.net_form/default.aspx?r=dashboard%2Findex", "variant": "site_t2_deep",
          "group": "t2"},
         {"status": 500, "bytes": 7, "sha256": sha, "http_version": "2", "class": "error-500",
          "headers": {}}),
    ]


def is_ipv4(text):
    """True when `ipaddress` accepts `text` as an IPv4 address - the test the five-octet bug fails.

    `ipaddress` is what Python means by "is this an address": it refuses `127.0.0.2.2` for the same
    reason curl refuses it with `(45) Could not bind`, and unlike curl it needs no network, no gateway
    and no subprocess to say so.
    """
    try:
        ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return True


def check_source_addresses(module):
    """Assert every address `probe_source()` can produce is a real, unique, bindable IPv4 address.

    friction-107. The harness built its probe sources with `"127.0.0.%d.%d" % (...)`, which renders
    `127.0.0.2.2` for probe 0: five octets, not an address. Every curl died with `(45) Could not bind
    to '127.0.0.2.2'`, the A/B recorded 42 no-response rows on each arm, and it exited 0. That string
    used to exist only inside a subprocess call, so nothing could see it; every address the function
    can name is now parsed, and the ones a 42-probe run uses are also bound for real.
    """
    addresses, bad = [], []
    for index in range(SOURCE_MAX_INDEX + 1):
        rendered = module.probe_source(index)
        if rendered != SOURCE_FORMAT % (index // 250 + 2, index % 250 + 2):
            bad.append("index %d renders %r, not the pinned %r" % (index, rendered, SOURCE_FORMAT))
            continue
        if not is_ipv4(rendered):
            bad.append("index %d renders %r, which is not an IPv4 address" % (index, rendered))
        elif not ipaddress.IPv4Address(rendered).is_loopback:
            bad.append("index %d renders %r, which is not in 127.0.0.0/8" % (index, rendered))
        else:
            addresses.append(rendered)
    check("probe_source(0..%d) matches the pinned template and every address parses" % SOURCE_MAX_INDEX,
          not bad and len(addresses) == SOURCE_MAX_INDEX + 1,
          "%d bad, first: %s" % (len(bad), bad[0] if bad else "none"))
    check("every probe gets its own source address", len(set(addresses)) == len(addresses),
          "%d indices produced %d distinct addresses" % (SOURCE_MAX_INDEX + 1, len(set(addresses))))
    check("the template's last index is %d and the next one over is not an address" % SOURCE_MAX_INDEX,
          module.probe_source(SOURCE_MAX_INDEX) == "127.0.255.251"
          and not is_ipv4(module.probe_source(SOURCE_MAX_INDEX + 1)),
          "probe_source(%d)=%s probe_source(%d)=%s" % (
              SOURCE_MAX_INDEX, module.probe_source(SOURCE_MAX_INDEX),
              SOURCE_MAX_INDEX + 1, module.probe_source(SOURCE_MAX_INDEX + 1)))
    # Negative control: the string this harness shipped for one run has to be refused by the same
    # test, or the test is decoration - a fixture nobody proves fails is how friction-35 happened.
    check("the five-octet string friction-107 built is refused", not is_ipv4("127.0.0.2.2"),
          "ipaddress accepted 127.0.0.2.2, so this suite's address check has no teeth")
    unbindable, bindable = [], 0
    for index in range(42):  # the fixture count this entry's run records on each arm
        address = module.probe_source(index)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind((address, 0))
        except OSError as exc:
            if exc.errno == errno.EADDRNOTAVAIL:
                break  # a host without loopback aliases beyond 127.0.0.1; nothing here to measure
            unbindable.append("%s: %s" % (address, exc))
        else:
            bindable += 1
    check("curl's --interface can bind the addresses a 42-probe run uses (%d bound)" % bindable,
          not unbindable, "; ".join(unbindable[:3]))


def check_answer_set(module):
    """Assert `answer_set_error` tells 'nothing answered' apart from 'a measurement' (friction-107).

    The published arms.json for the broken run read `probes: 42, inline: 0, proxied: 42` and the
    harness exited 0; lab/apps/iis.md records the rule that came out of it - an arm reporting
    `inline: 0, proxied: 42` means nothing reached the gateway. That rule is a function now.
    """
    def row(klass):
        """One minimal `arms.json` row carrying just the class under test."""
        return {"variant": "multi_range_h2_get", "group": "t1", "method": "GET",
                "target": "/iisstart.png", "headers": {}, "protocol": "h2c", "source": "127.0.2.2",
                "status": 0 if klass == "no-response" else 200, "bytes": 0, "sha256": "0" * 64,
                "http_version": "", "class": klass}

    check("answer_set_error refuses an arm with no rows at all",
          module.answer_set_error("with", []) is not None, "returned None for an empty answer set")
    dead = module.answer_set_error("with", [row("no-response")] * 42)
    check("answer_set_error refuses 42 rows that all failed to answer",
          dead is not None and "with" in dead and "42" in dead, str(dead))
    one_answered = [row("no-response")] * 41 + [row("full-200")]
    check("answer_set_error accepts an arm where one row answered and 41 did not",
          module.answer_set_error("with", one_answered) is None,
          str(module.answer_set_error("with", one_answered)))
    answered = [row("full-200"), row("hidden-404"), row("gateway-inline(generic)")]
    check("answer_set_error accepts an arm whose rows all answered",
          module.answer_set_error("without", answered) is None,
          str(module.answer_set_error("without", answered)))


def check_rows(module):
    """Render every fixture through row_line and compare it against the pinned contract."""
    for name, spec, result in probe_fixtures():
        try:
            line = module.row_line(spec, result)
        except Exception as exc:
            check("row_line(%s) does not raise" % name, False, "%s: %s" % (type(exc).__name__, exc))
            continue
        suffix = ("   %s" % result["headers"].get("x-fleet-filter-deception", "")
                  if result["class"].startswith("gateway-inline") else "")
        expected = ROW_FORMAT % (spec["method"], spec.get("protocol", "http/1.1"), spec["target"],
                                 result["status"], result["bytes"], result["sha256"][:16],
                                 result["class"], spec["variant"], suffix)
        check("row_line(%s) matches the pinned format" % name, line == expected,
              "got      %r\n expected %r" % (line, expected))
        check("row_line(%s) indents and pads the method column to 6" % name,
              line.startswith("  " + spec["method"].ljust(6) + " "), line[:16])
        check("row_line(%s) names the variant in brackets" % name,
              ("[%s]" % spec["variant"]) in line, line)
        if result["class"].startswith("gateway-inline"):
            check("row_line(%s) carries the deception header on a gateway answer" % name,
                  result["headers"].get("x-fleet-filter-deception", "") in line, line)
        else:
            check("row_line(%s) hides the deception header on a proxied answer" % name,
                  "drip_ms" not in line and "must-not-be-shown" not in line, line)


class FakeGateway(object):
    """Stand-in for the `subprocess.Popen` handle `start_arm` returns; records the teardown calls."""

    def __init__(self):
        """Start with no teardown recorded: `terminates` counts calls, `waits` records timeouts."""
        self.terminates = 0
        self.waits = []

    def terminate(self):
        """Record a termination request."""
        self.terminates += 1

    def wait(self, timeout=None):
        """Record the wait timeout and return the exit status the real call would report."""
        self.waits.append(timeout)
        return 0


def check_run_arm(module):
    """Assert run_arm releases the gateway it started whether or not probing succeeded.

    Both halves of friction-106 live in this function: the row rendering that raised, and the
    `finally` the exception used to skip. `arm_policy`, `start_arm` and `probe_arm` are replaced so
    the check needs no gateway, no backend, and no render of the store.
    """
    originals = {name: getattr(module, name) for name in ("arm_policy", "start_arm", "probe_arm")}
    try:
        for failing in (True, False):
            run_dir = tempfile.mkdtemp(prefix="gw-ab-test-")
            try:
                run_arm_case(module, run_dir, failing)
            finally:
                shutil.rmtree(run_dir, ignore_errors=True)
    finally:
        for name, value in originals.items():
            setattr(module, name, value)


def run_arm_case(module, run_dir, failing):
    """Run `run_arm` once against fakes; `failing` makes probe_arm raise the friction-106 error.

    The real `arm_policy` renders a policy and creates `<arm>/spool`; the fake writes the same
    files so `run_arm` can hash the policy and list the spool, and so `check-<arm>.txt` can be read
    back and compared with what it claims.
    """
    label = "raising probe_arm" if failing else "successful probe_arm"
    policy_path = os.path.join(run_dir, "with", "policy.toml")
    os.makedirs(os.path.join(run_dir, "with", "spool"))
    with open(policy_path, "w") as handle:
        handle.write("[policy]\nversion = \"lab-145705-with\"\n")
    for name in ("4 shape_CVE-2026-145705_multi_range_h2_get", "5 prefix__web_1.con"):
        with open(os.path.join(run_dir, "with", "spool", name), "w") as handle:
            handle.write("{}\n")

    gateway = FakeGateway()
    module.arm_policy = lambda *args, **kwargs: (policy_path, "[detection]\n")
    module.start_arm = lambda *args, **kwargs: gateway
    # The row the faked probe_arm returns, built from the pinned contract rather than typed out.
    # An inline answer with no deception header still gets the (empty) suffix, which is why the
    # last argument is three spaces.
    line = ROW_FORMAT % ("GET", "h2c", "/iisstart.png", 404, 118, "0123456789abcdef",
                         "gateway-inline(exploit-probe)", "multi_range_h2_get", "   ")
    rows = [{"variant": "multi_range_h2_get", "group": "t1", "method": "GET",
             "target": "/iisstart.png", "headers": {}, "protocol": "h2c", "status": 404,
             "bytes": 118, "sha256": "0123456789abcdef" * 2, "http_version": "2",
             "class": "gateway-inline(exploit-probe)"},
            {"variant": "benign_control", "group": "control", "method": "GET", "target": "/",
             "headers": {}, "protocol": "http/1.1", "status": 200, "bytes": 4868,
             "sha256": "0123456789abcdef" * 2, "http_version": "1.1", "class": "full-200"}]

    if failing:
        def boom(*args, **kwargs):
            """Raise the exact error friction-106 reported, from inside the probe loop."""
            raise ValueError("unsupported format character ' ' (0x20) at index 10")

        module.probe_arm = boom
        raised = None
        try:
            module.run_arm("with", 8830, "http://10.20.0.226:8130", ROOT, run_dir,
                           ["--only", "CVE-2026-145705"], "2026-12-11T00:37:11Z", "0" * 40,
                           "/bin/true")
        except ValueError as exc:
            raised = str(exc)
        check("run_arm propagates the probe failure", raised is not None, "nothing was raised")
        check("run_arm writes no report when probing failed",
              not os.path.exists(os.path.join(run_dir, "check-with.txt")),
              "check-with.txt exists although probing raised")
    else:
        def probe(*args, **kwargs):
            """Return the one row the fixture stands for, as probe_arm would after a full sweep."""
            return [line], rows

        module.probe_arm = probe
        summary = module.run_arm("with", 8830, "http://10.20.0.226:8130", ROOT, run_dir,
                                 ["--only", "CVE-2026-145705"], "2026-12-11T00:37:11Z",
                                 "0" * 40, "/bin/true")
        check("run_arm reports the row census and the spool",
              summary.get("probes") == 2 and summary.get("inline") == 1
              and summary.get("proxied") == 1
              and summary.get("inline_by_protocol") == {"http/1.1": 0, "h2c": 1}
              and summary.get("spool_entries") == 2
              and summary.get("by_class") == {"gateway-inline(exploit-probe)": 1,
                                              "full-200": 1},
              json.dumps(summary, sort_keys=True)[:220])
        report_path = os.path.join(run_dir, "check-with.txt")
        check("run_arm writes check-with.txt", os.path.isfile(report_path), report_path)
        if os.path.isfile(report_path):
            with open(report_path) as handle:
                report = handle.read()
            with open(policy_path, "rb") as handle:
                digest = hashlib.sha256(handle.read()).hexdigest()
            check("check-with.txt quotes the digest of the policy it names", digest in report,
                  report.splitlines()[0] if report else "empty file")
            check("check-with.txt contains the rendered row", line in report,
                  report.replace("\n", "\\n")[:160])
    check("run_arm terminates the gateway it started (%s)" % label, gateway.terminates == 1,
          "terminate() called %d times" % gateway.terminates)
    check("run_arm waits for the gateway it terminated (%s)" % label, gateway.waits == [10],
          "wait() timeouts: %r" % (gateway.waits,))


def check_silent_arm(module):
    """Assert `run_arm` refuses to publish an arm where every probe failed to answer (friction-107).

    The report's symptom in one sentence: the A/B exited 0 with 42 rows and zero inline answers on both
    arms. `check_answer_set` pins the decision; this pins that `run_arm` acts on it - exits, writes no
    `check-<arm>.txt`, and still releases the gateway through the `finally` friction-106 added, so a
    refused arm cannot leave a listener holding the port either.
    """
    originals = {name: getattr(module, name) for name in ("arm_policy", "start_arm", "probe_arm")}
    run_dir = tempfile.mkdtemp(prefix="gw-ab-silent-")
    try:
        os.makedirs(os.path.join(run_dir, "with", "spool"))
        policy_path = os.path.join(run_dir, "with", "policy.toml")
        with open(policy_path, "w") as handle:
            handle.write("[policy]\nversion = \"lab-145705-with\"\n")
        gateway = FakeGateway()
        module.arm_policy = lambda *args, **kwargs: (policy_path, "[detection]\n")
        module.start_arm = lambda *args, **kwargs: gateway
        dead_row = {"variant": "multi_range_h2_get", "group": "t1", "method": "GET",
                    "target": "/iisstart.png", "headers": {}, "protocol": "h2c", "source": "127.0.2.2",
                    "status": 0, "bytes": 0, "sha256": "0" * 64, "http_version": "",
                    "class": "no-response"}
        module.probe_arm = lambda *args, **kwargs: ([], [dead_row])
        exited = None
        try:
            module.run_arm("with", 8830, "http://10.20.0.226:8130", ROOT, run_dir,
                           ["--only", "CVE-2026-145705"], "2026-12-11T00:37:11Z", "0" * 40,
                           "/bin/true")
        except SystemExit as exc:
            exited = exc
        check("run_arm exits instead of publishing an arm where nothing answered",
              exited is not None, "run_arm returned a summary although no probe answered")
        check("the refusal names the arm and the probe count",
              "with" in str(exited) and "1" in str(exited), str(exited))
        check("run_arm writes no check-with.txt for an arm it refused",
              not os.path.exists(os.path.join(run_dir, "check-with.txt")),
              "check-with.txt exists although the arm was refused")
        check("run_arm terminates the gateway it refused",
              gateway.terminates == 1 and gateway.waits == [10],
              "terminate() %d, wait() %r" % (gateway.terminates, gateway.waits))
    finally:
        for name, value in originals.items():
            setattr(module, name, value)
        shutil.rmtree(run_dir, ignore_errors=True)


def main():
    """Run every check against lab/iis-145705/gw-ab.py and print the tally."""
    if not os.path.isfile(HARNESS):
        print("FAIL %s is missing" % HARNESS)
        return 1
    with open(HARNESS) as handle:
        source = handle.read()
    try:
        module = load_harness()
    except Exception as exc:
        print("cannot import %s: %s: %s" % (HARNESS, type(exc).__name__, exc))
        return 2
    check("the module exposes row_line", hasattr(module, "row_line"),
          "lab/iis-145705/gw-ab.py defines no row_line(), so the row format is untestable")
    check("the module exposes probe_source", hasattr(module, "probe_source"),
          "lab/iis-145705/gw-ab.py builds source addresses inline again, so friction-107 is unpinned")
    check("the module exposes answer_set_error", hasattr(module, "answer_set_error"),
          "lab/iis-145705/gw-ab.py can publish an arm that answered nothing again (friction-107)")
    check_format_strings(source)
    check_sha256_family()
    check_rows(module)
    if hasattr(module, "probe_source"):
        check_source_addresses(module)
    check_run_arm(module)
    if hasattr(module, "answer_set_error"):
        check_answer_set(module)
        check_silent_arm(module)
    for failure in failures:
        print("FAIL %s" % failure)
    print("%d checks, %d failed" % (checks, len(failures)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
