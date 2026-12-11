#!/usr/bin/env python3
"""Unit tests for lab/iis-145705/gw-ab.py - the A/B that could not write a single report row.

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

Exit status: 0 = every check passed, 1 = at least one failed, 2 = the harness could not be
imported on this interpreter (the same shape of answer the sibling lab suites give when the
interpreter is missing something the script needs).
"""

import ast
import hashlib
import importlib.util
import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HARNESS = os.path.join(ROOT, "lab", "iis-145705", "gw-ab.py")

# The row contract, restated here on purpose: a harness that changes its columns has to change
# them in the test too, which is the point of pinning the shape of a published artefact.
ROW_FORMAT = "  %-6s %-8s %-34s %3d %8dB  %s  %s [%s]%s"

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
    check_format_strings(source)
    check_rows(module)
    check_run_arm(module)
    for failure in failures:
        print("FAIL %s" % failure)
    print("%d checks, %d failed" % (checks, len(failures)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
