#!/usr/bin/env python3
"""An assertion may not take its answer from a fresh read of the clock.

Purpose
-------
A test compares a value it produced with a value it expects. When the expected side is written as a
new call to the clock - `self.assertEqual(DISPATCH.parse_stamp(stamp(-3600)), last_run(...))` after
`self.record("friction", stamp(-3600))` on the line before - the two sides are two different reads,
and whenever time moves between them the test fails on its own clock rather than on the code. That is
friction item 81: `tests/unit/test_dispatch_and_preconditions.py:624` recorded `stamp(-3600)` and
asserted against a second `stamp(-3600)`, so `bin/check.sh --python` reported
`datetime(2026, 12, 8, 11, 24, 8) != datetime(2026, 12, 8, 11, 24, 7)` on one run and passed on the
five that followed, and the gate spent a full re-run of the suite proving the failure was not caused
by the commit under review.

The rule
--------
An equality-shaped assertion (`assertEqual`, `assertNotEqual`, `assertIn`, `assertNotIn`) may not
contain a call that reads the moving clock in its arguments. Read the instant once, name it, and put
the name on both sides. The rule is stated over the source rather than by running the suite, because
the failure it prevents depends on wall-clock timing and only shows up intermittently in the gate.

What counts as a clock read
---------------------------
* `utcnow()`, `now()` and `time()` called with no arguments - the clock itself, through whichever
  alias a module imports it under (`DISPATCH.utcnow()`, `datetime.now()`, `time.time()`).
* `stamp(<number>)` - a call to the module's own one-argument stamp helper, whose argument is an
  offset in seconds (`stamp(-3600)`). The offset is a constant, so two calls differ only because the
  clock moved.

What deliberately is not
------------------------
* A stamp *formatter* that takes the instant as an argument (`FRESHNESS.stamp(pull,
  "2026-12-04T12:21:04Z")`, `DISPATCH.stamp(moment)`). The caller supplies the value, so calling it
  twice with the same value gives the same answer.
* `time.time()` inside a `while time.time() < deadline` poll. That loop re-reads on purpose and
  compares with `<`; only the equality assertions above are flake-prone, so only they are policed.
* Assertions that are not equality (`assertLess`, `assertGreater`): a comparison that tolerates
  elapsed time cannot be broken by a second passing.

How it is checked
-----------------
`clock_findings()` is the rule, readable and assertable; the cases run it over every
`tests/**/test_*.py` in the repository and over fixture sources written for the purpose, so a rule
that stops biting fails here rather than in the gate it protects - the same shape as
`tests/unit/test_test_modules_import.py`.
"""

import ast
import pathlib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]

# The assertion shapes a moved clock can break: they assert that two values are the same value.
EQUALITY_ASSERTIONS = ("assertEqual", "assertNotEqual", "assertIn", "assertNotIn")


def is_number(node):
    """True for a numeric literal, including the `-3600` form (a unary minus over a literal)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) \
            and not isinstance(node.value, bool):
        return True
    return (isinstance(node, ast.UnaryOp) and isinstance(node.operand, ast.Constant)
            and isinstance(node.operand.value, (int, float))
            and not isinstance(node.operand.value, bool))


def clock_read(call):
    """Name the way this call reads the clock, or return None when repeating it is harmless.

    Only argumentless clock calls and the one-argument offset form `stamp(<number>)` answer: a call
    whose argument is a string or a second argument (`FRESHNESS.stamp(pull, "2026-...")`) is a
    formatter over a value the caller already has, and its answer cannot drift.
    """
    func = call.func
    name = func.id if isinstance(func, ast.Name) else (
        func.attr if isinstance(func, ast.Attribute) else None)
    if name in ("utcnow", "now", "time") and not call.args and not call.keywords:
        return "%s()" % name
    if name == "stamp" and len(call.args) == 1 and not call.keywords and is_number(call.args[0]):
        return "stamp(%s)" % ast.unparse(call.args[0])
    return None


def clock_findings(source, name="<source>"):
    """Every equality assertion in `source` whose own arguments re-read the clock.

    Each finding names the file, the line, the assertion and the read that moved. A module that does
    not parse is reported as such, because a rule that cannot read the file cannot clear it either.
    """
    try:
        tree = ast.parse(source, filename=str(name))
    except SyntaxError as problem:
        return ["%s: does not parse: %s" % (name, problem)]
    findings = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in EQUALITY_ASSERTIONS):
            continue
        for arg in node.args:
            for call in ast.walk(arg):
                if not isinstance(call, ast.Call):
                    continue
                read = clock_read(call)
                if read:
                    findings.append("%s:%d %s(%s) reads the clock again with %s - the value the test "
                                    "already produced belongs in a name"
                                    % (name, node.lineno, node.func.attr, ast.unparse(arg), read))
    return findings


def repository_suites():
    """Every test module the gate runs, so the rule covers what `bin/check.sh` runs."""
    return sorted(list((REPO / "tests" / "unit").glob("test_*.py"))
                  + list((REPO / "tests" / "security").glob("test_*.py")))


class SuitesInTheRepository(unittest.TestCase):
    """The gate over the suites as they are on disk right now."""

    def test_there_are_suites_to_check(self):
        """A guard that iterates nothing passes silently and protects nothing."""
        self.assertGreater(len(repository_suites()), 40,
                           "the glob found no suites, so this gate is checking nothing")

    def test_no_suite_asserts_on_a_value_it_just_read_from_the_clock(self):
        """Every suite keeps its instants in names; friction-81 is the shape this refuses."""
        findings = []
        for path in repository_suites():
            findings.extend(clock_findings(path.read_text(), path.name))
        self.assertEqual([], findings, "an assertion that re-reads the clock fails when a second "
                         "elapses between its two reads:\n" + "\n".join(findings))


class TheRuleBites(unittest.TestCase):
    """Fixtures, so a rule that stops reporting the defect fails here rather than in the gate."""

    BUGGY = (
        '"""A suite that reads the clock twice for one instant."""\n'
        "\n"
        "import unittest\n"
        "\n"
        "\n"
        "def stamp(offset=0.0):\n"
        '    """An ISO 8601 stamp offset seconds from now."""\n'
        '    return "a-stamp"\n'
        "\n"
        "def parse_stamp(value):\n"
        '    """Turn a stamp back into something comparable."""\n'
        "    return value\n"
        "\n"
        "def last_run(state, lane):\n"
        '    """The newest row the journal holds for a lane."""\n'
        "    return stamp(-3600)\n"
        "\n"
        "\n"
        "class Cadence(unittest.TestCase):\n"
        '    """One behaviour."""\n'
        "\n"
        "    def test_last_run_is_the_newest_row(self):\n"
        '        """A row recorded at one instant, asserted at another."""\n'
        "        stamp(-7200)\n"
        "        self.assertEqual(parse_stamp(stamp(-3600)), last_run(\"state\", \"friction\"))\n"
        "\n"
        "\n"
        'if __name__ == "__main__":\n'
        "    unittest.main()\n")

    FIXED = (
        '"""The same suite with the instant named once."""\n'
        "\n"
        "import unittest\n"
        "\n"
        "\n"
        "def stamp(offset=0.0):\n"
        '    """An ISO 8601 stamp offset seconds from now."""\n'
        '    return "a-stamp"\n'
        "\n"
        "def parse_stamp(value):\n"
        '    """Turn a stamp back into something comparable."""\n'
        "    return value\n"
        "\n"
        "def last_run(state, lane):\n"
        '    """The newest row the journal holds for a lane."""\n'
        "    return stamp(-3600)\n"
        "\n"
        "\n"
        "class Cadence(unittest.TestCase):\n"
        '    """One behaviour."""\n'
        "\n"
        "    def test_last_run_is_the_newest_row(self):\n"
        '        """One read, one name, both sides of the comparison."""\n'
        "        newest = stamp(-3600)\n"
        "        self.assertEqual(parse_stamp(newest), last_run(\"state\", \"friction\"))\n"
        "\n"
        "\n"
        'if __name__ == "__main__":\n'
        "    unittest.main()\n")

    def test_the_shape_that_caused_friction_81_is_reported(self):
        """The pre-fix assertion, verbatim: recorded at one instant, compared against a second read."""
        self.assertEqual(
            ["test_buggy.py:25 assertEqual(parse_stamp(stamp(-3600))) reads the clock again with "
             "stamp(-3600) - the value the test already produced belongs in a name"],
            clock_findings(self.BUGGY, "test_buggy.py"))

    def test_the_fixed_shape_is_clean(self):
        """Naming the instant once is what the rule asks for, and asks for nothing else."""
        self.assertEqual([], clock_findings(self.FIXED, "test_fixed.py"))

    def test_a_formatter_that_takes_the_instant_is_not_reported(self):
        """`stamp(payload, "2026-12-04T12:21:04Z")` formats a value the caller holds: stable, and ours."""
        source = (
            '"""A suite that stamps a payload with a fixed instant."""\n'
            "\n"
            "import unittest\n"
            "\n"
            "\n"
            "class Stamping(unittest.TestCase):\n"
            '    """One behaviour."""\n'
            "\n"
            '    def test_the_value_arrives_unchanged(self):\n'
            '        """The stamp the caller passed is the stamp in the result."""\n'
            '        self.assertEqual("2026-12-04T12:21:04Z", FRESHNESS.stamp(PULL,'
            ' "2026-12-04T12:21:04Z")["generated_at"])\n'
            "\n"
            "\n"
            'if __name__ == "__main__":\n'
            "    unittest.main()\n")
        self.assertEqual([], clock_findings(source, "test_formatter.py"))

    def test_a_comparison_that_tolerates_elapsed_time_is_not_reported(self):
        """`assertGreater(now(), recorded)` cannot be broken by a second passing, so it is not policed."""
        source = (
            '"""A suite that compares an expiry against the clock."""\n'
            "\n"
            "import unittest\n"
            "\n"
            "\n"
            "class Expiry(unittest.TestCase):\n"
            '    """One behaviour."""\n'
            "\n"
            "    def test_a_lease_still_inside_its_ttl(self):\n"
            '        """The expiry is later than now, by however many seconds have passed."""\n'
            "        self.assertGreater(DISPATCH.utcnow(), DISPATCH.utcnow())\n"
            "\n"
            "\n"
            'if __name__ == "__main__":\n'
            "    unittest.main()\n")
        self.assertEqual([], clock_findings(source, "test_compare.py"))

    def test_a_module_that_does_not_parse_is_reported_not_skipped(self):
        """Unparseable source is itself the finding: a rule that cannot read a suite must not clear it."""
        findings = clock_findings("def broken(:\n", "test_broken.py")
        self.assertEqual(1, len(findings))
        self.assertIn("does not parse", findings[0])


if __name__ == "__main__":
    unittest.main()
