#!/usr/bin/env python3
"""Every test module must be importable without running its tests - and must run them when it is.

Two harnesses live in this repository: unittest classes, and scripts that print "N passed" and exit
non-zero on failure. Both are legitimate. What is not legitimate is a script that exits while being
*imported*, because then every tool that loads test modules - discovery, coverage, an editor's test
runner - sees an import error instead of tests. That is what happened here: `unittest discover` failed
18 of 18 script-style files with ImportError while `bin/check.sh` ran them happily as scripts, so the
gate was green and the modules were untestable by anything else.

The second guard is the mirror image, and it is the defect this file grew a second class for.
`bin/check.sh` runs each suite as `"$interpreter" "$suite"` - as a *script*, not through a runner. A
module with unittest cases and no `if __name__ == "__main__":` block therefore imports its classes
and exits 0, and the gate prints PASS having executed nothing. `tests/unit/test_scratch_is_local.py`
and `tests/unit/test_gh_token_broker.py` were both in that state: the first held two unittest cases
pytest collected happily, the second eight pytest-style functions no interpreter ever ran. So every
`tests/**/test_*.py` must end with a main block that calls a runner, and declare something a runner
can execute.

How the rules are checked
-------------------------
`import_findings()` and `entry_findings()` are the rules, readable and assertable; the cases below
run them over the real modules and over fixture files written for the purpose, so a rule that stops
biting fails here rather than in the gate it is meant to protect.
"""

import ast
import importlib.util
import os
import pathlib
import shutil
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
MODULES = sorted(list((REPO / "tests" / "unit").glob("test_*.py")) +
                 list((REPO / "tests" / "security").glob("test_*.py")))


def scratch_dir():
    """A throwaway directory on the repository's disk: /tmp here is a small quota-limited tmpfs."""
    base = os.environ.get("FLEET_FILTER_TMP") or str(REPO / "tmp")
    os.makedirs(base, exist_ok=True)
    return tempfile.mkdtemp(prefix="test-modules-", dir=base)


def is_main_guard(node):
    """True when a top-level statement is an `if __name__ == "__main__":` block.

    The test expression is inspected through `ast.dump` rather than by comparing node classes: this
    gate runs on every interpreter in `bin/check.sh`'s matrix, and the constant node a bare string
    literal parses to has been renamed once already (`ast.Str` to `ast.Constant`). The two string
    constants the guard must contain are stable across all of them.
    """
    if not isinstance(node, ast.If):
        return False
    dumped = ast.dump(node.test)
    return "__name__" in dumped and "__main__" in dumped


def calls_unittest_main(node):
    """True when a statement runs `unittest.main(...)`.

    Named rather than inlined because the runner a `__main__` block names decides what counts as a
    test: `unittest.main()` collects `TestCase` subclasses and nothing else, while a pytest module
    is run by pytest.
    """
    for call in (n for n in ast.walk(node) if isinstance(n, ast.Call)):
        func = call.func
        if (isinstance(func, ast.Attribute) and func.attr == "main"
                and isinstance(func.value, ast.Name) and func.value.id == "unittest"):
            return True
    return False


def declares_a_unittest_case(tree):
    """True when the module declares a class `unittest.main()` would actually collect.

    The pytest shape - module-level `def test_foo():` functions and nothing else - is invisible to
    `unittest.main()`: it reports `Ran 0 tests`, prints OK and exits 0 on the 3.11 interpreter in
    `bin/check.sh`'s matrix. That is the defect this gate exists to catch, wearing the other half of
    the same shape: `declares_a_test` accepts a `test_*` function because every *other* runner runs
    it, and the named runner silently does not.
    """
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            for base in node.bases:
                if getattr(base, "id", None) == "TestCase" or getattr(base, "attr", None) == "TestCase":
                    return True
    return False


def declares_a_test(tree):
    """True when the module declares something a runner can execute.

    Three shapes count, one per harness in this repository: a `test_*` function (unittest method or
    pytest-style function), a class a runner collects as a test case, and the script-style `check()`
    call the non-unittest suites assert through. A main block over none of these is a module that
    runs zero tests with a status of success.
    """
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
            return True
        if isinstance(node, ast.ClassDef):
            if node.name.startswith("Test"):
                return True
            for base in node.bases:
                if getattr(base, "id", None) == "TestCase" or getattr(base, "attr", None) == "TestCase":
                    return True
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "check"):
            return True
    return False


def entry_findings(source, name="<source>"):
    """Every reason `source` would exit 0 having run no test; an empty list means it runs its tests.

    The rule is deliberately about the *shape* a runner needs: the last top-level statement is an
    `if __name__ == "__main__":` block, that block calls something, and the module declares a test.
    The two rules about declaring a test are ordered: first whether the module declares a test at all,
    then whether the runner its `__main__` block names would collect the one it has. A module that
    declares nothing and a module whose runner cannot see its only test need different fixes, and the
    message has to name the right one.

    Running the module for real would be the only stronger check, and that is what `bin/check.sh`
    does with each suite - this rule is what stops a suite from reaching it empty.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError as problem:
        return ["%s: does not parse: %s" % (name, problem)]
    if not tree.body:
        return ["%s: the module is empty" % name]
    last = tree.body[-1]
    if not is_main_guard(last):
        return ["%s: the last top-level statement is not an `if __name__ == \"__main__\":` block, so "
                "running it directly imports the module and exits 0 having executed nothing" % name]
    if not any(isinstance(node, ast.Call) for node in ast.walk(last)):
        return ["%s: the `__main__` block calls nothing, so it runs no test" % name]
    if not declares_a_test(tree):
        return ["%s: declares no test a runner would collect (no test_* function, no test case "
                "class, no script-style check() call)" % name]
    if calls_unittest_main(last) and not declares_a_unittest_case(tree):
        return ["%s: the `__main__` block runs `unittest.main()`, which collects only TestCase "
                "subclasses, and the module declares none: it reports `Ran 0 tests`, prints OK and "
                "exits 0 having executed nothing" % name]
    return []


def import_findings(path):
    """Why one module cannot be imported for its tests, or "" when it can."""
    spec = importlib.util.spec_from_file_location("probe_" + path.stem, path)
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except SystemExit as exit:
        return "%s: exits with %s at import" % (path.name, exit.code)
    except Exception as error:  # a real import error is the same class of problem
        return "%s: %s: %s" % (path.name, type(error).__name__, error)
    return ""


class Importable(unittest.TestCase):
    """A module that exits on import cannot be run by any tool except this repository's own gate."""

    def test_there_are_modules_to_check(self):
        """A guard that iterates an empty list passes silently and protects nothing."""
        self.assertGreater(len(MODULES), 40)

    def test_no_module_exits_or_runs_its_tests_on_import(self):
        """The failure mode: main() called at module scope, which exits with a status."""
        offenders = []
        for path in MODULES:
            if path.name == pathlib.Path(__file__).name:
                continue
            problem = import_findings(path)
            if problem:
                offenders.append(problem)
        self.assertEqual(offenders, [], "test modules must be importable:\n" + "\n".join(offenders))


class Runnable(unittest.TestCase):
    """The other half: a suite the gate runs as a script must execute its tests, not just import them."""

    def setUp(self):
        """Give every fixture case its own scratch directory, removed afterwards."""
        self.scratch = pathlib.Path(scratch_dir())
        self.addCleanup(shutil.rmtree, str(self.scratch), True)

    def test_every_test_module_runs_its_tests_when_executed_directly(self):
        """`bin/check.sh` runs each suite as a command, so every suite needs a main block."""
        offenders = []
        for path in MODULES:
            for finding in entry_findings(path.read_text(), path.name):
                offenders.append(finding)
        self.assertEqual(offenders, [], "a suite with no entry point prints PASS having run nothing:\n"
                         + "\n".join(offenders))

    def test_a_module_with_no_main_block_is_rejected(self):
        """The defect, as a fixture: unittest cases and a module that never invokes them."""
        fixture = self.scratch / "test_no_main.py"
        fixture.write_text(
            '"""A suite with two cases and no way to run them."""\n'
            "\n"
            "import unittest\n"
            "\n"
            "\n"
            "class Behaviour(unittest.TestCase):\n"
            '    """One behaviour."""\n'
            "\n"
            "    def test_it_runs(self):\n"
            '        """A test that nothing executes directly."""\n'
            "        self.assertTrue(True)\n"
        )
        findings = entry_findings(fixture.read_text(), fixture.name)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("exits 0 having executed nothing", findings[0])

    def test_a_main_block_that_calls_nothing_is_rejected(self):
        """A guard is not enough; it has to call the runner, or the module still runs nothing."""
        findings = entry_findings(
            '"""A suite whose guard does nothing."""\n'
            "\n"
            "import unittest\n"
            "\n"
            "\n"
            "class Behaviour(unittest.TestCase):\n"
            '    """One behaviour."""\n'
            "\n"
            "    def test_it_runs(self):\n"
            '        """A test that never runs."""\n'
            "        self.assertTrue(True)\n"
            "\n"
            'if __name__ == "__main__":\n'
            "    pass\n",
            "test_guard_only.py")
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("calls nothing", findings[0])

    def test_a_suite_declaring_no_test_is_rejected(self):
        """A runner over zero tests exits 0: the same silent pass through a different door."""
        findings = entry_findings(
            '"""A suite that declares nothing to run."""\n'
            "\n"
            "import unittest\n"
            "\n"
            "\n"
            "def helper():\n"
            '    """Not a test."""\n'
            "    return 1\n"
            "\n"
            'if __name__ == "__main__":\n'
            "    unittest.main()\n",
            "test_empty.py")
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("declares no test", findings[0])

    def test_a_unittest_main_over_pytest_functions_is_rejected(self):
        """`unittest.main()` runs zero tests over module-level `test_*` functions, and used to be
        accepted here because a `test_` function is a test to every runner except the named one."""
        findings = entry_findings(
            '"""A suite in the pytest shape with a unittest runner."""\n'
            "\n"
            "import unittest\n"
            "\n"
            "\n"
            "def test_it_works():\n"
            '    """A pytest-style function."""\n'
            "    assert True\n"
            "\n"
            'if __name__ == "__main__":\n'
            "    unittest.main()\n",
            "test_pytest_shape.py")
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("collects only TestCase", findings[0])

    def test_the_two_shapes_the_tree_uses_are_accepted(self):
        """The legitimate shapes: unittest.main() and the script-style exit with its pass/fail count."""
        unittest_style = (
            '"""A suite in the unittest shape."""\n'
            "\n"
            "import unittest\n"
            "\n"
            "\n"
            "class Behaviour(unittest.TestCase):\n"
            '    """One behaviour."""\n'
            "\n"
            "    def test_it_runs(self):\n"
            '        """A test with a runner."""\n'
            "        self.assertTrue(True)\n"
            "\n"
            'if __name__ == "__main__":\n'
            "    unittest.main()\n")
        script_style = (
            '"""A suite in the printed-count shape."""\n'
            "\n"
            "import sys\n"
            "\n"
            "PASS = 0\n"
            "FAIL = 0\n"
            "\n"
            "\n"
            "def check(condition, label):\n"
            '    """Record one assertion."""\n'
            "    global PASS, FAIL\n"
            "\n"
            "\n"
            'check(True, "the one assertion")\n'
            "\n"
            'if __name__ == "__main__":\n'
            '    print("test_script_style.py: %d passed, %d failed" % (PASS, FAIL))\n'
            "    sys.exit(1 if FAIL else 0)\n")
        self.assertEqual([], entry_findings(unittest_style, "test_unittest_style.py"))
        self.assertEqual([], entry_findings(script_style, "test_script_style.py"))


if __name__ == "__main__":
    unittest.main()
