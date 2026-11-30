"""Every test module must be importable without running its tests.

Two harnesses live in this repository: unittest classes, and scripts that print "N passed" and exit
non-zero on failure. Both are legitimate. What is not legitimate is a script that exits while being
*imported*, because then every tool that loads test modules - discovery, coverage, an editor's test
runner - sees an import error instead of tests. That is what happened here: `unittest discover` failed
18 of 18 script-style files with ImportError while `bin/check.sh` ran them happily as scripts, so the
gate was green and the modules were untestable by anything else.

This test is the guard. It imports every module and fails if one of them raises SystemExit or anything
else at import time.
"""

import importlib.util
import pathlib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
MODULES = sorted(list((REPO / "tests" / "unit").glob("test_*.py")) +
                 list((REPO / "tests" / "security").glob("test_*.py")))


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
            spec = importlib.util.spec_from_file_location("probe_" + path.stem, path)
            module = importlib.util.module_from_spec(spec)
            try:
                spec.loader.exec_module(module)
            except SystemExit as exit:
                offenders.append("%s: exits with %s at import" % (path.name, exit.code))
            except Exception as error:  # a real import error is the same class of problem
                offenders.append("%s: %s: %s" % (path.name, type(error).__name__, error))
        self.assertEqual(offenders, [], "test modules must be importable:\n" + "\n".join(offenders))


if __name__ == "__main__":
    unittest.main()
