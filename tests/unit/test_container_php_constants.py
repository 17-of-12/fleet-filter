"""Catch a PHP constant that PHP does not define, without a PHP binary and without a container.

Why this exists
---------------
Every php lane's Containerfile gate is written by pasting PHP into `php -r '...'` inside a `RUN`, and
nothing in this project compiles or runs that PHP before `podman build` does. So an invented name is
only ever discovered by the build - which is exactly what friction-172 cost: the first build of the
CVE-2026-151070 vulnerable arm died at its own version gate with `Undefined constant
"PHP_MAJOR_MINOR"`, a constant no PHP defines, written from memory instead of `PHP_MAJOR_VERSION .
"." . PHP_MINOR_VERSION`, and the build had to be rerun. Verified on this host:

    $ docker run --rm php:8.4.27-apache php -r 'echo PHP_MAJOR_MINOR;'
    Fatal error: Uncaught Error: Undefined constant "PHP_MAJOR_MINOR" in Command line code:1
    $ docker run --rm php:8.4.27-apache php -r 'echo PHP_MAJOR_VERSION . "." . PHP_MINOR_VERSION;'
    8.4

The fix to the gate itself is `lab/php-151070/Containerfile:67`. What was missing - and what this file
supplies - is a check that fails before the next lane copies the mistake: before it, `grep -rl
Containerfile tests` returned nothing, so no Containerfile was tested at all.

How it checks
-------------
* `containerfiles()` collects every `Containerfile` in the tree, skipping build output and scratch
  directories - the same tree `bin/check.sh` walks for linting.
* `php_programs()` pulls the PHP source handed to `php -r` out of that text. A single-quoted argument
  is literal PHP; a double-quoted one is PHP after shell expansion, so `$SHELL_VARIABLES` are excluded
  rather than read as constants.
* `undefined_php_constants()` returns every `PHP_`-prefixed name in that source that is not in
  `PHP_CONSTANTS`. The scan is limited to the `PHP_` family on purpose: that is the family the bug is
  in, and it avoids pretending this module knows every class constant and vendor namespace a lane may
  legitimately use.
* `PHP_CONSTANTS` is not written from memory either - the whole reason friction-172 happened. It is the
  measured union of the constants defined by `docker.io/library/php:8.4.27-apache` and
  `docker.io/library/php:8.5.13-apache` (`get_defined_constants(true)` over every category - both
  branches this project builds arms from). A name outside it is a claim to check against a real php
  before adding it, the way `.commit-lint-baseline` makes an old commit subject an explicit decision
  instead of a silent pass.
* `test_the_reported_gates_are_actually_parsed` pins how many programs the extractor pulls out of the
  two Containerfiles that carry a `php_major_minor` gate, so the suite cannot go green by having read
  nothing.
* `test_the_reported_spelling_is_still_flagged` runs the checker on both texts from the ledger - the one
  that was written and the one that replaced it - and
  `test_the_same_code_in_a_scratch_file_is_still_caught` re-runs them from a scratch Containerfile, so
  the fix itself is under test rather than only present on disk.

What it deliberately does not check
-----------------------------------
`.php` files a lane ships (`lab/<lane>/src/*.php`) are out of scope: they may use class constants and
extension constants this list does not hold, so widening to them is its own decision. Two quoted chunks
after one `php -r` is a different friction (173) with its own test beside that lane.
"""

import os
import re
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Directories that are build output, vendored copies, or another checkout's scratch space, so a
# Containerfile found in one is not a file this checkout is claiming. Mirrors ruff.toml's exclude list
# plus the worktree/venv layout .gitignore:3-4 records.
PRUNED_DIRS = frozenset(
    {".git", ".hg", ".cache", ".venv", "venv", "__pycache__", "archive", "dist", "node_modules",
     "target", "tmp", "vendor"}
)

# A single-quoted `php -r` argument is PHP source verbatim.
SINGLE_QUOTED_PHP = re.compile(r"php\s+-r\s+'([^']*)'")
# A double-quoted one is PHP source after shell expansion; the group keeps escapes such as \` intact.
DOUBLE_QUOTED_PHP = re.compile(r'php\s+-r\s+"((?:[^"\\]|\\.)*)"')

# A bareword constant - and not `$SHELL_VAR`, not `\NS\\Class`, not the tail of a longer identifier.
PHP_CONSTANT_TOKEN = re.compile(r"(?<![\w$\\])PHP_[A-Z0-9_]*")

# Every PHP_* name the two PHP branches this project builds arms from actually defines: measured with
# `php -r 'foreach (get_defined_constants(true) as $c => $s) ...'` in docker.io/library/php:8.4.27-apache
# and docker.io/library/php:8.5.13-apache. Add to this set only from a real interpreter or from php.net,
# never from recall - recall is what broke.
PHP_CONSTANTS = frozenset(
    """
    PHP_BINARY PHP_BINDIR PHP_BUILD_DATE PHP_BUILD_PROVIDER PHP_CLI_PROCESS_TITLE
    PHP_CONFIG_FILE_PATH PHP_CONFIG_FILE_SCAN_DIR PHP_DATADIR PHP_DEBUG PHP_EOL PHP_EXTENSION_DIR
    PHP_EXTRA_VERSION PHP_FD_SETSIZE PHP_FLOAT_DIG PHP_FLOAT_EPSILON PHP_FLOAT_MAX PHP_FLOAT_MIN
    PHP_INT_MAX PHP_INT_MIN PHP_INT_SIZE PHP_LIBDIR PHP_LOCALSTATEDIR PHP_MAJOR_VERSION PHP_MANDIR
    PHP_MAXPATHLEN PHP_MINOR_VERSION PHP_OS PHP_OS_FAMILY PHP_OUTPUT_HANDLER_CLEAN
    PHP_OUTPUT_HANDLER_CLEANABLE PHP_OUTPUT_HANDLER_CONT PHP_OUTPUT_HANDLER_DISABLED
    PHP_OUTPUT_HANDLER_END PHP_OUTPUT_HANDLER_FINAL PHP_OUTPUT_HANDLER_FLUSH
    PHP_OUTPUT_HANDLER_FLUSHABLE PHP_OUTPUT_HANDLER_PROCESSED PHP_OUTPUT_HANDLER_REMOVABLE
    PHP_OUTPUT_HANDLER_START PHP_OUTPUT_HANDLER_STARTED PHP_OUTPUT_HANDLER_STDFLAGS
    PHP_OUTPUT_HANDLER_WRITE PHP_PREFIX PHP_QUERY_RFC1738 PHP_QUERY_RFC3986 PHP_RELEASE_VERSION
    PHP_ROUND_HALF_DOWN PHP_ROUND_HALF_EVEN PHP_ROUND_HALF_ODD PHP_ROUND_HALF_UP PHP_SAPI
    PHP_SBINDIR PHP_SESSION_ACTIVE PHP_SESSION_DISABLED PHP_SESSION_NONE PHP_SHLIB_SUFFIX
    PHP_SYSCONFDIR PHP_URL_FRAGMENT PHP_URL_HOST PHP_URL_PASS
    PHP_URL_PATH PHP_URL_PORT PHP_URL_QUERY PHP_URL_SCHEME PHP_URL_USER PHP_VERSION PHP_VERSION_ID
    PHP_ZTS
    """.split()
)
PHP_CONSTANTS_MEASURED = 68  # the size of the set the two interpreters above were read from

# The two Containerfiles that gate on a php version, and how many php programs each holds. Pinned so a
# broken extractor cannot make this suite silently check nothing.
GATED_CONTAINERFILES = {"lab/php-151070/Containerfile": 7, "lab/php-151113/Containerfile": 4}

# The expression every php_major_minor gate must build the value with, and the spelling that is not a
# constant at all (friction-172).
PORTABLE_MAJOR_MINOR = 'PHP_MAJOR_VERSION . "." . PHP_MINOR_VERSION'
FICTIONAL_MAJOR_MINOR = "PHP_MAJOR_MINOR"


def read(path):
    """Read one file as text, tolerating an encoding a vendored file declares oddly."""
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


def containerfiles(root=ROOT):
    """Every Containerfile path under root, relative to root, with build output and scratch pruned."""
    found = []
    for dirpath, dirnames, filenames in os.walk(root, topdown=True):
        dirnames[:] = sorted(name for name in dirnames if name not in PRUNED_DIRS)
        for name in sorted(filenames):
            if name == "Containerfile" or name.startswith("Containerfile."):
                found.append(os.path.relpath(os.path.join(dirpath, name), root))
    return sorted(found)


def php_programs(text):
    """Every PHP program the text hands to `php -r`, single-quoted ones before double-quoted ones."""
    return SINGLE_QUOTED_PHP.findall(text) + DOUBLE_QUOTED_PHP.findall(text)


def undefined_php_constants(text):
    """The PHP_* names the Containerfile's php programs use that no measured php defines."""
    used = set()
    for program in php_programs(text):
        used.update(PHP_CONSTANT_TOKEN.findall(program))
    return sorted(used - set(PHP_CONSTANTS))


class ContainerfilesAreScanned(unittest.TestCase):
    """The scan has to prove it read the gates it claims to before its verdict means anything."""

    @classmethod
    def setUpClass(cls):
        """Read every Containerfile in the repository once for the whole class."""
        cls.files = containerfiles()
        cls.texts = {path: read(os.path.join(ROOT, path)) for path in cls.files}

    def test_the_reported_gates_are_actually_parsed(self):
        """Each Containerfile that gates on a php version yields exactly the programs it holds."""
        for path, expected in sorted(GATED_CONTAINERFILES.items()):
            with self.subTest(containerfile=path):
                self.assertIn(path, self.files, "%s is not being scanned at all" % path)
                self.assertEqual(
                    len(php_programs(self.texts[path])),
                    expected,
                    "%s no longer exposes the %d php programs this gate reads" % (path, expected),
                )

    def test_every_containerfile_is_read_not_just_the_one_that_broke(self):
        """A scan of one file is a scan of one file; the class of bug is not lane-specific."""
        self.assertGreaterEqual(len(self.files), 30, "the scan stopped finding the tree's Containerfiles")
        self.assertIn("container/Containerfile", self.files)
        self.assertIn("gateway/Containerfile", self.files)


class PhpConstantsExist(unittest.TestCase):
    """Every PHP_* name a Containerfile hands to php must be a constant php actually defines."""

    @classmethod
    def setUpClass(cls):
        """Read every Containerfile and compute its undefined constants once."""
        cls.files = containerfiles()
        cls.undefined = {path: undefined_php_constants(read(os.path.join(ROOT, path)))
                         for path in cls.files}

    def test_no_containerfile_uses_an_undefined_php_constant(self):
        """friction-172: `echo PHP_MAJOR_MINOR` fatals on every php, so a build was the only reporter."""
        for path in self.files:
            with self.subTest(containerfile=path):
                self.assertEqual(self.undefined[path], [], "%s uses constants no php defines" % path)

    def test_the_reported_spelling_is_still_flagged(self):
        """The checker rejects the invented names and accepts the real ones, so it is not one grep."""
        cases = (
            (FICTIONAL_MAJOR_MINOR, ["PHP_MAJOR_MINOR"], "the friction-172 spelling"),
            ("PHP_VERSION_MAJOR", ["PHP_VERSION_MAJOR"], "the same mistake, word order swapped"),
            ("PHP_MAJOR", ["PHP_MAJOR"], "half the same mistake"),
            (PORTABLE_MAJOR_MINOR, [], "the portable form that replaced it"),
            ("PHP_VERSION", [], "the plain version every lane reads"),
            ("PHP_VERSION_ID", [], "the integer form of the same fact"),
            ("PHP_ZTS", [], "the ZTS flag the arms read"),
        )
        for expression, expected, label in cases:
            with self.subTest(case=label):
                self.assertEqual(undefined_php_constants("php -r 'echo %s;' " % expression), expected)

    def test_a_shell_variable_inside_double_quotes_is_not_a_constant(self):
        """`$name` inside a double-quoted program is a variable, so it is not policed as a constant."""
        self.assertEqual(undefined_php_constants('php -r "echo PHP_MAJOR_MINOR;"'), ["PHP_MAJOR_MINOR"])
        self.assertEqual(undefined_php_constants('php -r "echo \\$PHP_MAJOR_MINOR;"'), [])
        self.assertEqual(undefined_php_constants('php -r "echo $PHP_MAJOR_MINOR;"'), [])

    def test_the_registry_is_a_measured_set_not_a_list_that_grew_by_accident(self):
        """The registry is the answer to `does php define this`, so its size and shape are asserted."""
        self.assertEqual(len(PHP_CONSTANTS), PHP_CONSTANTS_MEASURED)
        self.assertTrue(all(name.startswith("PHP_") for name in PHP_CONSTANTS))
        for name in ("PHP_VERSION", "PHP_SAPI", "PHP_ZTS", "PHP_INT_MAX", "PHP_EOL", "PHP_SBINDIR"):
            self.assertIn(name, PHP_CONSTANTS, "%s is defined by every php" % name)


class TheVersionGatePinsThePortableForm(unittest.TestCase):
    """The exact fix friction-172 asks for, asserted where it was written."""

    def test_the_php_major_minor_gate_uses_major_and_minor_versions(self):
        """Both php lanes build the field from PHP_MAJOR_VERSION and PHP_MINOR_VERSION, not a memory."""
        for path in sorted(GATED_CONTAINERFILES):
            with self.subTest(containerfile=path):
                joined = "\n".join(php_programs(read(os.path.join(ROOT, path))))
                self.assertIn(PORTABLE_MAJOR_MINOR, joined, "%s lost the portable form" % path)
                self.assertNotIn(
                    FICTIONAL_MAJOR_MINOR,
                    joined,
                    "%s uses %s, which no php defines (friction-172)" % (path, FICTIONAL_MAJOR_MINOR),
                )

    def test_the_expression_still_sits_inside_the_row_check(self):
        """The portable form has to be the gate's own comparison, not a comment beside it."""
        for path in sorted(GATED_CONTAINERFILES):
            with self.subTest(containerfile=path):
                program = max(php_programs(read(os.path.join(ROOT, path))), key=len)
                self.assertIn('$check("php_major_minor", %s)' % PORTABLE_MAJOR_MINOR, program)

    def test_the_same_code_in_a_scratch_file_is_still_caught(self):
        """Re-create the reported line in a throwaway Containerfile and confirm the scanner flags it."""
        with tempfile.TemporaryDirectory() as tmp:
            wrong = os.path.join(tmp, "Containerfile")
            with open(wrong, "w") as handle:
                handle.write("FROM php:8.4.26-apache\nRUN php -r 'echo %s;' > /dev/null\n"
                             % FICTIONAL_MAJOR_MINOR)
            fixed = os.path.join(tmp, "Containerfile.fixed")
            with open(fixed, "w") as handle:
                handle.write("FROM php:8.4.26-apache\nRUN php -r 'echo %s;' > /dev/null\n"
                             % PORTABLE_MAJOR_MINOR)
            self.assertEqual(containerfiles(tmp), ["Containerfile", "Containerfile.fixed"])
            self.assertEqual(undefined_php_constants(read(wrong)), ["PHP_MAJOR_MINOR"])
            self.assertEqual(undefined_php_constants(read(fixed)), [])


if __name__ == "__main__":
    unittest.main()
