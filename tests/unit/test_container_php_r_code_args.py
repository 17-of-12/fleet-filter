"""Catch PHP that was split across more than one quoted string after `php -r`, without php or a container.

Why this exists
---------------
`php -r` takes exactly one code argument. Everything on the command line after that argument is
`$argv[1:]`, so a build step written as

    php -r '$f = json_decode(...);' 'foreach ($rows as $r) { ... }'

runs only the first string. It prints nothing, writes nothing new, and exits 0 - the failure class
this project has been bitten by repeatedly (friction-158: "a captured fact is a fact about the build
that captured it, not about the name written next to it"). Friction-173 is the report: the two
fact-merge steps and the final key-presence check of `lab/php-151070/Containerfile` were written in
that shape, copied from the `test "$(php -r 'echo PHP_VERSION;')"` style of
`lab/php-150728/Containerfile:54`, and the two merges lost `server_version` and `extensions_loaded`
while the RUN step still reported success. The fix on disk is `lab/php-151070/Containerfile:114`;
what was missing - and what this file supplies - is a check that fails before the next lane copies
the mistake, the way tests/unit/test_container_php_constants.py (friction-172) does for invented
PHP constants.

The behaviour is measured, not recalled, and was re-measured on the lane's own base image while this
test was written:

    $ docker run --rm php:8.4.26-apache php -r 'echo 1; die(3);'   # prints 1, exit status 3
    $ docker run --rm php:8.4.26-apache php -r 'echo 1;' 'die(3);' # prints 1, exit status 0

`lab/php-151070/tests/php-r-single-code-arg.sh` runs the same pair on a host; this module is the
version the gate can actually run, because it needs no host, no container and no network.

How it checks
-------------
* `containerfiles()` walks the tree the same way the friction-172 module does, so both suites look at
  the same set of files.
* `php_r_calls(text)` returns every `php -r` invocation in a file as a `Call`: the physical line it
  starts on, the code argument PHP would run, and the remaining arguments (what PHP sees as `$argv`).
  Single-quoted arguments are literal PHP, double-quoted ones are PHP after shell expansion, and a
  bareword is read up to the next shell operator, so `test "$(php -r 'echo PHP_VERSION;')"` yields
  exactly one argument and no false positive.
* `code_like(value)` separates a value handed in (`"$server_version"`, `${LAB_ARM}`,
  `/var/www/html/facts.json`) from a chunk that is PHP source (a statement terminator, braces that
  are not a `${...}` expansion, or a PHP keyword such as `foreach`/`echo`/`exit`). Extra arguments
  holding data are correct and expected; extra arguments holding code are the defect.
* `offenders(text)` reports the invocations whose extra arguments contain code - PHP that will never
  run - and `test_no_containerfile_splits_php_across_quoted_chunks` requires that set to be empty for
  every Containerfile in the repository.
* The reported text itself is under test in two directions: `REPRESENTATIVE_BAD` (the pre-fix
  three-chunk spelling from `lab/php-151070/Containerfile`) must still be flagged, and
  `REPRESENTATIVE_GOOD` (the single-program replacement) must not be - the same "test the fix, not
  only the file" rule the 172 module follows.

What it deliberately does not check
-----------------------------------
* Whether the PHP compiles. An invented constant is friction-172's problem (its own module), and a
  real `php -l` needs an interpreter; `lab/<lane>/Containerfile` already runs `php -l` on the app's
  own sources at build time.
* The `.php` files a lane ships (`lab/<lane>/src/*.php`): they are files, not `php -r` arguments, so
  splitting cannot happen to them.
* Arguments a shell builds at run time (`$(...)`, `$VAR`) are read as data, so a command that passes
  a *file* it generated as `$argv` is accepted - that is how the fixed step at line 94 works.
"""

import os
import re
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Same prune list as tests/unit/test_container_php_constants.py: build output, vendored copies and
# another checkout's scratch space (tmp/worktrees, tmp/public-clone) are not files this checkout
# is claiming, and scanning them would make a fix in the tree look incomplete forever.
PRUNED_DIRS = frozenset(
    {".git", ".hg", ".cache", ".venv", "venv", "__pycache__", "archive", "dist", "node_modules",
     "target", "tmp", "vendor"}
)

# `php -r` with its code argument. `(?<![\w.])` keeps `/usr/bin/php -r` and the `-c 'php -r "..."'`
# form while refusing words that merely end in php (`php-fpm`, `myphp`); `php -v`, `php -m` and
# `php -l` are not invocations of inline code, so they are not candidates at all.
PHP_R = re.compile(r"(?<![\w.])php[ \t]+-r[ \t]+")

# Characters that end the current shell command, so nothing after them is one of its arguments.
# The parens matter twice: `$( ... )` closes with one, and `test "$(php -r 'code')"` would otherwise
# read the `)` as part of the word list (`case "$(...)" in` was being swallowed whole before they were
# included, which is what made this test report offenders in files that pass one value to $argv).
COMMAND_END = ";|&<>()"

# PHP statement syntax that never appears inside a plain value: the strongest single signal that a
# quoted chunk was meant to be code.
CODE_PUNCTUATION = (";", "{", "}")

# Keywords that only ever appear in PHP source. Checked case-insensitively, always with the opening
# bracket or a trailing space so a file named `if.php` or a word such as `printable` is not code.
CODE_KEYWORDS = ("echo ", "print(", "print ", "exit(", "die(", "foreach", "function ", "return ",
                 "json_decode(", "json_encode(", "file_get_contents(", "file_put_contents(",
                 "preg_split(", "if (", "if(", "while (", "while(", "array(", "printf(", "var_dump(")

# `$var` and `${var}` are shell values; removing them first stops `"${LAB_ARM}"` reading as braces.
SHELL_EXPANSION = re.compile(r"\$\{[^{}]*\}|\$[A-Za-z_][A-Za-z0-9_]*")

# The exact shape friction-173 was filed against, as it stood in lab/php-151070/Containerfile: the
# code spread over three quoted strings, so only the first ever ran.
REPRESENTATIVE_BAD = (
    "RUN php -r '$f=json_decode(file_get_contents(\"/var/www/html/facts.json\"),true);' \\\n"
    "     'foreach ([\"server_version\",\"extensions_loaded\"] as $k)' \\\n"
    "     '{ if (!array_key_exists($k,$f)) { echo \"facts.json missing $k\\n\"; exit(1);} }'\n"
)

# The same check written as one PHP program, which is what the fix puts in its place.
REPRESENTATIVE_GOOD = (
    "RUN php -r '$f=json_decode(file_get_contents(\"/var/www/html/facts.json\"),true);"
    "foreach ([\"server_version\",\"extensions_loaded\"] as $k)"
    "{ if (!array_key_exists($k,$f)) { echo \"facts.json missing $k\\n\"; exit(1);} }'\n"
)

# The two Containerfiles this project gates on a php identity check, and the php -r invocations each
# holds after the fix. Pinned the way the 172 module pins its parse counts: a check that silently
# stopped finding invocations would go green having read nothing.
PINNED_CALLS = {"lab/php-151070/Containerfile": 7, "lab/php-151113/Containerfile": 4}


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


def _quoted(text, i, quote, multiline):
    """Index of the closing quote of the quoted string opening at i, or -1 when it never closes.

    A single-quoted value may only run onto later lines when `multiline` is set, which is how a
    Containerfile writes a long program (`php -r ' \\' then the code). Without that rule the closing
    quote of an enclosing `sh -c '...'` is read as the start of a second argument.
    """
    j = i + 1
    if quote == "'":
        end = text.find(quote, j)
        if end < 0 or (not multiline and "\n" in text[i + 1:end]):
            return -1
        return end
    while j < len(text):
        if text[j] == "\\":
            j += 2
            continue
        if text[j] == quote:
            return j
        if text[j] == "\n":
            return -1
        j += 1
    return -1


def _skip_blanks(text, i):
    """Skip spaces, tabs and backslash line continuations, but never a bare newline."""
    while i < len(text) and text[i] in " \t":
        i += 1
    while i + 1 < len(text) and text[i] == "\\" and text[i + 1] == "\n":
        i += 2
        while i < len(text) and text[i] in " \t":
            i += 1
    return i


def _word(text, i, multiline):
    """The shell word at index i as (value, end), or None when the command ends there.

    `multiline` allows a quoted value to run onto following lines, which is how a Containerfile
    writes a long PHP program (`php -r ' \\` then the code, then `'`). The arguments after the code
    are always short values on one line, so requiring their quote to close on the same line is what
    keeps `su -c 'php -r "code"'` - where the trailing quote belongs to the outer `-c` - from being
    read as a second argument.
    """
    i = _skip_blanks(text, i)
    if i >= len(text):
        return None
    char = text[i]
    if char in "'\"":
        end = _quoted(text, i, char, multiline)
        if end < 0:
            return None
        return (text[i + 1:end], end + 1)
    if char in COMMAND_END or char == "\n":
        return None
    end = i
    while end < len(text) and not re.search(r"[\s;|&<>()'\"]", text[end]):
        end += 1
    return (text[i:end], end)


class Call(object):
    """One `php -r` invocation: where it is, what PHP runs, and what PHP sees in $argv."""

    def __init__(self, line, code, args):
        """Record the line the invocation starts on, the code php runs, and the arguments after it."""
        self.line = line
        self.code = code
        self.args = args

    @property
    def extras(self):
        """The arguments after the code argument, which PHP never executes."""
        return self.args[1:]


def php_r_calls(text):
    """Every `php -r` invocation in a file, in file order, skipping comment lines."""
    calls = []
    for match in PHP_R.finditer(text):
        line_start = text.rfind("\n", 0, match.start()) + 1
        if text[line_start:match.start()].strip().startswith("#"):
            continue  # documentation, not an invocation
        first = _word(text, match.end(), multiline=True)
        if first is None:
            continue  # `php -r ...` with nothing runnable to run
        args, index = [first[0]], first[1]
        while True:
            following = _word(text, index, multiline=False)
            if following is None:
                break
            args.append(following[0])
            index = following[1]
        calls.append(Call(text[:match.start()].count("\n") + 1, first[0], args))
    return calls


def code_like(value):
    """True when a quoted chunk is PHP source rather than a value passed to the program."""
    stripped = SHELL_EXPANSION.sub("", value).strip()
    if not stripped:
        return False  # `$args`, `${LAB_ARM}` - a shell value, so PHP sees data
    if any(char in stripped for char in CODE_PUNCTUATION):
        return True
    lowered = stripped.lower()
    return any(keyword in lowered for keyword in CODE_KEYWORDS)


def offenders(text):
    """[(line, [chunks of PHP that will never run])] for every `php -r` with code in its $argv."""
    found = []
    for call in php_r_calls(text):
        split = [arg for arg in call.extras if code_like(arg)]
        if split:
            found.append((call.line, split))
    return found


# Every Containerfile in the repository, read once for the whole module: the two classes below look at
# exactly the set tests/unit/test_container_php_constants.py walks, so a file cannot be scanned by one
# suite and missed by the other.
FILES = containerfiles()
TEXTS = {path: read(os.path.join(ROOT, path)) for path in FILES}


class PhpRCodeArgsAreScanned(unittest.TestCase):
    """The scan has to prove it read the invocations it claims to before an empty verdict means anything."""

    def test_every_containerfile_is_read_not_just_the_one_that_broke(self):
        """Same breadth as the 172 module: one file scanned is not a project-wide gate."""
        self.assertGreaterEqual(len(FILES), 30, "the scan stopped finding the tree's Containerfiles")
        self.assertIn("lab/php-151070/Containerfile", FILES)
        self.assertIn("lab/php-150728/Containerfile", FILES)

    def test_the_pinned_files_yield_the_pinned_number_of_invocations(self):
        """A parse that quietly finds nothing would report no offenders; the count is asserted too."""
        for path, expected in sorted(PINNED_CALLS.items()):
            with self.subTest(containerfile=path):
                self.assertEqual(len(php_r_calls(TEXTS[path])), expected,
                                 "%s no longer exposes the %d php -r invocations this test reads"
                                 % (path, expected))


class SplitPHPIsRejected(unittest.TestCase):
    """PHP after the first quoted argument of `php -r` never runs, so it has to fail the gate."""

    def test_no_containerfile_splits_php_across_quoted_chunks(self):
        """friction-173: the defect is any Containerfile that hands `php -r` more than one code chunk."""
        for path in FILES:
            with self.subTest(containerfile=path):
                self.assertEqual(offenders(TEXTS[path]), [],
                                 "%s passes PHP as $argv, where php never runs it" % path)

    def test_the_reported_spelling_is_still_flagged(self):
        """The pre-fix text from the ledger, and its two-chunk and inline forms, are all rejected."""
        cases = (
            (REPRESENTATIVE_BAD, "the three-chunk fact-merge from lab/php-151070/Containerfile"),
            ("RUN php -r 'echo 1;' 'die(3);'\n", "the minimal two-chunk repro (measured exit 0)"),
            ("RUN php -r 'echo 1;' \"{$facts[\\\"sapi\\\"]}\";\n", "a second chunk with braces only"),
            ("RUN php -r 'echo PHP_SAPI;' 'foreach ([\"cli\"] as $s) { echo $s; }'\n",
             "a gate that prints the SAPI and then, it thinks, loops over it"),
        )
        for text, label in cases:
            with self.subTest(case=label):
                self.assertTrue(offenders(text), "%s should be flagged" % label)

    def test_the_fixed_spelling_is_accepted(self):
        """One code argument plus data arguments is correct usage and must stay green."""
        cases = (
            (REPRESENTATIVE_GOOD, "the single-program replacement for the reported line"),
            ("RUN test \"$(php -r 'echo PHP_VERSION;')\" = \"${PHP_VERSION}\"\n",
             "the lab/php-150728 style the pattern came from"),
            ('RUN php -r \'$f["x"]=$argv[1];\' "$server_version"\n',
             "a value passed as $argv[1], which is what php -r arguments are for"),
            ('RUN su -s /bin/sh www-data -c \'php -r "exit(tempnam(\\"/tmp\\", \\"l\\") === false ? 1 : 0);"\'\n',
             "a php -r wrapped in a shell -c string, whose quotes are not extra php"),
            ("RUN php -r ...\n", "an invocation with no code at all is not a split"),
            ("# php -r 'echo 1;' 'die(3);'\n", "a commented-out example is documentation"),
        )
        for text, label in cases:
            with self.subTest(case=label):
                self.assertEqual(offenders(text), [], "%s is correct usage" % label)

    def test_the_fix_itself_is_under_test_in_a_scratch_file(self):
        """Recreate both texts in a throwaway tree so the gate, not only the file, is exercised."""
        with tempfile.TemporaryDirectory() as tmp:
            wrong = os.path.join(tmp, "Containerfile")
            fixed = os.path.join(tmp, "Containerfile.fixed")
            for path, body in ((wrong, REPRESENTATIVE_BAD), (fixed, REPRESENTATIVE_GOOD)):
                with open(path, "w") as handle:
                    handle.write("FROM docker.io/library/php:8.4.26-apache\n%s" % body)
            self.assertEqual(containerfiles(tmp), ["Containerfile", "Containerfile.fixed"])
            self.assertTrue(offenders(read(wrong)))
            self.assertEqual(offenders(read(fixed)), [])

    def test_the_reported_line_now_holds_one_program(self):
        """The exact fix friction-173 asks for, asserted where it was written."""
        text = TEXTS[os.path.join("lab/php-151070", "Containerfile")]
        merged = [call for call in php_r_calls(text) if "facts.json missing" in call.code]
        self.assertEqual(len(merged), 1,
                         "the fact-merge check at lab/php-151070/Containerfile is not one php program")
        self.assertEqual(merged[0].args[1:], [],
                         "the key-presence check passes its own loop to php as $argv (friction-173)")


if __name__ == "__main__":
    unittest.main()
