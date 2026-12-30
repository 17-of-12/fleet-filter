#!/usr/bin/env python3
"""Record what the environment did wrong, where it happened, not when the session ends.

Why this exists
---------------
A research report on this programme (17 of 12 Research, Technical Report 001) measured two regimes for
asking an agent to report friction. Across 73 short dispatched sessions, a required end-of-report
friction section produced 34 reports, sixteen of which became changes to the environment. In a single
nine-hour session with the same instruction, it produced none: the reporting boundary is the end of the
session, and by then the context has been compacted many times over.

This loop is the long-session regime. A worker session holds one CVE for two hours and a review holds
one pull request for ninety minutes, so an instruction that only fires at the end fires when it is least
likely to be remembered. The reports go here instead, one line each, at the moment a check fails or a
default surprises the session - and they are read by the digest, adjudicated by the review session, and
(when accepted) turned into a change on disk before the next session starts.

Record shape
------------
    {"id": 1, "at": ..., "lane": "worker", "cve": "CVE-...", "kind": "tool|doc|gate|host|prompt",
     "what": "one sentence", "where": "path:line or unit or command",
     "proof": {"repro": ..., "exit": ..., "cwd": ..., "output": [...]},
     "artifact": {"path": ..., "sha256": ..., "bytes": ..., "captured": ..., "lines": ..., "text": ...},
     "head": "abc1234"}

The `artifact` is a copy of the file the report was written from, taken at the moment of the report
(friction-228). Item 227 reported `tmp/review-204/structure.txt:9` and quoted "(11 functions, no header
text)" from it; PR #205's packet overwrote that directory, so the number two review stages adjudicated
on could not be read again by anything, and the session that fixed it had to guess between two numbers -
one from the ledger, one from the live tree - and shipped both. A `where` is a citation, and a citation
stops being checkable the moment its source moves; an `artifact` is what the source said.

A decision is a second record with the same id and `decision: accept|reject`, `because: ...`. The fold
is last-record-wins per id, the same rule the candidate ledger uses, so a decision can be revisited
without rewriting history - and the fold rewrites the whole record each time, which is why the captured
text is capped (see `ARTIFACT_MAX_BYTES`) rather than left to the size of whatever file was cited.

Exit codes: 0 recorded or read; 1 the record was refused; 2 the ledger is unreadable.
"""

import argparse
import contextlib
import datetime
import fcntl
import hashlib
import importlib.util
import json
import os
import re
import shlex
import subprocess
import sys
import time

REPO = os.environ.get("FLEET_FILTER_REPO") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE = os.environ.get("FLEET_FILTER_STATE", "/var/lib/fleet-filter")
KINDS = ("tool", "doc", "gate", "host", "prompt")

# The friction stream of the one journal (bin/journal.py): the writer appends there and the reader
# takes its rows from it, under the dual read. Resolved from the repository, not this file's
# directory, for the reason the loop-units import in digest.py gives: installed copies live in
# /usr/local/sbin, where a sibling import fails.
_journal_spec = importlib.util.spec_from_file_location("fleet_journal", os.path.join(REPO, "bin",
                                                                                      "journal.py"))
_journal = importlib.util.module_from_spec(_journal_spec)
_journal_spec.loader.exec_module(_journal)


def ledger_path(state=None):
    """Where the friction history lived before the journal; the lock lives beside it.

    The rows themselves are the journal's `friction` stream, read and written through `bin/journal.py`.
    While this file exists it is the history (the dual read takes its rows and the journal's live rows);
    once it is renamed, the backfilled rows are the history. This path stays because the lock is on it,
    and a reader that is told where the ledger is still means this name.
    """
    return os.path.join(state or STATE, "friction.jsonl")


@contextlib.contextmanager
def lock(path=None):
    """The one exclusive lock on the ledger. Every writer takes it before it reads or writes.

    friction-3. The first version put the flock inside `add` alone, which made the lock one function's
    habit rather than the file's rule: `action` and `decide` each read the ledger, changed one record
    and appended the result while a second lane was mid-write, and since the fold is last-record-wins,
    the older copy answered for the id. Measured on the unlocked version, a concurrent `action` and
    `decide` on one item lost a field in 11 of 40 runs - a close that erased a decision, which reopens
    a fix the loop had already shipped. A lock on the file lives next to the path, so every caller
    takes the same one, and `write_record` below is only reachable through it.
    """
    path = path or ledger_path()
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path + ".lock", "a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield path
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def read(path=None):
    """Every parseable record, in write order; a torn line costs that line, not the file.

    The records come from the journal's dual read (`bin/journal.py` rows for the friction stream), so a
    reader of the ledger and a reader of the journal cannot disagree about what was written: the old
    ledger's rows while it exists, the backfilled rows once it is renamed, plus the live rows either
    way. `path` locates the state directory the journal belongs to.
    """
    path = path or ledger_path()
    try:
        return _journal.rows("friction", old_path=path)
    except OSError as exc:
        # The docstring promises exit 2 for an unreadable ledger. Absent is normal and returns []
        # (the journal says so: an absent source is an empty stream); unreadable is not, and a
        # traceback that exits 1 is indistinguishable from "the record was refused".
        print("friction: %s is not readable: %s" % (path, exc), file=sys.stderr)
        raise SystemExit(2)


def fold(records):
    """Last record per id wins, so a rejection can be revisited without editing history."""
    folded = {}
    for record in records:
        if "id" not in record:
            continue
        folded[record["id"]] = record
    return folded


def open_items(records=None):
    """Items with no decision yet, oldest first."""
    records = records if records is not None else read()
    folded = fold(records)
    return [folded[i] for i in sorted(folded) if "decision" not in folded[i]]


def write_record(record, path):
    """Append one record to the journal's friction stream. The caller must already hold lock(path).

    Split out of append() so a caller can hold the lock across a read *and* the write that follows it.
    The journal takes its own lock inside this one - a different lock file, taken one-way - so the
    order cannot deadlock (see the Locking order section of bin/journal.py). `path` is where the lock
    lives and where the state directory is read from; the record never goes to the old ledger.
    """
    _journal.append("friction", record, old_path=path)


def append(record, path=None):
    """Append one record under the ledger lock, so two writers cannot interleave inside a line."""
    path = path or ledger_path()
    with lock(path):
        write_record(record, path)


BURST_LIMIT = int(os.environ.get("FLEET_FILTER_FRICTION_BURST", "3"))
BURST_WINDOW = 7200  # two hours


def burst(lane, records, now=None):
    """How many reports this lane filed in the last two hours, for the burst cap.

    A lane filed 29 reports in one minute and 85% of everything rejected named something already fixed:
    a session that describes what it read is not a session that hit a wall. One obstacle per report, and
    the cap forces the session to pick the one that actually cost it time.
    """
    now = now or time.time()
    return sum(1 for r in records
               if r.get("lane") == lane and "what" in r
               and now - _stamp(r.get("at", "")) < BURST_WINDOW)


def _stamp(text):
    """Seconds for an ISO timestamp, or 0 when it cannot be read."""
    try:
        return datetime.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


# What a --repro has to be able to do before its exit status means anything (friction-117,
# friction-209).
#
# `add` below records the exit status of --repro as the proof of a report, which makes that status the
# whole evidence - and a status says something about the reported subject only when the command can
# actually run the file it names. friction-114 was adjudicated on the repro
# `<repository>/.venv/bin/python bin/check.sh --all`: a bash script handed to
# CPython exits 1 with `SyntaxError: closing parenthesis ')' does not match opening parenthesis '['`
# while `./bin/check.sh --all` exits 0. The ledger therefore certified a Python parse error as the
# reproduction of a defect about the test gate, and the session later assigned to fix it spent a full
# gate run plus git archaeology rediscovering the command the record should have held. The block below
# reads a command line the way the shell would and refuses the two shapes that cannot be evidence: a
# program asked to execute a file written in a language it does not run (`invocation_fault`,
# friction-114/117), and a search command whose pattern is not the text the file holds
# (`pattern_fault`, friction-209 - a grep written without the quotes the code has exits 1 before the fix
# and after it, so its status measured the transcription and not the defect).
#
PYTHON_NAMES = re.compile(r"^python(?:[0-9](?:\.[0-9]+)?)?[emw]?$")
SHELL_NAMES = ("sh", "bash", "dash", "ksh", "zsh", "mksh", "rbash", "ash", "csh", "tcsh", "fish", "pwsh")
PYTHON_SUFFIXES = (".py", ".py3", ".pyw")
SHELL_SUFFIXES = (".sh", ".bash", ".ksh", ".zsh", ".bashrc", ".zshrc", ".profile")
# The operators shlex leaves glued to a word (`echo a;` -> `a;`, `x&&y` -> `x&&y`), which are what divide
# one simple command from the next once the line has been tokenised. Parens and redirects are not here:
# `_file_argument` below skips them as words, so that `(cd x)` is not cut in half.
SEPARATORS = re.compile(r"[&|;]+")
ASSIGN_PREFIX = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
# Words that are argument syntax rather than an argument: a bare `&`, a pipe or paren left over from a
# segment, or any redirect (`>`, `>>`, `2>`, `2>&1`).
NON_ARGUMENT = re.compile(r"^(?:[&|;()]+|[0-9]*[<>]\S*)$")
# Flags whose argument is a module or a command string and never a file: `python -m pytest` and
# `bash -c "exit 3"` name nothing on disk, so there is nothing to compare the interpreter against.
NON_FILE_FLAGS = ("-m", "-c")


def program_language(program):
    """The language a program runs - python, shell, or None when its own name does not say.

    Only interpreters that name their language in their name can be judged from a command line without
    running them. `pytest`, `make`, `cargo` and a script run directly take files that are not their own
    source, so a file argument says nothing about whether they could run it; wrappers (`sudo`,
    `timeout 60`) hide the interpreter they run, which costs the check below one look, never a refusal.
    """
    name = os.path.basename(program)
    if PYTHON_NAMES.match(name):
        return "python"
    if name in SHELL_NAMES:
        return "shell"
    return None


def file_identity(path):
    """What a file says it is: its language, and the interpreter its `#!` line names.

    The file answers the question a command poses, which is why a mismatch is a fact rather than a guess.
    `(None, None)` means no opinion - an unreadable file, or one with neither a shebang nor a telling
    extension - and the caller must not refuse a report over an absence of evidence.
    """
    try:
        with open(path, "r", errors="replace") as handle:
            first = handle.readline(200).strip()
    except (OSError, ValueError):
        return None, None
    if first.startswith("#!"):
        words = first[2:].split()
        interpreter = words[0] if words else ""
        # `#!/usr/bin/env bash` names /usr/bin/env, which runs `bash`; further words are env's own flags.
        if os.path.basename(interpreter) == "env":
            flagged = [word for word in words[1:] if not word.startswith("-")]
            interpreter = flagged[0] if flagged else ""
        return program_language(interpreter), (interpreter or None)
    suffix = os.path.splitext(path)[1]
    if suffix in PYTHON_SUFFIXES:
        return "python", None
    if suffix in SHELL_SUFFIXES:
        return "shell", None
    return None, None


def _segments(line):
    """The simple commands inside one shell line, each as its own list of words.

    The line is tokenised by shlex first, because a quoted argument can hold operators
    (`python -c "raise SystemExit(5)"`) and only a tokeniser knows the difference between that and two
    commands; the operators left between words are then cut (`echo a;` is `echo` plus a command break).
    A line with unbalanced quoting yields no commands at all, which costs a report a check and never a
    refusal - this tool stays quiet rather than refusing a command line it cannot read.
    """
    try:
        words = shlex.split(line)
    except ValueError:
        return []
    segments, current = [], []
    for word in words:
        for piece in SEPARATORS.split(word):        # `a;` -> ['a', '']; `&&` -> ['', '']
            if piece:
                current.append(piece)
            elif current:                           # an operator ends the command in progress
                segments.append(current)
                current = []
    if current:
        segments.append(current)
    return segments


def _file_argument(words):
    """The file a command is pointed at, plus the words after it; (None, []) when it names no file.

    `-m` and `-c` mean the next word is a module or a command string rather than a file, so those forms
    end the search without naming anything; flags and redirects are walked past.
    """
    for index, word in enumerate(words):
        if word in NON_FILE_FLAGS:
            return None, []
        if word.startswith("-") or NON_ARGUMENT.match(word):
            continue
        return word, words[index + 1:]
    return None, []


def invocations(line):
    """Every (program, file, remaining words) a shell line asks the shell to run, one per simple command.

    Real --repro values are compound as often as not - `d=$X; git archive HEAD | tar -x -C $d;
    /usr/bin/python3 $d/tests/test_x.py` is how friction-116 filed its proof, and the file that matters
    is in the last command - so every command in the line is read, not only the first. A `VAR=value`
    prefix is dropped, because the assignment is not the program the shell runs. (Q4-02 changed what
    happens to such a line afterwards: it is judged by the readers below and then refused for
    execution by `repro_argv`, which runs one command with no shell. The readers still read every
    command, because a refusal should still say what was wrong with the line.)
    """
    found = []
    for words in _segments(line):
        while words and ASSIGN_PREFIX.match(words[0]):
            words = words[1:]
        if not words:
            continue
        target, after = _file_argument(words[1:])
        found.append((words[0], target, after))
    return found


def invocation_fault(repro):
    """Why this --repro proves nothing, or None when its exit status is evidence (friction-117).

    One thing is refused: a program asked to execute a file written in a language it does not run - the
    shape friction-114's accepted record was built on. An exit 127 (no such command) or 126 (no execute
    bit) is deliberately *not* refused: a tool the host does not have, or a script nobody made runnable,
    is itself the obstacle a lane reports, and refusing the report about it would hide the finding behind
    the report. Only a command line that can be read is judged; one that cannot be parsed is accepted.
    """
    for program, target, after in invocations(repro):
        asked = program_language(program)
        if asked is None or not target or not os.path.isfile(target):
            continue
        written, declared = file_identity(target)
        if written is None or written == asked:
            continue
        why = "%s cannot execute %s" % (program, target)
        detail = "it declares %s" % declared if declared else "it is %s code" % written
        run_instead = "%s %s%s" % (declared, shlex.quote(target),
                                   "".join(" %s" % shlex.quote(word) for word in after)) if declared else ""
        return "%s: %s, so its exit status measures %s, not the file%s" % (
            why, detail, asked, "; run %s instead" % run_instead if run_instead else "")
    return None


# Search programs, whose exit status is decided by a pattern a person typed (friction-209). `git grep` is
# deliberately absent: its first word is a subcommand, so telling its pattern from its arguments needs
# git's grammar, and a check that guesses at a pattern is worse than one that stays silent.
SEARCH_PROGRAMS = ("grep", "egrep", "fgrep", "ugrep", "rg", "ag", "ack", "sift")
QUOTE_CHARS = "\"'`"
# Above this size a file is not something a --repro was quoting a line out of; skip it rather than read
# it into every report the lane files.
MAX_PATTERN_FILE = 4 << 20
# Search flags whose next word belongs to the flag rather than being the pattern: `-m 5`, `-A 2`,
# `-f FILE`, `--include '*.py'`, `--glob`, `--type`. Knowing them is what stops `-m 5` from being read
# as "the pattern is 5".
SEARCH_VALUE_FLAGS = ("-m", "-A", "-B", "-C", "-f", "--max-count", "--after-context", "--before-context",
                      "--context", "--file", "--include", "--exclude", "--glob", "-g", "--type", "-t")
# The backslash escapes bash removes inside double quotes. shlex keeps them, so `"spec=+\$ref"` tokenises
# to a word carrying a backslash the shell never hands the program - the exact spelling friction-209's
# repro was filed with. `\\` is deliberately not in the set: a lone pair could have been written inside
# single quotes, where bash keeps both characters, and a value this function gets wrong may only ever
# cost a check, never invent a refusal (see `pattern_fault`).
SHELL_ESCAPES = re.compile(r"\\([`$\"])")


def shell_value(word):
    """What the shell actually passes a program for this word, once its own quoting is applied."""
    return SHELL_ESCAPES.sub(r"\1", word)


def _without_quotes(text):
    """`text` with every quote character removed - the file's own answer to 'how is this line quoted'."""
    return text.translate(dict((ord(char), None) for char in QUOTE_CHARS))


def pattern_fault(repro):
    """Why a search command's --repro proves nothing, or None when its pattern is written correctly.

    friction-209's record held `grep -c "spec=+\\$ref:\\$destination" bin/review-packet.sh` while the line
    it was quoting reads `spec="+$ref:$destination"`. The pattern omits the quotes, so it matches nothing
    on a tree that already carries the fix and never matched the broken line either: the command exited 1
    before the fix and exits 1 after it, and the ledger certified a status that could not change. The
    session assigned the item spent its time on `git show b47f1dbf^` to find out the fix had landed, and
    nearly 'fixed' a correct line by rewriting it into the unquoted form the grep wanted.

    A search command's status is a fact about its pattern, so the pattern has to be checked against the
    file the way the command reads it. One shape is refused here: a pattern that is absent from the file
    as written and present once the file's quote characters are removed - a line copied out of the source
    with its quoting lost. Then the status measures the transcription, not the code, and the refusal
    quotes the line the file actually holds. A pattern that matches outright is left to the exit-status
    rule in `add` (the command exits 0, so nothing failed), and a pattern that matches nothing in either
    form is a report about a string the file does not have - the normal case for 'X is missing', and the
    one this rule must not touch.
    """
    for words in _segments(repro):
        while words and ASSIGN_PREFIX.match(words[0]):
            words = words[1:]
        if not words or os.path.basename(words[0]) not in SEARCH_PROGRAMS:
            continue
        raw_pattern, raw_target = _search_operands(words)
        pattern, target = shell_value(raw_pattern or ""), shell_value(raw_target or "")
        if not pattern.strip() or not target or not os.path.isfile(target):
            continue                      # a directory, a glob, or a file that is not there: no opinion
        if os.path.getsize(target) > MAX_PATTERN_FILE:
            continue
        try:
            with open(target, "r", errors="replace") as handle:
                text = handle.read(MAX_PATTERN_FILE)
        except (OSError, ValueError):
            continue
        if pattern in text:
            continue                      # the command matches, so it exits 0 and `add` refuses on that
        lines = [(number, line) for number, line in enumerate(text.splitlines(), start=1)
                 if pattern in _without_quotes(line)]
        if not lines:
            continue                      # the file simply lacks the string: that is the report, not a fault
        number, quoted = lines[0]
        return ('the pattern %s is not how %s writes it: line %d reads `%s`, and the pattern only matches '
                'it with the quotes removed, so the command exits 1 whatever that line says; grep for the '
                'text the file holds instead' % (pattern, target, number, quoted.strip()))
    return None


def _search_operands(words):
    """The (pattern, file) a search command names, or (None, None) when the words do not say clearly.

    `invocations` reads a command line looking for a *file*, which is the wrong question to ask a
    `grep`: its first operand is a pattern and its file comes after it. The flags in between are the
    risk, so only the shapes this function can read are answered, longest form first: `-e PATTERN`,
    `--regexp=PATTERN` and `-ePATTERN` all name the pattern itself; the flags in SEARCH_VALUE_FLAGS
    (`-m 5`, `-A 2`, `-f FILE`, `--include '*.py'`) are walked past together with the value they own - a
    `for` loop cannot skip a word it has already named, so this walks `index` by hand; every other
    leading `-flag` is a switch (`-c`, `-n`, `-rn`) and is skipped; the first remaining word is the
    pattern and the next is the file. A command the function cannot read that way yields nothing rather
    than a guess, because a pattern guessed here refuses a report that had nothing wrong with it.
    """
    index, pattern = 1, None
    while index < len(words):
        word = words[index]
        if word in ("-e", "--regexp"):                 # the pattern is the word after the flag
            if index + 1 >= len(words):
                return None, None
            pattern, index = words[index + 1], index + 1
            break
        if word.startswith("--regexp="):               # the pattern is the half after the equals
            pattern = word.split("=", 1)[1]
            break
        if word.startswith("-e") and len(word) > 2:    # `-ePATTERN`, the same flag with its word attached
            pattern = word[2:]
            break
        if word.startswith("-") and "=" in word:       # `--include='*.py'` carries its own value
            index += 1
            continue
        if word in SEARCH_VALUE_FLAGS:                 # `-m 5`: the flag and its value go together
            index += 2
            continue
        if NON_ARGUMENT.match(word):                   # a leftover `|`, `&`, paren or redirect
            index += 1
            continue
        if word.startswith("-"):                       # `-c`, `-n`, `--silent`: switches, no operand
            index += 1
            continue
        pattern = word
        break
    if pattern is None or not pattern.strip():
        return None, None
    return pattern, _file_argument(words[index + 1:])[0]


def proof_fault(repro):
    """Every way this --repro's exit status can fail to be evidence about the code it reports on.

    Two classes, both learned from an accepted record that could not be verified: a program asked to run a
    file it cannot execute (friction-114, judged by `invocation_fault`) and a search pattern that is a
    mis-transcription of the line it quotes (friction-209, judged by `pattern_fault`). Either answer is
    enough to refuse a report; the record of a forced one keeps the answer in `proof.fault`.
    """
    return invocation_fault(repro) or pattern_fault(repro)


# What a --repro is allowed to be (Q4-02, security remediation 2026-12-30).
#
# The stored reproduction used to go to the shell twice: `add` ran it with `shell=True` at filing
# time, and the gate re-ran the stored string the same way on a timer, in whatever directory the
# record named. A proof line was therefore a shell program in its own right - a pipe, a redirect or
# a `;` chain ran with the gate's privileges, `$(...)` ran again at re-execution time, and a
# `proof.cwd` outside the tree moved all of it anywhere on the host. The rule now: one command, no
# shell. The line is tokenised into argv and executed directly; anything carrying shell control
# flow is not a command this tool runs. `repro_argv` is the single reader both the adder and the
# gate ask, `FLEET_FILTER_FRICTION_FORCE` does not reach it (the shell is gone from the execution
# path, so there is nothing to force through it), and the directory is restricted by `inside_repo`.
#
# The characters below are the shell's control flow. Outside a quoted word each one would change
# what the line means once the shell is gone - a chain, a redirect, a substitution, an expansion -
# so a token carrying one unquoted is refused rather than run with its meaning quietly altered.
SHELL_CONTROL = "|&;()<>`$"


def _unquoted_control(text):
    """The first shell control character in one raw token that sits outside quotes, else "".

    `text` is one word of a `shlex.split(..., posix=False)` result - quotes still on it - so the
    scanner can tell a `|` the shell would act on from a `|` inside `'...'`, which is only text the
    program receives. A backslash escapes the next character outside quotes and inside double
    quotes, the way bash does it; inside single quotes every character is literal, so only the
    closing quote ends them.
    """
    quote = None
    index = 0
    while index < len(text):
        char = text[index]
        if quote:
            if char == "\\" and quote == '"':
                index += 2
                continue
            if char == quote:
                quote = None
        elif char in ("'", '"'):
            quote = char
        elif char == "\\":
            index += 2
            continue
        elif char in SHELL_CONTROL:
            return char
        index += 1
    return ""


def repro_argv(repro):
    """The `(argv, env)` a --repro runs as, or None when it is not one safe command (Q4-02).

    None means: empty, unbalanced quoting, any shell control character outside a quoted word
    (a pipe, a chain, a redirect, a substitution, an expansion or a grouping - see
    `SHELL_CONTROL`), or a shell asked to run a command string (`sh -c '...'` would put a shell
    back inside the proof, which is the thing this rule removes). Leading `NAME=value` words are
    the environment the command runs with, not arguments: they are lifted out and returned as
    `env`, because with no shell the program the line names is the first word that is not an
    assignment. A quoted control character is text, not syntax: `grep -c 'a|b' file` is one
    command whose pattern holds a pipe, and it passes.
    """
    if not repro or not repro.strip():
        return None
    try:
        raw = shlex.split(repro, posix=False)
        words = shlex.split(repro)
    except ValueError:
        return None
    if not raw or not words:
        return None
    for token in raw:
        if _unquoted_control(token):
            return None
    if os.path.basename(words[0]) in SHELL_NAMES and "-c" in words[1:]:
        return None
    env = {}
    while words and ASSIGN_PREFIX.match(words[0]):
        name, _, value = words.pop(0).partition("=")
        env[name] = value
    if not words:
        return None
    return words, env


def inside_repo(path, root=None):
    """Whether `path` resolves inside the repository tree, by the filesystem's own answer.

    Q4-02 restricts where a proof runs and where its `proof.cwd` may point to both sides go
    through `realpath`, so a symlink or a `..` cannot smuggle a directory outside the tree past
    the check, and the repository root itself counts as inside. A path that cannot be resolved is
    outside.
    """
    root = os.path.realpath(root or REPO)
    try:
        resolved = os.path.realpath(path)
    except (OSError, ValueError):
        return False
    return resolved == root or resolved.startswith(root + os.sep)


def run_repro(parsed, timeout=120):
    """Run one `repro_argv` result without a shell, and report what it exited with.

    A program that is not there answers the status the shell would have given it - 127 for no such
    command, 126 for not executable - because a tool the host does not have is itself the obstacle
    a lane reports (the rule `invocation_fault` already follows), not a crash in the adder. A
    timeout is left to propagate, as it always was.
    """
    words, env = parsed
    try:
        return subprocess.run(words, capture_output=True, text=True, timeout=timeout,
                              env=dict(os.environ, **env))
    except FileNotFoundError:
        return subprocess.CompletedProcess(words, 127, "", "%s: command not found\n" % words[0])
    except PermissionError:
        return subprocess.CompletedProcess(words, 126, "", "%s: permission denied\n" % words[0])


# The most of one artifact the ledger keeps, in bytes (friction-228). The fold rewrites an entire record
# on every decision and every action, so an uncapped capture puts the size of the cited file into every
# later revision of it: a 40 MB log reported once would be re-written on every action taken on it. Past
# this size the record keeps the digest of exactly the bytes it kept and says so.
ARTIFACT_MAX_BYTES = int(os.environ.get("FLEET_FILTER_FRICTION_ARTIFACT_MAX", "65536"))


def artifact_source(artifact="", where="", root=None):
    """The file a report was written from, or "" when the report names none it can be held to.

    `--artifact` wins, because it is stated on purpose; otherwise the path half of `--where` is used,
    which is the half friction-228 needs: item 227 named `tmp/review-204/structure.txt:9` and stored the
    citation without the file. A relative path is tried in the working directory first, the way `--repro`
    runs there, then under REPO, so a report filed from anywhere in the checkout finds the file it names.
    """
    root = root or REPO
    for candidate in (artifact.strip(), (where or "").split(":")[0].strip()):
        if not candidate:
            continue
        for path in (candidate, os.path.join(root, candidate)):
            if os.path.isfile(path):
                return os.path.abspath(path)
    return ""


def artifact_snapshot(path):
    """Capture one file for the ledger: its digest, its size, its line count and its text.

    The digest and the size are what has to survive - they say which version of the file the entry
    described - and `captured` says how many of those bytes the record holds, so a reader is never told a
    digest matches a file the record only half kept. `sha256` is the digest of exactly what `text` holds:
    the whole file when it fits in ARTIFACT_MAX_BYTES, and the first ARTIFACT_MAX_BYTES when it does not.
    None when the file cannot be read. `add` refuses an explicit `--artifact` that yields None - the
    report names a source it cannot show - while a report that only derived the path from `--where`
    still files with an empty artifact (absence of evidence is not evidence); the refusal for a bad
    `--repro` comes from `invocation_fault`/`proof_fault`, not from this function.
    """
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as handle:
            raw = handle.read(ARTIFACT_MAX_BYTES)
    except OSError:
        return None
    text = raw.decode("utf-8", "replace")
    return {"path": os.path.abspath(path), "sha256": hashlib.sha256(raw).hexdigest(),
            "bytes": size, "captured": len(raw), "lines": text.count("\n"), "text": text}


def add(lane, what, kind="tool", where="", cve="", state=None, repro=None, artifact=None):
    """Record one friction item and return it with its assigned id.

    The --repro is judged before the report is written: it has to fail (a passing command means nothing is
    in the way) and it has to be capable of measuring what the report claims (friction-117 judged the
    interpreter with `invocation_fault`, friction-209 the search pattern with `pattern_fault`; both are
    reached through `proof_fault`), because an exit status from a command that could not run its own file,
    or from a pattern that cannot match the code it quotes, is not evidence about the subject reported.
    FLEET_FILTER_FRICTION_FORCE files either way and records the reason as `proof.fault` - but it does
    not reach the Q4-02 execution rule: the command has to be one safe argv command (`repro_argv`) run
    without a shell, from a directory inside the repository tree, and no force files it otherwise.

    The directory the command ran in is stored as `proof.cwd`: a relative path in the command names the
    file that was there, so a gate that later re-runs the proof has to run it here to judge the same
    claim. Because the gate re-runs it on a timer, the directory has to be inside the repository tree
    (Q4-02): a report filed from outside is refused rather than stored with a `proof.cwd` the gate
    would have to run in.

    The file the report describes is captured into `artifact` for the same reason (friction-228): a report
    about `tmp/review-204/structure.txt` is a report about a file the next pull request overwrites, and
    the adjudication that follows quotes numbers out of it that nobody can re-check afterwards. An
    explicit `--artifact` that is not a readable file is refused the way a bad `--repro` is - the report
    names a source it cannot show - while a `--where` whose path is simply absent records nothing and
    still files the report, because most `--where` values name a unit or a command, not a file.
    """
    if not what.strip():
        raise SystemExit("friction: --what is required; say what the environment did wrong")
    if kind not in KINDS:
        raise SystemExit("friction: kind must be one of %s" % ", ".join(KINDS))
    # Evidence, taken at the moment of the report rather than trusted later. A report whose command
    # succeeds describes something that is not in the way.
    proof = {}
    if repro:
        # friction-117: a nonzero status is only evidence when the command could run the file it names, so
        # the shape of the command is judged as well. It is judged *first*, before anything is executed:
        # a command that cannot run its own file proves nothing by running, and on 2026-12-13 the order
        # cost more than nothing. `/usr/bin/sh tool.py` where tool.py began `import sys` did not fail -
        # `import` is ImageMagick's screen capture, so a shell ran it with a window named sys, wrote a
        # 22 MB PostScript called `sys` into the checkout and blocked on the display for the full 120s
        # timeout. Three lanes then refused to run on the stray file, and it was traced to this test.
        fault = proof_fault(repro)
        if fault and not os.environ.get("FLEET_FILTER_FRICTION_FORCE"):
            raise SystemExit(
                "friction: the reproduction command cannot be the evidence for this report - do not file "
                "it.\n  command: %s\n  why:     %s" % (repro, fault))
        # Q4-02: one command, no shell, inside the tree. Judged before anything is executed, the same
        # way the fault above is: a line the shell would have chained, redirected or substituted is
        # not run in any form, forced or not, and nothing outside it is created.
        parsed = repro_argv(repro)
        if parsed is None:
            raise SystemExit(
                "friction: the reproduction command is not one command that can run without a shell - "
                "no pipes, chains, redirects, substitutions, expansions or unbalanced quoting. File the "
                "single command that fails (a script file runs as `bash path/to/script.sh`, not "
                "`bash -c '...'`).\n  command: %s" % repro)
        cwd = os.getcwd()
        if not inside_repo(cwd):
            raise SystemExit(
                "friction: the report was filed from %s, outside the repository tree; a proof runs and "
                "is re-run by the gate inside the project, so file it from within the checkout" % cwd)
        done = run_repro(parsed)
        proof = {"repro": repro, "exit": done.returncode, "cwd": cwd,
                 "output": (done.stdout + done.stderr).strip().splitlines()[:2]}
        if done.returncode == 0 and not os.environ.get("FLEET_FILTER_FRICTION_FORCE"):
            raise SystemExit(
                "friction: the reproduction command exited 0, so nothing failed - do not file this.\n"
                "  command: %s\n  output:  %s" % (repro, " / ".join(proof["output"])[:200]))
        if fault:
            proof["fault"] = fault
    # The capture happens here, outside the lock and before the write: it reads a file, and the file it
    # reads is the thing that is going away. An --artifact nobody can read is refused before anything is
    # appended, the same way a --repro that exits 0 is.
    source = artifact_source(artifact or "", where)
    if (artifact or "").strip() and not source:
        raise SystemExit("friction: --artifact %s is not a readable file, so this report cannot show what "
                         "it describes" % artifact.strip())
    captured = artifact_snapshot(source) if source else {}
    if (artifact or "").strip() and captured is None:
        # The file exists but cannot be opened (EACCES): FRICTION.md refuses an explicit --artifact
        # "found unreadable" the way it refuses an absent one; filing it with a null artifact was the
        # contradiction the review measured (PR #206, finding 3).
        raise SystemExit("friction: --artifact %s exists but could not be read, so this report cannot "
                         "show what it describes" % artifact.strip())
    # A capture that yields None through the `--where` half (the file was there for artifact_source and
    # gone, or unreadable, by the time the open ran) keeps the {} the record shape and the docstring both
    # promise; null is neither, and the record is read back by `show` as evidence (PR #206, finding 1).
    captured = captured or {}
    path = ledger_path(state)
    # The repro runs before the lock on purpose: it may take the full 120s, and holding the ledger
    # hostage while a subprocess runs is how a lock becomes a queue. Everything that reads or writes
    # the ledger - read, burst count, id allocation, append - happens in one lock(path) section.
    with lock(path):
        existing = fold(read(path))
        if burst(lane, existing.values()) >= BURST_LIMIT and not os.environ.get(
                "FLEET_FILTER_FRICTION_FORCE"):
            raise SystemExit(
                "friction: %s filed %d reports in the last two hours; report the one obstacle that "
                "cost you the most time, not every one you noticed"
                % (lane, burst(lane, existing.values())))
        ids = [i for i in existing if isinstance(i, int)]
        record = {
            "id": (max(ids) + 1) if ids else 1,
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "lane": lane,
            "cve": cve,
            "kind": kind,
            "what": what.strip(),
            "where": where.strip(),
            "proof": proof,
            "artifact": captured,
            "head": subprocess.run(["git", "-C", REPO, "rev-parse", "--short", "HEAD"],
                                   capture_output=True, text=True).stdout.strip(),
        }
        write_record(record, path)
    return record


def revise(item_id, changes, state=None):
    """Fold the ledger under the lock, apply `changes` to one item, and append the new version.

    The shared body of `action` and `decide`. Both are read-modify-write on one id, and the whole
    sequence has to sit in one critical section - see lock() above and friction-3.
    """
    with lock(ledger_path(state)) as path:
        folded = fold(read(path))
        if item_id not in folded:
            raise SystemExit("friction: no item %s" % item_id)
        record = dict(folded[item_id])
        record.update(changes)
        write_record(record, path)
    return record


def action(item_id, what, commit="", state=None):
    """Record that work happened on an item: an attempt, or the commit that closed it.

    A reported obstacle is not closed by a decision to fix it - a decision is a judgement, and this is
    the trace of the work. The fold keeps the latest record per id, so `actioned` is the last write.
    The value is validated before the ledger is read, the way `add` validates before it reads, so a
    bad `--what` is refused without touching the file.
    """
    if what not in ("attempt", "done", "gave-up"):
        raise SystemExit("friction: action must be attempt, done or gave-up")
    changes = {"action": what, "actioned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if commit.strip():
        changes["commit"] = commit.strip()
    return revise(item_id, changes, state)


def status(item_id, records=None):
    """One word for what state an item is in: undecided, rejected, actionable, attempt, done, gave-up.

    The worker closes on this, so it must be the folded record's own answer rather than a grep over a
    human report - the first version grepped the printed decision column and re-opened a fixed item.
    """
    records = records if records is not None else read()
    item = fold(records).get(item_id)
    if not item:
        return "unknown"
    if item.get("action"):
        return item["action"]
    decision = item.get("decision")
    if decision == "reject":
        return "rejected"
    if decision == "accept":
        return "actionable"
    return "undecided"


def everything(records=None):
    """Every folded item, whatever its state - what the priority order counts reports against."""
    return list(fold(records if records is not None else read()).values())


def show(item_id, state=None):
    """The whole record one id has now, as the ledger holds it - the evidence, not the summary line.

    `list`, `all` and `status` print one line per item, which is enough to choose work and not enough to
    read the claim being adjudicated. friction-228 needs the second half: the question "did that section
    show 11 rows or 16" is answered by reading the record's own copy of the file it was written from, and
    there was no command that printed one record without parsing the journal by hand.
    """
    folded = fold(read(ledger_path(state)))
    if item_id not in folded:
        raise SystemExit("friction: no item %s" % item_id)
    return folded[item_id]


def actionable(records=None):
    """Accepted items the worker may still take: no closure, or an attempt that did not close them.

    `attempt` is work that did not close the item, so the item stays actionable and the worker's next
    tick may take it again. `done` and `gave-up` close the item from this list either way: the first
    says the work is finished, the second says the lane gave up and the queue gate's gave-up path is
    the only thing that moves it on.
    """
    records = records if records is not None else read()
    folded = fold(records)
    return [folded[i] for i in sorted(folded)
            if folded[i].get("decision") == "accept"
            and (folded[i].get("action") in (None, "", "attempt"))]


def reopen_item(item_id, because, state=None):
    """Re-open a parked item for one more pass: accept it, clear its action, count the reopen.

    The queue gate calls this when a `gave-up` park's reproduction still fails and the item has not
    yet spent its one requeue: the item returns to the actionable set (its action cleared, so the
    worker may take it again), its decision resets to accept, and its `requeues` counter rises so the
    gate knows when to stop re-queueing it and retire it terminal instead. `because` is the ledger's
    record of why the item moved, the way a decision carries its own.
    """
    with lock(ledger_path(state)) as path:
        folded = fold(read(path))
        if item_id not in folded:
            raise SystemExit("friction: no item %s" % item_id)
        record = dict(folded[item_id])
        record["requeues"] = int(record.get("requeues") or 0) + 1
        record["decision"] = "accept"
        record["because"] = because.strip()
        record.pop("action", None)
        record["reopened_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        write_record(record, path)
    return record


def decide(item_id, decision, because, state=None):
    """Record a decision on an existing item; the item must exist."""
    return revise(item_id, {"decision": decision, "because": because.strip(),
                            "decided_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, state)


def main(argv=None):
    """Command line: add, list, all, show, action, actionable, status, adjudicate."""
    parser = argparse.ArgumentParser(description="Record and adjudicate environmental friction.")
    parser.add_argument("--state", default=None, help="state directory (default: $FLEET_FILTER_STATE)")
    sub = parser.add_subparsers(dest="command", required=True)

    adder = sub.add_parser("add", help="record one friction item")
    adder.add_argument("--lane", default=os.environ.get("FLEET_FILTER_LANE", "worker"))
    adder.add_argument("--kind", default="tool", choices=KINDS)
    adder.add_argument("--what", required=True)
    adder.add_argument("--where", default="")
    adder.add_argument("--repro", default=None,
                       help="the command that fails; one command run as argv with no shell (no pipes, "
                            "chains, redirects or substitutions - Q4-02), recorded with its exit status, "
                            "and refused if it passes, cannot execute the file it names (friction-117), "
                            "or is filed from outside the repository tree")
    adder.add_argument("--artifact", default="",
                       help="the file this report was written from; captured into the record (up to "
                            "%d bytes) so its numbers stay checkable after the file changes - the path "
                            "half of --where is used when this is omitted (friction-228)"
                            % ARTIFACT_MAX_BYTES)
    adder.add_argument("--cve", default="")

    sub.add_parser("list", help="print items with no decision, oldest first")
    sub.add_parser("all", help="print every item and its decision")

    viewer = sub.add_parser("show", help="print one item's whole record, proof and artifact included")
    viewer.add_argument("id", type=int)

    actor = sub.add_parser("action", help="record work on an item: attempt, done or gave-up")
    actor.add_argument("id", type=int)
    actor.add_argument("--what", required=True, choices=("attempt", "done", "gave-up"))
    actor.add_argument("--commit", default="")

    sub.add_parser("actionable", help="accepted items with no attempt or closure yet")
    stat = sub.add_parser("status", help="one word: undecided, rejected, actionable, attempt, done, gave-up")
    stat.add_argument("id", type=int)

    judge = sub.add_parser("adjudicate", help="accept or reject an item")
    judge.add_argument("id", type=int)
    judge.add_argument("--accept", action="store_true")
    judge.add_argument("--reject", action="store_true")
    judge.add_argument("--because", required=True)

    args = parser.parse_args(argv)
    if args.command == "add":
        # `artifact=args.artifact`: the flag was parsed and never passed, so every CLI report filed
        # {} while the runbook documented the capture (friction-228, PR #206).
        record = add(args.lane, args.what, args.kind, args.where, args.cve, args.state,
                     repro=args.repro, artifact=args.artifact)
        print("friction %d recorded: %s" % (record["id"], record["what"]))
        return 0
    if args.command == "list":
        items = [i for i in open_items(read(ledger_path(args.state)))]
        for item in items:
            print("%-4d %-7s %-6s %s%s" % (item["id"], item["lane"], item["kind"], item["what"],
                                           (" (%s)" % item["where"]) if item.get("where") else ""))
        if not items:
            print("friction: nothing awaiting adjudication")
        return 0
    if args.command == "all":
        for item in sorted(fold(read(ledger_path(args.state))).values(),
                           key=lambda i: i.get("id", 0)):
            decision = " -> " + item["decision"] if item.get("decision") else ""
            # `action_label`, not `action`: main() calls the function of that name a few lines below,
            # and a local of the same name would shadow it for the rest of main(). The name says what
            # this value is - a column of the table, not the verb.
            action_label = (" [" + item["action"] + "]") if item.get("action") else ""
            print("%-4d %-7s %-6s %s%s%s" % (item["id"], item["lane"], item["kind"], item["what"],
                                             decision, action_label))
        return 0
    if args.command == "show":
        print(json.dumps(show(args.id, args.state), indent=1, sort_keys=True))
        return 0
    if args.command == "action":
        print(json.dumps(action(args.id, args.what, args.commit, args.state)))
        return 0
    if args.command == "status":
        print(status(args.id, read(ledger_path(args.state))))
        return 0
    if args.command == "actionable":
        for item in actionable(read(ledger_path(args.state))):
            print("%-4d %-6s %s" % (item["id"], item["kind"], item["what"]))
        return 0
    decision = "accept" if args.accept else "reject" if args.reject else None
    if not decision:
        parser.error("adjudicate needs --accept or --reject")
    record = decide(args.id, decision, args.because, args.state)
    print("friction %d %s" % (record["id"], record["decision"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
