#!/usr/bin/env python3
"""Pin the two ssh forms every `lab/*/deploy.sh` needs - friction-157.

Purpose
-------
`ssh -n` and `ssh` reading a pipe are the same option used two ways, and one of the two combinations
does nothing at all. `-n` means "read stdin from /dev/null", which is what a `while read` loop needs:
without it ssh swallows the loop's own stdin, the first iteration runs, the rest is never read, and
the script exits 0 - the ledger's "command that exits 0 having done nothing" (lab/php-150185:31).
The same `-n` is fatal anywhere ssh is *given* input: `tar -cf - . | ssh -n host 'tar -xf -'` feeds
the archive into /dev/null, the remote tar answers "tar: This does not look like a tar archive", and
the sync ships nothing while the local half reports no error. So a lane with both shapes needs two
ssh forms - `${SSH}` with `-n` for commands and `${SSHPIPE}` without it for pipes - which is what
lab/php-150739 and lab/php-151055 write and what lab/php-150185 and lab/fpm-150387 did not.

friction-157 was filed from the CVE-2026-150387 worktree, whose `deploy.sh` had copied
`SSH="ssh -n -o StrictHostKeyChecking=no $HOST"` out of lab/php-150185/deploy.sh and used `${SSH}`
for the sync pipe; the recorded repro exits 2 with tar's "This does not look like a tar archive".
lab/php-150185 itself was correct - it wrote that pipe with a plain `ssh` - but its header explained
only why the *loop* needed `-n`, so the second half of the rule was re-derived by every lane that
copied it, and the copies disagree today: four lanes spell the pipe's ssh inline, two declare
`SSHPIPE`, and one has no `-n` form at all. A rule written once per lane, correctly in some, is a
rule that wants a check rather than another comment.

What this file pins
-------------------
* **The pipe rule.** No ssh that receives stdin - the right-hand side of a pipe, or a command whose
  stdin is a `< file` redirect - may carry `-n`, written inline or through a variable defined in the
  same file. Resolving the variable is the point: `| ${SSH}` is exactly what a grep for `ssh -n` on
  that line misses.
* **The loop rule.** Every ssh inside a `while read` loop body that is not fed by a pipe must carry
  `-n`, or the loop it lives in runs one iteration and exits 0.
* **The naming and documentation rule.** A script that has both shapes must *name* both (`SSH=` and
  `SSHPIPE=`) and must say why in a comment that names `/dev/null`, so the next lane that copies the
  file cannot copy half the rule - the literal complaint in friction-157.
* **The controls.** Every rule is also run against a planted copy of the broken form, including the
  exact command from the ledger's repro, so a passing suite is known to have teeth; and against a
  planted correct script, so the rules cannot be satisfied by one lucky spelling.

Exit status: 0 = every check passed, 1 = at least one failed.
"""

import glob
import os
import re
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# `SSH="ssh -n -o ... host"`: the assignment form, and the two ways of referring to it later.
ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(['\"])(.*?)\2")
VAR_REF_RE = re.compile(r"^\$\{(?P<braced>[A-Za-z_][A-Za-z0-9_]*)\}|^\$(?P<bare>[A-Za-z_][A-Za-z0-9_]*)")
WHILE_READ_RE = re.compile(r"^while\b.*\bread\b")
OPEN_RE = re.compile(r"^(?:if|for|while|until|case)\b|^[A-Za-z_][A-Za-z0-9_]*\(\)\s*\{$")
CLOSE_RE = re.compile(r"^(?:fi|done|esac)\b|^}$")
KEYWORD_RE = re.compile(r"^(?:if|then|else|elif|do|time|!)\s+(.*)$")
ASSIGN_SUBST_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=\$\((.*)\)$")
REDIRECT_RE = re.compile(r"(?:^|\s)<(\S+)")
# `-n` exactly: `ssh -N` (no command) and `ssh -o ...` are different options and are not flagged.
N_OPT_RE = re.compile(r"(?:^|\s)-n(?:\s|$)")

failures = []
checks = 0


def check(name, condition, detail=""):
    """Record one assertion, accumulating rather than aborting so one run lists every break."""
    global checks
    checks += 1
    if not condition:
        failures.append("%s%s" % (name, ": " + detail if detail else ""))


def deploy_scripts():
    """Every `lab/*/deploy.sh` in the tree, discovered rather than listed.

    friction-157 is a defect that travels by copying - the report names lab/php-150185/deploy.sh as
    the file the other lanes copied the ssh line out of - so pinning only the two named lanes would
    leave the next copy unguarded. Discovering the list means the lane written next month is covered
    the day it lands, the way tests/unit/test_gw_ab.py covers every `lab/*/gw-ab.py`.
    """
    return sorted(glob.glob(os.path.join(ROOT, "lab", "*", "deploy.sh")))


def logical_lines(path):
    """Every executable line of a shell file as (index, lineno, text): comments dropped, joins applied.

    Two rewrites make the lines analysable as bash rather than as text. A command continued with a
    trailing backslash is joined into one entry, because `tar ... | ssh ... \\` plus the quoted remote
    command is one command and the second half holds the arguments that matter. Comment-only lines are
    dropped, because lab/php-150739:24 *documents* `tar | ssh -n` by quoting it - reading prose as
    code would report every correct lane - and heredoc bodies are skipped for the same reason.
    """
    with open(path) as handle:
        raw = handle.read().splitlines()
    lines, index, i = [], 0, 0
    while i < len(raw):
        lineno, text = i + 1, raw[i]
        while text.rstrip().endswith("\\") and i + 1 < len(raw):
            i += 1
            text = "%s %s" % (text.rstrip()[:-1].rstrip(), raw[i].strip())
        i += 1
        stripped = text.strip()
        if not stripped or stripped.startswith("#"):
            continue
        heredoc = re.search(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1", text.replace("<<<", "<"))
        if heredoc:
            delimiter = heredoc.group(2)
            while i < len(raw) and raw[i].strip() != delimiter:
                i += 1
            i += 1
        lines.append((index, lineno, stripped))
        index += 1
    return lines


def ssh_variables(lines):
    """Every `NAME="ssh ..."` the script defines, as {name: command text}.

    Only assignments whose value begins with `ssh` count, which keeps the `lab/*/provision.sh`
    spelling (`SSH=operator@10.20.0.226`, a destination rather than a command) out of the way.
    """
    variables = {}
    for _, _, text in lines:
        match = ASSIGN_RE.match(text)
        if match and match.group(3).split(" ")[0] == "ssh":
            variables[match.group(1)] = match.group(3)
    return variables


def pipe_segments(text):
    """Split a command line into pipe segments, ignoring pipes inside quotes and `||`.

    `podman build ... 2>&1 | tail -3` inside a quoted remote command has a pipe that pipes nothing
    here, and `cmd || ssh host` runs ssh with the script's stdin rather than cmd's output - counting
    either as a pipe would call a correct ssh invocation a stdin consumer.
    """
    segments, current, quote, i = [], "", "", 0
    while i < len(text):
        char = text[i]
        if quote:
            current += char
            if char == quote:
                quote = ""
        elif char in ("'", '"'):
            quote, current = char, current + char
        elif char == "|" and text[i + 1:i + 2] != "|" and text[i - 1:i] != "|":
            segments.append(current)
            current = ""
        else:
            current += char
        i += 1
    segments.append(current)
    return segments


def command_of(segment):
    """The command a pipe segment runs, with shell keywords and `VAR=$( ... )` wrappers removed.

    `if ${SSH} "curl ..." ; then` and `answer=$(${SSH} "curl ...")` both run ssh without the keyword
    or the assignment being the command, so both prefixes come off before anything is matched.
    """
    text = segment.strip()
    while True:
        match = KEYWORD_RE.match(text)
        if not match:
            break
        text = match.group(1).strip()
    match = ASSIGN_SUBST_RE.match(text)
    if match:
        text = match.group(1).strip()
    return text


def call_sites(lines):
    """Every ssh invocation in a script, as dicts: line, command, where it came from, its stdin.

    One dict per pipe segment, so a line like `${SSH} "cmd" | head -6` yields the ssh on the left
    (not stdin-fed, it produces the pipe) and nothing for `head`. `has_n` answers whether the form
    would read /dev/null, and `fed` answers whether stdin was handed to it.
    """
    variables = ssh_variables(lines)
    sites = []
    for index, lineno, text in lines:
        for position, segment in enumerate(pipe_segments(text)):
            command = command_of(segment)
            kind, name, flags = "", "", ""
            if command == "ssh" or command.startswith("ssh "):
                # Options only: everything after the first quote is the remote command, and `-n` in
                # `ssh host "grep -n file"` is grep's option, not ssh's.
                kind = "inline"
                flags = command[3:].split("\"")[0].strip()
            else:
                match = VAR_REF_RE.match(command)
                referenced = ""
                if match:
                    referenced = match.group("braced") or match.group("bare")
                if referenced in variables:
                    kind, name = "variable", referenced
                    flags = variables[referenced].split(None, 1)[1] if " " in variables[referenced] else ""
            if not kind:
                continue
            sites.append({"index": index, "lineno": lineno, "command": command, "kind": kind,
                          "name": name, "flags": flags,
                          "fed": position > 0 or bool(REDIRECT_RE.search(command)),
                          "has_n": bool(N_OPT_RE.search(flags))})
            break
    return sites


def while_read_bodies(lines):
    """(start_index, end_index) for every `while ... read` body, by matching openers to closers.

    Counting structure instead of searching for the next `done` line is what keeps the range honest
    when a loop contains a `for` or an `if`: lab/fpm-150387's start loop holds both, and the first
    `done` after its `while` closes the inner `for`, not the loop the ssh calls live in.
    """
    bodies, stack = [], []
    for index, _, text in lines:
        if CLOSE_RE.match(text):
            if stack:
                start = stack.pop()
                if WHILE_READ_RE.match(lines[start][2]):
                    bodies.append((start, index))
            continue
        if OPEN_RE.match(text):
            stack.append(index)
    return bodies


def describe(site):
    """How to name one ssh invocation in a message: the variable it used, or the inline command."""
    return "${%s}" % site["name"] if site["kind"] == "variable" else " ".join(site["command"].split()[:2])


def rule_failures(lines, comments):
    """Apply the three rules to one parsed script; returns ["line 73: reason", ...]."""
    sites, variables = call_sites(lines), ssh_variables(lines)
    bodies = while_read_bodies(lines)
    issues = []
    for site in sites:
        if site["fed"] and site["has_n"]:
            issues.append("line %d: pipes stdin into %s, which carries -n, so ssh reads the piped "
                          "bytes from /dev/null instead" % (site["lineno"], describe(site)))
        elif not site["fed"] and not site["has_n"] and any(start <= site["index"] <= end
                                                           for start, end in bodies):
            issues.append("line %d: %s runs inside a `while read` body without -n, so ssh eats the "
                          "loop's stdin and the loop exits 0 after one iteration"
                          % (site["lineno"], describe(site)))
    if any(site["has_n"] for site in sites) or any(N_OPT_RE.search(v) for v in variables.values()):
        pipes = [site for site in sites if site["fed"]]
        for site in pipes:
            if site["kind"] != "variable":
                issues.append("line %d: the pipe's ssh is written inline while the script also "
                              "defines an -n form; both forms have to be named (SSH= and SSHPIPE=) "
                              "or the next lane copies the wrong one" % site["lineno"])
        flattened = re.sub(r"\s+", " ", comments)  # a comment wrapped mid-phrase still counts
        if pipes and not re.search(r"stdin from /dev/null", flattened, re.I):
            issues.append("line 1: no comment states why the pipe's ssh omits -n; say so (ssh -n "
                          "reads stdin from /dev/null) instead of letting every reader rediscover "
                          "it")
    return issues


def comment_text(path):
    """Every comment of the file, markers removed and joined, so the rules read prose, not code.

    Two details matter. Searching the whole file would let any `>/dev/null` in a command satisfy the
    documentation rule - lab/php-150185 has one on its podman line - and the reason has to actually be
    written down. Dropping the `#` markers is what lets a comment that wraps mid-sentence count: the
    rule matches the phrase, not the line it happens to sit on.
    """
    with open(path) as handle:
        return "\n".join(line.strip().lstrip("#").strip()
                         for line in handle.read().splitlines() if line.strip().startswith("#"))


def analyse(path):
    """Every way the deploy script at `path` breaks the ssh-form rule, as a list of messages."""
    return rule_failures(logical_lines(path), comment_text(path))


def analyse_source(source):
    """Run the rules over a script given as text, for the planted controls."""
    directory = tempfile.mkdtemp()
    path = os.path.join(directory, "deploy.sh")
    try:
        with open(path, "w") as stream:
            stream.write(source)
        return analyse(path)
    finally:
        shutil.rmtree(directory, ignore_errors=True)


GOOD_SCRIPT = """\
#!/usr/bin/env bash
# ssh -n for commands, plain ssh for pipes: ssh -n reads stdin from /dev/null.
HOST=10.20.0.226
SSH="ssh -n -o StrictHostKeyChecking=no -o ConnectTimeout=10 ${HOST}"
SSHPIPE="ssh -o StrictHostKeyChecking=no -o ConnectTimeout=10 ${HOST}"
build() {
  ${SSH} "mkdir -p /tmp/lane"
  tar -C . -cf - . | ${SSHPIPE} "tar -xf - -C /tmp/lane"
  while IFS=$'\\t' read -r role image; do
    ${SSH} "sudo -n podman build -t ${image} /tmp/lane"
    ${SSH} "sudo -n podman inspect ${image}" | head -3
  done <<< "${ARM_TABLE}"
}
build
"""

# The shape friction-157 recorded: the -n variable reused for the sync pipe. Detecting it means
# resolving ${SSH} to its value, which is the reasoning a grep on that line cannot do.
PIPE_REPRO_SCRIPT = """\
#!/usr/bin/env bash
# ssh -n everywhere, including everywhere it should not be.
HOST=10.20.0.226
SSH="ssh -n -o StrictHostKeyChecking=no -o ConnectTimeout=10 ${HOST}"
tar -C /tmp/lane -cf - . | ${SSH} "mkdir -p /tmp/x && tar -xf - -C /tmp/x"
"""

# The state lab/php-150185 was in before friction-157: a correct inline ssh for the pipe, named
# nowhere, with only the loop half of the rule written down.
INLINE_SCRIPT = """\
#!/usr/bin/env bash
# ssh -n for commands.
HOST=10.20.0.226
SSH="ssh -n -o StrictHostKeyChecking=no -o ConnectTimeout=10 ${HOST}"
build() {
  ${SSH} "mkdir -p /tmp/lane"
  tar -C . -cf - . | ssh -o StrictHostKeyChecking=no ${HOST} "tar -xf - -C /tmp/lane"
}
build
"""

# The first half of the rule, broken the other way: the loop's ssh without -n.
LOOP_SCRIPT = """\
#!/usr/bin/env bash
# ssh without -n inside a read loop, and no pipe to warrant a second form.
HOST=10.20.0.226
SSH="ssh -o StrictHostKeyChecking=no ${HOST}"
while IFS=$'\\t' read -r role image; do
  ${SSH} "sudo -n podman build -t ${image} /tmp/lane"
done <<< "${ARM_TABLE}"
"""


def main():
    """Run every rule over every lab/*/deploy.sh and the planted controls; print the tally."""
    scripts = deploy_scripts()
    check("the tree has lab/*/deploy.sh scripts to check", bool(scripts), "none found under lab/")
    for script in scripts:
        relative = os.path.relpath(script, ROOT)
        for issue in analyse(script):
            check("%s ssh forms" % relative, False, issue)
    good = analyse_source(GOOD_SCRIPT)
    check("the planted correct script passes every rule", good == [], "; ".join(good))
    repro = analyse_source(PIPE_REPRO_SCRIPT)
    check("the recorded repro (tar | ${SSH} where SSH carries -n) is refused",
          any("pipes stdin into ${SSH}" in issue for issue in repro), "; ".join(repro))
    loop = analyse_source(LOOP_SCRIPT)
    check("a while-read ssh without -n is refused", any("without -n" in issue for issue in loop),
          "; ".join(loop))
    inline = analyse_source(INLINE_SCRIPT)
    check("an unnamed, undocumented inline pipe ssh is refused",
          any("written inline" in issue for issue in inline) and
          any("dev/null" in issue for issue in inline), "; ".join(inline))
    for failure in failures:
        print("FAIL %s" % failure)
    print("%d checks, %d failed" % (checks, len(failures)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
