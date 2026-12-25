#!/usr/bin/env python3
"""Step 4 says the command it runs, and a failed push repeats what git said (friction item 223).

The entry this suite answers, filed by the session that hit it: `bin/publish-public.sh` printed nothing
until it exited ten minutes later, so its caller could not tell "still exporting/pushing" from "dead".
That session pushed the commit by hand, put the token in the *username* slot of the URL
(`https://ghs_xxx@github.com/...`), and got `exit 128: could not read Password` - which the pipe it ran
through, an interactive shell with no `pipefail`, reported as a 0. The commit sat unpushed in
tmp/public-clone and a whole timeout round went into finding out where.

Three defects in the script, one test group each:

* **the long steps were silent.** Friction-154 gave step 3b (the gate) an announce line and left the
  steps either side of it quiet: step 1's export, whose own output goes to `/dev/null`, and step 4's
  token (a broker call through sudo) and push. `APublishRunNamesEveryStep` pins the four lines in the
  order the steps run, and pins that the token *value* never appears - base64 of a token is not a
  secret, and bin/publish-site.sh:56 keeps credentials out of argv for exactly that reason.
* **the token was never looked at before it was spent.** `[ -r "$TOKEN_FILE" ]` accepted a file holding
  a newline, and nothing noticed a value that is a URL. `ATokenIsRefusedBeforeItIsSpent` pins that both
  shapes are refused before the push line is printed and before anything is pushed, in a sentence that
  names the two supported forms, and pins the call recorded in the commit body: shapes are refused
  rather than prefixes allowlisted, because bin/release-cve.sh:95 keeps `ghp_`/`github_pat_` files
  valid - a prefix rule would refuse tokens the project says are fine, and every sibling suite's fixture
  token.
* **a failed push had one sentence for every cause.** `push rejected: this clone is behind the remote
  (pull, do not force)` was the answer for an authentication failure too, and `git push --quiet` had
  thrown git's own line away with it. `APushThatFailsReportsWhatGitSaid` runs `push_why` over the
  answers git gives on this host - the entry's `could not read Password` line first - and then drives a
  real run whose push fails, pinning that the report carries the command, git's exit code and git's
  message rather than a guess about the remote.

A fourth entry lives here because this file is where it was found. **friction item 225: a copy of the
script is not self-contained, and nothing documented what a copy has to carry.** `REPO_ROOT` is the
script's own directory, so step 3 can only find `bin/commit-lint.py` if the copy brought it - which
`AMintedTokenIsAlsoAnnouncedAndChecked` eventually did, after the run died with
`bin/commit-lint.py: No such file or directory` and the script's next sentence blamed `--message`. The
requirement is now written in the script's header, and `AScriptRunFromACopy` pins both halves of the
fix: the section `--help` prints, and a refusal that names the missing helper instead of the message.

A fifth entry is pinned here for the same reason it was filed here. **friction item 226: the header cited
line numbers that had already moved.** PR #203's fix commit replaced the `bin/recut-pr.py` row's `(548)`
with the name of the check it points at - and `AHeaderCitesChecksNotLineNumbers` is the gate that keeps it
that way, so the next row cannot quietly put a number back without an item to justify it.

The fixture is the sibling suites': the real script, a bare repository on disk as the public remote, and
a `--export-dir` so step 1's exporter is not re-run (tests/unit/test_publish_public_gate.py,
test_publish_public_stack.py, test_publish_public_cleanup.py).
"""

import importlib.util
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(ROOT, "bin", "publish-public.sh")

BODY = "# Public\n\nThe tree the fixture exports.\n"
GATE_OK = "#!/bin/bash\nexit 0\n"
GITIGNORE = "tmp/\n__pycache__/\n"

# The token values the fixture writes; `SECRET` is the one the "must not print the value" assertions
# key on. All four are assembled rather than spelled out, the way tests/unit/test_export_policy.py:48
# assembles the estate address: `bin/export-public.py`'s FORBIDDEN table refuses any published file
# holding `gh[pousr]_[A-Za-z0-9]{16,}`, so a token written out in a published test fails the export -
# which is how this suite turned the gate red for a gate cycle after friction-223 landed. The assembly
# leaves the value identical and the source free of a match. `PAT` is assembled for the same reason as
# its neighbour, not because `github_pat_` matches: the table's class is `gh[pousr]_`.
SECRET = "ghs_" + "0123456789abcdef"
MINTED = "ghs_" + "mintedtoken0123456789"
GHP = "ghp_" + "personaltoken0123456789"
PAT = "github_" + "pat_11ABCDEFG0123456789"


def scratch():
    """A throwaway directory under the repository's tmp/; never /tmp and never the state directory."""
    base = os.environ.get("FLEET_FILTER_TMP") or os.path.join(ROOT, "tmp")
    os.makedirs(base, exist_ok=True)
    return tempfile.mkdtemp(dir=base)


def run_cmd(argv, env=None):
    """Run one command, returning (exit code, stdout+stderr) - the assertions decide, never a raise."""
    done = subprocess.run(argv, env=env, capture_output=True, text=True)
    return done.returncode, done.stdout + done.stderr


def git(cwd, *args):
    """Run git in `cwd` and return the trimmed output; fail the test when git fails."""
    code, out = run_cmd(["git", "-C", cwd, *args])
    if code != 0:
        raise AssertionError("git -C %s %s failed: %s" % (cwd, " ".join(args), out))
    return out.strip()


def remote_git_out(remote, *args):
    """Run git against the bare remote and return the trimmed output; fail the test when it fails."""
    done = subprocess.run(["git", "--git-dir", remote, *args], capture_output=True, text=True)
    if done.returncode != 0:
        raise AssertionError("git --git-dir %s %s failed: %s" % (remote, " ".join(args), done.stderr))
    return done.stdout.strip()


def remote_has_branch(remote, branch):
    """Whether the bare remote carries `branch` - without failing when it does not."""
    done = subprocess.run(["git", "--git-dir", remote, "rev-parse", "--verify", "refs/heads/" + branch],
                          capture_output=True, text=True)
    return done.returncode == 0 and bool(done.stdout.strip())


def write(path, content, executable=False):
    """Write one file under a scratch tree, creating its parents."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)
    if executable:
        os.chmod(path, 0o755)
    return path


def seed_remote(root):
    """Create the seeded bare remote every publish in these tests targets."""
    seed = os.path.join(root, "seed")
    os.makedirs(seed)
    git(seed, "init", "--quiet", "--initial-branch", "main")
    write(os.path.join(seed, "README.md"), "seed v1 - not in any export\n")
    git(seed, "add", "-A")
    git(seed, "-c", "user.name=seed", "-c", "user.email=seed@example.invalid",
        "commit", "--quiet", "-m", "chore(release): the seed main")
    remote = os.path.join(root, "remote.git")
    subprocess.run(["git", "init", "--quiet", "--bare", remote], check=True)
    subprocess.run(["git", "--git-dir", remote, "symbolic-ref", "HEAD", "refs/heads/main"], check=True)
    git(seed, "remote", "add", "origin", remote)
    git(seed, "push", "--quiet", "-u", "origin", "main")
    return remote


def build_export(path, files, mtime):
    """Write an export directory holding exactly `files`, keyed by relative path, stamped with `mtime`.

    The explicit mtime is the sibling suites' lesson: rsync -a preserves mtimes, and two exports written
    back to back can hold a same-size, same-mtime file that rsync then skips (2026-12-17).
    """
    for rel, content in files.items():
        write(os.path.join(path, rel), content, executable=rel.endswith(".sh"))
        os.utime(path, (mtime, mtime))
        os.utime(os.path.join(path, rel), (mtime, mtime))
    return path


def script_function(name):
    """The source of one bash function from bin/publish-public.sh, braces included.

    The three helpers step 4 is built from (`mint_token`, `require_token`, `push_why`) are pure - a
    value in, a line out - so they can be tested directly instead of only through a whole publish, which
    is how the exact string from the friction report gets an assertion. The script cannot be sourced
    (its body runs on source), so the definition is cut out and run on its own.
    """
    with open(SCRIPT, encoding="utf-8") as handle:
        source = handle.read()
    found = re.search(r"^%s\(\) \{.*?^\}$" % re.escape(name), source, re.MULTILINE | re.DOTALL)
    if not found:
        raise AssertionError("bin/publish-public.sh no longer defines %s(): the test cannot run it" % name)
    return found.group(0)


def run_bash(command, args=()):
    """Run one bash program with `args` as its positional parameters; (exit code, stdout, stderr)."""
    done = subprocess.run(["bash", "-c", command, "argv0", *[str(arg) for arg in args]],
                          capture_output=True, text=True)
    return done.returncode, done.stdout, done.stderr


def run_function(name, body=None, prelude="", args=()):
    """Run one extracted function with `args`; return (exit code, stdout+stderr)."""
    program = "%s\n%s\n%s \"$@\"" % (prelude, body or script_function(name), name)
    code, stdout, stderr = run_bash(program, args)
    return code, stdout + stderr


# How the script's header cites a source. `(223)` and `friction-223` are citations of a friction item;
# a bare 223, an `(exit 75)` and a `1200s` are not. Parentheses are the whole citation grammar in this
# header, which is what lets `AHeaderCitesChecksNotLineNumbers` tell a friction item apart from a line
# number - and why friction-226's row had to stop writing `the (548)` about a line of its own file.
CITATION = re.compile(r"\((\d{1,4})\)|\bfriction[-\s]+(?:item\s+)?(\d{1,4})\b")


def cited_numbers(text):
    """Every number `text` cites as a reference, as a sorted list of ints.

    The rule and the proof of the rule in one function, the way tests/unit/test_commit_lint.py keeps
    `census()` callable for the same reason friction-37 gives: a contract written as prose and never
    executed is how a broken check ships green.
    """
    return sorted({int(open_form or friction_form) for open_form, friction_form in CITATION.findall(text)})


def friction_ledger_ids():
    """The friction ids `bin/friction.py` knows about, or None when there is no ledger to ask.

    A published checkout on CI has no state directory, and an absent ledger is an empty stream rather
    than an error - so an empty answer means "nothing to check against" and the caller skips, the way
    test_commit_lint.py's `resolves()` guard stays silent in a tree without the private shas instead of
    passing because nothing was measured.
    """
    try:
        spec = importlib.util.spec_from_file_location("friction_ledger",
                                                      os.path.join(ROOT, "bin", "friction.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return {record["id"] for record in module.read() if "id" in record}
    except (OSError, SystemExit):
        return None


def helper_rows(text):
    """The helper paths the header's `Files it runs` section documents, in the order it lists them.

    Works on the file and on `--help`'s output alike: one leading `#` and one space are removed before
    matching, which is the same transform `--help` applies. Only the rows are returned - the section's
    prose and the usage examples above it never match, because a row is a path in a column.
    """
    lines = [re.sub(r"^# ?", "", line).rstrip() for line in text.splitlines()]
    try:
        start = next(i for i, line in enumerate(lines) if line.startswith("Files it runs"))
    except StopIteration:
        raise AssertionError("the header no longer has a `Files it runs` section to read")
    rows = []
    for line in lines[start + 1:]:
        if line.startswith("Environment the gate reads"):
            break
        row = re.match(r"^ {2,}(bin/[A-Za-z0-9._-]+\.(?:py|sh))(?=[\s,]|$)", line)
        if row:
            rows.append(row.group(1))
    return rows


def code_paths(script_text, from_variable=None):
    """Every `bin/<file>` the script's code names, optionally only those taken from one variable.

    Comment lines are excluded, because a comment naming a script is not a use of it: that distinction is
    the whole difference between the header's list of helpers and the set a run can resolve. `from_variable`
    narrows the answer to `${REPO_ROOT}/bin/...` or `${WORKTREE}/bin/...`, the two spellings the header
    itself defines (friction-225: every helper is found from REPO_ROOT, except the gate, which runs from
    the published clone).
    """
    code = "\n".join(line for line in script_text.splitlines() if not line.lstrip().startswith("#"))
    if from_variable is None:
        found = re.findall(r"\bbin/([A-Za-z0-9._-]+\.(?:py|sh))", code)
    else:
        found = re.findall(r"\$\{%s\}/bin/([A-Za-z0-9._-]+\.(?:py|sh))" % re.escape(from_variable), code)
    return {"bin/%s" % name for name in found}


class APublishRun(unittest.TestCase):
    """Shared fixture: one scratch remote, one state directory, exports that differ by one file."""

    def setUp(self):
        """Seed the remote and build the two exports the tests publish."""
        self.tmp = scratch()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.remote = seed_remote(self.tmp)
        self.worktree = os.path.join(self.tmp, "clone")
        self.state = os.path.join(self.tmp, "state")
        self.token_file = write(os.path.join(self.tmp, "token"), SECRET + "\n")
        self.export_one = build_export(os.path.join(self.tmp, "export-one"), {
            "README.md": BODY,
            "docs/note.md": "note v1\n",
            "bin/check.sh": GATE_OK,
            ".gitignore": GITIGNORE,
        }, 1_600_000_000)
        self.export_two = build_export(os.path.join(self.tmp, "export-two"), {
            "README.md": BODY,
            "docs/note.md": "note v2\n",
            "bin/check.sh": GATE_OK,
            ".gitignore": GITIGNORE,
        }, 1_700_000_000)

    def publish(self, export_dir, message="publish the export", branch=None, pr=True,
                flags=(), token_file=None):
        """Run the real script once; return (exit code, stdout+stderr)."""
        env = dict(os.environ)
        env["FLEET_FILTER_STATE"] = self.state
        argv = ["bash", SCRIPT, *flags, "--worktree", self.worktree, "--remote", self.remote,
                "--message", message, "--export-dir", export_dir]
        if pr:
            argv += ["--pr"]
            argv += ["--branch", branch or "release/test-push"]
        argv += ["--token-file", token_file or self.token_file]
        return run_cmd(argv, env=env)

    def notes(self, out):
        """The `publish-public:` lines, in the order the script printed them."""
        return [line for line in out.splitlines() if line.startswith("publish-public:")]

    def notes_starting(self, prefix, out):
        """Every `publish-public:` line beginning with `prefix`, in order."""
        return [line for line in self.notes(out) if line.startswith("publish-public: " + prefix)]

    def note_starting(self, prefix, out):
        """The one `publish-public:` line beginning with `prefix`, or None when there is not exactly one."""
        matches = self.notes_starting(prefix, out)
        return matches[0] if len(matches) == 1 else None


class APublishRunNamesEveryStep(APublishRun):
    """223's first half: every step of a publish is named before it runs, so silence means something."""

    def setUp(self):
        """Seed the fixture and publish once, the way a caller would."""
        super().setUp()
        self.branch = "release/test-push-voice"
        self.code, self.out = self.publish(self.export_one, "publish the first export", self.branch)
        self.lines = self.notes(self.out)

    def test_the_run_succeeded_and_pushed_the_branch_it_named(self):
        """The baseline the other assertions read: a real publish that reaches the remote."""
        self.assertEqual(0, self.code, self.out)
        self.assertTrue(remote_has_branch(self.remote, self.branch),
                        "the publish exited 0 without creating the release branch: %s" % self.out)

    def test_every_step_is_named_before_the_next_one_starts(self):
        """The order the script works in, printed as it works.

        154 gave the gate this treatment and left the rest silent, which is why a caller that watched
        the output still could not tell a slow export from a dead push. The four lines are asserted in
        order, and the gate line is the one 154 pinned - still there, still in the same place.
        """
        for prefix in ("export: ", "gate: ", "token: ", "push: "):
            self.assertIsNotNone(self.note_starting(prefix, self.out),
                                 "no `%s` line in the run:\n%s" % (prefix, self.out))
        order = [next(i for i, line in enumerate(self.lines) if line.startswith("publish-public: " + p))
                 for p in ("export: ", "gate: ", "token: ", "push: ")]
        self.assertEqual(sorted(order), order,
                         "the steps were not reported in the order they ran:\n%s" % "\n".join(self.lines))
        self.assertIn("pushed branch %s" % self.branch, self.out,
                      "the push was announced but its result never was:\n%s" % self.out)

    def test_the_push_line_is_the_command_that_ran_and_never_carries_the_token(self):
        """The push is named as the command git was given, with the credential left out of the text.

        The caller of friction-223 invented a command because the script never showed one; an invented
        command is what produced the exit-128 push. Now the line is the command - and the token stays
        out of it, because `base64` is not encryption and this output is what a release log keeps
        (bin/publish-site.sh:56 refuses even `-c` on the command line for the same reason).
        """
        announced = self.note_starting("push: ", self.out)
        self.assertIsNotNone(announced, self.out)
        self.assertEqual("publish-public: push: git push --quiet --force-with-lease origin %s:%s "
                         "(token: %s)" % (self.branch, self.branch, self.token_file), announced)
        self.assertNotIn(SECRET, self.out,
                         "the token value was printed; the header form exists so it never has to be")

    def test_the_token_line_names_where_the_token_came_from_before_the_push(self):
        """The token step is a broker call that can take a minute, and used to be silent."""
        token = self.note_starting("token: ", self.out)
        self.assertEqual("publish-public: token: reading %s" % self.token_file, token)

    def test_the_export_line_names_the_exporter_and_the_directory_it_was_told_to_use(self):
        """Step 1 pipes the exporter to /dev/null, so this line is all a caller gets while it runs."""
        export = self.note_starting("export: ", self.out)
        self.assertEqual("publish-public: export: %s (supplied with --export-dir, so this run ships it "
                         "without rebuilding it)" % self.export_one, export)


class ATokenIsRefusedBeforeItIsSpent(APublishRun):
    """223's second half: the value the report passed to git is refused before a push can misread it."""

    def test_a_token_that_is_a_url_is_refused_naming_the_two_forms_git_accepts(self):
        """The entry's exact mistake, caught at the token instead of at the push.

        `https://ghs_xxx@github.com/...` as a *token* is a username with no password: git prompts, the
        prompt is disabled, and the push exits 128 with `could not read Password`. The script used to
        answer that with "this clone is behind the remote". It now refuses the value first, and the
        sentence names the form that works (bin/publish-site.sh:61's header, or the password slot).
        """
        bad = write(os.path.join(self.tmp, "url-token"), "https://%s@github.com/\n" % SECRET)
        code, out = self.publish(self.export_one, "publish with a url for a token",
                                 "release/test-url-token", token_file=bad)
        self.assertEqual(1, code, out)
        refusal = self.note_starting("the token from ", out)
        self.assertIsNotNone(refusal, "no refusal line in:\n%s" % out)
        self.assertIn(bad, refusal)
        self.assertIn("is a URL or a user@host pair, not a token", refusal)
        self.assertIn("https://x-access-token:<token>@host/path", refusal,
                      "the refusal did not name the form that works")
        self.assertIn("could not read Password", refusal,
                      "the refusal did not name the failure this shape produces (223)")
        self.assertIsNone(self.note_starting("push: ", out),
                          "the run still tried to push with a value known to fail:\n%s" % out)
        self.assertFalse(remote_has_branch(self.remote, "release/test-url-token"),
                         "nothing should have been pushed with a refused token")

    def test_an_empty_token_file_is_refused_rather_than_reaching_git(self):
        """`-r` accepts a file holding a newline; git answers an empty password with the same 128."""
        empty = write(os.path.join(self.tmp, "empty-token"), "\n")
        code, out = self.publish(self.export_one, "publish with an empty token",
                                 "release/test-empty-token", token_file=empty)
        self.assertEqual(1, code, out)
        refusal = self.note_starting("the token from ", out)
        self.assertIsNotNone(refusal, "no refusal line in:\n%s" % out)
        self.assertIn(empty, refusal)
        self.assertIn("is empty", refusal)
        self.assertIsNone(self.note_starting("push: ", out),
                          "the run still tried to push with an empty token:\n%s" % out)

    def test_the_token_shapes_the_project_still_accepts_are_the_broker_s_and_the_ones_it_mints(self):
        """The recorded call, pinned so a later tightening cannot go unnoticed.

        Refusing shapes rather than allowlisting `ghs_` is a decision, not an oversight:
        bin/release-cve.sh:95 keeps `ghp_` and `github_pat_` token files valid, and the sibling suites
        of this script pass fixture tokens that are neither. A prefix allowlist here would refuse
        tokens the project says are fine - the broker's own rule lives in bin/github-token.py:53 - so
        both of those shapes are published here and must still succeed.
        """
        for token, branch in ((GHP, "release/test-ghp"),
                              (PAT, "release/test-pat")):
            with self.subTest(token=token[:8]):
                path = write(os.path.join(self.tmp, "token-" + token[:8]), token + "\n")
                code, out = self.publish(self.export_one, "publish with %s" % token[:8],
                                         branch, token_file=path)
                self.assertEqual(0, code, out)
                self.assertTrue(remote_has_branch(self.remote, branch), out)


class AMintedTokenIsAlsoAnnouncedAndChecked(APublishRun):
    """The other branch of step 4: a token minted through the broker is announced before the call."""

    def setUp(self):
        """Build a scratch repo root whose bin/github-token.py is a stub that cannot hang on sudo."""
        super().setUp()
        self.repo_root = os.path.join(self.tmp, "repo-root")
        write(os.path.join(self.repo_root, "bin", "github-token.py"),
              "#!/bin/bash\nprintf '%s\\n' " + MINTED + "\n", executable=True)
        with open(os.path.join(ROOT, "bin", "commit-lint.py"), encoding="utf-8") as handle:
            write(os.path.join(self.repo_root, "bin", "commit-lint.py"), handle.read(),
                  executable=True)  # the script validates --message through $REPO_ROOT/bin/commit-lint.py

    def test_minting_is_said_before_the_broker_is_called_and_returns_the_token(self):
        """A mint used to be an unmarked sudo call; now the command comes first and the value after.

        The value leaves on stdout only, which is the second half of the same rule the push follows: the
        broker's token is never part of a command line or a log line the script prints itself.
        """
        code, stdout, stderr = run_bash('note() { echo "publish-public: $*" >&2; }\n'
                                        'REPO_ROOT=%s\n%s\nmint_token'
                                        % (self.repo_root, script_function("mint_token")))
        self.assertEqual(0, code, stderr)
        self.assertEqual(["publish-public: token: minting one through %s/bin/github-token.py"
                          % self.repo_root], stderr.splitlines())
        self.assertEqual(MINTED, stdout.strip(),
                         "the minted token is not what the function printed:\n%r" % stdout)

    def test_the_real_script_without_a_token_file_mints_and_pushes(self):
        """The call site every suite skipped: no --token-file, so step 4 mints (pr-review #202).

        `require_token "$TOKEN" "$TOKEN_SOURCE"` ran under `set -u` with TOKEN_SOURCE assigned only
        inside the --token-file branch, so the documented default flow died with an unbound-variable
        traceback after the export commit - the committed-but-unpushed state 223 exists to remove.
        Every other suite passes --token-file, and the mint test above runs the extracted function,
        never the script, so 16 suites were green over the crash. This runs the real script (copied
        into a repo root whose broker is the stub above, so REPO_ROOT resolves to it) with no
        --token-file and no --pr, the one invocation that takes the mint path.
        """
        with open(SCRIPT, encoding="utf-8") as handle:
            script = write(os.path.join(self.repo_root, "bin", "publish-public.sh"),
                           handle.read(), executable=True)
        env = dict(os.environ)
        env["FLEET_FILTER_STATE"] = self.state
        code, out = run_cmd(["bash", script,
                             "--worktree", self.worktree, "--remote", self.remote,
                             "--message", "publish with a minted token",
                             "--export-dir", self.export_one], env=env)
        self.assertEqual(0, code, out)
        self.assertIn("publish-public: token: minting one through %s/bin/github-token.py"
                      % self.repo_root, out)
        self.assertIn("(token: %s/bin/github-token.py (minted))" % self.repo_root, out,
                      "the push did not name the broker as the token's source:\n%s" % out)
        self.assertNotIn(MINTED, out,
                         "the minted value was printed; only the file path and the command are")
        self.assertIn("pushed", out, "the run exited 0 without reporting the push:\n%s" % out)


class AScriptRunFromACopy(APublishRun):
    """friction-225: a copy of the script has to carry its helpers, and both halves now say so.

    `REPO_ROOT` is derived from the script's own location rather than the caller's, so every helper the
    header's `Files it runs` section names has to be staged next to a copy of the script. PR #202's test
    (`AMintedTokenIsAlsoAnnouncedAndChecked`, above) learned that at step 3: it copied
    `bin/publish-public.sh` without `bin/commit-lint.py`, the shell printed
    `bin/commit-lint.py: No such file or directory`, and the script's only sentence was
    `--message cannot be made into a commit message the gate accepts` - so the session read a missing
    file as a rejected message and spent a second round on the wording. Friction-225 is that round, filed
    as documentation nobody had written. The two halves of the fix are pinned together here, because a
    requirement that exists only in prose is exactly what the entry reported missing: the header now
    states it where `--help` prints it, and step 3 asks for the file before it calls it, so the refusal
    names the helper instead of the caller's sentence.
    """

    def copy_root(self, name, stage_lint):
        """Build a repo root holding a copy of the real script; stage bin/commit-lint.py when asked.

        Whatever this directory holds is the entire set of helpers the run can resolve, which is the
        situation the entry describes - so the two cases (with the linter, without it) differ by one file.
        """
        root = os.path.join(self.tmp, name)
        with open(SCRIPT, encoding="utf-8") as handle:
            script = write(os.path.join(root, "bin", "publish-public.sh"), handle.read(),
                           executable=True)
        if stage_lint:
            with open(os.path.join(ROOT, "bin", "commit-lint.py"), encoding="utf-8") as handle:
                write(os.path.join(root, "bin", "commit-lint.py"), handle.read(), executable=True)
        return root, script

    def run_from(self, script, worktree):
        """Run one copied script against the fixture's remote, export and token; return (exit, output)."""
        env = dict(os.environ)
        env["FLEET_FILTER_STATE"] = self.state
        return run_cmd(["bash", script, "--worktree", worktree, "--remote", self.remote,
                        "--message", "publish the copy", "--export-dir", self.export_one,
                        "--token-file", self.token_file], env=env)

    def test_a_copy_without_the_linter_names_the_helper_instead_of_the_message(self):
        """The entry's failure, and the sentence that replaces the one it got.

        Run against the copy above with no linter staged, the script used to print the shell's own
        `No such file or directory` and then die saying the *message* could not be composed - the
        misdiagnosis that cost the round. The check now runs ahead of the `git add`, so the run names the
        file it could not run, leaves the clone unstaged, and never mentions the caller's wording.
        """
        root, script = self.copy_root("root-without-lint", stage_lint=False)
        code, out = self.run_from(script, os.path.join(self.tmp, "clone-without-lint"))
        self.assertNotEqual(0, code, "a copy with no linter exited 0:\n%s" % out)
        self.assertIn("bin/commit-lint.py is missing or not executable in %s/bin" % root, out,
                      "the refusal did not name the helper it could not run:\n%s" % out)
        self.assertNotIn("cannot be made into a commit message", out,
                         "a missing helper was reported as a rejected --message:\n%s" % out)
        self.assertNotIn("No such file or directory", out,
                         "the shell's raw error is still the only answer:\n%s" % out)
        self.assertIn("publish-public:", out,
                      "the refusal did not come from the script itself:\n%s" % out)

    def test_a_copy_with_the_linter_still_composes_and_publishes(self):
        """The fix is a check, not a gate: staging the helper keeps the run on the old path.

        Nothing here may weaken the compose step, so the same script, same fixture and same message with
        the helper present has to reach the push and report it - the assertion PR #202 made of the copy
        that carried the file, made again from this class so the pair cannot drift apart.
        """
        root, script = self.copy_root("root-with-lint", stage_lint=True)
        code, out = self.run_from(script, os.path.join(self.tmp, "clone-with-lint"))
        self.assertEqual(0, code, out)
        self.assertIn("pushed", out, "the run exited 0 without reporting the push:\n%s" % out)
        self.assertIn("README.md", out, "the run did not report the export it shipped:\n%s" % out)

    def test_the_header_documents_the_staging_requirement_it_was_written_for(self):
        """225 is a doc entry, so the doc gets an assertion: read `--help`, not the file.

        `--help` prints the header through a line range, and the range is the half that goes stale - a
        section added below the old end is written and never printed, which is how 223's own fix records
        it (`tests/unit/test_review_packet.py:503` and `test_publish_review_base.py:2566` read the
        printed text for the same reason). Reading stdout checks the prose and the range in one assert.
        """
        code, out = run_cmd(["bash", SCRIPT, "--help"])
        self.assertEqual(0, code, "`publish-public.sh --help` failed: %s" % out[:200])
        help_text = " ".join(out.split())
        self.assertIn("Files it runs, and what a copy of this script has to carry (friction item 225)",
                      help_text, "--help does not carry the section 225 asked for")
        for helper in ("bin/commit-lint.py step 3, always", "bin/export-public.py step 1's export",
                       "bin/github-token.py step 4", "bin/recut-pr.py optional",
                       "bin/check.sh step 3b's gate"):
            self.assertIn(helper, help_text, "--help's helper list omits %s" % helper)


class APushThatFailsReportsWhatGitSaid(APublishRun):
    """223's third half: one sentence per cause, with git's own answer instead of a guess."""

    def test_the_causes_git_reports_are_told_apart_and_named(self):
        """`push_why` over the strings git produces on this host.

        The first case is the friction entry's own output, quoted from the report and reproduced against
        a fresh token; the rest are the answers this script's push step can actually get. The old code
        printed "this clone is behind the remote" for all of them, which is how a refused credential was
        diagnosed as a stale clone for a whole round.
        """
        cases = [
            (128, "fatal: could not read Password for 'https://" + SECRET + "@github.com': "
                  "terminal prompts disabled",
             ["authentication", "x-access-token:<token>@host/path", "223"]),
            (1, "remote: Error: Bad credentials\nfatal: Authentication failed for "
                "'https://github.com/17-of-12/fleet-filter.git/'",
             ["authentication", "refused the token", "live one hour"]),
            (1, "error: failed to push some refs to 'origin'\nfatal: stale info",
             ["the --force-with-lease lease was stale"]),
            (1, " ! [rejected]         main -> main (fetch first)",
             ["git exited 1: this clone is behind the remote (pull, do not force)"]),
            (128, "ssh: connect to host github.com port 22: Connection timed out\n"
                  "fatal: Could not read from remote repository.",
             ["the remote was unreachable"]),
            (7, "remote: something this script has never seen", ["git exited 7"]),
        ]
        for rc, output, expected in cases:
            with self.subTest(rc=rc, output=output.splitlines()[0]):
                code, why = run_function("push_why", prelude='TOKEN_SOURCE=%s' % self.token_file,
                                         args=(rc, output))
                self.assertEqual(0, code, why)
                for fragment in expected:
                    self.assertIn(fragment, why, "git said %r and the script answered %r" % (output, why))

    def test_a_push_that_fails_reports_the_command_the_exit_code_and_gits_own_words(self):
        """A real run whose push cannot work, to pin the report and not only the classifier.

        The clone's `origin` is given a `pushInsteadOf` rewrite, so fetches read the seeded repository
        and the push addresses a path that does not exist. That is the shape of friction-223 - the
        script got its commit and its fetch, and only the push failed - and the answer now carries the
        command that failed, git's exit code, the cause `push_why` read, and the line git wrote.
        """
        first = self.publish(self.export_one, "publish the export that will be pushed",
                             "release/test-failing-push-start")
        self.assertEqual(0, first[0], first[1])
        git(self.worktree, "config", "url.%s.pushInsteadOf" % os.path.join(self.tmp, "gone.git"),
            self.remote)

        code, out = self.publish(self.export_two, "publish the export that cannot be pushed",
                                 "release/test-failing-push-start")
        self.assertEqual(1, code, out)
        failure = self.note_starting("could not push the release branch: ", out)
        self.assertIsNotNone(failure, "the run did not report the push the way 223 asks:\n%s" % out)
        self.assertIn("git exited 128", failure)
        self.assertIn("the remote was unreachable", failure)
        self.assertIn("git said: fatal:", failure,
                      "git's own message was dropped again: %s" % failure)
        self.assertIn("publish-public: push: git push --quiet origin "
                      "release/test-failing-push-start:release/test-failing-push-start", out,
                      "the failed command was never named:\n%s" % out)


class AHeaderCitesChecksNotLineNumbers(unittest.TestCase):
    """friction-226: the header may cite a friction item or name a check, but never number a line.

    What the entry recorded: PR #203's header row for `bin/recut-pr.py` pointed at the executable check
    with `(548)`, and the same commit inserted 27 header lines above that check, so the file it shipped
    held the check at 582 - the row was stale in the commit that wrote it. The commit's own comment
    argues the case against hand-maintained numbers (`HELP_LAST_LINE`, "the only number in this file
    that has to move when the header grows"), which is why 226 calls it the friction-12 pattern repeated
    by the commit arguing against it. The row now names the check and quotes the old number as prose;
    this class is the half that stops it coming back, because a doc fix with no test behind it is the
    state 225 and 226 were both filed from - a rule that exists only in prose.

    Scope, stated as a decision: this file, the one 226 names. The same drift lives in cross-file
    citations - `bin/publish-review.py:112` and `bin/prune-scratch.py:139` still cite
    `bin/publish-public.sh:54` and `:160` for lines that have both moved, and
    `tests/unit/test_publish_public_gate.py:721` cites `:622` - but a `path:NNN` citation and a
    `(NNN)` friction citation are different grammars, and widening to every file is a bigger call than
    this entry asks for. Re-open it if a stale cross-file citation costs a review a round, the way 226
    was filed.
    """

    @classmethod
    def setUpClass(cls):
        """Read the header the way 223's fix says to - through `--help`, so the printed range is checked."""
        code, out = run_cmd(["bash", SCRIPT, "--help"])
        if code != 0:
            raise AssertionError("`publish-public.sh --help` failed: %s" % out[:200])
        cls.help_text = out
        with open(SCRIPT, encoding="utf-8") as handle:
            cls.source = handle.read()

    def test_the_citation_rule_tells_a_friction_item_from_a_line_number(self):
        """The rule run on fixtures: 548 is a citation, `exit 75` and `1200s` are not a citation at all.

        Each shape the header writes is pinned here, so the assertion on the real file cannot go green by
        matching nothing: the `(548)` shape 226 removed, the `(friction item 225)` long form, the
        `friction-12` spelling, and the two parenthesised-value forms that must never be read as
        references.
        """
        self.assertEqual([548], cited_numbers("printed only when it is executable (548)."),
                         "a parenthesised number is not read as a citation")
        self.assertEqual([225], cited_numbers("carry (friction item 225)"),
                         "the long spelling of a citation is not read")
        self.assertEqual([12], cited_numbers("the friction-12 pattern"),
                         "the hyphenated spelling of a citation is not read")
        self.assertEqual([], cited_numbers("git answers (exit 75) after a 1200s ceiling"),
                         "a value in parentheses or a bare number was read as a citation")

    def test_the_header_cites_no_number_the_ledger_does_not_know(self):
        """226's defect, made unfashionable: every number the header cites is a friction item.

        `(548)` fails this - it is not an item, it is a line number wearing citation grammar. A header
        that cites nothing at all also fails: zero citations means the parse is reading the wrong thing,
        the same "green is earned" rule tests/unit/test_check_doc_links.py applies to a run that
        examined nothing - and quoting how many items it cites today would only be another number to
        keep current, which is the thing 226 is about.
        """
        known = friction_ledger_ids()
        if not known:
            self.skipTest("no friction ledger readable from this checkout, so citations cannot be "
                          "checked against the items that exist")
        cited = cited_numbers(self.help_text)
        self.assertTrue(cited, "the header cites no friction items at all: the parse found nothing")
        self.assertEqual([], [number for number in cited if number not in known],
                         "a number in the header is neither a friction item nor a name: a line number "
                         "goes stale the moment anything above it moves (friction-226)")

    def test_every_documented_helper_is_a_helper_the_script_can_run(self):
        """The row must name something the script uses, in both directions.

        A row naming a helper no code line names is the same lie as a row naming a line that moved - and
        a helper the script resolves with no row is how friction-225's requirement existed only in
        practice. Every `${REPO_ROOT}/bin/...` the script can execute has to be documented, and every
        documented path has to appear in a code line, so the section cannot keep a helper the script
        stopped running or forget one it started.
        """
        rows = helper_rows(self.help_text)
        self.assertTrue(rows, "the `Files it runs` section lists no helper rows")
        documented = set(rows)
        missing = sorted(documented - code_paths(self.source))
        self.assertEqual([], missing,
                         "documented helpers no code line names: %s" % ", ".join(missing))
        undocumented = sorted(code_paths(self.source, "REPO_ROOT") - documented)
        self.assertEqual([], undocumented,
                         "helpers the script runs from REPO_ROOT with no row to document them "
                         "(friction-225): %s" % ", ".join(undocumented))


if __name__ == "__main__":
    unittest.main()
