"""Re-cutting a stale pull request must authenticate the push.

The review lane found this by failing: prune of a stale base reached `git push` on an anonymous clone of
a public repository and died with "Invalid username or token", which left a dependabot pull request open
for seventeen hours with no verdict. The push now carries a one-shot header, and this test asserts the
shape rather than the credentials - a test that needs a token cannot run in CI.

There is a second failure recorded here because the first test let it through. It patched
`RECUT.run` with a `fake_run(args, **kwargs)`, which accepts any keyword; the production `run()`
did not, so `auth_push` raised `TypeError: run() got an unexpected keyword argument 'env'` every
single time and the suite stayed green for three days. This now patches `subprocess.run`, the one
call `run()` actually makes, so the real signature is on the path being tested.
"""

import importlib.util
import os
import subprocess
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load():
    """Import bin/recut-pr.py, whose name is not a module identifier."""
    spec = importlib.util.spec_from_file_location(
        "recut", os.path.join(ROOT, "bin", "recut-pr.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RECUT = load()


class PushAuthentication(unittest.TestCase):
    """The push path, without a network or a token."""

    def test_the_push_carries_an_authorization_header(self):
        """A bare push on an anonymous clone is what failed in production."""
        calls = []

        def fake_subprocess_run(args, **kwargs):
            """Record each command and its kwargs; answer the token mint with a token.

            This is the real boundary `run()` calls, so a keyword `run()` cannot forward raises
            here the way it raised in production - which is exactly what the previous mock of
            `RECUT.run` could not do.
            """
            calls.append((args, kwargs))
            return subprocess.CompletedProcess(args, 0, stdout="fake-token\n", stderr="")

        with mock.patch.object(RECUT.subprocess, "run", side_effect=fake_subprocess_run):
            RECUT.auth_push("/tmp/clone", "release/recut-1")
        # Two calls: mint the token, then push with it. The last is the push.
        self.assertEqual(len(calls), 2)
        command, kwargs = calls[-1]
        self.assertIn("push", command)
        self.assertIn("release/recut-1", command)
        # The token reaches git through the environment, not argv: argv is world-readable in `ps`, so
        # a token passed with `-c` is readable by every other process on this account.
        self.assertNotIn("http.extraheader", " ".join(command))
        env = kwargs["env"]
        self.assertEqual(env["GIT_CONFIG_COUNT"], "1")
        self.assertEqual(env["GIT_CONFIG_KEY_0"], "http.extraheader")
        self.assertIn("Authorization: basic ", env["GIT_CONFIG_VALUE_0"])

    def test_the_main_path_uses_that_push(self):
        """The helper is pointless if main() still pushes bare."""
        with open(os.path.join(ROOT, "bin", "recut-pr.py")) as handle:
            source = handle.read()
        self.assertIn("auth_push(clone, branch)", source)
        # One push command in the whole script, and it is the one inside auth_push.
        self.assertEqual(source.count('run(["git", "push"'), 1)
        self.assertIn('run(["git", "push"',
                      source.split("def auth_push")[1].split("def rebase_onto")[0])


if __name__ == "__main__":
    unittest.main()
