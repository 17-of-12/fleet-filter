"""`show_diff` past GitHub's 300-file diff cap: the 406 fallback, and what must still fail.

Why this suite exists
---------------------
`bin/review-packet.sh:54` builds `diff.patch` from `bin/publish-review.py --show-diff`, and that call had
one path: ask the diff endpoint for the patch and print whatever came back. PR #86 - 341 files, because
the export publishes the whole tree rather than a CVE's handful of files - made GitHub answer

    406 {"message": "Sorry, the diff exceeded the maximum number of files (300). Consider using
          'List pull requests files' API or locally cloning the repository instead.", ...}

which the script turned into a traceback; `bin/review-packet.sh` then died with "could not fetch the diff"
having left a 0-byte `diff.patch` behind, created by its own redirect. So the release loop could not
review any pull request over 300 files, which is most releases (friction item 60).

The fix reads the endpoint that error names, and this pins the five ways the first version could go wrong
without saying so:

* the fallback is chosen by the answer, not by the status alone - a 406 from a malformed `Accept` header
  is not "too big", and answering that with a different endpoint's output hides the header bug;
* every other status still ends the run with the status and body it got, because a 0-byte patch was only
  possible while a failed fetch looked printable (friction item 33's rule: an unreadable thing is a
  failure, not an empty success);
* every file the pull request changed appears, so a full page is followed and a short page ends the walk -
  one call answers at most 100 entries, and the sibling defect (item 12's family) was a file list that
  named 100 of 105;
* a file the endpoint returns without a `patch` (binary, empty, too large) is named rather than dropped,
  or a reviewer reads its absence as "nothing in here changed"; and
* the patch says which endpoint produced it, so a saved `diff.patch` does not have to be re-derived
  (friction item 80's complaint about the packet's patch).

`PUBLISH.call` is stubbed throughout - the convention of `test_publish_review_base.py`, so nothing here
touches GitHub - and the recorded requests (path *and* `Accept`) are the assertion, not the printout.
"""

import importlib.util
import io
import json
import pathlib
import unittest
import urllib.parse
from contextlib import redirect_stdout, redirect_stderr
from unittest import mock

SPEC = importlib.util.spec_from_file_location(
    "publish_review", pathlib.Path(__file__).resolve().parent.parent.parent / "bin" / "publish-review.py")
PUBLISH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PUBLISH)

# GitHub's verbatim 406 body for PR #86, the string the fix matches on. `call` truncates error bodies to
# 300 characters, and the message is inside the first 150, so the stub hands over the same shape.
TOO_LARGE = json.dumps({
    "message": "Sorry, the diff exceeded the maximum number of files (300). Consider using 'List pull "
               "requests files' API or locally cloning the repository instead.",
    "errors": [{"resource": "PullRequest", "field": "diff", "code": "too_large"}]})


def page_of(path):
    """The `page` a files-endpoint request asked for, read out of the query string.

    Splitting on `page=` alone finds `per_page=100` first, which made the first draft of this suite raise
    `ValueError: invalid literal for int() with base 10: '100&'`; the query is parsed, not searched.
    """
    query = urllib.parse.parse_qs(path.split("?", 1)[1]) if "?" in path else {}
    return int(query["page"][0])


def entry(filename, patch=None, status="modified", previous=None, sha="1" * 40, additions=1, deletions=1):
    """One files-endpoint entry, shaped like the API's answer, for building the pages a test needs."""
    record = {"filename": filename, "status": status, "sha": sha, "additions": additions,
              "deletions": deletions}
    if patch is not None:
        record["patch"] = patch
    if previous is not None:
        record["previous_filename"] = previous
    return record


class Api:
    """Stands in for `PUBLISH.call`: answers the endpoints `show_diff` reads, recording every request.

    The pull request's own endpoint answers `(status, text)` as the test chose; the files endpoint answers
    from `pages`, a list of page contents. Requests are recorded as `(path, accept)` because the media type
    is half of what this fix gets right or wrong - the files endpoint asked with the diff header, or the
    diff endpoint asked without one, are both bugs a path-only record would miss.
    """

    def __init__(self, status, text, pages=(), number=86):
        """Canned answers for pull request `number`: its own endpoint plus the file pages it serves."""
        self.status = status
        self.text = text
        self.pages = list(pages)
        self.number = number
        self.calls = []

    def __call__(self, path, token_value, method="GET", body=None, accept=PUBLISH.JSON_ACCEPT,
                 timeout=30):
        """Route one path to its canned answer; anything else is a request no test authorised."""
        self.calls.append((path, accept))
        pulls = "/repos/%s/%s/pulls/%d" % (PUBLISH.OWNER, PUBLISH.REPO, self.number)
        if path.startswith(pulls + "/files"):
            return 200, self.pages[page_of(path) - 1] if page_of(path) - 1 < len(self.pages) else []
        if path == pulls:
            return self.status, self.text
        raise AssertionError("show_diff asked an unexpected path: %s" % path)


def run(stub, number=86):
    """Run `show_diff` against `stub`; return (stdout, stderr) exactly as a caller sees them.

    The notices about which endpoint answered belong on stderr: stdout is what `bin/review-packet.sh`
    redirects into `diff.patch`, so a notice printed there would become the first line of the patch.
    """
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.object(PUBLISH, "call", stub), redirect_stdout(out), redirect_stderr(err):
        PUBLISH.show_diff("t", number)
    return out.getvalue(), err.getvalue()


class SmallDiff(unittest.TestCase):
    """A pull request under the cap: the diff endpoint's body, unchanged, and nothing else."""

    def test_the_endpoints_body_is_printed_and_nothing_else_is_asked(self):
        """Under 300 files the patch is what GitHub sent, asked for with the diff media type."""
        body = "diff --git a/bin/x.py b/bin/x.py\n@@ -1 +1 @@\n-x\n+y\n"
        stub = Api(200, body)
        printed, err = run(stub)
        self.assertEqual(printed, body + "\n",
                         "the printed patch is not the body the endpoint returned (plus print's newline)")
        self.assertEqual(stub.calls,
                         [("/repos/%s/%s/pulls/86" % (PUBLISH.OWNER, PUBLISH.REPO), PUBLISH.DIFF_ACCEPT)],
                         "a readable diff cost more than one request, or asked the wrong media type")
        self.assertEqual(err, "", "a normal diff has nothing to announce about its source")


class OverTheCap(unittest.TestCase):
    """The defect itself: PR #86's 341 files, answered 406 by the diff endpoint."""

    def test_a_too_large_406_is_answered_with_the_files_endpoint(self):
        """The fallback is chosen by the message the 406 carries, and the patch it writes has the hunks."""
        stub = Api(406, TOO_LARGE, pages=[[entry("bin/x.py", "@@ -1 +1 @@\n-x\n+y")]])
        printed, err = run(stub)
        self.assertIn("/repos/%s/%s/pulls/86/files?per_page=100&page=1" % (PUBLISH.OWNER, PUBLISH.REPO),
                      [path for path, accept in stub.calls if accept == PUBLISH.JSON_ACCEPT],
                      "the endpoint the error names was never asked")
        self.assertIn("diff --git a/bin/x.py b/bin/x.py", printed)
        self.assertIn("@@ -1 +1 @@\n-x\n+y", printed)
        self.assertIn("300-file diff cap", err, "the assembly did not say why it was needed")

    def test_a_406_without_the_file_limit_message_is_refused_not_falled_back(self):
        """A malformed-header 406 must not be answered with a different endpoint's output.

        Folding any 406 into "too big" would hide an `Accept` bug behind a patch that looks fine, so the
        fallback requires the words the documented error uses; anything else exits with what came back.
        """
        stub = Api(406, json.dumps({"message": "Resource added for media type text/html."}),
                   pages=[[entry("bin/x.py", "@@")]])
        with mock.patch.object(PUBLISH, "call", stub), redirect_stdout(io.StringIO()) as out:
            with self.assertRaises(SystemExit) as refused:
                PUBLISH.show_diff("t", 86)
        self.assertIn("not readable", str(refused.exception.code))
        self.assertEqual([path for path, _ in stub.calls],
                         ["/repos/%s/%s/pulls/86" % (PUBLISH.OWNER, PUBLISH.REPO)],
                         "a refused diff still went and asked the files endpoint")
        self.assertEqual(out.getvalue(), "", "a refused diff printed a patch anyway")

    def test_any_other_status_exits_instead_of_printing_nothing(self):
        """The 0-byte patch existed because a failed fetch looked printable; a 404 must end the run.

        `bin/review-packet.sh` decides by exit status, so this is the difference between "no packet" and a
        packet whose diff is silently empty - the failure mode the item is filed against.
        """
        stub = Api(404, json.dumps({"message": "Not Found"}), number=999)
        with mock.patch.object(PUBLISH, "call", stub), redirect_stdout(io.StringIO()) as out:
            with self.assertRaises(SystemExit) as refused:
                PUBLISH.show_diff("t", 999)
        self.assertIn("404", str(refused.exception.code))
        self.assertEqual(out.getvalue(), "", "a refused diff printed a patch anyway")


class TheAssembly(unittest.TestCase):
    """What the assembled patch is made of: every changed file, whether or not GitHub can send its hunks."""

    def test_a_full_page_is_followed_and_a_short_page_ends_the_walk(self):
        """100 entries means there is a page 2; one entry means the walk is done, never an empty call.

        One call answers at most 100 entries, so keeping the old single request would have handed the
        reviewer 100 of PR #86's 341 files - the same truncation that left files.txt listing 100 of the
        105 files PR 13 changed.
        """
        full = [entry("f%02d.py" % i, "@@") for i in range(100)]
        stub = Api(406, TOO_LARGE, pages=[full, [entry("last.py", "@@ -0,0 +1 @@\n+new", "added",
                                                       sha="6" * 40)]], number=86)
        printed, _ = run(stub)
        self.assertEqual([page_of(path) for path, accept in stub.calls
                          if accept == PUBLISH.JSON_ACCEPT], [1, 2],
                         "the page walk stopped early, or asked for a page past the end")
        headers = [line for line in printed.splitlines() if line.startswith("diff --git ")]
        self.assertEqual(len(headers), 101, "the patch names %d files, the endpoint served 101"
                         % len(headers))
        self.assertIn("diff --git a/last.py b/last.py", printed)

    def test_a_file_with_no_patch_is_named_not_dropped(self):
        """A binary (or empty, or over-large) file has no `patch`; its header and counts still appear.

        Dropping it is how "the API would not send me this file" becomes "nothing in this file changed" -
        the same silence as the 0-byte patch, one level down.
        """
        stub = Api(406, TOO_LARGE, pages=[[entry("assets/logo.png", status="added", sha="a" * 40,
                                                 additions=0, deletions=0)]])
        printed, _ = run(stub)
        self.assertIn("diff --git a/assets/logo.png b/assets/logo.png", printed)
        self.assertIn("no patch from the files endpoint", printed)
        self.assertIn("blob: %s" % ("a" * 40), printed)
        self.assertIn("status: added", printed)

    def test_a_rename_names_the_path_that_was_removed(self):
        """`filename` is the new path; without `previous_filename` the deleted half of a rename vanishes."""
        stub = Api(406, TOO_LARGE, pages=[[entry("bin/new.py", "@@", "renamed", previous="bin/old.py",
                                                 sha="b" * 40, additions=0, deletions=0)]])
        printed, _ = run(stub)
        self.assertIn("diff --git a/bin/old.py b/bin/new.py", printed)

    def test_the_patch_says_which_endpoint_it_came_from_and_what_it_is_not(self):
        """A saved diff.patch has to declare itself an assembly, or a reader re-derives it (friction 80).

        The second line matters as much as the first: the files endpoint omits the `index` and mode lines
        git requires, so the assembly is a patch to read and `git apply` will not take it. Saying so in the
        file is what stops a reviewer spending the first hour of a review on that question.
        """
        stub = Api(406, TOO_LARGE, pages=[[entry("bin/x.py", "@@")]])
        printed, _ = run(stub)
        opening = printed.splitlines()[:2]
        self.assertTrue(opening[0].startswith("# pull request #86: 1 file(s)"),
                        "the first line is not the provenance comment: %r" % (opening,))
        self.assertIn("not to apply", "\n".join(opening),
                      "the patch does not say it is unreadable-by-git, so it reads like the real patch")


class TheFileWalk(unittest.TestCase):
    """`pull_files` on its own: the two answers from the files endpoint that are not a file list."""

    def test_a_page_that_is_not_a_list_is_an_error_not_an_empty_diff(self):
        """A `200` whose body is not a list is refused rather than walked as zero files."""
        stub = lambda path, token_value, **kwargs: (200, None)  # noqa: E731 - a one-line fake endpoint
        with self.assertRaises(SystemExit) as refused:
            with mock.patch.object(PUBLISH, "call", stub):
                PUBLISH.pull_files("t", 86)
        self.assertIn("is not a list", str(refused.exception.code))

    def test_an_error_page_from_the_files_endpoint_is_an_error(self):
        """A 500 on the file list exits with the status; it must not become a patch with no files."""
        stub = lambda path, token_value, **kwargs: (500, "Server Error")  # noqa: E731
        with self.assertRaises(SystemExit) as refused:
            with mock.patch.object(PUBLISH, "call", stub):
                PUBLISH.pull_files("t", 86)
        self.assertIn("500", str(refused.exception.code))
        self.assertIn("86", str(refused.exception.code))


if __name__ == "__main__":
    unittest.main()
