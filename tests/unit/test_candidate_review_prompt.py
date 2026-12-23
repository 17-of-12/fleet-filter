"""friction-202: the review prompt has to hand the session a bounded way to search.

The 2026-12-22 21:44Z candidate-review session was killed at its 1800s ceiling having written no
decision. One bash call in that session ran 717s (durationMs 717526): the prompt asked it to check
whether a signature already covered a CVE and named no place to look, so it grepped the checkout, where
tmp/ and data/ hold tens of thousands of files. The timeout cost four candidates their verdict -
candidate-intake recorded them "missing", which reads as a failed review rather than an unfinished one -
and the review lane still billed the session through bin/budget.py.

The prompt is the only thing that steers that session, so the bound lives in the prompt. A fix written
only in prose survives until someone rewrites the prose, so the check lives here instead of in a review
comment, and it checks the rendered prompt rather than trusting the source:

  * the paths offered are declared once, as SEARCH_ROOTS and SIGNATURES_FILE, and every one of them
    exists - advice pointing at a path that moved is friction-209's class, a recorded reference nobody
    can act on, and here it is also a session back to a recursive grep;
  * the rendered prompt names what is declared, so a constant declared and never interpolated, or a
    heredoc that stopped expanding it, cannot pass for a fix;
  * the prompt still says what the unbounded form cost, which is the part a later rewrite drops first.
"""

import json
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = REPO / "bin" / "candidate-review.sh"

CANDIDATES = {"queue": [{"id": "CVE-2099-0001", "product": "drupal/drupal", "kev": True, "epss": 0.5,
                         "description": "Missing authentication for a critical function"}]}

# The prompt the script hands a session, as opposed to the script around it: a sentence in a comment
# teaches nobody anything.
PROMPT_BLOCK = re.compile(r"read -r -d '' PROMPT <<PROMPT_END\n(?P<body>.*?)\nPROMPT_END", re.S)
ROOTS_DECL = re.compile(r"^SEARCH_ROOTS=\((?P<roots>[^)]*)\)", re.M)
SIGNATURES_DECL = re.compile(r"^SIGNATURES_FILE=(?P<path>\S+)", re.M)

# The trees that made the 717s grep: recorded evidence, and not a review's search root. `deploy` is
# here too - the harvest tree under it is evidence, and naming it in a published file is the token
# bin/export-public.py refuses (friction-202's own fix cost a second commit for exactly that).
EVIDENCE_TREES = ("tmp", "data", "var", "deploy", "archive", "dist")


class RenderedPrompt(unittest.TestCase):
    """Everything the review session actually reads, checked against what the script declares."""

    def setUp(self):
        """A scratch state root, so a dry run cannot touch the live queue or the live journal."""
        self.assertTrue(SCRIPT.is_file(), "%s does not exist" % SCRIPT)
        self.source = SCRIPT.read_text()
        base = REPO / "tmp"
        base.mkdir(exist_ok=True)
        self.tmp = pathlib.Path(tempfile.mkdtemp(dir=str(base)))
        self.candidates = self.tmp / "candidates.json"
        self.candidates.write_text(json.dumps(CANDIDATES))
        self._rendered = None

    def tearDown(self):
        """Remove the scratch tree."""
        shutil.rmtree(self.tmp, ignore_errors=True)

    def rendered(self):
        """The prompt as the session receives it, from the script's own --dry-run."""
        if self._rendered is None:
            result = subprocess.run(
                ["bash", str(SCRIPT), str(self.candidates), "--dry-run"],
                capture_output=True, text=True, timeout=120,
                env={"PATH": "/usr/bin:/bin", "FLEET_FILTER_REPO": str(REPO),
                     "FLEET_FILTER_STATE": str(self.tmp / "state"),
                     "FLEET_FILTER_QUEUE": str(self.tmp / "workqueue"),
                     "FLEET_FILTER_DECISIONS": str(self.tmp / "ledger.jsonl"),
                     "FLEET_FILTER_REVIEW_LOG": str(self.tmp / "logs")})
            self.assertEqual(result.returncode, 0,
                             msg="candidate-review.sh --dry-run exited %s:\n%s"
                                 % (result.returncode, result.stderr))
            self._rendered = result.stdout
        return self._rendered

    def declared_roots(self):
        """The search roots the script declares, as a list."""
        match = ROOTS_DECL.search(self.source)
        self.assertIsNotNone(match, "bin/candidate-review.sh declares no SEARCH_ROOTS to search")
        roots = match.group("roots").split()
        self.assertTrue(roots, "SEARCH_ROOTS is empty; the session has nowhere named to look")
        return roots

    def test_every_declared_search_root_exists(self):
        """A root that is not there is an invitation to search everywhere else."""
        for root in self.declared_roots():
            self.assertTrue((REPO / root).exists(), "SEARCH_ROOTS names %s, which is not in the checkout" % root)

    def test_the_declared_signatures_file_exists(self):
        """already-covered is one file's question; that file has to be a file."""
        match = SIGNATURES_DECL.search(self.source)
        self.assertIsNotNone(match, "bin/candidate-review.sh declares no SIGNATURES_FILE")
        self.assertTrue((REPO / match.group("path")).is_file(),
                        "%s is not a file, so the session cannot answer already-covered"
                        % match.group("path"))

    def test_the_prompt_hands_the_declared_roots_to_the_session(self):
        """Rendered text, not source text: a declaration nothing interpolates is not guidance."""
        rendered = self.rendered()
        joined = " ".join(self.declared_roots())
        self.assertIn("rg -l CVE-2026-138442 %s" % joined, rendered,
                      "the prompt does not offer the declared roots in the bounded rg form")
        self.assertNotIn("${SEARCH_ROOTS[*]}", rendered,
                         "the prompt heredoc no longer expands SEARCH_ROOTS")

    def test_the_prompt_hands_the_signatures_file_to_the_session(self):
        """The reason code names a file; the rendered line has to name the declared one."""
        rendered = self.rendered()
        declared = SIGNATURES_DECL.search(self.source).group("path")
        self.assertIn(declared, rendered)
        self.assertNotIn("${SIGNATURES_FILE}", rendered,
                         "the prompt heredoc no longer expands SIGNATURES_FILE")

    def test_the_roots_exclude_the_evidence_trees(self):
        """The 717s grep walked the evidence trees; a root list that adds them back is the same bug."""
        for root in self.declared_roots():
            self.assertNotIn(root, EVIDENCE_TREES,
                             "%s is recorded evidence, not a search root for a review" % root)

    def test_the_prompt_says_what_the_unbounded_search_cost(self):
        """The measured cost is the argument that keeps the bound in the file once someone rewrites it."""
        rendered = self.rendered()
        self.assertRegex(rendered, r"recursive grep",
                         "the prompt no longer names the form it is warning against")
        self.assertIn("717s", rendered, "the prompt no longer cites the measured cost (friction-202)")

    def test_the_prompt_still_lists_every_reject_reason(self):
        """The bound must not have eaten the closed set the parser honours."""
        declared = re.search(r'^REJECT_REASONS="([^"]*)"', self.source, re.M)
        self.assertIsNotNone(declared, "REJECT_REASONS is no longer declared in the script")
        rendered = self.rendered()
        for reason in declared.group(1).split():
            self.assertIn(reason, rendered, "%s is declared but not in the prompt" % reason)


if __name__ == "__main__":
    unittest.main()
