"""A claim is a lease on a pull request, and an expired lease must be reclaimable.

Measured defect: PR #88 was unselectable for six hours behind a claim whose session had ended. The age
check passed, the file still existed, and O_EXCL refused - so the claim was neither live nor reclaimable,
which is the worst of both.
"""

import importlib.util
import os
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load():
    """The selector module, so the tests exercise the code the lane runs."""
    spec = importlib.util.spec_from_file_location("selector",
                                                 os.path.join(ROOT, "bin", "prs-needing-review.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SELECTOR = load()


class Claims(unittest.TestCase):
    """Live claims are respected, dead ones are reclaimed, and a peek never writes."""

    def setUp(self):
        """A scratch state directory, so a real claim is never touched."""
        base = os.environ.get("FLEET_FILTER_TMP") or os.path.join(ROOT, "tmp")
        os.makedirs(base, exist_ok=True)
        self.state = tempfile.mkdtemp(dir=base)
        os.environ["FLEET_FILTER_STATE"] = self.state
        self.path = os.path.join(self.state, "review-claims", "88")

    def write_claim(self, age_seconds):
        """A claim file of a given age."""
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        with open(self.path, "w") as handle:
            handle.write("1234")
        old = time.time() - age_seconds
        os.utime(self.path, (old, old))

    def test_a_live_claim_is_respected(self):
        """Two lanes on one pull request is what the claim exists to prevent."""
        self.write_claim(600)
        self.assertFalse(SELECTOR.claim(88, take=False))
        self.assertFalse(SELECTOR.claim(88, take=True))

    def test_an_expired_claim_is_reclaimable(self):
        """The session that wrote it is gone; refusing it blocks the pull request for ever."""
        self.write_claim(6000)
        self.assertTrue(SELECTOR.claim(88, take=True))
        self.assertTrue(os.path.exists(self.path))

    def test_a_peek_at_an_expired_claim_does_not_take_it(self):
        """The dispatcher asks the question and does not write: taking it would look like a live review."""
        self.write_claim(6000)
        self.assertTrue(SELECTOR.claim(88, take=False))

    def test_reclaiming_replaces_the_file(self):
        """A reclaimed claim belongs to the new holder, so the next peek sees a live one."""
        self.write_claim(6000)
        self.assertTrue(SELECTOR.claim(88, take=True))
        self.assertFalse(SELECTOR.claim(88, take=False))


if __name__ == "__main__":
    unittest.main()
