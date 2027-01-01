"""Catalog-research queue tests: tiers, accumulation, resolution, and historical seeding."""

import importlib.util
import json
import pathlib
import shutil
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = REPO / "bin" / "critical-research-queue.py"


def load_script():
    """Load bin/critical-research-queue.py by path."""
    spec = importlib.util.spec_from_file_location("critical_research_queue", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RQ = load_script()

CATALOG = """schema: 1
products:
  example/product:
    role: web_app
    transports: [http, https]
    fleet_filter_fit: http_inline
    evidence: ["https://example.com/advisory"]
    confidence: high
    review_by: "2027-06-30"
    notes: test fixture.
"""


class ResearchQueue(unittest.TestCase):
    """An empty queue accumulates observations, resolves against the catalog, and seeds history."""

    def setUp(self):
        """A temporary directory for queue and catalog fixtures."""
        self.tmp = pathlib.Path(tempfile.mkdtemp(dir=str(REPO / "tmp")))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)

    def assessment(self, rows):
        """Wrap assessment rows in the critical-assess document shape."""
        return {"assessments": rows}

    def test_update_accumulates_and_promotes_tiers(self):
        """A new key starts new, decays to backlog, and promotes to hot on KEV."""
        queue = RQ.load_queue(self.tmp / "queue.json")
        row = {"cve": "CVE-2099-0001", "cvss": 9.8, "disposition": "research_needed",
               "products": ["foo/bar"], "unknown_products": ["foo/bar"]}
        RQ.update(queue, self.assessment([row]), set(), {}, "run-1", "t0")
        entry = queue["entries"]["foo/bar"]
        self.assertEqual(entry["tier"], "new")
        self.assertEqual(entry["first_seen"], "run-1")
        self.assertEqual(entry["cve_count"], 1)
        RQ.update(queue, self.assessment([row]), set(), {}, "run-2", "t1")
        self.assertEqual(entry["tier"], "backlog")
        self.assertEqual(entry["last_seen"], "run-2")
        RQ.update(queue, self.assessment([row]), {"CVE-2099-0001"}, {"CVE-2099-0001": 0.9},
                  "run-3", "t2")
        self.assertEqual(entry["tier"], "hot")
        self.assertEqual(entry["kev_count"], 1)
        self.assertEqual(entry["max_epss"], 0.9)

    def test_productless_rows_are_tracked_separately(self):
        """A research_needed row with no product does not invent a key."""
        queue = RQ.load_queue(self.tmp / "queue.json")
        RQ.update(queue, self.assessment([
            {"cve": "CVE-2099-0002", "cvss": 9.9, "disposition": "research_needed",
             "products": [], "unknown_products": []},
        ]), set(), {}, "run-1", "t0")
        self.assertEqual(queue["no_product_key"]["count"], 1)
        self.assertEqual(queue["entries"], {})

    def test_resolve_marks_catalog_known_keys_without_deleting_history(self):
        """After a catalog entry appears, the queue records the status change and keeps the entry."""
        catalog = self.tmp / "catalog.yaml"
        catalog.write_text(CATALOG)
        queue = RQ.load_queue(self.tmp / "queue.json")
        row = {"cve": "CVE-2099-0003", "cvss": 9.5, "disposition": "research_needed",
               "products": ["example/product"], "unknown_products": ["example/product"]}
        RQ.update(queue, self.assessment([row]), set(), {}, "run-1", "t0")
        RQ.resolve(queue, catalog, "t1")
        entry = queue["entries"]["example/product"]
        self.assertEqual(entry["status"], "resolved")
        self.assertEqual(entry["resolved_at"], "t1")
        self.assertEqual(entry["cve_count"], 1)

    def test_seed_imports_historical_groups_idempotently(self):
        """Seeding the historical unknown-products shape creates backlog entries once."""
        seed_path = self.tmp / "unknown-products.json"
        seed_path.write_text(json.dumps({"groups": [{"group": "g", "variants": [
            {"key": "foo/bar", "cve_count": 4, "kev": 0, "max_epss": 0.02,
             "max_cvss": 9.8, "cves": ["CVE-2099-0004"]},
        ]}]}))
        queue = RQ.load_queue(self.tmp / "queue.json")
        RQ.seed(queue, seed_path, "t0")
        RQ.seed(queue, seed_path, "t1")
        entry = queue["entries"]["foo/bar"]
        self.assertEqual(entry["tier"], "backlog")
        self.assertEqual(entry["cve_count"], 4)
        self.assertEqual(entry["first_seen"], "seed:unknown-products.json")
        self.assertEqual(len(queue["entries"]), 1)

    def test_queue_round_trip_and_schema_guard(self):
        """A written queue reloads with all fields; a bad schema is refused."""
        queue_path = self.tmp / "queue.json"
        queue = RQ.load_queue(queue_path)
        queue["entries"]["foo/bar"] = {
            "key": "foo/bar", "first_seen": "r", "last_seen": "r", "cve_count": 1,
            "cves": ["CVE-2099-0005"], "kev_cves": [], "kev_count": 0, "max_epss": 0.0,
            "max_cvss": 9.0, "tier": "new", "status": "open"}
        queue_path.write_text(json.dumps(queue))
        loaded = RQ.load_queue(queue_path)
        self.assertEqual(loaded["entries"]["foo/bar"]["cves"], ["CVE-2099-0005"])
        queue_path.write_text(json.dumps({"schema": 99}))
        with self.assertRaises(ValueError):
            RQ.load_queue(queue_path)


if __name__ == "__main__":
    unittest.main()
