"""Critical-candidate merge tests: ordering, bounds, provenance, and dedupe against web rows."""

import importlib.util
import pathlib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = REPO / "bin" / "critical-candidates.py"


def load_script():
    """Load bin/critical-candidates.py by path."""
    spec = importlib.util.spec_from_file_location("critical_candidates", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CC = load_script()


def assessment_row(cve, cvss=9.8, products=None, vector=None, disposition="candidate_http"):
    """Build one assessment row in the shape critical-assess.py emits."""
    return {
        "cve": cve, "disposition": disposition, "cvss": cvss,
        "cvss_vector": vector or "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "matched_products": products or ["example/product"], "products": products or ["example/product"],
    }


class CatalogRows(unittest.TestCase):
    """Conversion and ordering of candidate_http assessment rows."""

    def test_catalog_rows_are_hot_first_and_capped(self):
        """KEV outranks high EPSS, which outranks cold criticals, and --max bounds the offer."""
        assessment = {"assessments": [
            assessment_row("CVE-2099-0001", cvss=9.1),
            assessment_row("CVE-2099-0002", cvss=9.9),
            assessment_row("CVE-2099-0003", cvss=9.8),
            assessment_row("CVE-2099-0004", cvss=10.0, disposition="covered"),
        ]}
        desc = {"CVE-2099-0001": "cold", "CVE-2099-0002": "high epss", "CVE-2099-0003": "kev"}
        rows, total, hot = CC.catalog_rows(
            assessment, desc, {"CVE-2099-0003"}, {"CVE-2099-0002": 0.5}, limit=2)
        self.assertEqual(total, 3)
        self.assertEqual(hot, 2)
        self.assertEqual([r["id"] for r in rows], ["CVE-2099-0003", "CVE-2099-0002"])
        self.assertEqual(rows[0]["product"], "example/product")
        self.assertEqual(rows[0]["matched_via"], "catalog")
        self.assertEqual(rows[0]["catalog_disposition"], "candidate_http")

    def test_hot_only_drops_cold_rows(self):
        """The narrower hot gate remains available for operators who want it."""
        assessment = {"assessments": [
            assessment_row("CVE-2099-0011"), assessment_row("CVE-2099-0012"),
        ]}
        rows, total, hot = CC.catalog_rows(
            assessment, {}, {"CVE-2099-0012"}, {}, hot_only=True, limit=5)
        self.assertEqual(total, 2)
        self.assertEqual(hot, 1)
        self.assertEqual([r["id"] for r in rows], ["CVE-2099-0012"])

    def test_vector_parts_and_missing_vector(self):
        """AV/PR/UI come from the CVSS vector, with '-' for missing tokens."""
        self.assertEqual(CC.vector_parts("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U"),
                         ("N", "L", "R"))
        self.assertEqual(CC.vector_parts(""), ("-", "-", "-"))

    def test_merge_keeps_web_row_and_adds_catalog_provenance(self):
        """Web evidence wins on duplicate ids; catalog-only rows append without repeating ids."""
        web = [{"id": "CVE-2099-0001", "via": "cpe", "product": "web product",
                "kev": True, "epss": 0.2, "description": "web row"}]
        catalog = [
            {"id": "CVE-2099-0001", "via": "catalog", "product": "catalog product",
             "catalog_disposition": "candidate_http", "catalog_products": ["foo/bar"]},
            {"id": "CVE-2099-0002", "via": "catalog", "product": "catalog only",
             "catalog_disposition": "candidate_http", "catalog_products": ["foo/baz"]},
        ]
        merged = CC.merge(web, catalog)
        self.assertEqual([r["id"] for r in merged], ["CVE-2099-0001", "CVE-2099-0002"])
        self.assertEqual(merged[0]["via"], "cpe")
        self.assertEqual(merged[0]["catalog_disposition"], "candidate_http")
        self.assertEqual(merged[1]["product"], "catalog only")


if __name__ == "__main__":
    unittest.main()
