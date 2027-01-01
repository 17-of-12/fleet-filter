"""The global critical-CVE assessment is a pure lookup + disposition pass, tested offline.

Positive fixtures are web products Fleet Filter can match inline; negative fixtures are CLI,
kernel, and non-HTTP service products it cannot address. The edge fixtures are WebSocket/DDP
(Rocket.Chat/Meteor) and unknown products, which must be recorded rather than silently dropped.
"""

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "bin" / "critical-assess.py"
CATALOG = REPO / "config" / "product-catalog.yaml"

APACHE = "cpe:2.3:a:apache:httpd:2.4.50:*:*:*:*:*:*:*"
FFMPEG = "cpe:2.3:a:ffmpeg:ffmpeg:6.0:*:*:*:*:*:*:*"
KERNEL = "cpe:2.3:o:linux:linux_kernel:6.10:*:*:*:*:*:*:*"
POSTFIX = "cpe:2.3:a:postfix:postfix:3.8:*:*:*:*:*:*:*"
METEOR = "cpe:2.3:a:meteor:meteor:3.5.3:*:*:*:*:*:*:*"


def load_assess():
    """Import bin/critical-assess.py, whose filename is not a valid module identifier."""
    spec = importlib.util.spec_from_file_location("critical_assess", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def record(cve_id, criteria=None, score=9.8, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
           affected=None, metrics=None):
    """Build one minimal NVD 2.0 CVE record for a fixture."""
    entry = {
        "id": cve_id,
        "descriptions": [{"lang": "en", "value": "A critical test vulnerability"}],
        "configurations": [],
        "metrics": metrics or {"cvssMetricV31": [{"cvssData": {
            "baseScore": score, "vectorString": vector}}]},
    }
    if criteria:
        entry["configurations"] = [{"nodes": [{"cpeMatch": [{
            "vulnerable": True, "criteria": criteria}]}]}]
    if affected is not None:
        entry["affected"] = affected
    return entry


class Catalog(unittest.TestCase):
    """The catalog is a closed-vocabulary, evidence-carrying lookup table."""

    def setUp(self):
        """Load the module and the shipped catalog."""
        self.assess = load_assess()
        self.catalog = self.assess.load_catalog(CATALOG)

    def test_non_http_protocols_and_researched_entries_are_valid(self):
        """Broker, telephony, UDP, and binary transports are accepted and cataloged."""
        products = self.catalog["products"]
        self.assertIn("openwire", products["apache_software_foundation/apache_activemq"]["transports"])
        self.assertIn("sip", products["miko/mikopbx"]["transports"])
        self.assertIn("udp", products["eprosima/fast-dds"]["transports"])
        self.assertEqual(products["linux/linux_kernel"]["aliases"], ["linux/linux"])
        self.assertEqual(self.assess.lookup_product(
            self.catalog, "linux/linux")["key"], "linux/linux_kernel")
        self.assertEqual(self.assess.lookup_product(
            self.catalog, "icp_das_co.__ltd./u-7526m_firmware")["key"],
            "icp_das_co.,_ltd./u-7526m_firmware")

    def test_shipped_catalog_has_positive_negative_and_websocket_examples(self):
        """The seed carries normal web products, negatives, and the Rocket.Chat/Meteor edge."""
        products = self.catalog["products"]
        for key in ("apache/httpd", "wordpress/wordpress", "rocket.chat/rocket.chat",
                    "meteor/meteor", "ffmpeg/ffmpeg", "linux/linux_kernel", "postfix/postfix"):
            self.assertIn(key, products)
        self.assertEqual(products["rocket.chat/rocket.chat"]["fleet_filter_fit"],
                         "needs_websocket_inspection")
        self.assertEqual(products["meteor/meteor"]["fleet_filter_fit"],
                         "needs_websocket_inspection")
        self.assertEqual(products["ffmpeg/ffmpeg"]["role"], "cli")

    def test_a_bad_tag_is_refused_rather_than_defaulted(self):
        """A misspelled fit or missing evidence must fail loading, not become a silent unknown."""
        bad = {
            "schema": 1,
            "products": {
                "acme/widget": {
                    "role": "cli", "transports": ["local_file"], "fleet_filter_fit": "magic",
                    "evidence": ["https://example.invalid/acme"], "confidence": "high",
                    "review_by": "2027-01-01",
                },
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "catalog.yaml"
            path.write_text(yaml.safe_dump(bad))
            with self.assertRaises(ValueError):
                self.assess.load_catalog(path)

    def test_aliases_resolve_to_the_canonical_product(self):
        """A CNA spelling can alias a CPE key without duplicating the product entry."""
        document = {
            "schema": 1,
            "products": {
                "rocket.chat/rocket.chat": {
                    "role": "web_app", "transports": ["http"],
                    "fleet_filter_fit": "http_inline",
                    "evidence": ["https://example.invalid/rocket"],
                    "confidence": "medium", "review_by": "2027-01-01",
                    "aliases": ["rocketchat/rocket.chat"],
                },
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "catalog.yaml"
            path.write_text(yaml.safe_dump(document))
            catalog = self.assess.load_catalog(path)
        entry = self.assess.lookup_product(catalog, "rocketchat/rocket.chat")
        self.assertIsNotNone(entry)
        self.assertEqual(entry["key"], "rocket.chat/rocket.chat")


class Extraction(unittest.TestCase):
    """Product keys and CVSS facts come from both NVD CPEs and CNA affected rows."""

    def setUp(self):
        """Load the assessment module."""
        self.assess = load_assess()

    def test_cpe_and_affected_keys_are_both_collected(self):
        """An unenriched record can still yield a product from the CNA's affected data."""
        cve = record(
            "CVE-2026-9001", criteria=APACHE,
            affected=[{"source": "cna", "affectedData": [
                {"vendor": "Rocket.Chat", "product": "Rocket.Chat"}]}],
        )
        self.assertEqual(self.assess.product_keys(cve),
                         ["apache/httpd", "rocket.chat/rocket.chat"])

    def test_a_non_vulnerable_cpe_is_not_evidence(self):
        """A CPE node marking vulnerable: false is an exclusion, not a product match."""
        cve = record("CVE-2026-9002", criteria=APACHE)
        cve["configurations"][0]["nodes"][0]["cpeMatch"][0]["vulnerable"] = False
        self.assertEqual(self.assess.product_keys(cve), [])

    def test_cve_list_affected_shape_is_supported(self):
        """CVE-List JSON 5 keeps affected under containers.cna and uses capitals/spaces."""
        cve = record("CVE-2026-9003", affected=None)
        cve["containers"] = {"cna": {"affected": [
            {"vendor": "Meteor", "product": "meteor", "versions": [
                {"version": "0", "lessThan": "3.5.4", "status": "affected"}]}]}}
        self.assertEqual(self.assess.product_keys(cve), ["meteor/meteor"])

    def test_highest_cvss_score_wins_across_versions(self):
        """A v4 critical score must not be hidden by a lower v3 score."""
        cve = record("CVE-2026-9004", metrics={
            "cvssMetricV31": [{"cvssData": {
                "baseScore": 8.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}],
            "cvssMetricV40": [{"cvssData": {
                "baseScore": 9.3, "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N"}}],
        })
        score, vector, metric = self.assess.cvss_score_vector(cve)
        self.assertEqual(score, 9.3)
        self.assertEqual(metric, "cvssMetricV40")
        self.assertIn("CVSS:4.0", vector)


class Assessment(unittest.TestCase):
    """Disposition mapping is closed and independent of the estate."""

    def setUp(self):
        """Load the module and the shipped catalog."""
        self.assess = load_assess()
        self.catalog = self.assess.load_catalog(CATALOG)

    def assess_one(self, cve, signatures=None, corpus=None):
        """Assess one fixture against the shipped catalog."""
        return self.assess.assess_cve(cve, self.catalog, signatures=signatures or set(),
                                      corpus=corpus or {})

    def test_positive_and_negative_classification_fixtures(self):
        """Web HTTP products are candidate_http; CLI, kernel, and SMTP are not."""
        positive = self.assess_one(record("CVE-2026-9100", criteria=APACHE))
        self.assertEqual(positive["disposition"], "candidate_http")
        self.assertTrue(positive["tarpit_trigger"])
        negatives = [
            (record("CVE-2026-9101", criteria=FFMPEG), "not_addressable"),
            (record("CVE-2026-9102", criteria=KERNEL), "not_addressable"),
            (record("CVE-2026-9103", criteria=POSTFIX), "not_http"),
        ]
        for cve, expected in negatives:
            row = self.assess_one(cve)
            self.assertEqual(row["disposition"], expected, row)
            self.assertFalse(row["tarpit_trigger"])

    def test_rocket_chat_and_meteor_are_websocket_not_inline(self):
        """The DDP edge is recorded as a gateway feature gap, not dropped or called HTTP-inline."""
        meteor = self.assess_one(record("CVE-2026-9104", criteria=METEOR))
        self.assertEqual(meteor["disposition"], "needs_gateway_feature")
        rocket = self.assess_one(record("CVE-2026-9105", affected=[
            {"affectedData": [{"vendor": "Rocket.Chat", "product": "Rocket.Chat"}]}]))
        self.assertEqual(rocket["disposition"], "needs_gateway_feature")
        self.assertEqual(rocket["products"], ["rocket.chat/rocket.chat"])

    def test_unknown_and_missing_products_are_research_not_silence(self):
        """Unknown products and product-less criticals both produce research_needed rows."""
        unknown = self.assess_one(record("CVE-2026-9106", criteria=(
            "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*")))
        self.assertEqual(unknown["disposition"], "research_needed")
        self.assertEqual(unknown["unknown_products"], ["acme/widget"])
        missing = self.assess_one(record("CVE-2026-9107"))
        self.assertEqual(missing["disposition"], "research_needed")
        self.assertIn("no product key", missing["reason"])
        self.assertFalse(missing["tarpit_trigger"])

    def test_verified_corpus_covers_and_unverified_signature_does_not(self):
        """Only a blocked corpus status is covered; an unverified signature is annotated."""
        cve = record("CVE-2026-9108", criteria=APACHE)
        signed = self.assess_one(cve, signatures={"CVE-2026-9108"})
        self.assertEqual(signed["disposition"], "candidate_http")
        self.assertTrue(signed["existing_signature"])
        self.assertIn("not verified blocked", signed["reason"])
        blocked = self.assess_one(cve, corpus={"CVE-2026-9108": "blocked"})
        self.assertEqual(blocked["disposition"], "covered")
        self.assertTrue(blocked["tarpit_trigger"])
        unverified = self.assess_one(cve, corpus={"CVE-2026-9108": "unverified"})
        self.assertEqual(unverified["disposition"], "candidate_http")
        self.assertEqual(unverified["corpus_status"], "unverified")

    def test_aliases_do_not_duplicate_a_matched_product(self):
        """Two affected spellings resolving to one catalog entry produce one matched product."""
        cve = record("CVE-2026-9111", affected=[
            {"affectedData": [{"vendor": "easypanel", "product": "easypanel"}]},
            {"affectedData": [{"vendor": "n/a", "product": "easypanel"}]},
        ])
        row = self.assess_one(cve)
        self.assertEqual(row["products"], ["easypanel/easypanel", "n/a/easypanel"])
        self.assertEqual(row["matched_products"], ["easypanel/easypanel"])

    def test_known_http_beats_an_unknown_but_unknown_beats_not_addressable(self):
        """Multiple affected products are resolved without hiding the actionable one."""
        mixed = record("CVE-2026-9109", criteria=APACHE, affected=[
            {"affectedData": [{"vendor": "acme", "product": "widget"}]}])
        row = self.assess_one(mixed)
        self.assertEqual(row["disposition"], "candidate_http")
        self.assertEqual(row["unknown_products"], ["acme/widget"])
        unknown_negative = record("CVE-2026-9110", criteria=POSTFIX, affected=[
            {"affectedData": [{"vendor": "acme", "product": "widget"}]}])
        row = self.assess_one(unknown_negative)
        self.assertEqual(row["disposition"], "research_needed")

    def test_critical_filter_summary_and_order(self):
        """Only CVEs at or above the threshold are included, sorted by disposition then score."""
        cves = [
            record("CVE-2026-9201", criteria=APACHE, score=8.9),
            record("CVE-2026-9202", criteria=APACHE, score=9.0),
            record("CVE-2026-9203", criteria=METEOR, score=9.3),
        ]
        result = self.assess.assess_document(
            cves, self.catalog, min_score=9.0, source="fixture",
            generated_at="2026-12-31T00:00:00+00:00")
        self.assertEqual([row["cve"] for row in result["assessments"]],
                         ["CVE-2026-9202", "CVE-2026-9203"])
        self.assertEqual(result["summary"]["critical"], 2)
        self.assertEqual(result["summary"]["by_disposition"]["candidate_http"], 1)
        self.assertEqual(result["summary"]["by_disposition"]["needs_gateway_feature"], 1)
        self.assertEqual(result["summary"]["tarpit_triggers"], 1)


class Cli(unittest.TestCase):
    """The standalone CLI runs offline and writes both machine and human reports."""

    def test_cli_writes_json_and_markdown_without_network_or_estate(self):
        """A fixture NVD window produces the report and summary using only the catalog."""
        nvd = {"vulnerabilities": [{"cve": record("CVE-2026-9301", criteria=APACHE)},
                                   {"cve": record("CVE-2026-9302", criteria=FFMPEG)}]}
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            path = tmp / "nvd.json"
            path.write_text(json.dumps(nvd))
            out, report = tmp / "assessment.json", tmp / "assessment.md"
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), "--nvd", str(path),
                 "--signatures", str(tmp / "missing-signatures.yaml"),
                 "--corpus", str(tmp / "missing-corpus"),
                 "--out", str(out), "--markdown", str(report),
                 "--now", "2026-12-31T00:00:00+00:00"],
                check=True, capture_output=True, text=True)
            document = json.loads(out.read_text())
            text = report.read_text()
        self.assertIn("wrote", proc.stdout)
        self.assertEqual(document["generated_at"], "2026-12-31T00:00:00+00:00")
        self.assertEqual(document["summary"]["critical"], 2)
        self.assertEqual(document["summary"]["by_disposition"]["candidate_http"], 1)
        self.assertEqual(document["summary"]["by_disposition"]["not_addressable"], 1)
        self.assertIn("# Critical CVE assessment", text)
        self.assertIn("blind exploit scanner", text)
        self.assertIn("CVE-2026-9301", text)
        self.assertIn("CVE-2026-9302", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
