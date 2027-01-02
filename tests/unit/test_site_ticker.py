"""The landing page's ticker: generated from the ledger, never edited by hand, never leaking the estate.

The page is public and static, so two failure modes matter. A stale ticker claims coverage the ledger no
longer supports (or omits work that landed since), and a generated title taken from an internal entry can
carry a host name onto the open web. Both are checked here and in the gate.
"""

import importlib.util
import json
import os
import re
import shutil
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load():
    """Import bin/render-site-ticker.py, whose name is not a module identifier."""
    spec = importlib.util.spec_from_file_location(
        "ticker", os.path.join(ROOT, "bin", "render-site-ticker.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TICKER = load()


def manifest(directory, cve, verdict, title, added="2026-12-01", signatures=None):
    """Write one ledger entry, optionally with its signature ids."""
    path = os.path.join(directory, cve)
    os.makedirs(path, exist_ok=True)
    entry = {"id": cve, "verdict": verdict, "title": title, "added": added}
    if signatures is not None:
        entry["signatures"] = signatures
    with open(os.path.join(path, "manifest.json"), "w") as handle:
        json.dump(entry, handle)


class Selection(unittest.TestCase):
    """Which entries may claim a control, and in what order."""

    def setUp(self):
        """A scratch ledger."""
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        """Remove the scratch ledger."""
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_only_proven_verdicts_appear(self):
        """An unverified or uncovered entry in a list headed 'protects against' is a false claim."""
        manifest(self.tmp, "CVE-1", "blocked", "a real control")
        manifest(self.tmp, "CVE-2", "unverified", "not yet proven")
        manifest(self.tmp, "CVE-3", "uncovered", "a known gap")
        manifest(self.tmp, "CVE-4", "neutralized", "protocol control")
        self.assertEqual([row[1] for row in TICKER.entries(self.tmp)], ["CVE-4", "CVE-1"])

    def test_newest_first_and_capped(self):
        """The ticker is 'latest', so the order is the date and the length is bounded."""
        for index in range(12):
            manifest(self.tmp, "CVE-%02d" % index, "blocked", "control %d" % index,
                     added="2026-11-%02d" % (index + 1))
        rows = TICKER.entries(self.tmp, limit=10)
        self.assertEqual(len(rows), 10)
        self.assertEqual(rows[0][1], "CVE-11")

    def test_a_long_title_is_cut_on_a_word_boundary(self):
        """The track scrolls sideways; a title that wraps breaks the layout, not the sentence."""
        cut = TICKER.short("word " * 40)
        self.assertLessEqual(len(cut), 89)
        self.assertTrue(cut.endswith("…"))
        self.assertNotIn("  ", cut)


class CoverageCounts(unittest.TestCase):
    """The live stat band counts unique verified blocks, never the unverified or the neutralized."""

    def test_counts_unique_blocked_entries_and_variants_only(self):
        """Unverified entries and duplicate variant ids do not inflate the selling numbers."""
        tmp = tempfile.mkdtemp()
        try:
            manifest(tmp, "CVE-1", "blocked", "one", signatures=[
                "CVE-1", "CVE-1:v1", "CVE-1:v2"])
            manifest(tmp, "CVE-2", "blocked", "two", signatures=[
                "CVE-2", "CVE-2:v1", "CVE-1:v2"])
            manifest(tmp, "CVE-3", "unverified", "not proven",
                     signatures=["CVE-3:v1"])
            manifest(tmp, "CVE-4", "neutralized", "protocol control")
            counts = TICKER.coverage_counts(tmp)
            self.assertEqual({"blocked": 2, "variants": 3, "neutralized": 1}, counts)
            band = TICKER.coverage_stats(counts)
            self.assertIn("<strong>2</strong><span>verified exploits blocked</span>", band)
            self.assertIn("<strong>3</strong><span>unique attack variants blocked</span>", band)
            self.assertIn("<strong>1</strong><span>protocol attack neutralized</span>", band)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class PublicSafety(unittest.TestCase):
    """What must stop the render rather than reach the page."""

    def test_an_estate_identifier_refuses_the_render(self):
        """A title naming our hosts would publish them; the render stops and names the entry.

        The check asks the exporter for its list when the exporter is present - it is not published -
        and otherwise refuses addresses and internal-looking hostnames. An address is the case both
        paths catch, so the test uses one; the name-based case is covered where the list exists.
        """
        tmp = tempfile.mkdtemp()
        try:
            manifest(tmp, "CVE-1", "blocked", "reproduced against 10.30.4.15 in the lab")
            site = os.path.join(tmp, "index.html")
            with open(site, "w") as handle:
                handle.write("%s\n%s\n" % (TICKER.START, TICKER.END))
            with self.assertRaises(SystemExit):
                TICKER.render(site, tmp)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_the_fallback_shapes_tell_an_address_from_a_version(self):
        r"""friction-263: the shape fallback used to refuse "firmware before 16.0.3.0".

        `\b\d{1,3}(?:\.\d{1,3}){3}\b` matches a version as happily as an address, so an entry whose
        title names a four-part version was refused by the exported tree's checker while the exporter
        whose rules it stands in for accepted it - and `10.20.0.226`, the value that exporter rewrites
        our addresses into, was refused by the same pattern. The fallback names ranges now, so this
        asserts both halves: every estate range still flags, and a version does not.
        """
        def flagged(text):
            """Every fallback pattern that reads this text as an estate address, so a failure names them."""
            return [p for p in TICKER.GENERIC_ESTATE if re.search(p, text)]

        for address in ("10.6.1.4", "10.20.0.226", "10.30.4.15", "172.20.5.6", "203.0.113.20",
                        "198.51.100.3", "203.0.113.20", "198.51.100.3", "portal.internal"):
            self.assertTrue(flagged(address), "%s must read as the estate" % address)
        for version in ("16.0.3.0", "16.0.0.0", "2.4.65", "9.6.4.1"):
            self.assertFalse(flagged(version), "%s is a version, not an address" % version)

    def test_a_field_only_the_modal_shows_is_scanned_too(self):
        """The ticker line shows the id and the title; the modal adds the layer and the rule ids.

        An address is the value both pattern sources catch - the exporter's list and the shape
        fallback - so the leak is planted in a field only the modal publishes.
        """
        tmp = tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(tmp, "CVE-9"))
            with open(os.path.join(tmp, "CVE-9", "manifest.json"), "w") as handle:
                json.dump({"id": "CVE-9", "verdict": "blocked", "title": "a clean title",
                           "added": "2026-12-01", "layer": "10.20.0.4",
                           "signatures": ["CVE-9:a_rule"]}, handle)
            site = os.path.join(tmp, "index.html")
            with open(site, "w") as handle:
                handle.write("%s\n%s\n" % (TICKER.START, TICKER.END))
            with self.assertRaises(SystemExit):
                TICKER.render(site, tmp)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_html_in_a_title_is_escaped(self):
        """Ledger titles are prose written by agents; one stray angle bracket must not become markup."""
        rendered = TICKER.items([("2026-12-01", "CVE-1", "<script>x</script>", "blocked")])
        self.assertNotIn("<script>", rendered)
        self.assertIn("&lt;script&gt;", rendered)


class TheShippedPage(unittest.TestCase):
    """The committed page carries the markers and matches the ledger."""

    def test_the_page_has_markers_and_is_current(self):
        """A page without markers cannot be regenerated; a stale one claims yesterday's coverage."""
        page = open(os.path.join(ROOT, "site", "index.html")).read()
        self.assertIn(TICKER.START, page)
        self.assertIn(TICKER.END, page)
        rendered, rows = TICKER.render()
        self.assertTrue(rows, "the ledger has proven entries, so the ticker cannot be empty")
        self.assertEqual(rendered, page, "site/index.html is stale; run bin/render-site-ticker.py")

    def test_the_page_shows_live_coverage_totals(self):
        """The current page renders the ledger's unique blocked counts, not a frozen claim."""
        page = open(os.path.join(ROOT, "site", "index.html")).read()
        counts = TICKER.coverage_counts()
        self.assertIn("<strong>%d</strong><span>verified exploits blocked</span>"
                      % counts["blocked"], page)
        self.assertIn("<strong>%d</strong><span>unique attack variants blocked</span>"
                      % counts["variants"], page)
        neutralized_label = ("protocol attack neutralized" if counts["neutralized"] == 1
                             else "protocol attacks neutralized")
        self.assertIn("<strong>%d</strong><span>%s</span>"
                      % (counts["neutralized"], neutralized_label), page)

    def test_the_coverage_band_sits_above_the_hero(self):
        """The live totals and ticker are the first thing on the page, not a mid-page band."""
        page = open(os.path.join(ROOT, "site", "index.html")).read()
        self.assertLess(page.index('id="coverage"'), page.index('class="hero"'))
        self.assertLess(page.index('class="coverage-stats"'), page.index('class="hero"'))

    def test_the_page_carries_no_script(self):
        """The site has been script-free by design; a ticker does not need JavaScript."""
        page = open(os.path.join(ROOT, "site", "index.html")).read()
        self.assertEqual(re.findall(r"<script", page, re.I), [])

    def test_the_band_is_one_row_on_one_track(self):
        """Two tracks in a block container stack vertically and repeat every entry on screen."""
        page = open(os.path.join(ROOT, "site", "index.html")).read()
        self.assertEqual(page.count('<ul class="ticker-track">'), 1)
        self.assertEqual(page.count('<li class="tick'), 20, "ten entries plus their ten-item tail")

    def test_the_tail_copy_is_hidden_from_a_screen_reader(self):
        """The duplicate exists to make the loop seamless; reading every entry twice is not a feature."""
        page = open(os.path.join(ROOT, "site", "index.html")).read()
        self.assertEqual(page.count('<li class="tick" aria-hidden="true">'), 10)

    def test_every_entry_opens_a_dialog_that_can_be_linked_to(self):
        """Each ticker item targets a dialog id, so a single CVE has its own URL and a close route."""
        page = open(os.path.join(ROOT, "site", "index.html")).read()
        targets = re.findall(r'href="#(cve-[^"]+)"', page)
        ids = re.findall(r'<div class="tick-modal" id="([^"]+)"', page)
        self.assertEqual(sorted(set(targets)), sorted(ids))
        self.assertEqual(page.count('class="tick-close" href="#coverage"'), len(ids))
        self.assertIn('role="dialog"', page)

    def test_a_dialog_carries_no_lab_prose(self):
        """The card shows the title and the rule ids; the scope sentences name hosts and stay internal."""
        page = open(os.path.join(ROOT, "site", "index.html")).read()
        for marker in ("ff-geoserver", "kartoza", "this host", "the lab runs"):
            self.assertNotIn(marker, page, marker)

    def test_the_band_has_a_stable_anchor(self):
        """The page is linked to from outside, so the section's id is part of its public interface."""
        page = open(os.path.join(ROOT, "site", "index.html")).read()
        self.assertIn('id="coverage"', page)
        self.assertIn('href="#coverage"', page)

    def test_the_ticker_stops_for_reduced_motion(self):
        """A scrolling band that ignores the preference is an accessibility defect, not a flourish."""
        page = open(os.path.join(ROOT, "site", "index.html")).read()
        self.assertIn("prefers-reduced-motion", page)
        self.assertIn("animation:none", page)


if __name__ == "__main__":
    unittest.main()
