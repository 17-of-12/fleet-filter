"""Tests for bin/lab-version-check.py, the check that a ledger's victim version is still true.

The defect it pins was found on 2026-12-07: the container recorded as WordPress 6.9.4 had auto-updated
to 7.1.5, which is outside the advisory range, so every "unverified" note in that entry was reasoning
about a victim that no longer existed. The tool reads the version from the running victim over HTTP, so
these tests serve HTTP rather than reach the lab.
"""

import importlib.util
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MODULE_PATH = os.path.join(REPO_ROOT, "bin", "lab-version-check.py")

FRONT_PAGE = """<!DOCTYPE html><html><head>
<script src="http://example.invalid/wp-includes/js/wp-emoji-release.min.js?ver=%s"></script>
</head><body>ok</body></html>"""


def load_module():
    """Import the hyphenated script by path, as the other tests do."""
    spec = importlib.util.spec_from_file_location("lab_version_check", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PlainPage(BaseHTTPRequestHandler):
    """Serve a page with no application version but an Apache Server header."""

    def do_GET(self):
        """Answer with a bare body and a server header naming Apache."""
        body = b"<html><body>no version here</body></html>"
        self.send_response(200)
        self.send_header("Server", "Apache/2.4.69 (Debian)")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        """Keep the test output clean."""


class Victim(BaseHTTPRequestHandler):
    """Serve a WordPress front page whose asset query string names one version."""

    version = "6.9.4"

    def do_GET(self):
        """Answer every path with the fixture page."""
        body = (FRONT_PAGE % self.version).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        """Keep the test output clean."""


class LabVersionCheckTest(unittest.TestCase):
    """The check must find drift, accept a match, and refuse to guess."""

    @classmethod
    def setUpClass(cls):
        """Start one fixture server for the whole class."""
        cls.server = HTTPServer(("127.0.0.1", 0), Victim)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.port = cls.server.server_address[1]
        cls.module = load_module()

    @classmethod
    def tearDownClass(cls):
        """Stop the fixture server."""
        cls.server.shutdown()
        cls.server.server_close()

    def victim(self, version):
        """A victim record pointing at the fixture server with the requested version."""
        return {"ip": "127.0.0.1", "port": self.port, "version": version}

    def test_matching_version_is_ok(self):
        """A victim serving what the manifest records must pass."""
        Victim.version = "6.9.4"
        result = self.module.check("CVE-TEST", self.victim("6.9.4"), timeout=5)
        self.assertEqual(result["verdict"], "ok")
        self.assertEqual(result["live"], "6.9.4")
        self.assertEqual(result["source"], "wordpress")

    def test_auto_updated_victim_is_drift(self):
        """A victim that self-updated past the recorded version must be reported, not accepted."""
        Victim.version = "7.1.5"
        result = self.module.check("CVE-TEST", self.victim("6.9.4"), timeout=5)
        self.assertEqual(result["verdict"], "drift")
        self.assertIn("7.1.5", result["detail"])

    def test_distro_suffix_still_matches(self):
        """A recorded version with an image suffix ("8.4.26-vuln") compares on the numeric part."""
        Victim.version = "8.4.26"
        result = self.module.check("CVE-TEST", self.victim("8.4.26-vuln"), timeout=5)
        self.assertEqual(result["verdict"], "ok")

    def test_a_proxied_php_app_is_not_read_as_apache(self):
        """A Server header belongs to the proxy, not to a PHP or Drupal app behind it."""
        server = HTTPServer(("127.0.0.1", 0), PlainPage)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            victim = {"ip": "127.0.0.1", "port": server.server_address[1], "version": "8.4.26"}
            result = self.module.check("CVE-TEST", victim, timeout=5, title="PHP-FPM FastCGI smuggling")
            self.assertEqual(result["verdict"], "unknown")
            apache = self.module.check("CVE-TEST", victim, timeout=5, title="Apache mod_http2 double free")
            self.assertEqual(apache["verdict"], "drift")
        finally:
            server.shutdown()
            server.server_close()

    def test_unreadable_victim_is_unknown_not_drift(self):
        """An unreachable port must not be reported as drift; it is simply not a measurement."""
        result = self.module.check("CVE-TEST", {"ip": "127.0.0.1", "port": 1, "version": "1.2.3"},
                                   timeout=2)
        self.assertEqual(result["verdict"], "unknown")
        self.assertIn("could not read", result["detail"])

    def test_main_exits_one_on_drift(self):
        """The exit status is the gate: drift must be non-zero so a script stops on it."""
        Victim.version = "7.1.5"
        scratch = tempfile.mkdtemp()
        entry = os.path.join(scratch, "CVE-TEST")
        os.makedirs(entry)
        with open(os.path.join(entry, "manifest.json"), "w") as handle:
            json.dump({"id": "CVE-TEST", "victim": self.victim("6.9.4")}, handle)
        saved = self.module.EXPLOITS
        self.module.EXPLOITS = scratch
        try:
            code = self.module.main(["--only", "CVE-TEST", "--json"])
        finally:
            self.module.EXPLOITS = saved
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
