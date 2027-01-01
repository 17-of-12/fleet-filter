#!/usr/bin/env python3
"""Check the session recorder's two published outputs: the tally it prints and the request it sends.

Purpose
-------
`bin/lab-session.py` is the only place a live experiment gets written down, and its closing line is the
number a reader quotes. Friction-25 is the second time that number was wrong in the same direction: the
session printed `claims spooled: 0` while its own `spool/` directory and `drain.log` held the 13 claims
the run had filed, because the counter counted the live spool *after* the session's own drain had moved
those claims out of it. Two runbooks argued about the discrepancy (CVE-2026-87887, CVE-2026-136716)
before anything was tested, so this file tests it.

What is pinned here
-------------------
* `snapshot_spool()` reports both the queue and the record: the claims this call copied, and every claim
  the session directory now holds. A drained spool still reports the claims it used to hold, and a
  missing spool does not erase the record.
* the printed tally and `session.json` are produced by one function, so the console and the manifest
  cannot disagree - the exact thing the two reports had to explain away by hand.
* the old `claims_in_spool` key survives with its old meaning, so a session recorded before the fix is
  still comparable, and the ambiguous `claims spooled:` line is gone from the script.
* `curl_argv` honours a probe's `protocol`: h2c on a cleartext URL is sent with
  `--http2-prior-knowledge`, HTTP/1.1 (and any TLS URL) is not, and the record carries
  `request_protocol` next to the negotiated `http_version` - the CVE-2026-145705 case where an h2c
  probe was recorded as `http_version: 1.1`.
* `victim_log_source()` reads `--no-victim-log`, and both the recording and the replay path take their
  victim from it - friction-151, a flag that was parsed and never read, so a session of a target with no
  readable log stored ssh's error text as the log and reported every proxied row as a mismatch. The
  same class pins `wire_check()`'s three answers (served, answered inline, absent) and the empty-log
  answer, and pins the docstring's `--victim` example against the path the repo actually uses.
* the command line the runbooks print is the command line the script accepts: `--probe-file` and
  `--victims` parse to the same destinations as `--probes` and `--victim`, `--containers` is refused
  because the script has never taken it, and `session.json` says which probe list its rows came from -
  friction-155, a lane whose first recording attempt died in argparse and whose retry, with the probes
  argument dropped, recorded the built-in matrix and looked full (the `ArgumentNames` class).
* unset state paths come from the policy being recorded against: `--spool`/`--map` are read out of
  `[spool] dir`/`[quarantine] map` and the gateway log is the policy's sibling - `var/lab-gw/*`
  defaults recorded a deployed `var/deploy` session against a spool that was not there and still
  exited 0 (the `StatePaths` class, friction-215).

Runs under Python 3.6+ with no third-party modules; the module is loaded by path because its file name
carries a hyphen.
"""

import argparse
import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load():
    """Import bin/lab-session.py by path so its functions are called rather than quoted."""
    spec = importlib.util.spec_from_file_location("lab_session", os.path.join(ROOT, "bin", "lab-session.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


LAB = load()


def write_spool(path, names, stray=True):
    """Create a spool directory holding one claim file per name, plus a non-claim file to be ignored."""
    os.makedirs(path, exist_ok=True)
    for name in names:
        with open(os.path.join(path, name), "w") as handle:
            json.dump({"claim": name}, handle)
    if stray:
        with open(os.path.join(path, "gateway.pid"), "w") as handle:
            handle.write("12345\n")
    return path


def session_dir_with_spool(*names):
    """A session directory whose spool/ already holds the given claim names."""
    session = tempfile.mkdtemp()
    os.makedirs(os.path.join(session, "spool"), exist_ok=True)
    for name in names:
        with open(os.path.join(session, "spool", name), "w") as handle:
            json.dump({"claim": name}, handle)
    return session


def row(seq, group, wire_ok=None):
    """One recorded request row, in the shape main() writes into requests.jsonl."""
    return {"seq": seq, "group": group, "source": "127.0.0.1", "method": "GET", "path": "/",
            "status": "200", "time_total_s": "0.012591", "size_download": 10, "deception": "",
            "wire_ok": wire_ok}


class SnapshotSpool(unittest.TestCase):
    """What one spool snapshot is allowed to claim about the session."""

    def test_a_populated_spool_reports_the_claims_it_copied(self):
        """The straightforward case: two claims and a stray file, and only the claims count."""
        session = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, session, True)
        live = write_spool(os.path.join(session, "live"), ["1796342448-a.json", "1796342468-b.json"])

        snapshot = LAB.snapshot_spool(session, live)

        self.assertEqual(snapshot["copied"], ["1796342448-a.json", "1796342468-b.json"])
        self.assertEqual(snapshot["recorded"], ["1796342448-a.json", "1796342468-b.json"])
        with open(os.path.join(session, "spool", "1796342448-a.json")) as handle:
            self.assertEqual(json.load(handle), {"claim": "1796342448-a.json"})

    def test_a_drained_spool_still_reports_the_claims_it_held(self):
        """The regression itself: the drain moves the claims, and the count used to fall to zero.

        `claims_in_spool` was `len(copied)`, so a session that snapshotted 13 claims before the drain and
        re-snapshotted afterwards reported 0 - the residue of a directory the script itself had emptied.
        """
        session = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, session, True)
        live = write_spool(os.path.join(session, "live"), ["%010d-src-prefix__x%d.json" % (1796342400 + n, n)
                                                           for n in range(13)], stray=False)
        LAB.snapshot_spool(session, live)
        for name in os.listdir(live):  # what drain-spool does to the spool
            os.remove(os.path.join(live, name))

        after = LAB.snapshot_spool(session, live)

        self.assertEqual(after["copied"], [], "the live spool is genuinely empty, and says so")
        self.assertEqual(len(after["recorded"]), 13,
                         "the session still holds all 13; the tally must be 13, not 0")

    def test_a_missing_spool_does_not_erase_the_record(self):
        """With no spool at all, the session's own spool/ is still the answer (the old code said "none")."""
        session = session_dir_with_spool("1795914310-prefix__core_install.php.json")
        live = os.path.join(session, "live-not-here")
        self.assertFalse(os.path.exists(live))

        snapshot = LAB.snapshot_spool(session, live)

        self.assertEqual(snapshot["copied"], [])
        self.assertEqual(snapshot["recorded"], ["1795914310-prefix__core_install.php.json"])


class SessionCounts(unittest.TestCase):
    """The counters session.json carries, and the schema promise to older sessions."""

    def setUp(self):
        """One recorded session: three rows, a drained spool holding 13 claims, one drain."""
        self.rows = [row(1, "signature", True), row(2, "baseline", False), row(3, "after", None)]
        self.spool = {"copied": [], "recorded": ["claim-%02d.json" % n for n in range(13)]}
        self.drains = [{"exit": 0, "output": "13 filed", "map_before": "", "map_after": "127.0.0.1\t1"}]

    def test_claims_recorded_is_the_record_and_claims_in_spool_is_the_residue(self):
        """Two numbers, each named for what it measures, instead of one number named wrongly."""
        counts = LAB.session_counts(self.rows, self.spool, self.drains)

        self.assertEqual(counts["claims_recorded"], 13)
        self.assertEqual(counts["claims_in_spool"], 0)
        self.assertEqual(counts["requests"], 3)
        self.assertEqual(counts["drains"], self.drains)
        self.assertEqual(counts["groups"], ["after", "baseline", "signature"])

    def test_the_key_recorded_before_the_fix_still_carries_its_old_meaning(self):
        """Old sessions must stay comparable: claims_in_spool still means the live spool's contents."""
        populated = {"copied": ["a.json", "b.json"], "recorded": ["a.json", "b.json", "c.json"]}
        counts = LAB.session_counts([row(1, "baseline")], populated, [])

        self.assertEqual(counts["claims_in_spool"], 2, "still the live spool, not the union")
        self.assertEqual(counts["claims_recorded"], 3, "the union is the new, honest number")


class TallyLine(unittest.TestCase):
    """The one line a session ends with, and its agreement with session.json."""

    def setUp(self):
        """Rows, spool and drains identical to the SessionCounts fixture."""
        self.rows = [row(1, "signature", True), row(2, "baseline", False), row(3, "after", None)]
        self.spool = {"copied": [], "recorded": ["claim-%02d.json" % n for n in range(13)]}
        self.drains = [{"exit": 0, "output": "13 filed", "map_before": "", "map_after": "127.0.0.1\t1"}]

    def test_the_line_reports_the_record_and_shows_the_residue(self):
        """Exact output, because this one line is the artifact a human ends up quoting in a report."""
        line = LAB.tally_line(self.rows, self.spool, "two victim lines\nsecond line\n", self.drains)

        self.assertEqual(line, "claims recorded: 13 (spool now holds 0) | victims lines: 2"
                               " | drains: 1 | wire mismatches: [2]")

    def test_the_printed_numbers_are_the_manifest_numbers(self):
        """The complaint was the console contradicting the file; one function now feeds both."""
        line = LAB.tally_line(self.rows, self.spool, "", self.drains)
        counts = LAB.session_counts(self.rows, self.spool, self.drains)
        numbers = [int(match) for match in re.findall(r"(?<![\w.])\d+(?![\w.])", line)][:2]

        self.assertEqual(numbers, [counts["claims_recorded"], counts["claims_in_spool"]])

    def test_the_ambiguous_label_is_gone_and_both_paths_route_through_the_tally(self):
        """`claims spooled: 0` was the sentence that read as a failure; neither path prints it any more."""
        with open(os.path.join(ROOT, "bin", "lab-session.py")) as handle:
            source = handle.read()

        self.assertNotIn("claims spooled: %d", source)
        self.assertIn("print(tally_line(rows, spool, victim_log, drains))", source, "the recording path")
        self.assertIn("print(tally_line(results, spool, victim_log, []))", source, "the replay path")

    def test_a_replay_snapshots_the_spool_after_sending_not_before(self):
        """The replay half of the same bug: counting the spool first could only ever record 0."""
        with open(os.path.join(ROOT, "bin", "lab-session.py")) as handle:
            replay_src = handle.read().split("def replay(args):", 1)[1]

        self.assertLess(replay_src.index("for row in rows:"), replay_src.index("spool = snapshot_spool("),
                        "the snapshot has to follow the requests it is supposed to capture")


class CurlArgv(unittest.TestCase):
    """The curl command line a probe becomes, and the protocol field that decides part of it.

    CVE-2026-145705's probe list declares `"protocol": "h2c"` on the request the signature matches
    (the bug lives in HTTP.sys's HTTP/2 path, so an HTTP/1.1 copy of the same request is the entry's
    declared *negative*). The first deployed session sent it as HTTP/1.1 and recorded
    `"http_version": "1.1"` while describing itself as the h2c probe: `curl_request` built one argv
    for every probe and never read `protocol`. The argv now comes from `curl_argv`, which the tests
    can look at without a gateway in front of them.
    """
    PROBE = {"group": "signature", "source": "127.0.0.3", "method": "GET",
             "path": "/iisstart.png", "ua": "curl/8.12.1",
             "headers": ["Range: bytes=13338-,256-"], "note": "multi_range_h2_get"}

    def argv(self, url, **extra):
        """The argv for PROBE with `extra` merged in, at a throwaway body/header path."""
        probe = dict(self.PROBE)
        probe.update(extra)
        return LAB.curl_argv(url, probe, "/tmp/body", "/tmp/headers")

    @unittest.skipUnless(shutil.which("curl"), "curl is needed to build (and here to name) the command")
    def test_a_cleartext_h2c_probe_is_sent_with_prior_knowledge(self):
        """h2c on http:// needs the flag; without it curl speaks HTTP/1.1 and the row is a different request."""
        self.assertIn("--http2-prior-knowledge", self.argv("http://127.0.0.1:8806", protocol="h2c"))

    def test_an_http11_probe_does_not_carry_the_flag(self):
        """The negative of the same field: the entry's protocol predicate is [h2, h2c], so the
        HTTP/1.1 copy must be sent as HTTP/1.1 or the check proves nothing."""
        self.assertNotIn("--http2-prior-knowledge", self.argv("http://127.0.0.1:8806"))
        self.assertNotIn("--http2-prior-knowledge", self.argv("http://127.0.0.1:8806",
                                                              protocol="http/1.1"))

    def test_an_h2c_probe_on_tls_does_not_carry_the_flag(self):
        """Over TLS the version comes from ALPN, and `--http2-prior-knowledge` there is a different
        negotiation than the one the listener advertises; only the cleartext case uses the flag."""
        self.assertNotIn("--http2-prior-knowledge", self.argv("https://127.0.0.1:8443",
                                                             protocol="h2c"))

    def test_the_refactor_lost_nothing_else(self):
        """`--path-as-is`, the source binding, the extra headers and the URL are the other four
        things the argv is made of; the extraction that made this test possible must not drop them."""
        argv = self.argv("http://127.0.0.1:8806", protocol="h2c", data="id")

        self.assertEqual(argv[:2], ["curl", "-sS"])
        self.assertIn("--path-as-is", argv)
        self.assertEqual(argv[argv.index("-D") + 1], "/tmp/headers")
        self.assertEqual(argv[argv.index("--interface") + 1], "127.0.0.3")
        self.assertIn("Range: bytes=13338-,256-", argv)
        self.assertEqual(argv[argv.index("--data-binary") + 1], "id")
        self.assertEqual(argv[-1], "http://127.0.0.1:8806/iisstart.png")

    def test_a_dict_form_header_is_sent_as_a_name_value_pair(self):
        """Lanes that generate their probe file write `headers` as a JSON object, and iterating an
        object yields its keys: `-H x-halo-api-key` is curl's remove-this-header form, so the request
        left with no key while the recorded note still claimed an authenticated call (PR #220's
        review, finding F1, on CVE-2026-160777's deploy session). The object is converted now; the
        list form stays covered by test_the_refactor_lost_nothing_else."""
        argv = self.argv("http://127.0.0.1:8806",
                         headers={"x-halo-api-key": "b7d9f4c2-31ae-4e58-9c6d-2f8a51e0c3b7"})

        self.assertIn("x-halo-api-key: b7d9f4c2-31ae-4e58-9c6d-2f8a51e0c3b7", argv)
        self.assertNotIn("x-halo-api-key", argv, "the bare key is what dropped the header")

    @unittest.skipUnless(shutil.which("curl"), "curl_request runs curl")
    def test_the_row_records_the_protocol_that_was_asked_for(self):
        """The row must say what it sent, not only what curl negotiated: a refused or downgraded
        request used to be indistinguishable from one sent at the wrong version. Proven against a
        closed port so the assertion is about the record, not about a server being up."""
        workdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, workdir, True)
        probe = dict(self.PROBE, protocol="h2c")

        record = LAB.curl_request("http://127.0.0.1:1", probe, workdir, 1)

        self.assertEqual(record["request_protocol"], "h2c")
        self.assertNotEqual(record["http_version"], "2", "nothing answered, so curl negotiated nothing")


class VictimLog(unittest.TestCase):
    """Which log a session reads, and what an unreadable read is allowed to become.

    Friction-151, from the first CVE-2026-131524 session. It was recorded with
    `--victim ff-apache02:8138 --no-victim-log` - the `host:port` form `lab/manifest.json` uses, on a
    victim whose access log lives in a container - and the flag changed nothing: the fetch was keyed off
    `--victim` alone. ssh failed to resolve `ff-apache02`, `victim_log_tail` returned
    `log read failed: ssh: Could not resolve hostname ff-apache02`, and any non-empty string is a log as
    far as `wire_check()` is concerned. That string holds no request, so every proxied row was marked
    `proxied but absent from the victim log` and the session shipped `wire mismatches: [6, 7, 10]` for
    three rows the origin had answered with 200s.
    """

    VICTIM = "operator@10.20.0.226:/var/lib/ff-httpd/2.4.49"

    def setUp(self):
        """Save the module's `run` so each case can replace it and the class can put it back."""
        self.real_run = LAB.run
        self.argvs = []
        self.addCleanup(setattr, LAB, "run", self.real_run)

    def fake_run(self, code, out=b"", err=b""):
        """Install a `run` that records every argv it is handed and returns the scripted result."""
        def runner(argv, **kwargs):
            """Record the command line that was run and answer with the scripted result."""
            self.argvs.append(list(argv))
            return code, out, err

        LAB.run = runner

    def body(self, definition):
        """The source of one top-level function, so a call site can be asserted without running it."""
        with open(os.path.join(ROOT, "bin", "lab-session.py")) as handle:
            text = handle.read()
        return text.split(definition, 1)[1].split("\ndef ", 1)[0]

    def test_the_flag_decides_whether_there_is_a_log_to_read(self):
        """The flag used to be parsed and ignored; now it wins over `--victim`, which is its whole use."""
        cases = (
            ({"victim": self.VICTIM, "no_victim_log": False}, self.VICTIM, "a victim and no flag"),
            ({"victim": self.VICTIM, "no_victim_log": True}, "", "a victim plus --no-victim-log"),
            ({"victim": "ff-apache02:8138", "no_victim_log": True}, "", "the manifest's host:port form"),
            ({"victim": "", "no_victim_log": False}, "", "neither one given"),
        )
        for namespace, expected, what in cases:
            self.assertEqual(LAB.victim_log_source(argparse.Namespace(**namespace)), expected, what)

    def test_a_failed_ssh_leaves_the_log_empty_instead_of_becoming_the_log(self):
        """Replay the exact ssh failure the CVE-2026-131524 session hit: the log must end up empty."""
        self.fake_run(255, b"", b"ssh: Could not resolve hostname ff-apache02")
        reported = io.StringIO()

        with contextlib.redirect_stderr(reported):
            log = LAB.victim_log_tail("ff-apache02:8138", 0)

        self.assertEqual(log, "", "an unreadable log is no log, not a one-line log")
        self.assertIn("Could not resolve hostname ff-apache02", reported.getvalue(),
                      "the reason still reaches the operator, just not as the log body")

    def test_a_successful_read_returns_the_log_and_asks_for_the_recorded_offset(self):
        """The path that does work must keep working: same ssh target, same sliced file, same offset."""
        self.fake_run(0, out=b'10.20.0.226 - - [t] "GET / 200" 4566\n')

        log = LAB.victim_log_tail(self.VICTIM, 4096)

        self.assertEqual(log, '10.20.0.226 - - [t] "GET / 200" 4566\n')
        self.assertEqual(self.argvs[-1][-2], "operator@10.20.0.226")
        self.assertEqual(self.argvs[-1][-1], "sudo -n tail -c +4097 /var/lib/ff-httpd/2.4.49/log/access_log")

    def test_an_unparsable_size_is_offset_zero_and_a_failed_stat_is_still_not_a_log(self):
        """`stat` answering with nothing yields offset 0 (whole log); a failing stat must not fake a body."""
        self.fake_run(0, out=b"")
        self.assertEqual(LAB.victim_log_offset(self.VICTIM), 0)

        self.fake_run(1, out=b"", err=b"sudo: stat: command not found")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(LAB.victim_log_offset(self.VICTIM), 0)
            self.assertEqual(LAB.victim_log_tail(self.VICTIM, 0), "")

    def test_a_session_without_a_victim_log_reports_that_the_check_did_not_run(self):
        """What the flag exists for: every HTTP row reads `no victim log available`, none is a mismatch."""
        rows = [row(6, "exploit"), row(7, "exploit"), row(10, "exploit")]
        rows[2]["method"] = "RAW"

        checked = LAB.wire_check(rows, "")

        for checked_row in checked:
            if checked_row["method"] != "RAW":
                self.assertIsNone(checked_row["wire_ok"], checked_row["path"])
                self.assertEqual(checked_row["wire_note"], "no victim log available", checked_row["path"])
        self.assertNotIn(False, [r.get("wire_ok") for r in checked],
                         "the session that shipped [6, 7, 10] must now ship none")
        self.assertTrue(LAB.tally_line(checked, {"copied": [], "recorded": []}, "", []).
                        endswith("wire mismatches: not run (no victim log)"),
                        "an empty victim log is not a clean wire check: PR #215's stage 2 counted 39 "
                        "rows all wire_ok null while the shipped record said `none`")

    def test_a_log_that_exists_still_answers_served_inline_or_absent(self):
        """The empty-log branch must not swallow the three real answers wire_check is built to give."""
        served = dict(row(1, "baseline"), path="/", deception="")
        inline = dict(row(2, "baseline", None), path="/index.html", deception="generic")
        absent = dict(row(3, "exploit"), path="/wp-json/batch/v1", deception="")
        rows = [served, inline, absent]
        log = '127.0.0.1 - - [t] "GET / 200" 4566 "-"\n'

        checked = LAB.wire_check(rows, log)

        self.assertIs(checked[0]["wire_ok"], True, "a path the origin logged")
        self.assertEqual(checked[0]["wire_targets_seen"], ["/"])
        self.assertIsNone(checked[1]["wire_ok"], "answered inline, so the victim was never contacted")
        self.assertIs(checked[2]["wire_ok"], False, "a proxy the log really does not mention")
        self.assertEqual(checked[2]["wire_note"], "proxied but absent from the victim log")

    def test_both_paths_ask_the_helper_instead_of_reading_args_victim(self):
        """The flag was ignored because both call sites read `--victim` directly; neither may again."""
        for definition in ("def main(argv=None):", "def replay(args):"):
            body = self.body(definition)
            self.assertIn("victim_log_source(args)", body, definition)
            self.assertNotIn("args.victim", body,
                             "%s touches args.victim outside the helper" % definition)
            self.assertNotIn("args.no_victim_log", body, definition)

    def test_the_documented_victim_path_is_the_one_the_repo_actually_uses(self):
        """The example said `/var/lib/lib/ff-httpd/2.4.49`; every victim lives under /var/lib/ff-httpd."""
        with open(os.path.join(ROOT, "bin", "lab-session.py")) as handle:
            source = handle.read()

        self.assertNotIn("/var/lib/lib/", source)
        self.assertIn("--victim operator@10.20.0.226:/var/lib/ff-httpd/2.4.49", source)

    def test_every_probes_file_the_usage_block_documents_exists(self):
        """Every path the usage block documents must ship; a stale one is a command nobody can run
        (friction-141). The block pointed at `lab/apim-139934/session-probes.json`."""
        with open(os.path.join(ROOT, "bin", "lab-session.py")) as handle:
            source = handle.read()

        documented = re.findall(r"--probes (\S+\.json)", source)
        self.assertTrue(documented, "the usage block documents no --probes file at all")
        for path in documented:
            self.assertTrue(os.path.isfile(os.path.join(ROOT, path)),
                            "the usage block documents --probes %s, the repo has no such file" % path)


class ArgumentNames(unittest.TestCase):
    """The flag names the script publishes, and the ones the runbooks were printed with.

    Friction-155, from CVE-2026-128988. `lab/apps/php.md` and the lane notes told the worker to pass
    `--probe-file`, `--victims` and `--containers`; the script defines `--probes` and `--victim` and no
    third container flag, so the first recording attempt ended with::

        $ python3 bin/lab-session.py --name x --probe-file lab/php-128988/session-probes.json
        lab-session.py: error: unrecognized arguments: --probe-file lab/php-128988/session-probes.json
        [exit 2]

    and the retry - which dropped the argument it could not spell - recorded the built-in Apache probe
    matrix instead of the lane's own list, so the session looked complete while saying nothing about the
    variants it was sent to exercise, and nothing in the record could tell the two apart. Two
    separable defects, two pins: the accepted names (`build_parser`), and the provenance the record now
    carries (`probes_source`).
    """

    VICTIM = "operator@10.20.0.226:/var/lib/ff-httpd/2.4.49"
    PROBES = "lab/php-128988/session-probes.json"

    def parse(self, *argv):
        """Parse argv with the script's own parser - the object that raised the error, not a copy of it."""
        return LAB.build_parser().parse_args(list(argv))

    def test_the_runbook_names_reach_the_same_destinations_as_the_canonical_ones(self):
        """`--probe-file`/`--victims` fill `args.probes`/`args.victim`; renaming them would break every
        other doc, so they are aliases and both spellings have to keep working."""
        aliased = self.parse("--name", "x", "--probe-file", self.PROBES, "--victims", self.VICTIM)
        canonical = self.parse("--name", "x", "--probes", self.PROBES, "--victim", self.VICTIM)

        self.assertEqual(aliased.probes, canonical.probes)
        self.assertEqual(aliased.victim, canonical.victim)
        self.assertEqual(aliased.name, canonical.name)

    def test_the_command_the_record_reproduces_parses_at_all(self):
        """The recorded repro, verbatim: it used to exit 2 before it created anything."""
        args = self.parse("--name", "x", "--probe-file", self.PROBES)

        self.assertEqual(args.probes, self.PROBES)
        self.assertEqual(args.url, "https://127.0.0.1:8443", "the other defaults are untouched")
        self.assertFalse(args.drain)

    def test_containers_is_refused_because_the_script_has_never_taken_it(self):
        """`--containers` is not an alias of anything: the manifest reads the victim's containers over
        ssh itself. Pinning the refusal is what stops the name being invented a third time."""
        with contextlib.redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit) as raised:
                self.parse("--name", "x", "--containers", "ff-php-128988-vuln")

        self.assertEqual(raised.exception.code, 2)
        self.assertIn("--containers", err.getvalue())

    def test_probes_source_names_whose_list_the_rows_came_from(self):
        """`--probes ""` used to be indistinguishable from "the defaults" once the session was written."""
        def namespace(**over):
            """A parsed-style namespace with the two fields the helper reads, defaults elsewhere."""
            base = {"replay": "", "probes": ""}
            base.update(over)
            return argparse.Namespace(**base)

        self.assertEqual(LAB.probes_source(namespace()), "built-in matrix")
        self.assertEqual(LAB.probes_source(namespace(probes=self.PROBES)), self.PROBES)
        self.assertEqual(LAB.probes_source(namespace(replay="data/lab/sessions/x")),
                         os.path.abspath("data/lab/sessions/x"),
                         "a replay's rows come from the session it replayed, not from --probes")

    def test_the_manifest_carries_the_provenance_the_console_prints(self):
        """One source for both: the line printed and the `session.json` field are the same value.

        The recording path is the only one that can fall back to the matrix silently, so the fallback is
        asserted here rather than inferred from the source text - `manifest()` reads no live gateway.
        """
        workdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, workdir, True)
        args = self.parse("--name", "provenance-check", "--url", "http://127.0.0.1:1", "--no-victim-log")

        info = LAB.manifest(args, workdir)

        self.assertEqual(info["probes_source"], "built-in matrix")
        self.assertEqual(info["name"], "provenance-check")
        with open(os.path.join(ROOT, "bin", "lab-session.py")) as handle:
            main_body = handle.read().split("def main(argv=None):", 1)[1].split("\ndef ", 1)[0]
        self.assertIn('print("probes: %s" % info["probes_source"])', main_body,
                      "the console has to print the field, not recompose it")


class StatePaths(unittest.TestCase):
    """Which spool, map and gateway log a session reads, when the caller only named a policy.

    Friction-215, from CVE-2026-156441. The recorder hardcoded `var/lab-gw/*` defaults for
    `--spool`, `--map` and `--gateway-log`, but the deploy procedure renders to
    `var/deploy/policy.toml` with `[spool] dir var/deploy/spool`, so the first recording of
    cve-2026-156441-gw-20261224T041402Z printed `claims recorded: 0 (spool now holds 0)` with an
    empty gateway.log while `var/deploy/spool` held the session's 8 claims - and exited 0 either
    way. Only the rerun with the paths spelled out recorded the truth. The policy file is the one
    artifact that names the live spool and map, so `resolve_state()` reads them from it.
    """

    def policy(self, spool_line, map_line, extra=""):
        """A rendered-style policy in a throwaway dir, plus the spool dir it names if it is real."""
        workdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, workdir, True)
        with open(os.path.join(workdir, "policy.toml"), "w") as handle:
            handle.write('[policy]\nversion = "edge-tls-gateway.example.edu"\n\n'
                         '[listener]\nbind = "0.0.0.0:443"\n\n'
                         '[quarantine]\n%s\nmap_ttl = 300\n\n'
                         '[spool]\n%s\nmin_interval = 300\n%s\n' % (map_line, spool_line, extra))
        return os.path.join(workdir, "policy.toml")

    def test_unset_state_paths_come_from_the_policy_being_recorded(self):
        """The defect itself: --policy names a deployment, and the state must follow that file."""
        policy = self.policy('dir = "/srv/deploy/spool"', 'map = "/srv/deploy/quarantine.map"')
        workdir = os.path.dirname(policy)

        args = LAB.resolve_state(LAB.build_parser().parse_args(["--name", "x", "--policy", policy]))

        self.assertEqual(args.spool, "/srv/deploy/spool")
        self.assertEqual(args.map, "/srv/deploy/quarantine.map")
        self.assertEqual(args.gateway_log, os.path.join(workdir, "gateway.log"),
                         "the gateway log is the policy's sibling, the layout var/lab-gw and "
                         "var/deploy both use")

    def test_explicit_flags_still_win_over_the_policy(self):
        """Derivation fills gaps, it does not override: the rerun's spelled-out flags must survive."""
        policy = self.policy('dir = "/srv/deploy/spool"', 'map = "/srv/deploy/quarantine.map"')

        args = LAB.resolve_state(LAB.build_parser().parse_args(
            ["--name", "x", "--policy", policy, "--spool", "/elsewhere/spool",
             "--map", "/elsewhere/.map", "--gateway-log", "/elsewhere/gateway.log"]))

        self.assertEqual((args.spool, args.map, args.gateway_log),
                         ("/elsewhere/spool", "/elsewhere/.map", "/elsewhere/gateway.log"))

    def test_a_relative_policy_value_resolves_against_the_repo_root(self):
        """The renderer writes `dir = "var/deploy/spool"` relative to the repo root; so do we.

        cwd would break the moment the script is invoked by absolute path from outside the repo -
        the call recorded in the friction-215 fix, and the reason the old defaults were absolute.
        """
        policy = self.policy('dir = "var/deploy/spool"', 'map = "var/deploy/quarantine.map"')

        args = LAB.resolve_state(LAB.build_parser().parse_args(["--name", "x", "--policy", policy]))

        self.assertEqual(args.spool, os.path.join(LAB.REPO_ROOT, "var/deploy/spool"))
        self.assertEqual(args.map, os.path.join(LAB.REPO_ROOT, "var/deploy/quarantine.map"))

    def test_a_policy_we_cannot_read_keeps_the_old_var_lab_gw_triplet(self):
        """No policy, no information: the pre-fix defaults, unchanged, and still no crash."""
        missing = os.path.join(tempfile.mkdtemp(), "absent.toml")

        args = LAB.resolve_state(LAB.build_parser().parse_args(["--name", "x", "--policy", missing]))

        self.assertEqual(args.spool, os.path.join(LAB.REPO_ROOT, "var", "lab-gw", "spool"))
        self.assertEqual(args.map, os.path.join(LAB.REPO_ROOT, "var", "lab-gw", "tarpit-ips.map"))
        self.assertEqual(args.gateway_log, os.path.join(LAB.REPO_ROOT, "var", "lab-gw", "gateway.log"))

    def test_table_matters_when_reading_the_policy(self):
        """`[listener] bind` must not answer for `[quarantine] map`; the flat read is table-aware."""
        workdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, workdir, True)
        policy = os.path.join(workdir, "policy.toml")
        with open(policy, "w") as handle:
            handle.write('[quarantine]\nmap = "%s/real.map"\n\n[deception]\nmap = "wrong"\n\n'
                         '[spool]\ndir = "%s/spool"\n' % (workdir, workdir))

        values = LAB.policy_strings(policy)

        self.assertEqual(values[("quarantine", "map")], os.path.join(workdir, "real.map"))
        self.assertEqual(values[("deception", "map")], "wrong")

    def test_main_resolves_state_before_it_records_or_replays(self):
        """Both halves read args.spool/args.map, so the resolver runs before the replay fork."""
        with open(os.path.join(ROOT, "bin", "lab-session.py")) as handle:
            main_body = handle.read().split("def main(argv=None):", 1)[1].split("\ndef ", 1)[0]

        self.assertIn("resolve_state(args)", main_body)
        self.assertLess(main_body.index("resolve_state(args)"), main_body.index("if args.replay:"),
                        "the resolver must run before the replay branch, or a replay gets the unset defaults")

    def test_the_claims_a_session_records_follow_the_policy_spool(self):
        """The end-to-end half of friction-215: 8 claims in the policy's spool, 8 claims recorded.

        Under the old defaults this recorded the (empty) var/lab-gw spool for a session whose real
        spool was var/deploy/spool; the count is now taken from the directory the policy names.
        """
        workdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, workdir, True)
        live = write_spool(os.path.join(workdir, "spool"),
                           ["17980856%d-127.0.0.4%d-prefix__x.json" % (n, n) for n in range(8)],
                           stray=False)
        policy = os.path.join(workdir, "policy.toml")
        with open(policy, "w") as handle:
            handle.write('[quarantine]\nmap = "%s/quarantine.map"\n\n[spool]\ndir = "%s"\n'
                         % (workdir, live))
        session = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, session, True)
        args = LAB.resolve_state(LAB.build_parser().parse_args(["--name", "x", "--policy", policy,
                                                                "--no-victim-log"]))

        snapshot = LAB.snapshot_spool(session, args.spool)
        counts = LAB.session_counts([], snapshot, [])

        self.assertEqual(counts["claims_recorded"], 8)


if __name__ == "__main__":
    unittest.main()
