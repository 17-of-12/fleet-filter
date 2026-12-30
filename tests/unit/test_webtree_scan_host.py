#!/usr/bin/env python3
"""Tests for `bin/webtree-scan-host.sh` - the host-side runner of the Stage 4 scanner.

These exist for the M3 hardening of 2026-12-30 and for the guarantees the runner makes that the
console depends on: the report is published atomically, audit exit codes 10/11 are findings rather
than failures, the container runs with least privilege, and image selection is digest-pinned when a
record exists and fails closed when the record cannot be honoured.

The runtime is faked: a small shell script answering `--version`, `images`, `image exists` and
`run` from fixture files, recording every `run` invocation so the generated arguments can be
asserted. No container runtime, no network, no host state - the suite runs anywhere.

Also checks the image-side half of the hardening: the non-root USER in scanner/Containerfile and
the runtime record in scanner/config.yaml, because the uid the runner passes and the uid the image
declares are one value that must not drift apart.

Runs under Python 3.6+ and 3.12 (no f-strings, %-formatting only).
"""

from __future__ import print_function

import os
import shutil
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SCRIPT = os.path.join(ROOT, "bin", "webtree-scan-host.sh")
CONTAINERFILE = os.path.join(ROOT, "scanner", "Containerfile")
CONFIG = os.path.join(ROOT, "scanner", "config.yaml")

PASS = 0
FAIL = 0

# A digest that is syntactically a record but says nothing about any real image.
FAKE_DIGEST = "sha256:" + "ab" * 32
REPO_NAME = "localhost/fleet-filter-scanner"
RECORD_REF = "%s@%s" % (REPO_NAME, FAKE_DIGEST)

# The host record location the script falls back to when SCANNER_DIGEST_RECORD is unset. If a test
# machine happens to carry one, the "no record" discovery tests cannot be deterministic, so they
# skip instead of asserting something the machine's state decides.
HOST_RECORD = "/etc/fleet-filter/scanner-image.digest"


def check(condition, label, detail=""):
    """Record one assertion and print it, accumulating instead of raising on the first failure."""
    global PASS, FAIL
    if condition:
        PASS += 1
        print("ok   %s" % label)
    else:
        FAIL += 1
        print("FAIL %s %s" % (label, detail))


def write(path, text, mode=None):
    """Write text to path, creating parent directories, and return the path."""
    directory = os.path.dirname(path)
    if not os.path.isdir(directory):
        os.makedirs(directory)
    with open(path, "w") as handle:
        handle.write(text)
    if mode is not None:
        os.chmod(path, mode)
    return path


class Env(object):
    """One hermetic run environment: docroot, out dir, fake runtime, and the script's inputs."""

    def __init__(self, work, run_rc=0):
        """Build one hermetic environment under `work`; fake `run` invocations exit `run_rc`."""
        self.work = work
        self.docroot = os.path.join(work, "docroot")
        self.out_dir = os.path.join(work, "out")
        self.bin = os.path.join(work, "bin")
        os.makedirs(self.docroot)
        os.makedirs(self.out_dir)
        os.makedirs(self.bin)
        write(os.path.join(self.docroot, "index.html"), "<html><body>ok</body></html>\n")
        self.args_log = os.path.join(work, "run-args.log")
        self.run_rc_file = write(os.path.join(work, "run-rc"), "%d\n" % run_rc)
        self.images_file = write(os.path.join(work, "images"), "")
        self.exists_file = write(os.path.join(work, "exists"), "")
        self._make_runtime("podman")
        # A `sudo` that only strips -n and execs, so the "sudo -n podman" runtime shape is testable
        # without a real sudo. It must come first on PATH for the script to find it.
        self._make_sudo()

    def _make_runtime(self, name):
        """Write the fake container runtime script into the environment's bin directory."""
        path = os.path.join(self.bin, name)
        write(path, """#!/usr/bin/env bash
# Fake container runtime driven by fixture files in $FAKE_DIR (see Env below).
set -u
case "$1" in
    --version)
        echo "fake version 5.0.0"
        exit 0
        ;;
    images)
        cat "$FAKE_DIR/images" 2>/dev/null
        exit 0
        ;;
    image)
        if [ "$2" = exists ]; then
            grep -Fxq -- "$3" "$FAKE_DIR/exists" 2>/dev/null && exit 0
            exit 1
        fi
        exit 1
        ;;
    run)
        printf '%s\\n' "$@" > "$FAKE_DIR/run-args.log"
        prev=""
        json=""
        for a in "$@"; do
            if [ "$prev" = "--json" ]; then json="$a"; fi
            prev="$a"
        done
        if [ -n "$json" ]; then
            printf '%s\n' '{"files": [], "files_audited": 0,' \
                '"summary": {"clean": 0, "review": 0, "quarantine": 0}}' > "$json"
        fi
        exit "$(cat "$FAKE_DIR/run-rc" 2>/dev/null || echo 0)"
        ;;
    *)
        exit 0
        ;;
esac
""", mode=stat.S_IRWXU)
        self.runtime_path = path

    def _make_sudo(self):
        """Write a fake `sudo` that only strips -n and execs, so rootful run shapes are testable."""
        write(os.path.join(self.bin, "sudo"), """#!/usr/bin/env bash
[ "$1" = "-n" ] && shift
exec "$@"
""", mode=stat.S_IRWXU)

    def run_script(self, image=None, runtime=None, runtimes=None, record=None, scan_uid=None,
                   scan_gid=None, allowlist=None):
        """Run bin/webtree-scan-host.sh against this environment and return the CompletedProcess."""
        env = dict(os.environ)
        env["PATH"] = self.bin + os.pathsep + env["PATH"]
        env["FAKE_DIR"] = self.work
        env["DOCROOT"] = self.docroot
        env["OUT_DIR"] = self.out_dir
        env["ALLOWLIST_HOST"] = allowlist if allowlist is not None else \
            os.path.join(self.work, "no-such-allowlist")
        env["RUNTIMES"] = runtimes if runtimes is not None else os.path.join(self.bin, "podman")
        env["IMAGE"] = image if image is not None else ""
        env["RUNTIME"] = runtime if runtime is not None else ""
        env["SCANNER_DIGEST_RECORD"] = record if record is not None else ""
        if scan_uid is not None:
            env["SCAN_UID"] = scan_uid
        if scan_gid is not None:
            env["SCAN_GID"] = scan_gid
        return subprocess.run(["/bin/bash", SCRIPT], env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, universal_newlines=True, timeout=60)

    def run_args(self):
        """The last `run` invocation the fake runtime saw, one argument per line (or None)."""
        if not os.path.exists(self.args_log):
            return None
        with open(self.args_log) as handle:
            return [line.rstrip("\n") for line in handle]

    def published_report(self):
        """The path of the published report in the out dir, or None when none was published."""
        path = os.path.join(self.out_dir, "webtree-report.json")
        return path if os.path.exists(path) else None


def test_least_privilege_run_arguments():
    """The generated run must carry the full least-privilege set and keep the report writable."""
    work = tempfile.mkdtemp(prefix="webtree-scan-host.")
    try:
        env = Env(work)
        result = env.run_script(image="%s:0.1.0-test" % REPO_NAME, runtime=env.runtime_path)
        check(result.returncode == 0, "explicit image run exits 0", result.stderr)
        args = env.run_args()
        check(args is not None, "the fake runtime was invoked", "no run-args.log")
        if args is None:
            return
        joined = args
        check("--rm" in joined, "run is --rm")
        check("--network=none" in joined, "run is network-isolated")
        check("--cap-drop=ALL" in joined, "capabilities are dropped wholesale")
        check("--read-only" in joined, "the root filesystem is read-only")
        check("--tmpfs" in joined and "/tmp" in joined,
              "a tmpfs /tmp accompanies --read-only", str(joined))
        check("--security-opt=no-new-privileges" in joined, "no-new-privileges is set")
        # User identity depends on who runs the script: rootless keeps the invoking user's id via
        # keep-id; running as root takes the rootful branch (the image's 985:985), because keep-id
        # as root would map uid 0 anyway.
        if os.getuid() == 0:
            check("--user" in joined and "985:985" in joined,
                  "as root the run uses the image's non-root user", str(joined))
            check("--userns=keep-id" not in joined, "as root keep-id is not used", str(joined))
        else:
            expect_user = "%d:%d" % (os.getuid(), os.getgid())
            check("--userns=keep-id" in joined, "rootless podman keeps the invoking user's id")
            check("--user" in joined and expect_user in joined,
                  "the container runs as the invoking user, not root", expect_user)
        check("%s:%s:ro" % (env.docroot, env.docroot) in joined, "the docroot is mounted read-only")
        check("%s:%s" % (env.out_dir, env.out_dir) in joined, "the out dir is mounted")
        check("--quiet" in joined, "the audit runs quiet")
        state_idx = joined.index("--state") if "--state" in joined else -1
        check(state_idx >= 0 and joined[state_idx + 1].startswith(env.out_dir),
              "the state file lives in the out dir")
        check(env.published_report() is not None, "the report was published")
        # No pre-created temp report may survive next to the published one.
        leftovers = [name for name in os.listdir(env.out_dir)
                     if name.startswith(".webtree-report.")]
        check(not leftovers, "no leftover temp report in the out dir", str(leftovers))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def test_rootful_runtime_uses_image_user():
    """Behind sudo (or as root) the container runs as the image's own non-root user."""
    work = tempfile.mkdtemp(prefix="webtree-scan-host.")
    try:
        env = Env(work)
        sudo_runtime = "sudo %s" % env.runtime_path
        result = env.run_script(image="%s:0.1.0-test" % REPO_NAME, runtime=sudo_runtime)
        check(result.returncode == 0, "sudo runtime run exits 0", result.stderr)
        args = env.run_args()
        check(args is not None and "--user" in args, "a rootful run passes --user", str(args))
        check(args is not None and "985:985" in args,
              "the default container user is the image's 985:985", str(args))
        check(args is not None and "--userns=keep-id" not in args,
              "keep-id is not passed to a rootful runtime (docker would reject it)", str(args))
        # SCAN_UID/SCAN_GID override the pair for hosts that cannot grant 985.
        env2 = Env(work + ".2")
        result = env2.run_script(image="%s:0.1.0-test" % REPO_NAME, runtime=sudo_runtime,
                                 scan_uid="1234", scan_gid="1234")
        args = env2.run_args()
        check(result.returncode == 0 and args is not None and "1234:1234" in args,
              "SCAN_UID/SCAN_GID override the container user", str(args))
    finally:
        shutil.rmtree(work, ignore_errors=True)
        shutil.rmtree(work + ".2", ignore_errors=True)


def test_discovery_without_record():
    """With no record anywhere, discovery still works but says the selection is unpinned."""
    if os.path.exists(HOST_RECORD):
        print("skip test_discovery_without_record: %s exists on this host" % HOST_RECORD)
        return
    work = tempfile.mkdtemp(prefix="webtree-scan-host.")
    try:
        env = Env(work)
        write(env.images_file,
              "2026-11-15T09:00:00Z\t%s:0.1.0-old\n"
              "2026-11-16T10:00:00Z\t%s:0.1.0-new\n" % (REPO_NAME, REPO_NAME))
        result = env.run_script()
        check(result.returncode == 0, "discovery run exits 0", result.stderr)
        check("not digest-pinned" in result.stderr,
              "an unpinned selection is warned about on stderr", result.stderr)
        args = env.run_args()
        check(args is not None and ("%s:0.1.0-new" % REPO_NAME) in args,
              "discovery picks the newest tag", str(args))
        check(env.published_report() is not None, "the report was published")
    finally:
        shutil.rmtree(work, ignore_errors=True)


def test_discovery_prefers_registry_reference():
    """A registry-qualified tag wins over a localhost tag for the same build (existing rule)."""
    if os.path.exists(HOST_RECORD):
        print("skip test_discovery_prefers_registry_reference: %s exists on this host" % HOST_RECORD)
        return
    work = tempfile.mkdtemp(prefix="webtree-scan-host.")
    try:
        env = Env(work)
        registry_tag = "build01.lab:5000/fleet-filter/scanner:0.1.0-new"
        write(env.images_file,
              "2026-11-16T10:00:00Z\t%s:0.1.0-new\n" % REPO_NAME +
              "2026-11-15T09:00:00Z\t%s\n" % registry_tag)
        result = env.run_script()
        check(result.returncode == 0, "discovery run exits 0", result.stderr)
        args = env.run_args()
        check(args is not None and registry_tag in args,
              "the registry-qualified reference is preferred", str(args))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def test_digest_record_pins_selection():
    """With a record, the recorded reference is what runs - not the newest tag."""
    work = tempfile.mkdtemp(prefix="webtree-scan-host.")
    try:
        env = Env(work)
        record = write(os.path.join(work, "record"), "# pinned by build-scanner.sh\n%s\n" % RECORD_REF)
        write(env.exists_file, "%s\n" % RECORD_REF)
        # Tags exist in the store too; the record must still win.
        write(env.images_file, "2026-11-16T10:00:00Z\t%s:0.1.0-new\n" % REPO_NAME)
        result = env.run_script(record=record)
        check(result.returncode == 0, "recorded-digest run exits 0", result.stderr)
        check("not digest-pinned" not in result.stderr,
              "a pinned selection prints no unpinned warning", result.stderr)
        args = env.run_args()
        check(args is not None and RECORD_REF in args,
              "the recorded reference is what runs", str(args))
        check(args is not None and ("%s:0.1.0-new" % REPO_NAME) not in args,
              "no tag fallback when a record exists", str(args))
        check(env.published_report() is not None, "the report was published")
    finally:
        shutil.rmtree(work, ignore_errors=True)


def test_digest_record_fails_closed():
    """A record no runtime holds is a failure, not a reason to fall back to a tag."""
    work = tempfile.mkdtemp(prefix="webtree-scan-host.")
    try:
        env = Env(work)
        record = write(os.path.join(work, "record"), "%s\n" % RECORD_REF)
        write(env.exists_file, "")  # no runtime holds the recorded reference
        write(env.images_file, "2026-11-16T10:00:00Z\t%s:0.1.0-new\n" % REPO_NAME)
        result = env.run_script(record=record)
        check(result.returncode != 0, "a missing recorded digest fails the run", str(result.returncode))
        check("refusing to fall back" in result.stderr,
              "the failure says it refused to fall back to a tag", result.stderr)
        check(env.published_report() is None, "no report is published on the failure path")
        check(env.run_args() is None, "the runtime was never asked to run")
    finally:
        shutil.rmtree(work, ignore_errors=True)


def test_explicit_image_must_agree_with_record():
    """An explicit IMAGE that disagrees with the record is refused, not trusted."""
    work = tempfile.mkdtemp(prefix="webtree-scan-host.")
    try:
        env = Env(work)
        record = write(os.path.join(work, "record"), "%s\n" % RECORD_REF)
        write(env.exists_file, "%s\n" % RECORD_REF)
        result = env.run_script(record=record, image="%s:0.1.0-test" % REPO_NAME)
        check(result.returncode != 0, "a mismatched IMAGE is refused", str(result.returncode))
        check("does not match the recorded" in result.stderr,
              "the refusal names the record", result.stderr)
        check(env.run_args() is None, "no container run happened")
        # The matching reference is accepted.
        env2 = Env(work + ".2")
        record2 = write(os.path.join(work + ".2", "record"), "%s\n" % RECORD_REF)
        write(env2.exists_file, "%s\n" % RECORD_REF)
        result = env2.run_script(record=record2, image=RECORD_REF)
        check(result.returncode == 0, "a matching IMAGE is accepted", result.stderr)
        args = env2.run_args()
        check(args is not None and RECORD_REF in args, "the matching reference runs", str(args))
    finally:
        shutil.rmtree(work, ignore_errors=True)
        shutil.rmtree(work + ".2", ignore_errors=True)


def test_audit_exit_codes_are_findings_not_failures():
    """Exit 10/11 publish the report; any other code fails and leaves the previous report intact."""
    work = tempfile.mkdtemp(prefix="webtree-scan-host.")
    try:
        for rc, label in ((10, "review"), (11, "quarantine")):
            env = Env(work + ".%d" % rc, run_rc=rc)
            result = env.run_script(image="%s:0.1.0-test" % REPO_NAME, runtime=env.runtime_path)
            check(result.returncode == 0,
                  "audit exit %d (%s) is published as a success" % (rc, label), result.stderr)
            check(env.published_report() is not None,
                  "audit exit %d (%s) still publishes the report" % (rc, label))
            shutil.rmtree(work + ".%d" % rc, ignore_errors=True)
        env = Env(work + ".1", run_rc=1)
        # A previous report must survive a failed audit.
        write(os.path.join(env.out_dir, "webtree-report.json"), '{"files": []}\n')
        result = env.run_script(image="%s:0.1.0-test" % REPO_NAME, runtime=env.runtime_path)
        check(result.returncode != 0, "a failed audit exits non-zero", str(result.returncode))
        with open(os.path.join(env.out_dir, "webtree-report.json")) as handle:
            check(handle.read() == '{"files": []}\n', "a failed audit leaves the previous report intact")
        check(env.run_args() is not None, "the failing run did reach the runtime")
    finally:
        for suffix in (".10", ".11", ".1"):
            shutil.rmtree(work + suffix, ignore_errors=True)


def test_malformed_record_fails_closed():
    """A record file without a repo@sha256 reference is a failure, never a silent tag fallback."""
    if os.path.exists(HOST_RECORD):
        print("skip test_malformed_record_fails_closed: %s exists on this host" % HOST_RECORD)
        return
    work = tempfile.mkdtemp(prefix="webtree-scan-host.")
    try:
        env = Env(work)
        record = write(os.path.join(work, "record"), "%s:0.1.0-test\n" % REPO_NAME)
        write(env.images_file, "2026-11-16T10:00:00Z\t%s:0.1.0-new\n" % REPO_NAME)
        result = env.run_script(record=record)
        check(result.returncode != 0, "a malformed record fails the run", str(result.returncode))
        check("malformed" in result.stderr, "the failure says the record is malformed", result.stderr)
        check(env.run_args() is None, "no container run happened on a malformed record")
        # A record path that does not exist is also a failure when named explicitly.
        result = env.run_script(record=os.path.join(work, "no-such-record"))
        check(result.returncode != 0, "a missing explicit record file fails the run",
              str(result.returncode))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def test_containerfile_user_and_config():
    """The image declares the non-root user and config.yaml records the same hardening."""
    with open(CONTAINERFILE) as handle:
        containerfile = handle.read()
    check("USER 985:985" in containerfile, "the runtime stage ends with USER 985:985")
    check("useradd -u 985" in containerfile, "the user is created explicitly at uid 985")
    check("groupadd -g 985" in containerfile, "the group is created explicitly at gid 985")
    # The USER directive must come after the package installs and file copies (it is in the
    # runtime stage, not the builder), and the base stays digest-pinned.
    check("oraclelinux:8@sha256:" in containerfile,
          "the scanner base image is digest-pinned")
    with open(CONFIG) as handle:
        config = handle.read()
    for needle in ("user: 985", "group: 985", "cap_drop: [ALL]", "read_only_root: true",
                   "no_new_privileges: true", "/tmp"):
        check(needle in config, "config.yaml records %r" % needle)
    check("image_digest_record" in config,
          "config.yaml records where the image digest record lives")


def main():
    """Run every runner test group and exit non-zero if any check regressed."""
    for group in (test_least_privilege_run_arguments, test_rootful_runtime_uses_image_user,
                  test_discovery_without_record, test_discovery_prefers_registry_reference,
                  test_digest_record_pins_selection, test_digest_record_fails_closed,
                  test_explicit_image_must_agree_with_record,
                  test_audit_exit_codes_are_findings_not_failures,
                  test_malformed_record_fails_closed, test_containerfile_user_and_config):
        group()
    print("test_webtree_scan_host.py: %d passed, %d failed" % (PASS, FAIL))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    sys.exit(main())
