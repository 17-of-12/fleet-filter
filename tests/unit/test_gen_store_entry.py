#!/usr/bin/env python3
"""Unit tests for lab/panos-0342/gen_store_entry.py - the `--check` that used to print no hash.

Purpose
-------
friction-105. The CVE-2026-0342 ledger entry recorded its store hash as "the hash of the store as
committed, reproducible with `lab/panos-0342/gen_store_entry.py --check`". `--check` computed no hash
at all - it printed `OK: <store> matches ...` and nothing else - so the value the entry carried
(`b2057232...`) could not be checked against anything the command said, and it was the wrong one: the
store the release publishes (`d22384df`) hashes `931193e5...`, and `b2057232` was the working-tree
store the A/B had run against. The wording is corrected in `lab/exploits/CVE-2026-0342/manifest.json`
(corrections[2]); the tooling defect is that a command quoted as the source of a number produced none,
which is this project's most-rated defect class - a documented command that exits 0 having done less
than what the prose says it does.

These checks pin the contract that makes such a citation checkable:

  * `store_sha256()` is the sha256 of the store file's bytes - the same definition
    `bin/render-gateway-detection.py` stamps into every policy it renders as `store_sha256` and the
    same value `bin/lab-session.py` records in `session.json`, so the tools and the ledger cannot
    mean different things by "the store hash";
  * `--check` prints that digest and the rendering's own digest on **both** the passing and the
    failing path, so a refusal still names the store it looked at;
  * `rendered_entry_sha256` is the sha256 of the text the generator renders, and is a different
    number from the store's - hashing one file and hashing one entry are two questions;
  * `FF_STORE` moves the audit to another store file without moving anything else, which is what
    makes the failing path testable without touching the repository's store.

Exit status: 0 = every check passed, 1 = at least one failed, 2 = the generator needs PyYAML this
interpreter does not have (the same answer `tests/unit/test_signatures.py` gives, so an interpreter
without yaml reports the gap instead of passing silently).
"""

import contextlib
import hashlib
import importlib.util
import io
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GENERATOR = os.path.join(ROOT, "lab", "panos-0342", "gen_store_entry.py")
STORE = os.path.join(ROOT, "controller", "signatures", "signatures.yaml")

failures = []
checks = 0


def check(name, condition, detail=""):
    """Record one assertion, accumulating rather than aborting so one run lists every break."""
    global checks
    checks += 1
    if not condition:
        failures.append("%s%s" % (name, ": " + detail if detail else ""))


def load_generator(store=None):
    """Import the generator fresh, optionally pointed at another store through FF_STORE.

    A fresh import per store is required: `STORE` is resolved when the module loads, and `main()`
    reads it from there. The import also renders the two SAML fixtures through `saml/sign.py`, so a
    module that imports at all is a module whose committed fixtures match what the signer produces.
    """
    spec = importlib.util.spec_from_file_location("gen_store_entry_under_test", GENERATOR)
    module = importlib.util.module_from_spec(spec)
    previous = os.environ.get("FF_STORE")
    if store is None:
        os.environ.pop("FF_STORE", None)
    else:
        os.environ["FF_STORE"] = store
    try:
        spec.loader.exec_module(module)
    finally:
        if previous is None:
            os.environ.pop("FF_STORE", None)
        else:
            os.environ["FF_STORE"] = previous
    return module


def run(module, argv):
    """Run one invocation of the generator and return (exit_code, stdout)."""
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        code = module.main(argv)
    return code, buffer.getvalue()


def digest_of(path):
    """The sha256 of a file's bytes, computed here so the test is an outside witness."""
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def main():
    """Run every check and report; the exit status is the verdict."""
    module = load_generator()
    if module.yaml is None:
        print("PyYAML is required (use the project .venv); no checks run on %s" % sys.executable,
              file=sys.stderr)
        return 2

    # 1. The digest function hashes the file's bytes - not the rendering, not a normalised form.
    #    This is the exact confusion friction-105 recorded: a number that was not the published
    #    store's hash was published as though it were.
    with tempfile.TemporaryDirectory() as scratch:
        fake = os.path.join(scratch, "signatures.yaml")
        with open(fake, "w") as handle:
            handle.write("signatures: []\n")
        check("store_sha256(path) hashes the file's bytes",
              module.store_sha256(fake) == hashlib.sha256(b"signatures: []\n").hexdigest(),
              "got %s" % module.store_sha256(fake))

        # 2. FF_STORE really moves the audit, which is what the failing path below depends on.
        moved = load_generator(fake)
        check("FF_STORE moves which store file is audited", moved.STORE == fake,
              "STORE is %s" % moved.STORE)

        # 3. A store without this entry: refused, and still names both digests. A check that only
        #    prints a word on failure is what let an unverifiable hash be quoted in the ledger.
        code, out = run(moved, ["--check"])
        check("a store without the entry exits 1", code == 1, "exit %s" % code)
        check("a refused --check still prints store_sha256",
              ("store_sha256: %s" % digest_of(fake)) in out, out.replace("\n", " | ")[:160])
        check("a refused --check prints the rendering's own digest",
              ("rendered_entry_sha256: %s" % module.entry_sha256(module.render_entry())) in out,
              out.replace("\n", " | ")[:160])

    # 4. The real store: the printed digest is the published one, by an independent route. The
    #    friction-105 evidence was `git show <release>:controller/signatures/signatures.yaml |
    #    sha256sum`, so cross-check with sha256sum when it exists rather than trusting hashlib alone.
    if os.path.isfile(STORE):
        expected = digest_of(STORE)
        code, out = run(module, ["--check"])
        check("the committed store passes --check", code == 0, "exit %s: %s" % (code, out[:160]))
        # 5. The OK line still reads exactly as it did before, so the line a human or a gate greps
        #    for is unchanged; the two digests sit underneath it.
        check("the OK line is unchanged",
              "OK: %s matches panos-0342's rendering of CVE-2026-0342" % STORE in out,
              out.replace("\n", " | ")[:200])
        check("--check prints the store's own sha256", ("store_sha256: %s" % expected) in out,
              "expected %s in %s" % (expected, out.replace("\n", " | ")[:200]))
        check("--check prints a distinct digest for the rendered entry",
              "rendered_entry_sha256: %s" % module.entry_sha256(module.render_entry()) in out
              and module.entry_sha256(module.render_entry()) != expected,
              out.replace("\n", " | ")[:200])
        sha = shutil.which("sha256sum")
        if sha:
            listed = subprocess.run([sha, STORE], capture_output=True, text=True,
                                    timeout=30).stdout.split()[0]
            check("the printed digest is what sha256sum reports for the store", listed == expected,
                  "sha256sum says %s, the tool printed %s" % (listed, expected))
    else:
        check("the committed store exists", False, "%s is missing" % STORE)

    for failure in failures:
        print("FAIL %s" % failure)
    print("%d checks, %d failed" % (checks, len(failures)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
