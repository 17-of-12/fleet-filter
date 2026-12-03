#!/usr/bin/env python3
"""Find ledger entries whose verdict and evidence disagree, before a reader finds them.

The ledger's whole claim is that a verdict is what the evidence shows. Nothing enforced that: the
completion checklist only asked whether a status field was *present*, so an entry could hold two
recorded sessions and a signature and still say `unverified`, and one entry held `blocked` with
nothing behind it at all.

Two kinds of finding, and the difference matters:

  contradiction   a verdict the evidence cannot support - `blocked` with no session, `neutralised`
                  with no session, a manifest with no id or an unknown status. These fail, because a
                  ledger that lies is worse than a ledger with gaps.
  decision        evidence that reports something the verdict does not claim - recorded sessions and a
                  signature under `unverified`. This is not necessarily wrong: the session may have
                  failed to reproduce, and the manifest is supposed to say so. It reports, and it asks
                  for one field that records the judgement, because "unverified" alone does not say
                  whether the work was tried.

Exit codes: 0 clean or decisions only, 1 contradictions, 2 could not read the ledger.

Usage:
    bin/ledger-lint.py               # report
    bin/ledger-lint.py --strict      # decisions fail too (this is what bin/check.sh runs)
"""

import argparse
import json
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEDGER = os.path.join(REPO, "lab", "exploits")
# Imported rather than restated: this list used to be a second copy, and it was missing `unblockable`
# and `pending`, so an entry that honestly recorded "no control exists" failed the gate and stopped
# every release in the queue. One list, one owner.
try:
    import importlib.util as _importlib
    import os as _os
    _spec = _importlib.spec_from_file_location(
        "exploit_regress", _os.path.join(_os.path.dirname(_os.path.abspath(__file__)),
                                         "exploit-regress.py"))
    _regress = _importlib.module_from_spec(_spec)
    _spec.loader.exec_module(_regress)
    STATUSES = tuple(_regress.STATUSES)
except Exception:  # pragma: no cover - the fallback is for a tree missing its sibling
    STATUSES = ("blocked", "neutralized", "unblockable", "unverified", "uncovered", "pending")
# A verdict that claims the control worked needs a run that shows it. These are the ones that can be
# contradicted by absence, because they assert an outcome rather than an intention.
PROVEN = ("blocked", "neutralized")


def entries(root=LEDGER):
    """Every manifest in the ledger, keyed by id, with its path."""
    found = {}
    for name in sorted(os.listdir(root)):
        path = os.path.join(root, name, "manifest.json")
        if os.path.isfile(path):
            found[name] = path
    return found


def problems(entry_id, manifest):
    """Contradictions and decisions for one entry, as (kind, message) pairs."""
    findings = []
    status = manifest.get("status", "")
    # A protocol-layer control is structural: the gateway terminates or refuses the protocol, so there
    # is no signature to point at. Demanding one flagged a legitimate neutralisation as a lie.
    structural = (manifest.get("layer") == "protocol")
    signatures = manifest.get("signatures") or []
    sessions = manifest.get("sessions") or []

    if not manifest.get("id"):
        findings.append(("contradiction", "no id in the manifest"))
    elif manifest["id"] != entry_id:
        findings.append(("contradiction", "id %r does not match its directory %r"
                         % (manifest["id"], entry_id)))
    if status not in STATUSES:
        findings.append(("contradiction", "unknown status %r" % status))

    # A correction is how a claim changes after it was written, and a record that changes without one
    # is indistinguishable from one that was quietly rewritten. Shape only: what the correction says is
    # a person's judgement, whether it is there at all is checkable.
    corrections = manifest.get("corrections")
    if corrections is not None:
        if not isinstance(corrections, list):
            findings.append(("contradiction", "corrections is not a list"))
        else:
            for position, item in enumerate(corrections, 1):
                if not isinstance(item, dict):
                    findings.append(("contradiction", "correction %d is not an object" % position))
                    continue
                missing = [k for k in ("n", "at", "what", "why") if not item.get(k)]
                if missing:
                    findings.append(("contradiction", "correction %d is missing %s"
                                     % (position, ", ".join(missing))))
                elif item.get("n") != position:
                    findings.append(("contradiction", "correction numbered %r where %d was expected"
                                     % (item.get("n"), position)))

    if structural and status in PROVEN and not sessions:
        findings.append(("contradiction", "structural %s with no recorded run - the claim rests on a "
                                          "demonstration, not on the layer" % status))
    if status in PROVEN and not sessions and not structural:
        findings.append(("contradiction", "%s with no recorded session - the verdict claims a run "
                                          "that does not exist" % status))
    if status in PROVEN and not signatures and not structural:
        findings.append(("contradiction", "%s with no signature in the store - nothing refuses "
                                          "the exploit the verdict claims to stop" % status))

    # Evidence under an unverified verdict is a judgement, not an error: the session may have recorded
    # a failure to reproduce, which is exactly what "unverified" is for. It asks for a sentence that
    # says which of the two happened.
    if status == "unverified" and sessions and signatures:
        if not (manifest.get("blocked_by") or manifest.get("unverified_because")):
            findings.append(("decision", "unverified with a signature and %d session(s): say whether "
                                         "the run failed to reproduce it or the verdict was never "
                                         "updated (add unverified_because)" % len(sessions)))
    return findings


def main(argv=None):
    """CLI entry point: lint the ledger and report by kind."""
    parser = argparse.ArgumentParser(description="Ledger verdicts versus their evidence")
    parser.add_argument("--strict", action="store_true", help="treat decisions as failures too")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    root = LEDGER
    if not os.path.isdir(root):
        print("ledger-lint: no ledger at %s" % root)
        return 2

    contradictions, decisions = [], []
    for entry_id, path in entries(root).items():
        try:
            with open(path) as handle:
                manifest = json.load(handle)
        except (OSError, ValueError) as error:
            contradictions.append((entry_id, "cannot read the manifest: %s" % error))
            continue
        if not isinstance(manifest, dict):
            # Valid JSON that is not an object has no fields to lint. Reading it anyway raised
            # AttributeError out of problems() and ended the run with a traceback and no finding - a
            # failing gate whose output names nothing the author can act on.
            contradictions.append((entry_id, "cannot read the manifest: JSON %s, expected an object"
                                   % type(manifest).__name__))
            continue
        for kind, message in problems(entry_id, manifest):
            (contradictions if kind == "contradiction" else decisions).append((entry_id, message))

    if args.json:
        print(json.dumps({"contradictions": contradictions, "decisions": decisions}, indent=2))
    else:
        for name, items in (("contradiction", contradictions), ("decision", decisions)):
            for entry_id, message in items:
                print("%-13s %-18s %s" % (name, entry_id, message))
        print("\n%d contradiction(s), %d decision(s)" % (len(contradictions), len(decisions)))

    if contradictions:
        return 1
    return 1 if (args.strict and decisions) else 0


if __name__ == "__main__":
    sys.exit(main())
