#!/usr/bin/env python3
"""Write ``session-probes.json`` from the store entry, so the two cannot drift again.

Purpose
-------
``bin/lab-session.py`` records a live session from a **per-lane probe matrix** (``--probes``), and
for this lane that matrix was hand-written. When the store entry was rebuilt from the generator
(friction-159: the entry shipped ``img``/``svg`` payloads the page never executes while the
generator and the fixtures had moved to ``details``/``video``/``script``), the matrix kept the
retired strings and no check noticed - a second copy of the same claim, maintained by hand. This
script makes the matrix a derived file.

Rules
-----
* ``signature`` - every string in both variants' ``tests.positive``, the paths this entry claims to
  match. Sent from their own source address because quarantine is keyed on the source, so a claim
  filed for the matrix cannot be confused with one the operator's browser would file.
* ``negative`` - every string in both variants' ``tests.negative`` that is not already a positive of
  the other variant (``/status`` is a positive of ``fpm_status_surface`` and a negative of
  ``pool_script_markup_in_query``; a request cannot be both in one session, so the positive wins and
  the duplicate is dropped). These are the row the control is proved on: the entry must let them
  through to the pool.
* ``benign`` - ordinary paths no variant claims, so the session also shows the gateway proxying
  normal traffic rather than answering everything.
"""

import importlib.util
import json
import os
import sys

LANE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(LANE))

# The three client sources, one per group, for the reason in bin/lab-session.py's docstring:
# quarantine is per source, so mixing groups on one address hides which claim came from where.
SOURCES = {
    "signature": ("127.0.0.4", "curl/8.18.0"),
    "negative": ("127.0.0.5", "curl/8.18.0"),
    "benign": ("127.0.0.6", "Mozilla/5.0 (X11; Linux x86_64)"),
}
BENIGN_PATHS = ("/favicon.ico", "/robots.txt")


def store_entry():
    """The store entry for this CVE, from the lane's own generator (not from the store file)."""
    spec = importlib.util.spec_from_file_location("gen", os.path.join(LANE, "gen_store_entry.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    entry = module.store_entry()
    if entry is None:
        raise SystemExit("gen_session_probes: gen_store_entry.py returned no entry")
    return entry


def build(entry):
    """Build the probe list from the entry's declared fixtures."""
    variants = entry["variants"]
    if isinstance(variants, dict):
        variants = [dict(v, name=name) for name, v in variants.items()]
    probes = []
    for variant in variants:
        tier = variant["tier"]
        tier = "/".join(str(t) for t in tier) if isinstance(tier, (list, tuple)) else str(tier)
        for path in variant["tests"]["positive"]:
            group, (source, ua) = "signature", SOURCES["signature"]
            probes.append({
                "group": group,
                "method": "GET",
                "note": "CVE-2026-150387 %s (tier %s), a declared positive fixture; through the "
                        "gateway the same request is answered from the signature instead of reaching "
                        "the pool (the pool's own answer for this string is in lab/fpm-150387/probes/)"
                        % (variant["name"], tier),
                "path": path,
                "source": source,
                "ua": ua,
            })
    declared = {p["path"] for p in probes}
    for variant in variants:
        for path in variant["tests"]["negative"]:
            if path in declared:
                continue
            declared.add(path)
            group, (source, ua) = "negative", SOURCES["negative"]
            probes.append({
                "group": group,
                "method": "GET",
                "note": "CVE-2026-150387 %s tests.negative: the entry declares this shape and does "
                        "not match it, so this is what the pool still serves" % variant["name"],
                "path": path,
                "source": source,
                "ua": ua,
            })
    for path in BENIGN_PATHS:
        if path in declared:
            continue
        declared.add(path)
        group, (source, ua) = "benign", SOURCES["benign"]
        probes.append({
            "group": group,
            "method": "GET",
            "note": "a normal path on the lab front end: no signature in the store claims it, so the "
                    "origin answers and the response carries X-Lab-App/X-Lab-PHP - the control that "
                    "shows the entry is not answering everything",
            "path": path,
            "source": source,
            "ua": ua,
        })
    return probes


def main(argv=None):
    """Print or write the matrix."""
    args = sys.argv[1:]
    probes = build(store_entry())
    text = json.dumps(probes, indent=2, sort_keys=True) + "\n"
    if "--check-sync" in args:
        path = os.path.join(LANE, "session-probes.json")
        try:
            with open(path) as handle:
                current = handle.read()
        except OSError:
            current = ""
        if current.rstrip("\n") != text.rstrip("\n"):
            print("DRIFT: %s does not match what gen_session_probes.py builds from the entry" % path)
            return 1
        print("in sync: %s (%d probes)" % (path, len(probes)))
        return 0
    if "--write" in args:
        with open(os.path.join(LANE, "session-probes.json"), "w") as handle:
            handle.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
