#!/usr/bin/env python3
"""Maintain the persistent catalog-research queue from critical-CVE assessment runs.

The global product catalog answers what kind of software a critical CVE concerns. When the
catalog has no entry, the product key is research work rather than a silent gap. This module
keeps one deduplicated JSON record under the state root so new observations accumulate across
rolling triage windows instead of disappearing when the window moves.

It is deterministic and does not start model sessions. Tiers are `hot` (KEV or EPSS >= 0.1),
`new` (first seen in the current run and not hot), and `backlog` (everything else). A key that a
later catalog edit resolves is marked `resolved`, never deleted.

Usage:
  bin/critical-research-queue.py --assessment run/critical-assess.json --queue state/research-queue.json \\
      --run 2027-01-01T1137 --kev run/raw/kev.json --epss run/raw/epss.csv.gz
  bin/critical-research-queue.py --queue state/research-queue.json --seed history/unknown-products.json
"""

import argparse
import datetime
import json
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEFAULT_CATALOG = REPO / "config" / "product-catalog.yaml"
SCHEMA = 1


def load_assess_module():
    """Load bin/critical-assess.py by path for catalog validation and lookup."""
    path = REPO / "bin" / "critical-assess.py"
    import importlib.util
    spec = importlib.util.spec_from_file_location("critical_assess", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_kev(path):
    """Return the set of CVE ids in a saved KEV JSON document."""
    if not path or not Path(path).is_file():
        return set()
    document = json.loads(Path(path).read_text())
    return {entry.get("cveID") for entry in (document.get("vulnerabilities") or [])
            if entry.get("cveID")}


def load_epss(path):
    """Return `{cve: score}` from a saved EPSS CSV or CSV.gz, or {} when absent."""
    if not path or not Path(path).is_file():
        return {}
    import csv
    import gzip
    raw = Path(path).read_bytes()
    text = gzip.decompress(raw).decode() if raw[:2] == b"\x1f\x8b" else raw.decode()
    scores = {}
    for row in csv.DictReader(line for line in text.splitlines() if not line.startswith("#")):
        try:
            scores[row["cve"]] = float(row["epss"])
        except (KeyError, TypeError, ValueError):
            continue
    return scores


def default_queue_path():
    """Return the configured research-queue path under the fleet-filter state root."""
    explicit = os.environ.get("FLEET_FILTER_RESEARCH_QUEUE")
    if explicit:
        return Path(explicit)
    state = os.environ.get("FLEET_FILTER_STATE") or "/var/lib/fleet-filter"
    return Path(state) / "critical-assess" / "research-queue.json"


def load_queue(path):
    """Load a schema-1 research queue, returning a fresh document when it does not exist."""
    path = Path(path)
    if not path.is_file():
        return {"schema": SCHEMA, "updated_at": None, "entries": {},
                "no_product_key": {"cves": [], "count": 0}}
    document = json.loads(path.read_text())
    if not isinstance(document, dict) or document.get("schema") != SCHEMA:
        raise ValueError("research queue %s is not schema %d" % (path, SCHEMA))
    document.setdefault("entries", {})
    document.setdefault("no_product_key", {"cves": [], "count": 0})
    document.setdefault("updated_at", None)
    return document


def recency_key(cve_id):
    """Stable ordering for CVE ids in stored lists (newest numeric suffix first, then id)."""
    try:
        year, number = cve_id.split("-")[1], int(cve_id.rsplit("-", 1)[1])
        return (-year, -number, cve_id)
    except (IndexError, ValueError):
        return (0, 0, cve_id)


def update_entry(queue, key, cves, kev_ids, epss, cvss, run, now):
    """Upsert one product key's observations into the queue and recompute its tier."""
    entries = queue["entries"]
    entry = entries.get(key) or {
        "key": key, "first_seen": run, "last_seen": run, "cve_count": 0,
        "cves": [], "kev_cves": [], "kev_count": 0, "max_epss": 0.0,
        "max_cvss": 0.0, "tier": "backlog", "status": "open",
    }
    if not entry.get("first_seen"):
        entry["first_seen"] = run
    entry["last_seen"] = run
    merged_cves = list(dict.fromkeys(list(entry.get("cves") or []) + sorted(cves)))
    entry["cves"] = merged_cves[:20]
    entry["cve_count"] = max(int(entry.get("cve_count") or 0), len(merged_cves))
    kev_cves = sorted({cve for cve in merged_cves if cve in kev_ids})
    entry["kev_cves"] = kev_cves[:20]
    entry["kev_count"] = max(int(entry.get("kev_count") or 0), len(kev_cves))
    entry["max_epss"] = round(max(float(entry.get("max_epss") or 0.0),
                                   max((epss.get(cve, 0.0) for cve in cves), default=0.0)), 4)
    entry["max_cvss"] = round(max(float(entry.get("max_cvss") or 0.0), float(cvss or 0.0)), 1)
    if entry["kev_count"] > 0 or entry["max_epss"] >= 0.1 or entry.get("tier") == "hot":
        entry["tier"] = "hot"
    elif entry["first_seen"] == run:
        entry["tier"] = "new"
    else:
        entry["tier"] = "backlog"
    if entry.get("status") == "resolved":
        return entry
    entry["status"] = "open"
    entries[key] = entry
    return entry


def update(queue, assessment, kev_ids, epss, run, now):
    """Apply one assessment run to the research queue."""
    per_key = {}
    per_key_cvss = {}
    no_product = set()
    for row in assessment.get("assessments") or []:
        cve = row.get("cve")
        if not cve:
            continue
        products = row.get("products") or []
        unknown = row.get("unknown_products") or []
        if row.get("disposition") == "research_needed" and not products and not unknown:
            no_product.add(cve)
        for key in unknown:
            per_key.setdefault(key, set()).add(cve)
            try:
                score = float(row.get("cvss") or 0.0)
            except (TypeError, ValueError):
                score = 0.0
            per_key_cvss[key] = max(per_key_cvss.get(key, 0.0), score)
    for key, cves in per_key.items():
        update_entry(queue, key, cves, kev_ids, epss, per_key_cvss.get(key, 0.0), run, now)
    previous = queue.setdefault("no_product_key", {"cves": [], "count": 0})
    cves = list(dict.fromkeys(list(previous.get("cves") or []) + sorted(no_product)))
    queue["no_product_key"] = {"cves": cves[:50], "count": max(int(previous.get("count") or 0),
                                                                   len(cves), len(cves[:50]))}
    queue["updated_at"] = now


def resolve(queue, catalog_path, now):
    """Mark entries resolved when their product key now exists in the catalog."""
    assess = load_assess_module()
    catalog = assess.load_catalog(str(catalog_path))
    for entry in queue.get("entries", {}).values():
        if entry.get("status") == "resolved":
            continue
        if assess.lookup_product(catalog, entry.get("key")) is not None:
            entry["status"] = "resolved"
            entry["resolved_at"] = now
    return queue


def seed(queue, path, now):
    """Import the historical unknown-products document as backlog/hot queue entries."""
    document = json.loads(Path(path).read_text())
    groups = document.get("groups") if isinstance(document, dict) else None
    if not isinstance(groups, list):
        raise ValueError("seed document %s has no groups list" % path)
    label = "seed:%s" % Path(path).name
    for group in groups:
        for variant in (group.get("variants") or []):
            key = variant.get("key")
            if not key:
                continue
            cves = variant.get("cves") or []
            cve_ids = {cve if isinstance(cve, str) else cve.get("cve") for cve in cves}
            cve_ids.discard(None)
            entry = queue["entries"].get(key) or {
                "key": key, "first_seen": label, "last_seen": label, "cve_count": 0,
                "cves": [], "kev_cves": [], "kev_count": 0, "max_epss": 0.0,
                "max_cvss": 0.0, "tier": "backlog", "status": "open",
            }
            entry["last_seen"] = label
            entry["cve_count"] = max(int(entry.get("cve_count") or 0), int(variant.get("cve_count") or 0),
                                     len(cve_ids))
            entry["cves"] = list(dict.fromkeys(list(entry.get("cves") or []) + sorted(cve_ids)))[:20]
            entry["kev_count"] = max(int(entry.get("kev_count") or 0), int(variant.get("kev") or 0))
            entry["max_epss"] = round(max(float(entry.get("max_epss") or 0.0),
                                           float(variant.get("max_epss") or 0.0)), 4)
            entry["max_cvss"] = round(max(float(entry.get("max_cvss") or 0.0),
                                           float(variant.get("max_cvss") or 0.0)), 1)
            if entry["kev_count"] > 0 or entry["max_epss"] >= 0.1:
                entry["tier"] = "hot"
            else:
                entry["tier"] = "backlog"
            queue["entries"][key] = entry
    queue["updated_at"] = now
    return queue


def summarize(queue):
    """Return a short human-readable summary of queue tiers, statuses and top keys."""
    entries = list((queue.get("entries") or {}).values())
    counts = {}
    for entry in entries:
        counts[(entry.get("status", "open"), entry.get("tier", "backlog"))] = (
            counts.get((entry.get("status", "open"), entry.get("tier", "backlog")), 0) + 1)
    lines = ["critical-research-queue: %d key(s): %s" % (
        len(entries), ", ".join("%s/%s=%d" % (s, t, n) for (s, t), n in sorted(counts.items())) or "empty")]
    top = sorted((entry for entry in entries if entry.get("status") == "open"
                  and entry.get("tier") in ("hot", "new")),
                 key=lambda entry: (-int(entry.get("kev_count") or 0),
                                    -float(entry.get("max_epss") or 0.0),
                                    -int(entry.get("cve_count") or 0), entry.get("key", "")))[:10]
    for entry in top:
        lines.append("  %s %s kev=%d epss=%.3f cves=%d" % (
            entry.get("tier"), entry.get("key"), int(entry.get("kev_count") or 0),
            float(entry.get("max_epss") or 0.0), int(entry.get("cve_count") or 0)))
    if queue.get("no_product_key", {}).get("count"):
        lines.append("  no-product-key cves=%d" % queue["no_product_key"]["count"])
    return "\n".join(lines)


def parse_args(argv=None):
    """Parse command-line arguments for the research-queue maintainer."""
    parser = argparse.ArgumentParser(description="Maintain the catalog research queue")
    parser.add_argument("--assessment", help="critical-assess JSON document")
    parser.add_argument("--queue", help="queue JSON path (default from state root)")
    parser.add_argument("--run", default="manual", help="run label (usually triage run id)")
    parser.add_argument("--kev", help="saved KEV JSON for hot-tier scoring")
    parser.add_argument("--epss", help="saved EPSS CSV or CSV.gz")
    parser.add_argument("--catalog", default=str(DEFAULT_CATALOG), help="product catalog to resolve against")
    parser.add_argument("--seed", help="historical unknown-products JSON to seed")
    parser.add_argument("--now", help="ISO timestamp for updated_at")
    return parser.parse_args(argv)


def main(argv=None):
    """Update, resolve and atomically write the research queue."""
    args = parse_args(argv)
    if not args.assessment and not args.seed:
        sys.stderr.write("critical-research-queue: give --assessment and/or --seed\n")
        return 2
    try:
        queue_path = Path(args.queue) if args.queue else default_queue_path()
        queue = load_queue(queue_path)
        now = args.now or datetime.datetime.now(datetime.timezone.utc).isoformat()
        if args.seed:
            seed(queue, args.seed, now)
        if args.assessment:
            assessment = json.loads(Path(args.assessment).read_text())
            update(queue, assessment, load_kev(args.kev), load_epss(args.epss), args.run, now)
        if Path(args.catalog).is_file():
            resolve(queue, args.catalog, now)
        queue_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = queue_path.with_suffix(queue_path.suffix + ".tmp")
        tmp.write_text(json.dumps(queue, indent=2, sort_keys=True) + "\n")
        os.replace(tmp, queue_path)
    except (OSError, ValueError, json.JSONDecodeError, AttributeError, TypeError) as error:
        sys.stderr.write("critical-research-queue: %s\n" % error)
        return 2
    print(summarize(queue))
    return 0


if __name__ == "__main__":
    sys.exit(main())
