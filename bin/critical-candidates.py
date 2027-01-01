#!/usr/bin/env python3
"""Convert critical-assess candidate_http rows into candidate-review rows and merge them.

This is the bridge between the global product-catalog assessment and the research pipeline. It
does not read the decision ledger, does not write the work queue, and does not claim coverage:
`candidate_http` remains an assessment that an HTTP request shape can be tried, while only
`lab/exploits` blocked manifests establish `covered`.

The output has the same `{"generated_at", "queue"}` shape `bin/web-candidates.py --json` writes,
so `bin/candidate-intake.sh` hands both sources to the same review path and the same ledger.
Catalog rows are ordered hot (KEV or EPSS >= 0.1) first, then CVSS and EPSS, and the number offered
per run is capped (default 12, `--max` or `FLEET_FILTER_CATALOG_CANDIDATE_MAX`). The cap is what
bounds review sessions; `--hot-only` restores the narrower hot-only gate.
"""

import argparse
import importlib.util
import json
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def _load_web_candidates():
    """Load bin/web-candidates.py by path so its EPSS parser is the one used here."""
    path = REPO / "bin" / "web-candidates.py"
    spec = importlib.util.spec_from_file_location("web_candidates", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_kev(path):
    """Return the set of CVE ids in a saved KEV JSON document."""
    if not path:
        return set()
    document = json.loads(Path(path).read_text())
    return {entry.get("cveID") for entry in (document.get("vulnerabilities") or [])
            if entry.get("cveID")}


def load_epss(path):
    """Return `{cve: score}` from a saved EPSS CSV, or an empty map when no path is given."""
    if not path:
        return {}
    return _load_web_candidates().load_epss(path)


def load_descriptions(path):
    """Return `{cve: first English description}` from an NVD-shaped document."""
    document = json.loads(Path(path).read_text())
    if isinstance(document, dict) and "vulnerabilities" in document:
        items = document["vulnerabilities"]
    elif isinstance(document, list):
        items = document
    else:
        items = [{"cve": document}]
    descriptions = {}
    for item in items:
        cve = item.get("cve") if isinstance(item, dict) else None
        if not isinstance(cve, dict):
            cve = item if isinstance(item, dict) else {}
        cid = cve.get("id")
        if not cid:
            continue
        text = ""
        for description in cve.get("descriptions") or []:
            if isinstance(description, dict) and str(description.get("lang", "")).startswith("en"):
                text = description.get("value") or ""
                break
        descriptions[cid] = " ".join(str(text).split())[:110]
    return descriptions


def vector_parts(vector):
    """Return `(AV, PR, UI)` tokens from a CVSS vector string, using '-' when absent."""
    parts = {"AV": "-", "PR": "-", "UI": "-"}
    for token in str(vector or "").split("/"):
        name, separator, value = token.partition(":")
        if separator and name in parts:
            parts[name] = value
    return parts["AV"], parts["PR"], parts["UI"]


def catalog_rows(assessment, descriptions, kev_ids, epss, threshold=0.1,
                 hot_only=False, limit=12):
    """Build candidate-review rows from `candidate_http` assessment rows.

    Returns `(rows, total_candidate_http, hot_count)`. A row is hot when its CVE is in KEV or its
    EPSS is at least `threshold`; `hot_only` drops the rest. All rows are ordered by KEV, EPSS,
    CVSS and CVE id, then capped at `limit` so each review session stays bounded.
    """
    candidates = []
    total = 0
    hot_count = 0
    for row in assessment.get("assessments") or []:
        if row.get("disposition") != "candidate_http":
            continue
        total += 1
        cve = row.get("cve")
        if not cve:
            continue
        score = float(epss.get(cve, 0.0))
        is_hot = cve in kev_ids or score >= threshold
        if is_hot:
            hot_count += 1
        elif hot_only:
            continue
        products = row.get("matched_products") or row.get("products") or []
        if not isinstance(products, list):
            products = [str(products)]
        product = ", ".join(str(p) for p in products if p) or "(catalog match)"
        av, pr, ui = vector_parts(row.get("cvss_vector") or "")
        candidates.append({
            "id": cve,
            "via": "catalog",
            "product": product,
            "av": av,
            "pr": pr,
            "ui": ui,
            "cvss": row.get("cvss"),
            "kev": cve in kev_ids,
            "epss": round(score, 4),
            "description": descriptions.get(cve, "(no description)"),
            "matched_via": "catalog",
            "catalog_disposition": "candidate_http",
            "catalog_products": products,
        })
    candidates.sort(key=lambda row: (not row["kev"], -row["epss"],
                                     -(row["cvss"] or 0.0), row["id"]))
    if limit is not None and limit >= 0:
        candidates = candidates[:limit]
    return candidates, total, hot_count


def merge(web_rows, catalog_rows):
    """Merge web and catalog candidate rows by CVE id, preserving web evidence and order."""
    merged = []
    seen = set()
    for row in web_rows:
        copy = dict(row)
        merged.append(copy)
        seen.add(copy.get("id"))
    catalog_by_id = {row["id"]: row for row in catalog_rows}
    for copy in merged:
        extra = catalog_by_id.pop(copy.get("id"), None)
        if extra:
            copy["catalog_disposition"] = extra["catalog_disposition"]
            copy["catalog_products"] = extra["catalog_products"]
    for row in catalog_rows:
        if row["id"] not in seen:
            merged.append(row)
            seen.add(row["id"])
    return merged


def parse_args(argv=None):
    """CLI arguments for the assessment-to-candidate merge."""
    parser = argparse.ArgumentParser(description="Merge catalog candidate_http rows into candidates")
    parser.add_argument("--assessment", required=True, help="critical-assess JSON document")
    parser.add_argument("--nvd", required=True, help="NVD-shaped snapshot for descriptions")
    parser.add_argument("--web", required=True, help="web-candidates JSON document")
    parser.add_argument("--json", required=True, help="output candidates JSON path")
    parser.add_argument("--kev", help="saved KEV JSON")
    parser.add_argument("--epss", help="saved EPSS CSV or CSV.gz")
    parser.add_argument("--generated", default="", help="window label")
    parser.add_argument("--max", type=int,
                        default=int(os.environ.get("FLEET_FILTER_CATALOG_CANDIDATE_MAX", "12")),
                        help="maximum catalog-only rows offered per run, hot first"
                             " (default 12)")
    parser.add_argument("--threshold", type=float, default=0.1, help="EPSS hot threshold")
    parser.add_argument("--hot-only", action="store_true",
                        help="offer only KEV or EPSS >= threshold catalog rows")
    return parser.parse_args(argv)


def main(argv=None):
    """Merge catalog candidates into the web candidate queue and write the combined document."""
    args = parse_args(argv)
    try:
        assessment = json.loads(Path(args.assessment).read_text())
        web_document = json.loads(Path(args.web).read_text())
        descriptions = load_descriptions(args.nvd)
        kev_ids = load_kev(args.kev)
        epss = load_epss(args.epss)
        web_rows = web_document.get("queue", web_document) if isinstance(web_document, dict) else web_document
        rows, total, hot = catalog_rows(
            assessment, descriptions, kev_ids, epss, threshold=args.threshold,
            hot_only=args.hot_only, limit=args.max)
        merged = merge(web_rows or [], rows)
    except (OSError, ValueError, json.JSONDecodeError, AttributeError) as error:
        sys.stderr.write("critical-candidates: %s\n" % error)
        return 2
    out = Path(args.json)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(out.suffix + ".tmp")
    tmp.write_text(json.dumps({"generated_at": args.generated or None, "queue": merged},
                              indent=2) + "\n")
    os.replace(tmp, out)
    print("critical-candidates: %d candidate_http in window, %d hot, %d catalog-only offered "
          "(cap %d), %d web rows, %d total merged"
          % (total, hot, len(rows), args.max, len(web_rows or []), len(merged)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
