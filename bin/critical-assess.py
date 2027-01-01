#!/usr/bin/env python3
"""Assess every critical CVE against the product catalog, independent of the estate.

This is the global critical-CVE assessment wired into the research pipeline: it harvests the
critical slice of an NVD window, resolves its product keys from CPE configurations and CNA
`affected` data, looks each product up in config/product-catalog.yaml, and emits a closed
disposition. It does not read config/estate.yaml and does not require the product to be deployed.
bin/cve-daily.sh runs it on every triage snapshot; bin/critical-candidates.py offers hot
candidate_http rows to candidate review; bin/critical-research-queue.py keeps unknown product keys
for catalog research. It never writes gateway policy or claims coverage without lab proof.

Dispositions:
  covered                verified `blocked` evidence exists in lab/exploits
  candidate_http         HTTP request surface; a response rule can be tried and verified
  needs_gateway_feature  web-reachable but not visible to the current HTTP-only gateway
  log_only               HTTP-visible but only log/detection is available in the catalog
  protocol_isolation     an existing protocol-isolation posture could address it
  not_http               non-HTTP service (SMTP, DNS, database wire protocol, ...)
  not_addressable        CLI, kernel, local-file, or desktop software; no front-proxy request
  research_needed        product unknown, no product key, or the catalog is unresolved

`candidate_http` and `covered` are the first-match tarpit triggers: a scanner firing an exploit
blindly at a site that does not run the target product still produces a matching request, and one
match is enough to quarantine that source for the network. This is what makes rules for software we
do not run useful against scripted blind scanners and non-reconnaissance bots.

`candidate_http` is an assessment, not proof. A signature still has to satisfy the project's
existing positive/negative fixture and lab-evidence rule before it is called blocked. Unknown
products are reported for agent research; this prototype never invents a product mapping.

Usage:
    bin/critical-assess.py --nvd raw/nvd.json --out assessment.json --markdown assessment.md
    bin/critical-assess.py --nvd raw/nvd.json --catalog config/product-catalog.yaml
"""

import argparse
import datetime
import hashlib
import json
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - the project venv always carries PyYAML
    sys.stderr.write("critical-assess: PyYAML is required\n")
    raise SystemExit(2)

REPO = Path(__file__).resolve().parent.parent
DEFAULT_CATALOG = REPO / "config" / "product-catalog.yaml"
DEFAULT_SIGNATURES = REPO / "controller" / "signatures" / "signatures.yaml"
DEFAULT_CORPUS = REPO / "lab" / "exploits"

ROLES = {
    "web_app", "http_server", "web_framework", "language", "library", "cli",
    "daemon", "kernel_firmware", "desktop", "unknown",
}
TRANSPORTS = {
    "http", "https", "http2", "websocket", "ddp", "grpc", "tls", "smtp", "dns",
    "ssh", "rdp", "smb", "database", "local_file", "unknown",
    # Non-HTTP protocol tokens added after the first research wave: the researchers found
    # real broker, telephony, UDP, and binary-wire-protocol surfaces that `unknown` hid.
    "amqp", "mqtt", "openwire", "stomp", "sip", "rtp", "udp", "binary",
}
FITS = {
    "http_inline", "http_log_only", "needs_websocket_inspection",
    "protocol_isolation_only", "not_addressable", "unknown",
}
CONFIDENCES = {"high", "medium", "low"}
DISPOSITIONS = (
    "covered", "candidate_http", "protocol_isolation", "log_only",
    "needs_gateway_feature", "research_needed", "not_http", "not_addressable",
)
NON_HTTP_SERVICE_TRANSPORTS = {"smtp", "dns", "ssh", "rdp", "smb", "database"}
DISPOSITION_ORDER = {name: index for index, name in enumerate(DISPOSITIONS)}


def normalize_component(text):
    """Normalize a vendor or product name for catalog lookup.

    CPE components are lowercase; CNA `affected` values can differ in case and spaces
    (`Rocket.Chat`, `PHP Group`). Whitespace becomes an underscore and case is folded; dots,
    hyphens, and punctuation are kept so `rocket.chat` and `joomla!` stay stable.
    """
    return re.sub(r"\s+", "_", (text or "").strip().lower())


def normalize_key(vendor, product):
    """Return the canonical `vendor/product` catalog key, or None when either half is empty."""
    vendor = normalize_component(vendor)
    product = normalize_component(product)
    if not vendor or not product or vendor in ("*", "-") or product in ("*", "-"):
        return None
    return "%s/%s" % (vendor, product)


def normalize_product_key(key):
    """Normalize a catalog key written as `vendor/product`."""
    vendor, separator, product = (key or "").partition("/")
    return normalize_key(vendor, product) if separator else None


def load_catalog(path=DEFAULT_CATALOG):
    """Load and validate the product catalog, returning products and alias mappings.

    Every entry is checked against the closed vocabulary before any CVE can use it: an unknown
    role, transport, fit, confidence, empty evidence list, or unparsable review date is a catalog
    error, not something the assessment quietly treats as a default.
    """
    path = Path(path)
    try:
        document = yaml.safe_load(path.read_text()) or {}
    except (OSError, yaml.YAMLError) as error:
        raise ValueError("catalog %s could not be read: %s" % (path, error))
    if not isinstance(document, dict) or document.get("schema") != 1:
        raise ValueError("catalog %s must have schema: 1" % path)
    raw_products = document.get("products") or {}
    if not isinstance(raw_products, dict):
        raise ValueError("catalog %s products must be a mapping" % path)
    products, aliases = {}, {}
    for raw_key, raw_entry in raw_products.items():
        key = normalize_product_key(raw_key)
        if not key:
            raise ValueError("catalog key %r is not vendor/product" % (raw_key,))
        if key in products or key in aliases:
            raise ValueError("catalog key %s is duplicated or already an alias" % key)
        if not isinstance(raw_entry, dict):
            raise ValueError("catalog entry %s is not a mapping" % key)
        role = raw_entry.get("role")
        if role not in ROLES:
            raise ValueError("catalog entry %s has role %r outside %s"
                             % (key, role, sorted(ROLES)))
        transports = raw_entry.get("transports")
        if (not isinstance(transports, list) or not transports
                or any(t not in TRANSPORTS for t in transports)):
            raise ValueError("catalog entry %s has invalid transports %r"
                             % (key, transports))
        fit = raw_entry.get("fleet_filter_fit")
        if fit not in FITS:
            raise ValueError("catalog entry %s has fleet_filter_fit %r outside %s"
                             % (key, fit, sorted(FITS)))
        evidence = raw_entry.get("evidence")
        if (not isinstance(evidence, list) or not evidence
                or any(not isinstance(item, str) or not item.strip() for item in evidence)):
            raise ValueError("catalog entry %s needs a non-empty evidence list" % key)
        confidence = raw_entry.get("confidence")
        if confidence not in CONFIDENCES:
            raise ValueError("catalog entry %s has confidence %r" % (key, confidence))
        review_by = raw_entry.get("review_by")
        try:
            datetime.date.fromisoformat(str(review_by))
        except ValueError:
            raise ValueError("catalog entry %s has invalid review_by %r" % (key, review_by))
        entries = list(raw_entry.get("aliases") or [])
        entry = {
            "key": key,
            "role": role,
            "transports": sorted(set(transports)),
            "fleet_filter_fit": fit,
            "evidence": list(evidence),
            "confidence": confidence,
            "review_by": str(review_by),
            "notes": str(raw_entry.get("notes") or ""),
            "aliases": entries,
        }
        products[key] = entry
        for alias in entries:
            alias_key = normalize_product_key(alias)
            if not alias_key or alias_key == key:
                raise ValueError("catalog entry %s has invalid alias %r" % (key, alias))
            if alias_key in products or alias_key in aliases:
                raise ValueError("catalog alias %s is duplicated" % alias_key)
            aliases[alias_key] = key
    return {"schema": 1, "source": str(path), "products": products, "aliases": aliases}


def lookup_product(catalog, key):
    """Return the catalog entry for `vendor/product`, following aliases, or None."""
    products = catalog.get("products", {})
    if key in products:
        return products[key]
    alias = catalog.get("aliases", {}).get(key)
    return products.get(alias) if alias else None


def cpe_key(criteria):
    """Extract a normalized vendor/product key from one CPE 2.3 criteria string."""
    fields = (criteria or "").split(":")
    if len(fields) < 6:
        return None
    return normalize_key(fields[3], fields[4])


def cpe_keys(cve):
    """Every vulnerable CPE product key in a record's NVD configurations."""
    found = set()
    for configuration in cve.get("configurations") or []:
        for node in configuration.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                if match.get("vulnerable", True) is False:
                    continue
                key = cpe_key(match.get("criteria", ""))
                if key:
                    found.add(key)
    return found


def collect_affected(value, found):
    """Walk NVD or CVE-List `affected` structures and add their product keys.

    NVD wraps CNA affected rows under `affectedData`; a CVE-List record has them directly under
    `containers.cna.affected`. Both shapes, plus any `cpes` strings on a row, are accepted here so
    an unenriched record still yields a product key instead of looking product-less.
    """
    if isinstance(value, dict):
        if value.get("vendor") and value.get("product"):
            key = normalize_key(value.get("vendor"), value.get("product"))
            if key:
                found.add(key)
        for cpe in value.get("cpes") or []:
            key = cpe_key(cpe)
            if key:
                found.add(key)
        if "affectedData" in value:
            collect_affected(value["affectedData"], found)
        cna = (value.get("containers") or {}).get("cna")
        if isinstance(cna, dict):
            collect_affected(cna.get("affected") or [], found)
    elif isinstance(value, list):
        for item in value:
            collect_affected(item, found)


def product_keys(cve):
    """All normalized product keys for a CVE, sorted, from CPE and CNA affected data."""
    found = cpe_keys(cve)
    collect_affected(cve.get("affected") or [], found)
    collect_affected(cve, found)
    return sorted(found)


def cvss_score_vector(cve):
    """Return `(highest base score, vector, metric key)` for a CVE, or `(None, '', None)`.

    The highest score across available versions decides the critical gate; the vector and metric
    that produced it are kept so a report reader can see which CVSS version was authoritative.
    """
    best = None
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for metric in metrics.get(key) or []:
            data = metric.get("cvssData") or {}
            score = data.get("baseScore")
            if score is None:
                continue
            try:
                score = float(score)
            except (TypeError, ValueError):
                continue
            if best is None or score > best[0]:
                best = (score, data.get("vectorString") or "", key)
    return best if best is not None else (None, "", None)


def entry_disposition(entry):
    """Map one catalog entry to `(disposition, reason)`.

    `not_addressable` still distinguishes a non-HTTP service (SMTP, DNS, SSH, database) from a
    local CLI/kernel/library target: both are outside this proxy, but only the former even has a
    network protocol to consider later.
    """
    fit = entry["fleet_filter_fit"]
    if fit == "http_inline":
        return "candidate_http", "HTTP-inline request surface"
    if fit == "http_log_only":
        return "log_only", "catalog says HTTP-visible but not inline-enforceable"
    if fit == "needs_websocket_inspection":
        return "needs_gateway_feature", "WebSocket/DDP frames are not inspected by the HTTP gateway"
    if fit == "protocol_isolation_only":
        return "protocol_isolation", "catalog says protocol isolation is the applicable control"
    if fit == "not_addressable":
        if set(entry["transports"]) & NON_HTTP_SERVICE_TRANSPORTS:
            return "not_http", "non-HTTP service protocol"
        return "not_addressable", "local/CLI/kernel surface; no front-proxy request shape"
    return "research_needed", "catalog fit is unresolved"


def signature_ids(path):
    """Load the CVE ids present in the signature store; a missing store is an empty set."""
    if not path or not Path(path).exists():
        return set()
    try:
        document = yaml.safe_load(Path(path).read_text()) or {}
    except (OSError, yaml.YAMLError):
        return set()
    found = set()
    for entry in document.get("signatures") or []:
        if not isinstance(entry, dict):
            continue
        for field in ("id", "cve"):
            value = entry.get(field)
            if isinstance(value, str) and value:
                found.add(value)
    return found


def corpus_statuses(path):
    """Load `{CVE: status}` from lab/exploits manifests; a missing corpus is empty."""
    statuses = {}
    root = Path(path) if path else None
    if not root or not root.is_dir():
        return statuses
    for manifest in sorted(root.glob("*/manifest.json")):
        try:
            document = json.loads(manifest.read_text())
        except (OSError, ValueError):
            continue
        cve = document.get("id") or manifest.parent.name
        status = document.get("status")
        if cve and status:
            statuses[cve] = status
    return statuses


def assess_cve(cve, catalog, signatures=None, corpus=None):
    """Return the assessment row for one CVE against the catalog and existing evidence."""
    signatures = signatures or set()
    corpus = corpus or {}
    cve_id = cve.get("id") or ""
    score, vector, metric = cvss_score_vector(cve)
    keys = product_keys(cve)
    matches, unknown, seen_entries = [], [], set()
    for key in keys:
        entry = lookup_product(catalog, key)
        if entry is None:
            unknown.append(key)
        elif entry["key"] not in seen_entries:
            # Two CPE/CNA spellings can resolve to one canonical entry; report the product once.
            seen_entries.add(entry["key"])
            matches.append(entry)
    per_product = [(entry, entry_disposition(entry)) for entry in matches]
    existing_signature = cve_id in signatures
    corpus_state = corpus.get(cve_id)
    if corpus_state == "blocked":
        disposition = "covered"
        reason = "verified blocked evidence in lab/exploits"
        blind_value = True
    elif not keys:
        disposition = "research_needed"
        reason = "no product key in CPE or CNA affected data"
        blind_value = False
    elif any(disp == "candidate_http" for _, (disp, _) in per_product):
        disposition = "candidate_http"
        chosen = [entry["key"] for entry, (disp, _) in zip(matches, per_product)
                  if disp == "candidate_http"]
        reason = "HTTP-inline product surface: %s" % ", ".join(chosen)
        blind_value = True
    elif any(disp == "protocol_isolation" for _, (disp, _) in per_product):
        disposition = "protocol_isolation"
        reason = "protocol isolation is the cataloged control for this product"
        blind_value = False
    elif unknown:
        disposition = "research_needed"
        reason = "unknown product(s) in catalog: %s" % ", ".join(unknown)
        blind_value = False
    elif any(disp == "needs_gateway_feature" for _, (disp, _) in per_product):
        disposition = "needs_gateway_feature"
        reason = "web product needs gateway feature: %s" % ", ".join(
            entry["key"] for entry, (disp, _) in zip(matches, per_product)
            if disp == "needs_gateway_feature")
        blind_value = False
    elif any(disp == "log_only" for _, (disp, _) in per_product):
        disposition = "log_only"
        reason = "catalog marks the HTTP surface log-only"
        blind_value = False
    elif any(disp == "not_http" for _, (disp, _) in per_product):
        disposition = "not_http"
        reason = "non-HTTP service product(s): %s" % ", ".join(
            entry["key"] for entry, (disp, _) in zip(matches, per_product)
            if disp == "not_http")
        blind_value = False
    elif per_product:
        disposition = "not_addressable"
        reason = "not front-proxy addressable: %s" % ", ".join(
            entry["key"] for entry, _ in per_product)
        blind_value = False
    else:
        disposition = "research_needed"
        reason = "catalog lookup did not resolve"
        blind_value = False
    if existing_signature and disposition != "covered":
        reason += "; existing signature in store (not verified blocked in lab corpus)"
    evidence = sorted({url for entry in matches for url in entry["evidence"]})
    return {
        "cve": cve_id,
        "cvss": score,
        "cvss_vector": vector,
        "cvss_metric": metric,
        "products": keys,
        "matched_products": [entry["key"] for entry in matches],
        "unknown_products": unknown,
        "catalog": [
            {"key": entry["key"], "role": entry["role"],
             "transports": entry["transports"], "fleet_filter_fit": entry["fleet_filter_fit"],
             "confidence": entry["confidence"], "review_by": entry["review_by"],
             "notes": entry.get("notes", "")}
            for entry in matches
        ],
        "disposition": disposition,
        "reason": reason,
        "existing_signature": existing_signature,
        "corpus_status": corpus_state,
        "tarpit_trigger": blind_value,
        "evidence": evidence,
    }


def load_nvd_document(path):
    """Read an NVD 2.0 response, or a saved triage raw/nvd.json, into a list of CVE dicts."""
    document = json.loads(Path(path).read_text())
    if isinstance(document, dict) and "vulnerabilities" in document:
        items = document["vulnerabilities"]
    elif isinstance(document, list):
        items = document
    elif isinstance(document, dict) and document.get("id"):
        return [document]
    else:
        raise ValueError("NVD document %s has no vulnerabilities list" % path)
    cves = []
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("cve"), dict):
            cves.append(item["cve"])
        elif isinstance(item, dict) and item.get("id"):
            cves.append(item)
    return cves


def assess_document(cves, catalog, signatures=None, corpus=None, min_score=9.0,
                    source="", generated_at=""):
    """Assess every critical CVE in `cves` and return the JSON-ready assessment document."""
    signatures = signatures or set()
    corpus = corpus or {}
    rows = []
    for cve in cves:
        score, _, _ = cvss_score_vector(cve)
        if score is None or score < min_score:
            continue
        rows.append(assess_cve(cve, catalog, signatures, corpus))
    rows.sort(key=lambda row: (DISPOSITION_ORDER.get(row["disposition"], 99),
                               -(row["cvss"] or 0.0), row["cve"]))
    by_disposition = {name: 0 for name in DISPOSITIONS}
    for row in rows:
        by_disposition[row["disposition"]] = by_disposition.get(row["disposition"], 0) + 1
    summary = {
        "critical": len(rows),
        "min_score": min_score,
        "by_disposition": {name: by_disposition[name] for name in DISPOSITIONS},
        "tarpit_triggers": sum(1 for row in rows if row["tarpit_trigger"]),
        "unknown_products": sum(1 for row in rows if row["unknown_products"]),
        "existing_signatures": sum(1 for row in rows if row["existing_signature"]),
    }
    return {
        "schema": 1,
        "generated_at": generated_at,
        "source": source,
        "catalog": {"source": catalog.get("source", ""),
                    "products": len(catalog.get("products", {}))},
        "summary": summary,
        "assessments": rows,
    }


def render_markdown(result):
    """Render the assessment as the human/community report."""
    summary = result["summary"]
    lines = [
        "# Critical CVE assessment",
        "",
        "Assessed **%d** critical CVE(s) at CVSS >= %.1f from `%s`."
        % (summary["critical"], summary["min_score"], result.get("source") or "input"),
        "",
        "| disposition | count | meaning |",
        "|---|---:|---|",
    ]
    meanings = {
        "covered": "verified blocked evidence exists",
        "candidate_http": "HTTP request surface; response rule can be tried",
        "protocol_isolation": "protocol isolation is the cataloged control",
        "log_only": "HTTP-visible but log-only",
        "needs_gateway_feature": "web-reachable but not visible to the current gateway",
        "research_needed": "unknown product or product key",
        "not_http": "non-HTTP service protocol",
        "not_addressable": "CLI/kernel/local/desktop; no front-proxy request shape",
    }
    for name in DISPOSITIONS:
        lines.append("| %s | %d | %s |" % (name, summary["by_disposition"].get(name, 0),
                                           meanings.get(name, "")))
    lines += [
        "",
        "**First-match tarpit triggers:** %d (`covered` + `candidate_http`). One matching "
        "request from a blind exploit scanner quarantines that source for the network, even "
        "where the target product is not deployed."
        % summary["tarpit_triggers"],
        "",
        "`candidate_http` is an assessment, not proof; a signature is `covered` only after the "
        "lab-evidence and positive/negative fixture gates pass.",
        "",
        "| CVE | CVSS | products | disposition | reason |",
        "|---|---:|---|---|---|",
    ]
    for row in result["assessments"]:
        products = ", ".join(row["products"]) or "(none)"
        reason = row["reason"].replace("|", "/")
        lines.append("| %s | %.1f | %s | %s | %s |"
                     % (row["cve"], row["cvss"] or 0.0, products,
                        row["disposition"], reason))
    lines.append("")
    return "\n".join(lines)


def parse_args(argv=None):
    """Parse the CLI arguments for the standalone assessment."""
    parser = argparse.ArgumentParser(
        description="Assess all critical CVEs against the global product catalog")
    parser.add_argument("--nvd", required=True,
                        help="NVD 2.0 JSON response or a saved triage raw/nvd.json")
    parser.add_argument("--catalog", default=str(DEFAULT_CATALOG),
                        help="product catalog YAML (default: %(default)s)")
    parser.add_argument("--signatures", default=str(DEFAULT_SIGNATURES),
                        help="signature store for existing-signature annotation")
    parser.add_argument("--corpus", default=str(DEFAULT_CORPUS),
                        help="lab/exploits directory for verified-blocked status")
    parser.add_argument("--min-score", type=float, default=9.0,
                        help="critical CVSS threshold (default: %(default)s)")
    parser.add_argument("--out", help="write the assessment JSON to this path")
    parser.add_argument("--markdown", help="write the markdown report to this path, or '-' for stdout")
    parser.add_argument("--now", help="ISO timestamp for generated_at, for deterministic replays")
    return parser.parse_args(argv)


def main(argv=None):
    """Run the standalone assessment and write JSON/markdown outputs."""
    args = parse_args(argv)
    try:
        catalog = load_catalog(args.catalog)
        cves = load_nvd_document(args.nvd)
        signatures = signature_ids(args.signatures)
        corpus = corpus_statuses(args.corpus)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        sys.stderr.write("critical-assess: %s\n" % error)
        return 2
    generated_at = args.now or datetime.datetime.now(datetime.timezone.utc).isoformat()
    digest = hashlib.sha256(Path(args.nvd).read_bytes()).hexdigest()
    result = assess_document(
        cves, catalog, signatures=signatures, corpus=corpus,
        min_score=args.min_score, source=args.nvd, generated_at=generated_at)
    result["source_sha256"] = digest
    report = render_markdown(result)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        print("critical-assess: wrote %s (%d critical CVE(s))"
              % (out, result["summary"]["critical"]))
    if args.markdown == "-":
        sys.stdout.write(report)
    elif args.markdown:
        path = Path(args.markdown)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(report)
        print("critical-assess: wrote %s" % path)
    elif not args.out:
        sys.stdout.write(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
