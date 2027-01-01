#!/usr/bin/env python3
"""Harvest critical CVEs from NVD over a multi-month publication window.

The hourly triage snapshots contain only a rolling week. This standalone harvester walks the
NVD 2.0 API in monthly chunks, filters to CVSS >= 9.0, and writes a single NVD-shaped document
that `bin/critical-assess.py --nvd` can read. It does not read the estate or wire into any lane.
"""

import argparse
import datetime as dt
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
USER_AGENT = "fleet-filter-critical-history-harvest"


def parse_day(text):
    """Parse a YYYY-MM-DD date into a UTC datetime at midnight, or raise ValueError."""
    return dt.datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=dt.timezone.utc)


def cvss_score(cve):
    """Return the highest CVSS base score carried by a CVE record, or None when absent."""
    best = None
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for metric in metrics.get(key) or []:
            try:
                score = float((metric.get("cvssData") or {}).get("baseScore"))
            except (TypeError, ValueError):
                continue
            if best is None or score > best:
                best = score
    return best


def month_windows(since, until):
    """Yield inclusive (start, end) UTC windows no longer than one calendar month."""
    cursor = since
    while cursor <= until:
        year = cursor.year
        month = cursor.month + 1
        if month == 13:
            year += 1
            month = 1
        month_start = dt.datetime(year, month, 1, tzinfo=dt.timezone.utc)
        window_end = min(until, month_start - dt.timedelta(seconds=1))
        yield cursor, window_end
        cursor = window_end + dt.timedelta(seconds=1)


def fetch_json(url, api_key, timeout=240):
    """Fetch one NVD API page with four retries for the feed's known transient failures."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    if api_key:
        request.add_header("apiKey", api_key)
    last_error = None
    for attempt in range(4):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return json.load(response)
        except (urllib.error.URLError, json.JSONDecodeError, OSError,
                TimeoutError) as error:
            last_error = error
            if attempt == 3:
                break
            time.sleep(5 * (attempt + 1))
    raise SystemExit("NVD request failed after 4 attempts: %s" % last_error)


def harvest_window(start, end, api_key, page_size, delay, min_score):
    """Fetch one NVD publication window, returning critical CVEs keyed by CVE id."""
    critical = {}
    offset = 0
    while True:
        query = urllib.parse.urlencode({
            "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": page_size,
            "startIndex": offset,
        })
        started = time.monotonic()
        page = fetch_json(NVD_URL + "?" + query, api_key)
        items = page.get("vulnerabilities") or []
        for item in items:
            cve = item.get("cve") if isinstance(item, dict) else None
            if not isinstance(cve, dict) or not cve.get("id"):
                continue
            score = cvss_score(cve)
            if score is None or score < min_score:
                continue
            previous = critical.get(cve["id"])
            if previous is None or (cve.get("lastModified") or "") > (
                    previous.get("lastModified") or ""):
                critical[cve["id"]] = cve
        total = page.get("totalResults") or 0
        offset += page.get("resultsPerPage") or len(items)
        print("harvest: %s..%s offset %d/%d criticals %d" % (
            start.date(), end.date(), min(offset, total), total, len(critical)), file=sys.stderr)
        if not items or offset >= total:
            break
        remaining = delay - (time.monotonic() - started)
        if remaining > 0:
            time.sleep(remaining)
    return critical


def main(argv=None):
    """Fetch critical CVEs for the requested date range and write one NVD-shaped document."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--since", required=True, help="first publication day, YYYY-MM-DD")
    parser.add_argument("--until", required=True, help="last publication day, YYYY-MM-DD")
    parser.add_argument("--out", required=True, help="output JSON document")
    parser.add_argument("--min-score", type=float, default=9.0, help="minimum CVSS base score")
    parser.add_argument("--page-size", type=int, default=2000, help="NVD results per page")
    parser.add_argument("--delay", type=float, default=6.0,
                        help="minimum seconds between NVD requests without an API key")
    parser.add_argument("--api-key", default=os.environ.get("NVD_API_KEY", ""),
                        help="NVD API key; defaults to NVD_API_KEY from the environment")
    args = parser.parse_args(argv)
    since = parse_day(args.since)
    until = parse_day(args.until) + dt.timedelta(days=1) - dt.timedelta(seconds=1)
    if since > until:
        parser.error("--since must not be after --until")

    records = {}
    for start, end in month_windows(since, until):
        print("harvest: window %s..%s" % (start.date(), end.date()), file=sys.stderr)
        records.update(harvest_window(start, end, args.api_key, args.page_size,
                                      args.delay, args.min_score))
    rows = [records[cve_id] for cve_id in sorted(records)]
    document = {
        "schema": 1,
        "source": "NVD API 2.0",
        "since": args.since,
        "until": args.until,
        "fetched_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "min_score": args.min_score,
        "critical": len(rows),
        "vulnerabilities": [{"cve": cve} for cve in rows],
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(out.suffix + ".tmp")
    tmp.write_text(json.dumps(document, separators=(",", ":")))
    os.replace(tmp, out)
    print("harvest: wrote %s (%d critical CVE(s))" % (out, len(rows)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
