#!/usr/bin/env python3
"""Render the "coverage" ticker on the landing page from the exploit ledger.

Why generate it
---------------
The page is static and served from gh-pages, and the project's rule is that the repository is
authoritative: a coverage count frozen into HTML would be wrong within a day. So the ticker is rendered
from lab/exploits/*/manifest.json at publish time, and the gate refuses a site/ tree whose ticker does
not match the ledger.

What appears
------------
The page shows live coverage totals rendered from the ledger - verified exploits blocked, unique
blocked attack variants, and protocol attacks neutralized - above the ten newest proven controls.
Only entries whose verdict is a proven one - blocked or neutralized - because the claim is "protects
against this". An entry that is unverified or uncovered is deliberately absent from both the totals
and the ticker: the page says what it does, not what it hopes to do.

Public safety: every word the ticker prints comes from the ledger, and the page is public, so every
string the render emits - the id, the title, the verdict, the date, and the layer and rule ids the modal
adds - is scanned for estate identifiers before it is written. Text that names our hosts is a bug in the
entry, and it stops the render rather than being scrubbed silently.

Exit codes: 0 written or already current; 1 refused (estate identifier in the output, or --check found a
stale file); 2 the site or the ledger could not be read.
"""

import argparse
import json
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEDGER = os.path.join(REPO, "lab", "exploits")
SITE = os.path.join(REPO, "site", "index.html")
START = "<!-- ticker:start -->"
END = "<!-- ticker:end -->"
PROVEN = ("blocked", "neutralized")

# Anything that identifies the estate does not belong on a public page. The list itself lives in the
# exporter, which is not published; this file is. So it asks the exporter for its rules when the exporter
# is present (the control node, where rendering happens) and otherwise falls back to shapes rather than
# names: an address, an internal-looking hostname. Writing the real names here would publish the very
# thing the check exists to keep off the page - and the export refuses a tree that contains them.
#
# "An address" has to mean *our* addresses, not any four dotted numbers (friction-263). The shape
# here used to be `\b\d{1,3}(?:\.\d{1,3}){3}\b`, which cannot tell an address from a version, so the
# published checker refused the tree this lane ships over a title reading "firmware before 16.0.3.0"
# while the exporter - whose rules the checker is standing in for - accepted it; and that same pattern
# refused `10.20.0.226`, the value the exporter rewrites addresses into, so the checker refused the
# exporter's own output. The ranges below are the addresses the estate owns next to the addresses the
# exporter republishes them as, which is what the exporter's table amounts to once you drop the names.
GENERIC_ESTATE = (
    r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",  # private, and what the exporter publishes for it (10.20/16)
    r"\b192\.168\.\d{1,3}\.\d{1,3}\b",     # private, published as 10.30.<net>.<host>
    r"\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b",  # the rest of RFC1918
    r"\b192\.146\.\d{1,3}\.\d{1,3}\b",     # the organisation's public block, published as 203.0.113.x
    r"\b203\.0\.113\.\d{1,3}\b",           # ...and that form, so the published spelling is caught too
    r"\b198\.18\.55\.\d{1,3}\b",           # the original testnet range, published as 198.51.100.x
    r"\b198\.51\.100\.\d{1,3}\b",          # ...and that form
    r"\b[\w-]+\.(?:edu|internal|local|lan|corp)\b",  # an internal-looking hostname
)


def estate_patterns():
    """The exporter's forbidden-token rules when available, otherwise shape-based patterns."""
    exporter = os.path.join(REPO, "bin", "export-public.py")
    if os.path.exists(exporter):
        import importlib.util
        spec = importlib.util.spec_from_file_location("ff_export_public", exporter)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        patterns = [pattern for pattern, _why in module.FORBIDDEN]
        if patterns:
            return patterns
    return list(GENERIC_ESTATE)


def refuse(message, code=1):
    """Stop the render with the documented status: 1 refused, 2 nothing to read.

    `sys.exit("text")` always exits 1, so passing the message alone would collapse the two documented
    failures into one code and make the docstring's "2" unreachable.
    """
    print(message, file=sys.stderr)
    raise SystemExit(code)


def entries(ledger=None, limit=10):
    """Proven entries, newest first, as (date, id, title, verdict)."""
    ledger = ledger or LEDGER
    rows = []
    try:
        names = sorted(os.listdir(ledger))
    except OSError as problem:
        refuse("ticker: cannot read the ledger at %s: %s" % (ledger, problem), 2)
    for name in names:
        path = os.path.join(ledger, name, "manifest.json")
        if not os.path.exists(path):
            continue
        try:
            with open(path) as handle:
                manifest = json.load(handle)
        except (OSError, ValueError):
            continue
        verdict = (manifest.get("verdict") or manifest.get("status") or "").lower()
        if verdict not in PROVEN:
            continue
        title = (manifest.get("title") or "").strip()
        if not title:
            continue
        rows.append((str(manifest.get("added") or ""), manifest.get("id") or name, title, verdict))
    rows.sort(key=lambda row: (row[0], row[1]), reverse=True)
    return rows[:limit]


def short(title, limit=88):
    """One line of a title: the ticker scrolls horizontally, so it cannot wrap into a paragraph."""
    cleaned = re.sub(r"\s+", " ", title).strip()
    if len(cleaned) <= limit:
        return cleaned
    cut = cleaned[:limit].rsplit(" ", 1)[0]
    return cut.rstrip(" ,;:-") + "…"


def items(rows, hidden=False):
    """The list items for one track; the second copy is the tail that makes the loop seamless.

    The duplicate is inside the same list rather than a second list: two lists in a block container
    stack vertically, which rendered the band as two rows of the same entries.
    """
    rendered = []
    for date, cve, title, verdict in rows:
        if hidden:
            rendered.append('<li class="tick" aria-hidden="true">')
        else:
            rendered.append('<li class="tick"><a class="tick-link" href="#cve-%s">' % escape(cve))
        rendered[-1] += (
            '<span class="tick-cve">%s</span>'
            '<span class="tick-title">%s</span>'
            '<span class="tick-verdict %s">%s</span>'
            % (escape(cve), code_spans(escape(short(title))), "neutralized" if verdict == "neutralized" else "",
               escape(verdict)))
        if hidden:
            rendered.append("</li>")
        else:
            rendered.append("</a></li>")
    return "".join(rendered)


def escape(text):
    """Escape the five characters that matter in HTML text content."""
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&#39;"))


def code_spans(text):
    """Render `x` spans as <code>x</code>, and drop a backtick that has no partner.

    Ledger titles are prose written in markdown by whoever proved the CVE, and markdown does not
    render inside the HTML this script emits: escape() has no entity for the backtick, so a title's
    spans reached the public page as literal characters - twelve of them across the two ICP DAS cards
    alone. Feed this ESCAPED text, never the raw title, so the tags it inserts are the only markup and
    the title cannot contribute any. A ticker title is truncated to 88 characters and can end inside a
    span, which is why the unpaired case drops the backtick instead of shipping an unclosed <code>.
    """
    out, i = [], 0
    while i < len(text):
        if text[i] != "`":
            out.append(text[i])
            i += 1
            continue
        end = text.find("`", i + 1)
        if end < 0:
            out.append(text[i + 1:])
            break
        out.append("<code>%s</code>" % text[i + 1:end])
        i = end + 1
    return "".join(out)


VERDICT_NOTES = {
    "blocked": ("A matching control refuses the request the exploit needs, while a benign control "
                "through the same gateway still succeeds."),
    "neutralized": ("The attack loses a prerequisite the gateway removes structurally, so there is no "
                    "signature to point at - the layer is the control."),
}


def signature_ids(cve, ledger=None):
    """The rule ids for one entry, which are published in the store and safe to show."""
    path = os.path.join(ledger or LEDGER, cve, "manifest.json")
    try:
        with open(path) as handle:
            manifest = json.load(handle)
    except (OSError, ValueError):
        return []
    return [s for s in (manifest.get("signatures") or []) if isinstance(s, str)]


def modals(rows, ledger=None):
    """One CSS-targeted dialog per entry: no script, and a URL that can be linked to on its own."""
    cards = []
    for date, cve, title, verdict in rows:
        anchor = "cve-" + re.sub(r"[^A-Za-z0-9-]", "-", cve)
        rules = signature_ids(cve, ledger)
        rule_list = ("<ul class=\"modal-rules\">%s</ul>"
                     % "".join("<li><code>%s</code></li>" % escape(rule) for rule in rules)
                     if rules else "<p class=\"fineprint\">This control is structural; there is no "
                                   "per-request signature.</p>")
        cards.append("\n".join([
            '<div class="tick-modal" id="%s" role="dialog" aria-modal="true" aria-labelledby="%s-h">'
            % (anchor, anchor),
            '<a class="tick-modal-backdrop" href="#coverage" aria-label="Close"></a>',
            '<div class="tick-card">',
            '<a class="tick-close" href="#coverage" aria-label="Close">×</a>',
            '<p class="eyebrow">%s</p>' % escape(verdict),
            '<h3 id="%s-h">%s</h3>' % (anchor, escape(cve)),
            '<p class="tick-modal-title">%s</p>' % code_spans(escape(title)),
            '<p class="finetext">%s</p>' % escape(VERDICT_NOTES.get(verdict, "")),
            '<dl class="tick-facts"><dt>Layer</dt><dd>%s</dd><dt>Added</dt><dd>%s</dd></dl>'
            % (escape(layer_of(cve, ledger)), escape(date or "recorded")),
            rule_list,
            '<p class="fineprint"><a href="https://github.com/17-of-12/fleet-filter/blob/main/docs/'
            'EXPLOIT-CORPUS.md">Full record in the corpus ↗</a></p>',
            '</div>', '</div>',
        ]))
    return "".join(cards)


def layer_of(cve, ledger=None):
    """Which layer the control acts on, from the entry itself."""
    try:
        with open(os.path.join(ledger or LEDGER, cve, "manifest.json")) as handle:
            return json.load(handle).get("layer") or "not recorded"
    except (OSError, ValueError):
        return "not recorded"


def coverage_counts(ledger=None):
    """Return verified coverage totals: blocked CVEs, unique variants, neutralized entries."""
    ledger = ledger or LEDGER
    blocked, variants, neutralized = set(), set(), set()
    try:
        names = sorted(os.listdir(ledger))
    except OSError:
        return {"blocked": 0, "variants": 0, "neutralized": 0}
    for name in names:
        path = os.path.join(ledger, name, "manifest.json")
        if not os.path.exists(path):
            continue
        try:
            with open(path) as handle:
                manifest = json.load(handle)
        except (OSError, ValueError):
            continue
        verdict = (manifest.get("verdict") or manifest.get("status") or "").lower()
        entry = manifest.get("id") or name
        if verdict == "blocked":
            blocked.add(entry)
            for rule in manifest.get("signatures") or []:
                if isinstance(rule, str) and ":" in rule:
                    variants.add(rule)
        elif verdict == "neutralized":
            neutralized.add(entry)
    return {"blocked": len(blocked), "variants": len(variants), "neutralized": len(neutralized)}


def coverage_stats(counts):
    """Render the live coverage totals as a three-cell stat band."""
    blocked = counts.get("blocked", 0)
    variants = counts.get("variants", 0)
    neutralized = counts.get("neutralized", 0)
    cells = (
        (blocked, "verified exploit blocked" if blocked == 1 else "verified exploits blocked"),
        (variants, "unique attack variant blocked" if variants == 1 else "unique attack variants blocked"),
        (neutralized, "protocol attack neutralized" if neutralized == 1
         else "protocol attacks neutralized"),
    )
    return ('<div class="coverage-stats" role="list" '
            'aria-label="Coverage totals from the exploit ledger">'
            + "".join('<div class="coverage-stat" role="listitem"><strong>%d</strong>'
                      '<span>%s</span></div>' % (value, label) for value, label in cells)
            + "</div>")


def block(rows, ledger=None, counts=None):
    """The whole section, markers included, so a rewrite is a single replacement."""
    counts = counts or coverage_counts(ledger)
    count = len(rows)
    if not count:
        body = ('<p class="fineprint">No control has passed its evidence check yet. '
                'The corpus is authoritative; this page does not claim coverage it has not tested.</p>')
        track = ""
    else:
        body = ('<p class="section-intro">Live totals from the exploit ledger at publish time; the ten '
                'newest verified controls follow below.</p>')
        # One track, whose contents are the list plus an aria-hidden copy of itself. The animation
        # translates by exactly half the track, so the copy is where the original started.
        track = ('<div class="ticker" role="region" aria-label="Recently added controls">'
                 '<ul class="ticker-track">%s%s</ul></div>'
                 '%s'
                 % (items(rows), items(rows, hidden=True), modals(rows, ledger)))
    return "\n".join([
        START,
        '<section class="section ticker-section" id="coverage">',
        '<div class="wrap">',
        '<p class="eyebrow">Live coverage tracker</p>',
        '<h2>What it blocks today.</h2>',
        coverage_stats(counts),
        body,
        track,
        '<p class="fineprint ticker-foot">Generated at publish time from the ledger; each entry '
        'carries a recorded run. '
        '<a href="https://github.com/17-of-12/fleet-filter/blob/main/docs/EXPLOIT-CORPUS.md">'
        'Read the corpus ↗</a></p>',
        '</div>',
        '</section>',
        END,
    ])


def published_strings(rows, ledger=None):
    """Yield (entry, text) for every string the render takes from the ledger and puts on the page."""
    for date, cve, title, verdict in rows:
        for text in (cve, title, verdict, date, layer_of(cve, ledger)):
            yield (cve, text)
        for rule in signature_ids(cve, ledger):
            yield (cve, rule)


def estate_violation(rows, ledger=None):
    """The first (entry, text, pattern) that identifies the estate, or None when the render is safe.

    The scan covers the text we are about to publish, not only the two fields the ticker line shows:
    the modal also publishes the verdict, the date, the layer and the rule ids, and a host name hiding
    in any of those is the same leak - one the gate would have waved through, because the gate runs
    this same check.
    """
    for pattern in estate_patterns():
        for cve, text in published_strings(rows, ledger):
            if re.search(pattern, text, re.IGNORECASE):
                return (cve, text, pattern)
    return None


def render(site=None, ledger=None, limit=10):
    """The full index.html with its ticker block replaced; raises SystemExit if it would leak."""
    site = site or SITE
    try:
        with open(site) as handle:
            page = handle.read()
    except OSError as problem:
        refuse("ticker: cannot read %s: %s" % (site, problem), 2)
    if START not in page or END not in page:
        refuse("ticker: %s has no %s ... %s markers" % (site, START, END), 2)
    rows = entries(ledger, limit)
    new_block = block(rows, ledger, coverage_counts(ledger))
    violation = estate_violation(rows, ledger)
    if violation:
        refuse("ticker: entry %s names the estate (%s matched %s); fix the ledger entry"
               % (violation[0], violation[1], violation[2]), 1)
    head, rest = page.split(START, 1)
    _, tail = rest.split(END, 1)
    return head + new_block + tail, rows


def main(argv=None):
    """Write the ticker, or check that the committed page matches the ledger."""
    parser = argparse.ArgumentParser(description="Render the landing page's coverage ticker.")
    parser.add_argument("--check", action="store_true", help="fail if the page is stale")
    parser.add_argument("--limit", type=int, default=10)
    parser.add_argument("--site", default=None)
    parser.add_argument("--stdout", action="store_true", help="print instead of writing")
    args = parser.parse_args(argv)

    page, rows = render(args.site, None, args.limit)
    if args.stdout:
        print(page)
        return 0
    target = args.site or SITE
    current = open(target).read()
    if page == current:
        counts = coverage_counts()
        print("ticker: %d verified exploit(s), %d variant(s), page is current"
              % (counts["blocked"], counts["variants"]))
        return 0
    if args.check:
        print("ticker: %s is stale; run bin/render-site-ticker.py" % os.path.relpath(target, REPO),
              file=sys.stderr)
        return 1
    with open(target, "w") as handle:
        handle.write(page)
    counts = coverage_counts()
    print("ticker: %d verified exploit(s), %d variant(s) written to %s"
          % (counts["blocked"], counts["variants"], os.path.relpath(target, REPO)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
