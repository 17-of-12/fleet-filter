#!/usr/bin/env python3
# ruff: noqa: E501
"""The Movable Type 9 vhost for CVE-2026-144980: one app, two arms, one field of difference.

What this file is
-----------------
`mt-data-api.cgi` is the affected surface, and Movable Type ships no container image and no
downloadable tarball for a release that is not licensed, so this lane cannot `COPY` the vendor tree
the way lab/acronis-87887 did for Acronis. What it can do is hold the *behaviour* the advisory
describes in one place and derive both arms from it - the approach lab/servicenow-138442 takes with
its `sandbox_scope_check`, and the one that answers the standing objection that a "patched twin" is
really just a second page (lab/apps/pingam.md, lab/apps/dlink.md).

So this file holds the instance's content once (`BLOGS`, `ENTRIES`, `CATEGORIES`, `TAGS`,
`AUTHORS`, `PAGES`, `ASSETS`) plus one boolean per arm:

    vuln    view_permission_check = False   # every record answers, whoever asks  (9.3.2)
    patched view_permission_check = True    # only records the caller may view     (9.3.3)

`view_permission_check` is precisely what MTC-31924 / MTC-32016 - the two tickets the Six Apart
9.3.3 advisory maps to CVE-2026-144980 - added. The Data API's list endpoints returned records the
caller was not entitled to see, and that is CWE-203 (*observable response discrepancy*) in its
purest form: the difference between what a site will show and what a caller may see is itself the
leak, because it discloses that a draft exists, what it is titled, who wrote it and where it sits.

Everything else is byte-identical between the arms - the routes, the JSON field order, the
`Server:` header, the 404 page - so no measurement can be blamed on anything but the fix.

Why a table rather than a router
--------------------------------
`ROUTE_ROWS` below is the single source for four artefacts: the variant fixtures in
`controller/signatures/signatures.yaml`, `app/routes.json`, the per-arm answer files
`app/arms/{vuln,patched}.json`, and `session-probes.json`. All four come out of
`lab/mt-144980/gen_store_entry.py`, which imports this module and asks it what it would answer. A
signature naming a path the victim does not serve (or a victim serving one the signature does not
claim) is the drift the 63030 rule exists to prevent; here it is prevented by construction.

Modes
-----
    --serve PORT   run the vhost (the container's CMD)
    --self-test    recompute every declared answer and diff status/body/sha256/headers against
                   app/arms/<arm>.json - so editing app/ without regenerating the arm fails at
                   `podman build`, not at session time (lab/apps/pingam.md lost a re-provision to
                   exactly that ordering)
    --execute      as --self-test, plus fetch every declared request off a real socket and compare
                   the reply with the table - so a handler bug (a dropped query string, a HEAD that
                   sends a body) also fails at build time
    --dump         print the computed answer table as JSON

Standard library only, and 3.6-compatible where the interpreter is older than 3.7, because the gate
runs the repo's suites under 3.9 and 3.12 while containers run 3.12.
"""

from __future__ import print_function

import argparse
import hashlib
import json
import os
import socket
import sys
import threading

try:  # pragma: no cover
    from http.server import BaseHTTPRequestHandler
except ImportError:  # pragma: no cover
    from BaseHTTPServer import BaseHTTPRequestHandler  # type: ignore # noqa: F401

HERE = os.path.dirname(os.path.abspath(__file__))
ARMS = ("vuln", "patched")
CVE = "CVE-2026-144980"

# ---------------------------------------------------------------------------
# The instance: one set of content, two views of it.
# ---------------------------------------------------------------------------
# The shapes are Movable Type 9's Data API v2 wire shapes - `totalResults`/`items`, a `label` per
# record, the owning `blog` inlined - because that is what a real 9.3.x answer looks like; the
# content is the lab's. Every record carries the property that decides whether an anonymous caller
# may have it, and that property is the only thing the two arms read differently.

SITE = {
    "site_name": "Kestrel Field Notes",
    "api_version": "2.1",
    # The release each arm claims to be. It differs because the arms *are* different releases; the
    # finding is the body, not this header.
    "mt_version": {"vuln": "9.3.2", "patched": "9.3.3"},
}

BLOGS = [
    # view_option is the Movable Type setting that decides what an anonymous caller may list.
    {"id": 1, "name": "Field Notes", "short_site_url": "/field/", "view_option": "Published Only"},
    {"id": 2, "name": "Internal Operations", "short_site_url": "/internal/", "view_option": "Require Register"},
    {"id": 3, "name": "2027 Roadmap (staged)", "short_site_url": "/roadmap/", "view_option": "Disable View"},
]

ENTRIES = [
    {
        "id": 41, "blog_id": 1, "status": "Published", "category_id": 4, "author_id": 1,
        "title": "Q4 generator outage postmortem",
        "text": "The standby generator failed its weekly load test on 2026-12-02; the transfer "
                "switch was replaced and the log is attached.",
        "text_more": "Full timeline in the attached spreadsheet.",
        "basename": "q4-generator-outage-postmortem",
        "url": "/field/2026-12-02/q4-generator-outage-postmortem/index.html",
        "created_on": "2026-12-02T07:14:09+09:00", "modified_on": "2026-12-04T11:02:55+09:00",
        "published_on": "2026-12-04T11:02:55+09:00", "tags": [11],
    },
    {
        # The record the CVE is about. A draft: nothing about it is public, and 9.3.2 hands the
        # whole row - title, body, author, category - to an unauthenticated caller that asks.
        "id": 42, "blog_id": 1, "status": "Draft", "category_id": 5, "author_id": 2,
        "title": "Mergers: confidential acquisition draft",
        "text": "Letter of intent signed 2026-12-18; counsel retained; target codename Kestrel "
                "Holdings. Do not distribute before the board notice.",
        "text_more": "",
        "basename": "mergers-confidential-acquisition-draft",
        "url": "",
        "created_on": "2026-12-18T16:40:11+09:00", "modified_on": "2026-12-21T09:31:02+09:00",
        "published_on": None, "tags": [12],
    },
    {
        "id": 43, "blog_id": 1, "status": "In Review", "category_id": 4, "author_id": 1,
        "title": "Winter maintenance window",
        "text": "Window opens 2027-01-11 02:00 JST for the transformer swap.",
        "text_more": "",
        "basename": "winter-maintenance-window",
        "url": "",
        "created_on": "2026-12-19T10:05:00+09:00", "modified_on": "2026-12-19T10:05:00+09:00",
        "published_on": None, "tags": [],
    },
    {
        # Published, but inside a blog whose view_option is Require Register: not for an anonymous
        # caller either, and 9.3.2 returns it anyway.
        "id": 44, "blog_id": 2, "status": "Published", "category_id": 6, "author_id": 3,
        "title": "January on-call rota",
        "text": "Week 1 Lindqvist, week 2 Okafor, week 3 Ferreira, week 4 Nakamura.",
        "text_more": "",
        "basename": "january-on-call-rota",
        "url": "/internal/2026-12-20/january-on-call-rota/index.html",
        "created_on": "2026-12-20T08:00:00+09:00", "modified_on": "2026-12-20T08:00:00+09:00",
        "published_on": "2026-12-20T08:00:00+09:00", "tags": [13],
    },
    {
        # A blog staged with Disable View: the site is not live at all, and the Data API still lists it.
        "id": 45, "blog_id": 3, "status": "Published", "category_id": 7, "author_id": 2,
        "title": "Roadmap: Q1 2027 items",
        "text": "Deprecate the legacy importer; move asset previews to the CDN; pilot the new editor.",
        "text_more": "",
        "basename": "roadmap-q1-2027-items",
        "url": "",
        "created_on": "2026-12-21T13:20:00+09:00", "modified_on": "2026-12-22T08:11:00+09:00",
        "published_on": "2026-12-21T13:20:00+09:00", "tags": [],
    },
    {
        # Timed: published in the future, so it must not be listed yet even inside its own blog.
        "id": 46, "blog_id": 1, "status": "Timed", "category_id": 5, "author_id": 1,
        "title": "New blog theme",
        "text": "The 2027 theme ships on 2027-01-04.",
        "text_more": "",
        "basename": "new-blog-theme",
        "url": "",
        "created_on": "2026-12-22T09:00:00+09:00", "modified_on": "2026-12-22T09:00:00+09:00",
        "published_on": "2027-01-04T09:00:00+09:00", "tags": [],
    },
]

CATEGORIES = [
    {"id": 4, "blog_id": 1, "category": "Outages"},
    {"id": 5, "blog_id": 1, "category": "Ops"},
    {"id": 6, "blog_id": 2, "category": "Rota"},
    {"id": 7, "blog_id": 3, "category": "Planning"},
]

TAGS = [
    {"id": 11, "name": "postmortem"},
    {"id": 12, "name": "kestrel-confidential"},
    {"id": 13, "name": "oncall"},
]

AUTHORS = [
    {"id": 1, "basename": "r.okafor", "name": "R. Okafor", "email": "r.okafor@example.com"},
    {"id": 2, "basename": "m.lindqvist", "name": "M. Lindqvist", "email": "m.lindqvist@example.com"},
    {"id": 3, "basename": "ops.roster", "name": "Ops Roster (unpublished)", "email": "roster@example.com"},
]

PAGES = [
    {"id": 81, "blog_id": 1, "title": "About", "status": "Published"},
    {"id": 82, "blog_id": 2, "title": "Runbook index", "status": "Published"},
]

ASSETS = [
    {"id": 71, "blog_id": 1, "file_name": "generator.jpg", "mimetype": "image/jpeg"},
    {"id": 72, "blog_id": 1, "file_name": "loi-scan.pdf", "mimetype": "application/pdf"},
    {"id": 73, "blog_id": 2, "file_name": "rota-2027.xlsx",
     "mimetype": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
]

# The single behaviour that separates the arms. False is 9.3.2 (every record answers); True is
# 9.3.3 (only records the caller may view answer).
ARM_FLAGS = {
    "vuln": {"view_permission_check": False},
    "patched": {"view_permission_check": True},
}

V2_COLLECTIONS = ["blogs", "entries", "pages", "assets", "categories", "authors"]


# ---------------------------------------------------------------------------
# The view rules. Written once, so the two containers cannot disagree about anything else.
# ---------------------------------------------------------------------------


def blog_viewable(blog_id, arm):
    """True when an anonymous caller may see that blog at all, per the arm's flag."""
    if not ARM_FLAGS[arm]["view_permission_check"]:
        return True
    matches = [b for b in BLOGS if b["id"] == blog_id]
    if not matches:
        return False
    # Movable Type's blog view permission: "Published Only" is public to anonymous visitors;
    # "Require Register" and "Disable View" are not, so nothing in those blogs is theirs to list.
    return matches[0]["view_option"] == "Published Only"


def entry_viewable(entry, arm):
    """True when an anonymous caller may see this entry, per the arm's flag."""
    if not ARM_FLAGS[arm]["view_permission_check"]:
        return True
    # Only a Published entry in a viewable blog. Draft, In Review and Timed are the definitions of
    # content that is not public yet, and they are what MTC-31924 was about.
    return entry["status"] == "Published" and blog_viewable(entry["blog_id"], arm)


def page_viewable(page, arm):
    if not ARM_FLAGS[arm]["view_permission_check"]:
        return True
    return page["status"] == "Published" and blog_viewable(page["blog_id"], arm)


def asset_viewable(asset, arm):
    if not ARM_FLAGS[arm]["view_permission_check"]:
        return True
    return blog_viewable(asset["blog_id"], arm)


def category_viewable(category, arm):
    if not ARM_FLAGS[arm]["view_permission_check"]:
        return True
    return blog_viewable(category["blog_id"], arm)


def author_viewable(author, arm):
    if not ARM_FLAGS[arm]["view_permission_check"]:
        return True
    # An author is listed when the caller is allowed to see something they wrote.
    return any(e["author_id"] == author["id"] for e in ENTRIES if entry_viewable(e, arm))


VIEW_RULES = {
    "blogs": lambda row, arm: blog_viewable(row["id"], arm),
    "entries": entry_viewable,
    "pages": page_viewable,
    "assets": asset_viewable,
    "categories": category_viewable,
    "authors": author_viewable,
}


def row_viewable(surface, row, arm):
    """Dispatch the right rule for one object, so a list and a detail route cannot disagree."""
    return VIEW_RULES[surface](row, arm)


def viewable_labels(arm):
    """The labels of every object this arm will hand out, across every collection.

    The PoC needs this set to tell "the arm disclosed a hidden record" apart from "the arm returned
    the published set". Deriving it from OBJECTS and VIEW_RULES - the same tables the vhost answers
    from - is what keeps the harness from carrying a second copy of the answer key, which is how a
    lane's expectations and its victim's rules drift apart and the test starts passing on a claim
    nobody measured.
    """
    labels = []
    collections = list(OBJECTS.items())
    # AUTHORS is not in OBJECTS (it has no list-vs-detail asymmetry to model), but the v2
    # `/v2/authors` route does answer from it, so the label set has to know about it or the harness
    # would call a legitimate author record a disclosure on both arms.
    if "authors" in VIEW_RULES and ("authors", AUTHORS) not in collections:
        collections.append(("authors", AUTHORS))
    for collection, rows in collections:
        for row in rows:
            if row_viewable(collection, row, arm):
                labels.append("%s:%s" % (_singular(collection), row["id"]))
    return labels


# ---------------------------------------------------------------------------
# Representations: the exact JSON bytes each endpoint answers with.
# ---------------------------------------------------------------------------


def _dump(obj):
    return json.dumps(obj, separators=(",", ":"))


def _blog_ref(blog_id):
    blog = [b for b in BLOGS if b["id"] == blog_id][0]
    return {"id": blog["id"], "name": blog["name"], "short_site_url": blog["short_site_url"]}


def entry_record(entry):
    """One entry, as the Data API v2 serialises it (field order included)."""
    author = [a for a in AUTHORS if a["id"] == entry["author_id"]][0]
    category = [c for c in CATEGORIES if c["id"] == entry["category_id"]][0]
    return _dump({
        "id": entry["id"],
        "label": "entry:%d" % entry["id"],
        "blog": _blog_ref(entry["blog_id"]),
        "category": {"id": category["id"], "label": category["category"]},
        "author": {"id": author["id"], "name": author["name"], "basename": author["basename"]},
        "status": entry["status"],
        "title": entry["title"],
        "basename": entry["basename"],
        "text": entry["text"],
        "text_more": entry["text_more"],
        "url": entry["url"],
        "created_on": entry["created_on"],
        "modified_on": entry["modified_on"],
        "published_on": entry["published_on"],
        "tag_set": [{"id": t, "name": [g for g in TAGS if g["id"] == t][0]["name"]}
                    for t in entry["tags"]],
    })


def page_record(page):
    return _dump({
        "id": page["id"],
        "label": "page:%d" % page["id"],
        "blog": _blog_ref(page["blog_id"]),
        "status": page["status"],
        "title": page["title"],
        "url": "/%s/pages/%s/index.html" % (_blog_ref(page["blog_id"])["short_site_url"].strip("/"),
                                             page["title"].lower().replace(" ", "-")),
    })


def asset_record(asset):
    return _dump({
        "id": asset["id"],
        "label": "asset:%d" % asset["id"],
        "blog": _blog_ref(asset["blog_id"]),
        "file_name": asset["file_name"],
        "mimetype": asset["mimetype"],
        "url": "/%s/assets/%s" % (_blog_ref(asset["blog_id"])["short_site_url"].strip("/"),
                                   asset["file_name"]),
    })


def category_record(category):
    return _dump({
        "id": category["id"],
        "label": "category:%d" % category["id"],
        "blog": _blog_ref(category["blog_id"]),
        "category": category["category"],
    })


def blog_record(blog):
    return _dump({
        "id": blog["id"],
        "label": "blog:%d" % blog["id"],
        "name": blog["name"],
        "short_site_url": blog["short_site_url"],
        "view_option": blog["view_option"],
        "status": "Active",
    })


def author_record(author):
    return _dump({"id": author["id"], "label": "author:%d" % author["id"], "name": author["name"],
                  "basename": author["basename"], "email": author["email"]})


RECORD = {"blogs": blog_record, "entries": entry_record, "pages": page_record,
          "assets": asset_record, "categories": category_record}

OBJECTS = {"blogs": BLOGS, "entries": ENTRIES, "pages": PAGES, "assets": ASSETS,
           "categories": CATEGORIES}


def v2_list_body(collection, arm, blog_id=None):
    """The v2 list payload: `{"totalResults":N,"items":[...]}` with only the rows the arm returns."""
    if collection == "authors":
        rows = [a for a in AUTHORS if author_viewable(a, arm)]
        items = "[{}]".format(",".join(author_record(a) for a in rows)) if rows else "[]"
        return 200, '{"totalResults":%d,"items":%s}' % (len(rows), items)
    rows = [r for r in OBJECTS[collection]
            if (blog_id is None or r["blog_id"] == blog_id or collection == "blogs")
            and row_viewable(collection, r, arm)]
    items = "[{}]".format(",".join(RECORD[collection](r) for r in rows)) if rows else "[]"
    return 200, '{"totalResults":%d,"items":%s}' % (len(rows), items)


def v2_detail_body(collection, object_id, arm):
    """The v2 single-object payload, or the 404 the arm answers when it refuses or it is absent."""
    request = "GET /v2/%s/%s" % (collection, object_id)
    rows = [r for r in OBJECTS[collection] if r["id"] == object_id]
    if not rows:
        # 9.3.2 and 9.3.3 answer a genuinely missing object identically, which is the control that
        # proves the difference on entry 42 is a permission check and not the endpoint switching off.
        return 404, _dump({"code": 404, "message": "Does not exist, or insufficient permissions.",
                           "request": request})
    row = rows[0]
    if ARM_FLAGS[arm]["view_permission_check"] and not row_viewable(collection, row, arm):
        # The fix's other half, and the reason this is CWE-203 rather than a plain information leak:
        # a hidden record and a missing record now produce the *same* answer, so the caller loses the
        # oracle itself, not only the field values.
        return 404, _dump({"code": 404, "message": "Does not exist, or insufficient permissions.",
                           "request": request})
    return 200, RECORD[collection](row)


def v1_list_body(ctype, blog_id, arm):
    """The pre-v2 spelling, `?__mode=list&type=<ctype>` (MT 6/7's Data API query form)."""
    if ctype in OBJECTS:
        rows = [r for r in OBJECTS[ctype] if r["blog_id"] == blog_id and row_viewable(ctype, r, arm)]
        items = "[{}]".format(",".join(RECORD[ctype](r) for r in rows)) if rows else "[]"
    else:
        return 404, _dump({"stat": "ng", "code": 5,
                           "message": "Invalid value or insufficient permissions."})
    return 200, '{"stat":"ok","request":"%s.list","count":%d,"%s":%s}' % (
        _singular(ctype), len(rows), ctype, items)


def v1_get_body(ctype, object_id, arm):
    if ctype not in OBJECTS:
        return 404, _dump({"stat": "ng", "code": 5,
                           "message": "Invalid value or insufficient permissions."})
    rows = [r for r in OBJECTS[ctype] if r["id"] == object_id]
    if not rows or not row_viewable(ctype, rows[0], arm):
        return 404, _dump({"stat": "ng", "code": 5,
                           "message": "Invalid value or insufficient permissions."})
    return 200, '{"stat":"ok","request":"%s.get","%s":%s}' % (
        _singular(ctype), _singular(ctype), RECORD[ctype](rows[0]))


def _singular(ctype):
    """The name a legacy response puts in its `request` field (`entries` -> `entry`).

    The inverse of `V1_TYPE_TO_COLLECTION` rather than `ctype[:-1]`: the naive trim turned `entries`
    into `entrie`, which MT never answers with, so the body of a 200 differed from the real CGI's for
    a reason that had nothing to do with the CVE.
    """
    for singular, plural in V1_TYPE_TO_COLLECTION.items():
        if plural == ctype:
            return singular
    return ctype[:-1] if ctype.endswith("s") else ctype


def _collection_from_query(query):
    """Which collection a legacy query asks about - from `type=` for `list`, from `<x>_id=` for `get`.

    `?__mode=get&blog_id=1&entry_id=41` names no `type=`, so reading only `type=` left the get rows
    with no collection and they answered 404 on both arms - again the shape of bug that reads as the
    CVE being fixed (friction-45).
    """
    if "type=" in query:
        return _plural(query.split("type=")[1].split("&")[0])
    for parameter, collection in (("entry_id", "entries"), ("page_id", "pages"), ("asset_id", "assets"),
                                  ("category_id", "categories"), ("tag_id", "tags"),
                                  ("author_id", "authors"), ("blog_id", "blogs")):
        if "%s=" % parameter in query:
            return collection
    return None


# ---------------------------------------------------------------------------
# The vhost's static pages (the surface the entry does not claim).
# ---------------------------------------------------------------------------

DEFAULT_404 = (
    "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n"
    "<html><head><title>404 Not Found</title></head>\n"
    "<body><h1>Not Found</h1>\n"
    "<p>The requested URL was not found on this server.</p>\n</body></html>\n"
)

MT_LOGIN_HTML = (
    "<html>\n<head><title>Login at a Movable Type installation</title></head>\n"
    "<body>\n<form method=\"post\" action=\"/mt/mt.cgi\">\n"
    "<input type=\"text\" name=\"__username\">\n<input type=\"password\" name=\"__password\">\n"
    "<input type=\"submit\" value=\"Log In\">\n</form>\n</body>\n</html>\n"
)

SITE_INDEX_HTML = (
    "<html>\n<head><title>{site}</title>\n"
    "<meta name=\"generator\" content=\"Movable Type {version}\"></head>\n"
    "<body>\n<h1>{site}</h1>\n<ul>\n"
    "<li><a href=\"/field/2026-12-02/q4-generator-outage-postmortem/index.html\">"
    "Q4 generator outage postmortem</a></li>\n</ul>\n</body>\n</html>\n"
)

SEARCH_RESULT_HTML = (
    "<html>\n<head><title>Search results for &ldquo;generator&rdquo;</title></head>\n<body>\n"
    "<h1>Search Results</h1>\n<ul>\n<li><a href=\"/field/2026-12-02/"
    "q4-generator-outage-postmortem/index.html\">Q4 generator outage postmortem</a></li>\n</ul>\n"
    "<p>1 result.</p>\n</body>\n</html>\n"
)

MT_FEED_XML = (
    "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<rss version=\"2.0\">\n<channel>\n"
    "<title>Field Notes</title>\n<item>\n<title>Q4 generator outage postmortem</title>\n"
    "<guid isPermaLink=\"false\">entry:41</guid>\n</item>\n</channel>\n</rss>\n"
)


def static_answer(path, arm):
    """The vhost's non-Data-API answers: identical on both arms apart from the version header."""
    if path == "/mt/mt.cgi":
        return 302, {"Content-Type": "text/html;charset=iso-8859-1",
                     "Server": "Apache/2.4.66 (Unix)",
                     "X-MT-Version": SITE["mt_version"][arm],
                     "Location": "/mt/mt-login.cgi?__mode=login_form"}, ""
    if path == "/mt/mt-login.cgi":
        return 200, {"Content-Type": "text/html;charset=iso-8859-1",
                     "Server": "Apache/2.4.66 (Unix)",
                     "X-MT-Version": SITE["mt_version"][arm]}, MT_LOGIN_HTML
    if path == "/index.html":
        return 200, {"Content-Type": "text/html;charset=iso-8859-1",
                     "Server": "Apache/2.4.66 (Unix)"}, SITE_INDEX_HTML.format(
            site=SITE["site_name"], version=SITE["mt_version"][arm])
    if path == "/mt/mt-search.cgi":
        return 200, {"Content-Type": "text/html;charset=iso-8859-1",
                     "Server": "Apache/2.4.66 (Unix)"}, SEARCH_RESULT_HTML
    if path in ("/mt/mt-feed.cgi", "/mt/mt-tb.cgi"):
        return 200, {"Content-Type": "application/rss+xml;charset=utf-8",
                     "Server": "Apache/2.4.66 (Unix)"}, MT_FEED_XML
    return 404, {"Content-Type": "text/html;charset=iso-8859-1",
                 "Server": "Apache/2.4.66 (Unix)"}, DEFAULT_404


# ---------------------------------------------------------------------------
# The route table: every request this vhost answers, and which variant of the signature claims it.
# ---------------------------------------------------------------------------
# The Data API is reachable under three document layouts that Movable Type installs all use - a
# `mt/` directory, a `mt-bin/` directory, or the CGI at the document root - so the entry claims all
# three, the way lab/dotnet-142748 lists one handler's path spellings instead of inventing new ones.
MOUNTS = ["/mt", "/mt-bin", ""]

# The v2 collections whose list endpoints the advisory's "Data API list endpoints" can mean, and
# which this instance holds content in. `/v2/templates`, `/v2/websites` and the rest of the published
# route table are deliberately not claimed here: the lab holds no templates, and claiming a route the
# victim does not serve is the drift the 63030 rule forbids.
V2_LISTS = ["blogs", "entries?blog_id=1", "entries?blog_id=2", "entries?blog_id=3",
            "pages?blog_id=1", "assets?blog_id=1", "categories?blog_id=1", "authors"]
V2_DETAILS = ["entries/41", "entries/42", "entries/44", "entries/9999", "blogs/1", "blogs/2"]

# The pre-v2 spelling of the same questions: `?__mode=<verb>` instead of a path. Its own variant,
# because it is matched on the query string and not on the path.
V1_QUERIES = ["list&blog_id=1&type=entry", "list&blog_id=2&type=entry", "list&blog_id=1&type=page",
              "list&blog_id=1&type=asset", "list&blog_id=1&type=category",
              "get&blog_id=1&entry_id=41", "get&blog_id=1&entry_id=42"]

# The rest of the vhost, which the entry does not claim but the A/B has to show proxied while the
# Data API rows are answered inline.
ADMIN_ROUTES = [
    ("GET", "/mt/mt.cgi", "the MT admin UI: an anonymous GET is redirected to the login form"),
    ("GET", "/mt/mt-login.cgi?__mode=login_form", "the login form itself"),
    ("GET", "/index.html", "the static index the same vhost serves beside the CGI"),
    ("GET", "/mt/mt-search.cgi?blog_id=1&search=generator",
     "MT's search CGI: finds only published entries on both arms - the baseline the Data API's "
     "behaviour is measured against"),
    ("GET", "/mt/mt-feed.cgi?blog_id=1", "the RSS feed CGI (a different CGI, not the Data API)"),
    ("GET", "/mt/mt-tb.cgi?__mode=list&entry_id=41", "the TrackBack CGI (also not the Data API)"),
    ("GET", "/favicon.ico", "absent: the vhost has no icon, so this is a real origin 404"),
    ("GET", "/robots.txt", "absent"),
]


def route_rows():
    """Every row this vhost answers, as dicts (the shape gen_store_entry.py and routes.json use).

    A row is `positive` for the variant that claims it, `control` for vhost traffic the entry does
    not claim, and `negative` for a request listed only to record that a sibling variant - not this
    one - owns it. Both spellings of one request body are written from one place so the harness
    cannot read the wrong key and send an empty body (friction-179).
    """
    rows = []
    for mount in MOUNTS:
        for listing in V2_LISTS:
            collection = listing.split("?")[0]
            blog_id = int(listing.split("blog_id=")[1]) if "blog_id=" in listing else None
            rows.append({"method": "GET", "request": "%s/mt-data-api.cgi/v2/%s" % (mount, listing),
                         "group": "positive", "variant": "data_api_v2_list",
                         "surface": "v2", "collection": collection, "blog_id": blog_id,
                         "object_id": None, "mount": mount, "note": "v2 list %s" % listing})
        for detail in V2_DETAILS:
            collection, _, ident = detail.partition("/")
            rows.append({"method": "GET", "request": "%s/mt-data-api.cgi/v2/%s" % (mount, detail),
                         "group": "positive", "variant": "data_api_v2_list",
                         "surface": "v2", "collection": collection, "blog_id": None,
                         "object_id": int(ident), "mount": mount, "note": "v2 detail %s" % detail})
    # A HEAD on a claimed path: the gateway's rule is not verb-specific, and a lane that only ever
    # tests GET leaves a HEAD as an undocumented surprise (the dotnet lane's lesson).
    rows.append({"method": "HEAD", "request": "/mt/mt-data-api.cgi/v2/entries?blog_id=1",
                 "group": "positive", "variant": "data_api_v2_list", "surface": "v2",
                 "collection": "entries", "blog_id": 1, "object_id": None, "mount": "/mt",
                 "note": "the same v2 list route asked with HEAD (no response body)"})
    for mount in MOUNTS:
        for query in V1_QUERIES:
            mode = query.split("&")[0]
            ctype = _collection_from_query(query)
            entry_id = int(query.split("entry_id=")[1]) if "entry_id=" in query else None
            blog_id = int(query.split("blog_id=")[1].split("&")[0]) if "blog_id=" in query else None
            rows.append({"method": "GET", "request": "%s/mt-data-api.cgi?__mode=%s" % (mount, query),
                         "group": "positive", "variant": "data_api_legacy_query",
                         "surface": "v1", "mode": mode, "collection": ctype, "blog_id": blog_id,
                         "object_id": entry_id, "mount": mount, "note": "legacy __mode=%s" % query})
    for method, request, note in ADMIN_ROUTES:
        rows.append({"method": method, "request": request, "group": "control",
                     "variant": "mt_admin_surface", "surface": "static", "collection": None,
                     "blog_id": None, "object_id": None, "mount": None, "note": note})
    # Cross-declared negatives: the same requests, listed against the variant that must NOT match
    # them, so the fixture sets of the two Data API variants are provably disjoint. dotnet-142748
    # does the same thing for its .cspx / .cspx.cs pair.
    rows.append({"method": "GET", "request": "/mt/mt.cgi?__mode=login", "group": "negative",
                 "variant": "data_api_v2_list", "surface": "static", "collection": None,
                 "blog_id": None, "object_id": None, "mount": None,
                 "note": "mt.cgi in the same directory: a different CGI, not claimed here"})
    rows.append({"method": "GET", "request": "/mt/mt-data-api.cgi/v2/entries?blog_id=1",
                 "group": "negative", "variant": "data_api_legacy_query", "surface": "v2",
                 "collection": "entries", "blog_id": 1, "object_id": None, "mount": "/mt",
                 "note": "the v2 spelling: owned by the sibling variant, not this one"})
    rows.append({"method": "GET", "request": "/mt/mt.cgi", "group": "negative",
                 "variant": "data_api_legacy_query", "surface": "static", "collection": None,
                 "blog_id": None, "object_id": None, "mount": None,
                 "note": "the admin UI: not part of the Data API"})
    return rows


V1_TYPE_TO_COLLECTION = {
    "entry": "entries", "page": "pages", "asset": "assets", "category": "categories",
    "tag": "tags", "blog": "blogs", "author": "authors", "template": "templates",
    "website": "websites",
}


def _plural(ctype):
    """Map a legacy `type=` value onto the collection it names (`entry` -> `entries`).

    An explicit table rather than `ctype + "s"`: the naive version produced `entrys`, a collection no
    Movable Type release has, so the v1 rows answered 404 on *both* arms - a bug that looks exactly
    like this CVE being fixed (friction-45: the route table and the app disagreeing).
    """
    if ctype in V1_TYPE_TO_COLLECTION:
        return V1_TYPE_TO_COLLECTION[ctype]
    return ctype if ctype.endswith("s") else ctype + "s"


ROW_INDEX = {(row["method"], row["request"]): row for row in route_rows()}


def request_body(row):
    """The body a declared request carries - every declared row here is a GET or a HEAD.

    A function rather than an inferred field, and written into app/routes.json under *both* `body`
    and `request_body`: a harness that read the wrong key sent an empty body and exited 0
    (friction-179), so the value is produced once and both names come from one call.
    """
    return None if row["method"] in ("GET", "HEAD") else ""


def answer(method, request, arm):
    """The exact (status, headers, body) this vhost returns for one request on one arm."""
    if method not in ("GET", "HEAD", "POST"):
        return 405, {"Content-Type": "text/html;charset=iso-8859-1",
                     "Server": "Apache/2.4.66 (Unix)"}, \
            "<html><head><title>405 Method Not Allowed</title></head><body>\n" \
            "<h1>Method Not Allowed</h1>\n</body></html>\n"
    row = ROW_INDEX.get((method, request))
    if row is None:
        return 404, {"Content-Type": "text/html;charset=iso-8859-1",
                     "Server": "Apache/2.4.66 (Unix)"}, DEFAULT_404
    if row["surface"] == "v2":
        if row["object_id"] is None:
            status, body = v2_list_body(row["collection"], arm, row["blog_id"])
        else:
            status, body = v2_detail_body(row["collection"], row["object_id"], arm)
    elif row["surface"] == "v1":
        if row["mode"] == "list":
            status, body = v1_list_body(row["collection"], row["blog_id"], arm)
        else:
            status, body = v1_get_body(row["collection"], row["object_id"], arm)
    else:
        status, headers, body = static_answer(request.split("?", 1)[0], arm)
        return status, headers, body
    return status, {"Content-Type": "application/json;charset=utf-8",
                    "Server": "Apache/2.4.66 (Unix)",
                    "X-MT-Version": SITE["mt_version"][arm]}, body


# ---------------------------------------------------------------------------
# The server, the self-test, the executor.
# ---------------------------------------------------------------------------


class MTVHostHandler(BaseHTTPRequestHandler):
    """Serves the arm's answers; `arm` is set on the class by --serve before the server starts."""

    arm = "vuln"
    server_version = "Apache/2.4.66 (Unix)"
    protocol_version = "HTTP/1.1"

    def _respond(self, method):
        status, headers, body = answer(method, self.path, self.arm)
        payload = b"" if method == "HEAD" else body.encode("utf-8")
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    def do_GET(self):
        self._respond("GET")

    def do_HEAD(self):
        self._respond("HEAD")

    def do_POST(self):
        self._respond("POST")

    def log_message(self, fmt, *args):  # pragma: no cover
        sys.stderr.write("%s - - [%s] %s\n"
                         % (self.address_string(), self.log_date_time_string(), fmt % args))


def arm_spec_path(arm):
    return os.path.join(HERE, "arms", "%s.json" % arm)


def load_arm(arm):
    with open(arm_spec_path(arm)) as handle:
        return json.load(handle)


def check_arm(arm, execute=False):
    """Recompute the declared answers; with `execute`, also fetch them over a real socket.

    The socket fetch sends the row's own method. Asking a HEAD row as a GET - which an earlier
    version of this function did - makes the "a HEAD carried a body" assertion check a response the
    server was never asked for, and would have hidden the bug it found the first time it ran.
    """
    problems = []
    spec = load_arm(arm)
    live_port = None
    for row in spec["routes"]:
        method, request = row["method"], row["request"]
        declared = row["answer"]
        status, headers, body = answer(method, request, arm)
        payload = b"" if method == "HEAD" else body.encode("utf-8")
        computed = {"status": status, "headers": headers, "body": body,
                    "body_sha256": hashlib.sha256(payload).hexdigest(), "bytes": len(payload)}
        for key in ("status", "body_sha256", "bytes"):
            if computed[key] != declared[key]:
                problems.append("%s %s: %s is %r in the app and %r in app/arms/%s.json"
                                % (method, request, key, computed[key], declared[key], arm))
        for name, value in declared.get("headers", {}).items():
            if computed["headers"].get(name) != value:
                problems.append("%s %s: header %s is %r in the app and %r in the arm"
                                % (method, request, name, computed["headers"].get(name), value))
        if execute:
            if live_port is None:
                live_port = start_once(arm)
            wire_status, wire_headers, wire_body = fetch(method, request, live_port)
            if wire_status != computed["status"]:
                problems.append("%s %s: the socket answered %s, the table says %s"
                                % (method, request, wire_status, computed["status"]))
            if method != "HEAD" and wire_body != body:
                problems.append("%s %s: the socket's body differs from the table's" % (method, request))
            if method == "HEAD" and wire_body:
                problems.append("%s %s: a HEAD carried a body of %d bytes"
                                % (method, request, len(wire_body)))
            for name, value in headers.items():
                if wire_headers.get(name.lower()) != value:
                    problems.append("%s %s: the socket sent %s=%r, the table says %r"
                                    % (method, request, name, wire_headers.get(name.lower()), value))
    return problems


def fetch(method, request, port, timeout=5):
    """One raw request on a fresh socket: (status, headers-lowercased, body)."""
    sock = socket.create_connection(("127.0.0.1", int(port)), timeout=timeout)
    try:
        sock.sendall(("%s %s HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                     % (method, request)).encode("ascii"))
        chunks = []
        while True:
            piece = sock.recv(65536)
            if not piece:
                break
            chunks.append(piece)
    finally:
        sock.close()
    raw = b"".join(chunks)
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    headers = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers[name.strip().lower()] = value.strip()
    return status, headers, body.decode("utf-8", "replace")


def start_once(arm):
    """Start the vhost on an ephemeral port in a background thread and return the port."""
    handler = type("ScopedHandler", (MTVHostHandler,), {"arm": arm})
    server = _server(0, handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    thread.daemon = True
    thread.start()
    return server.server_address[1]


def serve(arm, port, bind="127.0.0.1"):
    MTVHostHandler.arm = arm
    server = _server(port, MTVHostHandler, bind)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:  # pragma: no cover
        pass
    finally:
        server.server_close()


def _server(port, handler_class, bind="127.0.0.1"):
    """An HTTP server on `port` at `bind` (0 = ephemeral), on both interpreter shapes this file runs on.

    `bind` defaults to loopback because the file is also run directly on a shared host, where a
    victim that binds 0.0.0.0 answers on every interface. In a container the app *must* be told to
    bind 0.0.0.0: `podman run -p 8186:8080` forwards to the container's routable address, not to its
    loopback, so a server bound to 127.0.0.1 inside the container leaves the published port refusing
    connections while `ss` on the host still shows it listening (the first build of this victim did
    exactly that, and the Containerfile's ENV MT_ARM/MT_BIND pair is what carries it now).
    """
    try:
        from http.server import ThreadingHTTPServer

        return ThreadingHTTPServer((bind, int(port)), handler_class)
    except ImportError:  # pragma: no cover - pre-3.7 interpreters
        import SocketServer
        from BaseHTTPServer import HTTPServer

        class _ThreadedHTTPServer(SocketServer.ThreadingMixIn, HTTPServer):
            daemon_threads = True

        return _ThreadedHTTPServer((bind, int(port)), handler_class)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Movable Type 9 vhost for %s" % CVE)
    parser.add_argument("--arm", required=True, choices=list(ARMS))
    parser.add_argument("--serve", metavar="PORT", help="run the vhost on PORT")
    parser.add_argument("--bind", default=os.environ.get("MT_BIND", "127.0.0.1"),
                        help="address to serve on (the container sets MT_BIND=0.0.0.0; see _server)")
    parser.add_argument("--self-test", action="store_true",
                        help="diff the computed answers against app/arms/<arm>.json")
    parser.add_argument("--execute", action="store_true",
                        help="as --self-test, and fetch every declared request over a socket too")
    parser.add_argument("--dump", action="store_true", help="print the computed answer table")
    args = parser.parse_args(argv)

    if args.serve:
        serve(args.arm, args.serve, args.bind)
        return 0
    if args.dump:
        table = {}
        for row in route_rows():
            status, headers, body = answer(row["method"], row["request"], args.arm)
            table["%s %s" % (row["method"], row["request"])] = {"status": status,
                                                                "headers": headers, "body": body}
        print(json.dumps(table, indent=2, sort_keys=True))
        return 0

    problems = check_arm(args.arm, execute=args.execute)
    if problems:
        for problem in problems[:40]:
            sys.stderr.write("self-test: %s\n" % problem)
        return 1
    print("self-test: %s arm (%s), %d routes, computed answers match app/arms/%s.json%s"
          % (args.arm, SITE["mt_version"][args.arm], len(load_arm(args.arm)["routes"]), args.arm,
             " and the socket replies" if args.execute else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
