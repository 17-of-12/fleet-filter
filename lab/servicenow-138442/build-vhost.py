#!/usr/bin/env python3
r"""Build the CVE-2026-138442 victim's route table and arm specs out of the store entry.

Two artefacts per arm, both generated, both committed - the pattern `lab/pingam-133146/build-vhost.py`
and `lab/apim-139934/build-vhost.py` carry:

    app/routes.json        every request the entry declares, with the variant and fixture group each
                           row came from. One list, three consumers (the store's fixture lists, the
                           victim's route table, poc.py's probe list) because the entry and the victim
                           have to be one list: `lab/iis-145705` and `lab/dotnet-142748` are the two
                           corrections where a lane served a surface its entry did not declare, and
                           friction-179 is the one where the same value was named `body` in one
                           artefact and `request_body` in another, so a harness reading the second one
                           sent every POST empty and still exited 0. Every row here carries both names
                           from one constructor, `gen_store_entry.route_rows()`.
    app/arms/<arm>.json    the arm: identity (product, version, image, container, published port), the
                           arm switch (`sandbox_scope_check`), and the rows with the answer the arm
                           gives each one - `status`, `headers`, `body`, `body_sha256`.

Why generated instead of typed: a hand-written answer table is the artefact that quietly disagrees
with the code. Every answer here comes from `app/snowserver.py:answer()` - the same function the
server answers from - and the Containerfile re-runs `snowserver.py --arm <arm> --self-test` at build
time, which recomputes every row and diffs status, body hash and headers. "The spec is what the code
says" is mechanical, not a claim.

    ./build-vhost.py                      # regenerate app/routes.json and both arm specs
    ./build-vhost.py --check              # fail if the committed files are not this render
    ./build-vhost.py --print vuln         # print one arm's spec
    ./build-vhost.py --check --out tmp/staging           # the Containerfile's staging pattern
    ./build-vhost.py --entry /tmp/x.yaml --out tmp/staging

`--entry` is how the staging pattern avoids the entry/provision chicken-and-egg: `provision.sh`
renders the entry with `gen_store_entry.py --out`, then builds the specs from that file, so the
`store_sha256` baked into the image is the one the entry that is being deployed carries.

`check_arm_table()` is this lane's extra check: `arms.tsv` (what provision.sh builds and publishes)
and `app/snowserver.py:ARMS` (what the server and the generator describe) must agree column for
column. Neither file imports the other, so nothing else would notice if a port changed in one and not
the other - the failure shape friction-159 was filed for.
"""

import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "app"))

import gen_store_entry as gse                                # noqa: E402  the entry and its routes
import snowserver                                            # noqa: E402  the code under test

APP = os.path.join(HERE, "app")
GENERATED_BY = "lab/servicenow-138442/build-vhost.py"
ARMS_TSV = os.path.join(HERE, "arms.tsv")

# The route table's own explanation, quoted into app/routes.json so the file says who wrote it and
# why it is one list (the same habit as lab/pingam-133146/app/routes.json's `note`).
ROUTES_NOTE = (
    "Every request the signature entry declares, in one list, so the entry and the victim cannot "
    "drift (the 63030 rule). {lane}/build-vhost.py writes this and both arm specs from "
    "{lane}/gen_store_entry.py's route_rows(); the Containerfile checks the copy it baked. Every row "
    "carries its request body as both `body` and `request_body` - one value from one constructor, "
    "because the two artefacts used to name it differently and a harness reading the wrong one sent an "
    "empty body and exited 0 (friction-179). Rows are deduplicated on (method, request, body), so a "
    "path that is a negative fixture of one variant and a positive fixture of the other appears once."
).format(lane="lab/servicenow-138442")


def file_sha256(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def tsv_rows(path=ARMS_TSV):
    """Parse arms.tsv: the first non-comment line is the header, the rest are the arm rows."""
    lines = [line.rstrip("\n") for line in open(path, encoding="utf-8") if line.strip()]
    header = [column for column in lines[0].lstrip("#").strip().split("\t")]
    rows = []
    for line in lines[1:]:
        if line.startswith("#"):
            continue
        values = line.split("\t")
        if len(values) != len(header):
            raise SystemExit("build-vhost.py: %s: row has %d fields, header has %d: %s"
                             % (path, len(values), len(header), line[:80]))
        rows.append(dict(zip(header, [value.strip() for value in values])))
    return rows


def check_arm_table(path=ARMS_TSV):
    """Every column arms.tsv states must equal what app/snowserver.py:ARMS states for that arm."""
    problems = []
    rows = tsv_rows(path)
    if sorted(row["role"] for row in rows) != sorted(snowserver.ARMS):
        problems.append("arms.tsv roles %s != app/snowserver.py ARMS roles %s"
                        % (sorted(row["role"] for row in rows), sorted(snowserver.ARMS)))
    for row in rows:
        table = snowserver.ARMS.get(row["role"])
        if table is None:
            continue
        for column, value in row.items():
            if column == "role":
                continue
            if str(table.get(column)) != value:
                problems.append("%s: arms.tsv says %s=%r, app/snowserver.py says %r"
                                % (row["role"], column, value, table.get(column)))
    return problems


def row_answer(arm, row):
    """The arm's answer to one declared row, computed by the code that serves it."""
    path, _, query = row["request"].partition("?")
    status, headers, body = snowserver.answer(arm, row["method"], path, query or None,
                                              row.get("request_body", row.get("body")))
    return {"status": status, "headers": headers, "body": body,
            "body_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
            "bytes": len(body.encode("utf-8"))}


def render_routes(store_path=None):
    """app/routes.json as a JSON string, byte-for-byte what --check compares against."""
    document = {"cve": gse.CVE, "generated_by": GENERATED_BY, "note": ROUTES_NOTE,
                "store_sha256": gse.store_sha256(store_path),
                "routes": gse.route_rows()}
    return json.dumps(document, indent=2, sort_keys=True) + "\n"


def render_arm(arm, store_path=None):
    """app/arms/<arm>.json as a JSON string: the arm's identity plus every row with its answer."""
    spec = dict(snowserver.ARMS[arm])
    rows = gse.route_rows()
    spec.update({
        "cve": gse.CVE,
        "generated_by": GENERATED_BY,
        "app": "app/snowserver.py",
        "app_sha256": file_sha256(os.path.join(HERE, "app", "snowserver.py")),
        "entry_sha256": gse.rendered_entry_sha256(),
        "store_sha256": gse.store_sha256(store_path),
        "routes": [dict(row, answer=row_answer(arm, row)) for row in rows],
    })
    return json.dumps(spec, indent=2, sort_keys=True) + "\n"


def render_all(out_dir, store_path=None):
    """Write (or return) the three generated files into `out_dir`."""
    files = {"routes.json": render_routes(store_path)}
    for arm in sorted(snowserver.ARMS):
        files["arms/%s.json" % arm] = render_arm(arm, store_path)
    if out_dir:
        for name, text in files.items():
            target = os.path.join(out_dir, name)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "w", encoding="utf-8") as handle:
                handle.write(text)
    return files


def check(out_dir=None, store_path=None):
    """Compare the committed (or staged) files against this render; return the list of complaints."""
    target_dir = out_dir or APP
    problems = []
    for name, text in render_all(None, store_path).items():
        target = os.path.join(target_dir, name)
        if not os.path.isfile(target):
            problems.append("%s: missing (run build-vhost.py)" % target)
            continue
        current = open(target, encoding="utf-8").read()
        if current != text:
            problems.append("%s: not this render (file sha256 %s, render sha256 %s) - regenerate with "
                            "build-vhost.py, and re-run gen_store_entry.py --write-store if the entry "
                            "itself changed"
                            % (target, hashlib.sha256(current.encode()).hexdigest()[:16],
                               hashlib.sha256(text.encode()).hexdigest()[:16]))
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description="generate the %s route table and arm specs" % gse.CVE)
    parser.add_argument("--out", default=None, metavar="DIR",
                        help="write into DIR instead of %s (the Containerfile's staging pattern)" % APP)
    parser.add_argument("--check", action="store_true",
                        help="exit 1 unless the files on disk are exactly this render")
    parser.add_argument("--print", dest="print_arm", choices=sorted(snowserver.ARMS),
                        help="print one arm's spec instead of writing")
    parser.add_argument("--entry", default=None, metavar="FILE",
                        help="hash this store file instead of controller/signatures/signatures.yaml")
    args = parser.parse_args(argv)

    if args.print_arm:
        sys.stdout.write(render_arm(args.print_arm, args.entry))
        return 0

    # Checked on every invocation but --print, including a plain regenerate: a lane whose arms.tsv and
    # app/snowserver.py disagree about a port should fail at the first command the operator runs, not
    # when the container answers on a port no artefact names.
    problems = check_arm_table()
    if problems:
        for problem in problems:
            print("CHECK: %s" % problem, file=sys.stderr)
        return 1

    if args.out:
        # A staged build checks the staged copy against the render, so a staged file nobody regenerated
        # fails the build instead of shipping (lab/pingam-133146/build-vhost.py's --check --out).
        staged = check(args.out, args.entry) if args.check else []
        if staged:
            for problem in staged:
                print("CHECK: %s" % problem, file=sys.stderr)
            return 1
        render_all(args.out, args.entry)
        print("wrote staged artefacts into %s" % args.out)
        return 0

    if args.check:
        problems = check(None, args.entry)
        if problems:
            for problem in problems:
                print("CHECK: %s" % problem, file=sys.stderr)
            return 1
        print("CHECK: app/routes.json and both arm specs are this render")
        return 0

    render_all(APP, args.entry)
    print("wrote app/routes.json and app/arms/{vuln,patched}.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
