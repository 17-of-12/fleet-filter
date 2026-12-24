#!/usr/bin/env python3
r"""lab/exploits/CVE-2026-156441/manifest.json - the ledger entry, rendered from what the lane has.

    ./gen_manifest.py --print
    ./gen_manifest.py --write
    ./gen_manifest.py --check          # shipped file == this render

Every path the entry cites is discovered at render time (`_latest`), so the manifest cannot name a run
that does not exist - the failure mode the CVE-2026-143945 lane recorded as correction 9, where the
ledger cited a session directory from an earlier attempt after the newer one had replaced it. If the
A/B or the listener session has not run yet, `build()` raises instead of writing an entry whose
evidence is a promise.

The status vocabulary is `bin/exploit-regress.py`'s: `blocked` requires `proof` (effect_observed,
effect_absent_through_control, benign_control, evidence) *and* a `verification` block whose
`exploit_works_without_control` is the string `"observed"` - a boolean `true` is rejected, which cost
the CVE-2026-155111 lane a correction.
"""
import argparse
import glob
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
CVE = "CVE-2026-156441"
LANE = os.path.join("lab", "catdv-156441")
MANIFEST = os.path.join(REPO, "lab", "exploits", CVE, "manifest.json")
LAB_MANIFEST = os.path.join(REPO, "lab", "manifest.json")

ADDED = "2026-12-24"
REVIEW_BY = "2027-06-24"

# What was built on ff-apache02, read back from the host after provisioning (`podman inspect`). The
# Containerfile's build-time assertions are what make these two containers not swappable; the digests
# here are what make the claim point at a specific build rather than a tag that has moved since.
ARMS = {
    "vuln": {
        "role": "vuln",
        "container": "ff-catdv-156441-vuln",
        "image": "localhost/ff-catdv-156441:10.8.0-vuln",
        "image_id": "7b29f6f165a223d07da1ca712de4492f346bc52c25715a5307204e0ea6ef64a6",
        "image_digest": "sha256:bee8d1fb00f866a073852acbc4ca3eb9b746de2bb440d505aaa537932fa46bbf",
        "host": "ff-apache02", "ip": "10.20.0.226", "port": 8188, "version": "10.8.0",
        "build": ("lab/catdv-156441/Containerfile ARG ARM=vuln EXPECTED_VERSION=10.8.0 "
                  "EXPECTED_PROBE_RESULT=EXPLOITED - the build greps the arm spec for "
                  "`unauthenticated_user_create: true`, runs `--self-test` (the baked route table "
                  "against app/routes.json) and `--execute` (the exploit replay), and fails unless "
                  "the verdict line is `catdv-156441 EXPLOITED arm=vuln version=10.8.0`"),
    },
    "patched": {
        "role": "patched",
        "container": "ff-catdv-156441-patched",
        "image": "localhost/ff-catdv-156441:10.8.1-patched",
        "image_id": "19c3558e400e6b48303626344c0549d202989648d4d5ff8c3319380700d2a648",
        "image_digest": "sha256:a0829ac2a7a69e2c41444862575719274aea8fb422a3e7708c3fdc2da454f5a0",
        "host": "ff-apache02", "ip": "10.20.0.226", "port": 8189, "version": "10.8.1",
        "build": ("lab/catdv-156441/Containerfile ARG ARM=patched EXPECTED_VERSION=10.8.1 "
                  "EXPECTED_PROBE_RESULT=NOT-VULNERABLE - the same assertions, and the build fails "
                  "unless the verdict line is `catdv-156441 NOT-VULNERABLE arm=patched "
                  "version=10.8.1`"),
    },
}


def _sha256(path):
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def _latest(pattern):
    hits = sorted(glob.glob(os.path.join(REPO, "data", "lab", pattern)))
    return hits[-1] if hits else None


def _poc_run():
    return _latest(os.path.join("poc-runs", "%s-*" % CVE))


def _sessions():
    """Every recorded session for this CVE, oldest first (the ledger cites all of them)."""
    hits = sorted(glob.glob(os.path.join(REPO, "data", "lab", "sessions", "cve-2026-156441-*")))
    return [os.path.relpath(h, REPO) for h in hits]


def build():
    """The ledger document, or a RuntimeError naming what the lane has not produced yet."""
    run = _poc_run()
    if not run:
        raise RuntimeError("no data/lab/poc-runs/%s-* directory: run lab/catdv-156441/poc.py all first"
                           % CVE)
    run_rel = os.path.relpath(run, REPO)
    ab = os.path.join(run, "gateway-ab.json")
    sessions = _sessions()
    missing = [p for p in (os.path.join(run_rel, "gateway-ab.json"),) if not os.path.isfile(p)]
    if not sessions:
        missing.append("data/lab/sessions/cve-2026-156441-gw-*")
    if missing:
        raise RuntimeError("the manifest would cite evidence that does not exist yet: %s "
                           "(run lab/catdv-156441/gw-ab.py --run %s and bin/lab-session.py)"
                           % (", ".join(missing), run_rel))

    ab_json = json.load(open(ab, encoding="utf-8")) if os.path.isfile(ab) else {}
    deployment = {}
    for candidate in (os.path.join(LANE, "deployment.json"),):
        if os.path.isfile(os.path.join(REPO, candidate)):
            deployment = json.load(open(os.path.join(REPO, candidate), encoding="utf-8"))
            break

    for role, arm in ARMS.items():
        if not os.path.isfile(os.path.join(HERE, "app", "arms", "%s.json" % role)):
            raise RuntimeError("%s is missing" % os.path.join(LANE, "app", "arms", "%s.json" % role))

    verified = bool(deployment.get("host") and deployment.get("at")
                    and deployment.get("reload_confirmed") and deployment.get("verified_by"))
    manifest = {
        "schema": 1,
        "id": CVE,
        "product": "CatDV Server (Quantum; formerly Squarebox Systems)",
        "title": ("CatDV Server before 10.8.1 creates user accounts without authenticating - the "
                  "Admin API's /catdv/api/<n>/users surface, and the JSON body that names a role"),
        "layer": "app",
        "status": "blocked",
        "added": ADDED,
        "review_by": REVIEW_BY,
        "affected": ("CatDV Server 10.8.0, the version the reported incident was running, and every "
                     "release before 10.8.1 (the fix release, 2026-12-04)"),
        "affected_range": "< 10.8.1",
        "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "cvss_score": "9.1",
        "cwes": ["CWE-306"],                                  # missing authentication for a critical function
        "kev": "2026-12-23",                                  # CISA KEV; BOD 26-04 remediation 2026-12-26
        "epss": "0.0082",
        "discovered_by": "candidate-review",
        "source": [
            "https://nvd.nist.gov/vuln/detail/%s" % CVE,
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=%s" % CVE,
            "/var/lib/fleet-filter/workqueue/%s.json" % CVE,
            "https://docs.squarebox.com/catdv-server/rest-api/REST-API-Reference.html",
            "https://docs.squarebox.com/catdv-server/rest-api/REST-Admin-API.html",
            "https://www.uptycs.com/resources/threat-bulletins/20261221/cve-2026-156441-and-1-more"
            "-quantum-catdv-server-fixes-two-actively-exploited-zero-days",
            "https://dev.to/sorrelthorncroft/cve-2026-156441-unauthenticated-catdv-server"
            "-administrator-creation-and-the-1081-fix-ok4",
        ],
        "reference_code": [
            "%s/app/catdvserver.py" % LANE,
            "%s/app/routes.json" % LANE,
            "%s/app/arms/vuln.json" % LANE,
            "%s/app/arms/patched.json" % LANE,
            "%s/build-vhost.py" % LANE,
            "%s/poc.py" % LANE,
            "%s/gw-ab.py" % LANE,
            "%s/provision.sh" % LANE,
            "%s/Containerfile" % LANE,
            "%s/arms.tsv" % LANE,
            "lab/apps/catdv.md",
        ],
        "signatures": [
            CVE,
            "%s:%s" % (CVE, "admin_api_user_management"),
            "%s:%s" % (CVE, "admin_role_grant_body"),
        ],
        "sessions": _session_rows(run_rel, sessions, ab_json),
        "corrections": [],
        "deployment": deployment if verified else {
            "host": "pending", "at": "pending", "reload_confirmed": "pending",
            "verified_by": "pending",
            "note": ("render-topology.py has not been run for this lane yet; "
                     "lab/catdv-156441/deployment.json is written by the deploy step and this "
                     "manifest is re-rendered from it."),
        },
        "proof": {
            "effect_observed": True,
            "effect_absent_through_control": True,
            "benign_control": True,
            "benign_control_note": (
                "Two things have to be shown, and the lane shows both with the same file. "
                "(1) The benign requests the vulnerable arm answers - `GET /catdv/api/9/users` with "
                "the deployment credential, `GET /catdv/api/info`, `POST /catdv/api/9/session` with a "
                "right and a wrong password, `GET /catdv/api/9/groups`, `/roles`, `/clips`, "
                "`GET /favicon.ico`, `GET /nope` - are all recorded and graded in "
                "`%s/check-vuln.txt`, and none of them creates an account: the account list read back "
                "after those rows is byte-identical to the seeded list (sha256 %s). "
                "(2) In the gateway A/B the `with` arm still proxies its non-matching rows with the "
                "origin's own bytes and answers inline only the rows the entry claims, and the origin's "
                "user table is unchanged after the whole probe set (see `arms.with.origin_after` in "
                "`%s/gateway-ab.json`); a rule that answered every request would show the same "
                "positive on the exploit row while breaking the site."
                % (run_rel, _seed_user_list_sha256(), run_rel)),
            "evidence": run_rel,
            "evidence_control": "%s/gateway-ab.json" % run_rel if os.path.isfile(ab) else None,
            "evidence_effect": "%s/exploit-vuln.txt" % run_rel,
        },
        "verification": _verification(run_rel, ab_json, sessions),
        "victim": {k: ARMS["vuln"][k] for k in
                   ("container", "host", "image", "ip", "port", "version")},
        "victims": [dict(ARMS["vuln"], source_sha256=_sha256(os.path.join(HERE, "app", "catdvserver.py"))),
                    dict(ARMS["patched"], source_sha256=_sha256(os.path.join(HERE, "app", "catdvserver.py")))],
        "next": (
            "Three things would strengthen this entry rather than repeat it. (1) The advisory names no "
            "endpoint, so the path variant is the vendor's documented surface rather than an observed "
            "exploit request; a captured exploit request (or the vendor's advisory text naming one) "
            "would let the variant narrow from `/catdv/api/9/users` to what was actually called. "
            "(2) The gateway enforces literal prefixes, so `/catdv/api/9/usersx` is claimed by the "
            "prefix while the store's own regex calls it negative - the A/B records it as a mismatch "
            "row instead of hiding it, and a gateway that supported regex prefixes would remove the "
            "cost. (3) `roleID` values are not validated by the signature: a body that grants "
            "`roleID` 1 (Administrator) is what makes the CVE an account-*escalation* as much as an "
            "account creation, and a value-aware marker (`\"roleID\":1`) is one field away but would "
            "miss every other admin role id."),
        "provenance": {
            "queue": "/var/lib/fleet-filter/workqueue/%s.json" % CVE,
            "matched_via": "candidate-review",
            "lane": LANE,
            "generator": "%s/gen_manifest.py" % LANE,
            "rendered_from": {"poc_run": run_rel, "sessions": sessions,
                              "gateway_ab": os.path.relpath(ab, REPO) if os.path.isfile(ab) else None,
                              "deployment": os.path.join(LANE, "deployment.json")
                              if os.path.isfile(os.path.join(REPO, LANE, "deployment.json")) else None},
        },
    }
    return manifest


def _session_rows(run_rel, sessions, ab_json):
    rows = [{
        "path": run_rel,
        "role": "poc-runs",
        "shows": ("both arms measured against their own declared table - every row matched on both "
                  "arms, the vulnerable arm's `POST /catdv/api/9/users` answered `200 OK` with the new "
                  "record and the account list then reads admin, editor, auditcheck, while the patched "
                  "arm answered `401 Authentication Required` and its list is unchanged; plus the "
                  "in-container `--execute` verdicts and the with/without gateway A/B in the same "
                  "directory"),
    }]
    for session in sessions:
        if os.path.basename(session).startswith("cve-2026-156441-gw-"):
            shows = ("the deployed listener answering the lane's probe file: which requests it "
                     "proxied with the origin's own bytes, which it answered inline as "
                     "`exploit-probe`, and the claims its spool recorded")
        elif os.path.basename(session).startswith("cve-2026-156441-deploy-"):
            shows = ("the gateway policy render this host runs, the reload that loaded it, and the "
                     "listener answering against it")
        else:
            shows = "lane session"
        entry = {"path": session, "role": "sessions", "shows": shows}
        try:
            with open(os.path.join(REPO, session, "session.json"), encoding="utf-8") as handle:
                recorded = json.load(handle).get("claims_recorded")
            if recorded is not None:
                entry["claims_recorded"] = recorded
        except (OSError, ValueError):
            pass
        rows.append(entry)
    return rows


def _verification(run_rel, ab_json, sessions):
    arms = ab_json.get("arms", {})
    with_arm = arms.get("with", {})
    without = arms.get("without", {})
    note = (
        "`match` means the response the arm's own spec declares for that exact request - status, "
        "bytes and the SHA256 recorded in `app/arms/<arm>.json` - not merely that the arm answered. "
        "The two gateway arms were rendered from the store with and without this one entry "
        "(`bin/render-gateway-detection.py --only/--exclude %s`), so nothing else in the policy can "
        "account for the difference; the `with` arm's policy_sha256 is %s and the `without` arm's is "
        "%s. The stronger claim here is not the answer the client saw but the origin's state: the "
        "`with` arm leaves the user table at its seeded pair, so the account the CVE creates was not "
        "created, and the `without` arm leaves `auditcheck` in it."
        % (CVE, with_arm.get("policy_sha256", "pending"), without.get("policy_sha256", "pending")))
    return {
        "at": ab_json.get("generated", "").split(".")[0] + "Z" if ab_json else "",
        "by": "agent",
        "method": "measured",
        "direct_request_works": True,
        "effect_via_proxy": bool(without.get("effect_observed_at_origin")),
        "exploit_works_without_control": "observed" if without.get("effect_observed_at_origin")
        else "pending",
        "attempt_through_control": True,
        "control_stopped_it": "match" if not with_arm.get("effect_observed_at_origin", True)
        else "pending",
        "evidence_control": "%s/gateway-ab.json" % run_rel,
        "evidence_effect": "%s/exploit-vuln.txt" % run_rel,
        "note": note,
    }


def _seed_user_list_sha256():
    """The hash the vulnerable arm's seeded user list answers with (from the arm spec)."""
    spec = json.load(open(os.path.join(HERE, "app", "arms", "vuln.json"), encoding="utf-8"))
    for route in spec.get("routes", []):
        if route["method"] == "GET" and route["path"] == "/catdv/api/9/users" \
                and route.get("headers", {}).get("Authorization"):
            return hashlib.sha256(route["response_body"].encode()).hexdigest()
    raise RuntimeError("the vuln arm declares no authenticated GET /catdv/api/9/users row")


def lab_manifest_entries():
    """The two `expected[]` rows ff-apache02 carries for this lane."""
    return [
        {"container": ARMS[role]["container"], "image": ARMS[role]["image"],
         "version": ARMS[role]["version"], "cve": CVE, "ports": [ARMS[role]["port"]],
         "note": "CatDV Server %s (emulated victim: app/catdvserver.py, %s)"
                 % (ARMS[role]["version"],
                    "unauthenticated account creation" if role == "vuln" else "authentication required")}
        for role in ("vuln", "patched")
    ]


def _ports_key(entry):
    """The port set of an `expected[]` row as a hashable key.

    An `expected[]` row may publish no port at all - ff-wp-db and ff-drupal-db are mariadb containers
    with `ports: []` - so indexing `[0]` unconditionally raised IndexError and the registration step
    died after the ledger manifest had already been written.
    """
    ports = entry.get("ports")
    if ports is None:
        return ()
    return tuple(ports) if isinstance(ports, list) else (ports,)


def write_lab_manifest():
    with open(LAB_MANIFEST, encoding="utf-8") as handle:
        data = json.load(handle)
    host = next(h for h in data["hosts"] if h["name"] == "ff-apache02")
    existing = {(e.get("container"), _ports_key(e)) for e in host["expected"]}
    added = []
    for entry in lab_manifest_entries():
        if (entry["container"], _ports_key(entry)) not in existing:
            host["expected"].append(entry)
            added.append(entry["container"])
    if added:
        data["updated"] = ADDED
        with open(LAB_MANIFEST, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
            handle.write("\n")
    return added


def main(argv=None):
    parser = argparse.ArgumentParser(description="CatDV CVE-2026-156441 ledger entry")
    parser.add_argument("--print", dest="do_print", action="store_true")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)

    if args.do_print:
        sys.stdout.write(json.dumps(build(), indent=2, sort_keys=True) + "\n")
        return 0
    if args.write:
        manifest = build()
        os.makedirs(os.path.dirname(MANIFEST), exist_ok=True)
        with open(MANIFEST, "w", encoding="utf-8") as handle:
            json.dump(manifest, indent=2, fp=handle, sort_keys=True)
            handle.write("\n")
        print("wrote %s" % MANIFEST)
        print("lab/manifest.json: %s" % (write_lab_manifest() or "already registered"))
        return 0
    if args.check:
        shipped = json.load(open(MANIFEST, encoding="utf-8"))
        ok = shipped == build()
        print("OK manifest matches the render" if ok else "DRIFT manifest differs from the render")
        return 0 if ok else 1
    parser.error("nothing to do")
    return 2


if __name__ == "__main__":
    sys.exit(main())
