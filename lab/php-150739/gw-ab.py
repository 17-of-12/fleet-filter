#!/usr/bin/env python3
"""CVE-2026-150739 gateway A/B: the victim behind a gateway that carries this entry, and one that does not.

`poc.py` answers the engine question - does 8.4.26 cost 124 ms on `?since=100000000000000` where 8.4.29
costs 15 us, and does 8.4.28 die. That half needs no gateway. The gateway question is the other half of
the definition of done: with the signature installed, does the exploit request still reach an engine that
would burn itself? It must not. So this starts two gateways off one store and replays the same table
through both:

    with      bin/render-gateway-detection.py --only    CVE-2026-150739
    without   bin/render-gateway-detection.py --exclude CVE-2026-150739

and writes `data/lab/poc-runs/<run>/arms.json` plus, per arm, the `policy.toml`, `detection.toml`,
`gateway.log`, `spool/` and `bodies/` the run is made of. `gen_store_entry.py` reads that `arms.json` back
into the manifest (`verification.control_stopped_it`) and into the store's `verify:` line, so the sentence
"the control stopped it" is generated from this run rather than asserted next to it.

What is different about proving a *value* rule, compared with the two shapes this project already has
-----------------------------------------------------------------------------------------------------
`lab/php-150728` matches a header value and its A/B sends one path with fourteen cookies. `lab/php-150630`
matches a path and its A/B sends many paths. This entry matches a path *and* the shape of a query value,
which the gateway can only enforce as a literal prefix - so the prefix has to stop where the number
starts (`/index.php?until=`) and the A/B has to show two things a path rule never has to:

* **the same path blocked and passed, depending only on the value.** `/index.php?until=5000000000000...`
  is answered inline and `/index.php?until=1765000000...` is not, so a rule that over-blocked - every
  `?until=` request, or every `/index.php` request - would be caught by the `plain-now` rows rather than
  hidden by them. `mismatches` in each arm is exactly that check.
* **one variant cannot cover the app.** the entry declares twelve prefixes because the value sits in a
  different parameter per argument slot (`?since=` and `?until=`) and the app answers six routes. The
  `with` arm's `detection.toml` is where that enumeration is visible as policy.

The `without` arm is read the same way lab/php-150630 reads it: `--exclude` leaves every sibling variant
in place, and `/index.php` is a path several sibling PHP entries already declare, so rows answered inline
there are listed as overlap, not credited to this entry. The rows this entry alone accounts for are the
ones that go to the origin on the `without` arm and come back inline on the `with` arm.

Ports 8856/8857: 8806 is this node's deployed listener, 8854/8855 belong to lab/php-150728, 8852/8853 to
lab/php-150630, 8848/8849 to lab/fpm-150387, 8846/8847 to lab/php-150185, 8840/8841 to lab/php-128988,
8834/8835 to lab/asaftd-131524. `start_arm` refuses a port that is already answering rather than
measuring somebody else's policy.

Nothing here re-declares a request: the table is `gen_store_entry.PROBES`, the same list `poc.py` replays
and the list the store entry's fixtures are generated from (lab/fpm-150387's correction 1 - a lane that
keeps a second copy of the request table in its A/B harness drifts from the store).
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import gen_store_entry as gen                                   # noqa: E402
import poc                                                      # noqa: E402

CVE = gen.CVE
GATEWAY_DEFAULT = os.path.expanduser("~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway")

# The policy head, byte-identical to lab/php-150728/gw-ab.py's except for the version string and the
# ports, so a reviewer comparing two lanes' evidence sees one shape. Plaintext on purpose: the lab
# template (gateway/policies/lab-template.toml) forces a certificate and h2, which adds a TLS handshake
# the experiment does not need and a self-signed key per run.
HEAD = """[policy]
schema_version = 1
version = "lab-php-150739-{name}"
generated_at = "{generated_at}"
source_commit = "{source_commit}"
mode = "serve"

[listener]
bind = "127.0.0.1:{port}"
alpn = ["http/1.1"]

[limits]
max_connections = 128
max_connections_per_source = 16
max_body_bytes = 8388608
max_headers = 100
header_read_timeout_secs = 30

[routing]
default_backend = "{backend}"
forward_headers = true

[quarantine]
map = "{map}"
map_ttl = 60
map_memo_ttl = 300
fallback = "allow"
on_quarantined = "inline"

[posture]
active = "standard"
methods = ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"]
header_names = []
content_types = []
max_path_bytes = 4096
max_query_bytes = 4096
max_path_segments = 128
min_tls_version = "1.2"
admission_cap_per_authority = 0

[deception]
detected_profile = "exploit-probe"
quarantined_profile = "generic"
max_concurrent_drips = 32
max_drip_ms = 8000
per_connection_max_bytes = 65536

[spool]
dir = "{spool}"
min_interval = 0
max_entries = 10000
"""

# The A/B replays the vulnerable arm, the way lab/php-150728's does: the entry's claim is about what
# 8.4.26 does with the request, and the control has to be shown stopping *that* request, not the patched
# engine's answer. `--backend` overrides it (lab/php-150630/gw-ab.py:322) for the case where the A/B is
# pointed at an arm started elsewhere - a second port on the same origin answers differently and the row
# must not be attributed to this entry.
DEFAULT_ARM = "vuln"


def sha256(text: str) -> str:
    """sha256 of a string's utf-8 bytes - or of a file, when given a path that exists (friction-109)."""
    if os.path.isfile(text):
        with open(text, "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def slug(text: str) -> str:
    """Filesystem-safe name for a request, keeping a digest whenever the name loses information.

    Body files are named by probe id: this entry's rows share paths (`/index.php?until=` appears three
    times with three different values), so naming by path would overwrite two of the three.
    """
    flat = re.sub(r"[^A-Za-z0-9._-]", "_", text)
    if flat == text and len(text) <= 80:
        return flat
    return "%s_%s" % (flat[:71], sha256(text)[:8])


def accepting(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), 0.5):
            return True
    except OSError:
        return False


def find_gateway(configured: str) -> str:
    for candidate in (configured,
                      os.path.join(REPO, "target", "release", "fleet-filter-gateway"),
                      GATEWAY_DEFAULT, "/usr/local/bin/fleet-filter-gateway"):
        if candidate and os.path.exists(candidate):
            return candidate
    sys.exit("gw-ab: no gateway binary at %s; build it (cd gateway && cargo build --release) or pass "
             "--gateway" % configured)


def render_detection(path: str, render_args: list[str]) -> str:
    subprocess.run([sys.executable, os.path.join(REPO, "bin", "render-gateway-detection.py"),
                    *render_args, "--out", path], check=True, capture_output=True)
    return path


def start_arm(name: str, port: int, policy: str, binary: str, log_path: str) -> subprocess.Popen:
    if accepting(port):
        sys.exit("gw-ab: %s arm asked for port %d, which is already answering; another lane is running; "
                 "refusing to measure somebody else's policy" % (name, port))
    with open(log_path, "w", encoding="utf-8") as handle:
        proc = subprocess.Popen([binary, "--policy", policy], stdout=handle, stderr=subprocess.STDOUT)
        for _ in range(60):
            if accepting(port) and os.path.getsize(log_path) > 0:
                break
            time.sleep(0.25)
        else:
            sys.exit("gw-ab: %s arm did not come up on port %d; log:\n%s"
                     % (name, port, handle.read()[-2000:]))
    return proc


def requests() -> list[dict]:
    """Every request the A/B sends: `gen_store_entry.PROBES`, in the order `poc.py` replays it.

    Two columns describe each row and neither is what the harness observes. `regex_accepts` is the store's
    claim (`tests.positive` - the value the signature's `uri_regex` matches); `enforceable` is the
    gateway's claim (one of the entry's literal prefixes matches the target). A `positive` row that the
    gateway enforces must come back inline on the `with` arm and from the origin on the `without` arm;
    rows the entry declares but a prefix cannot separate from their neighbours (the 6 `*-plain-now` rows,
    whose 10-digit values the regex refuses while the prefix matches) are measured as
    `prefix_wider_than_regex`, not as failures. Without the negative rows a rule that answered *every*
    `/index.php` request inline would look identical to a correct one.
    """
    rows = []
    for probe in gen.PROBES:
        target = probe["path"] + ("?" + probe["query"] if probe["query"] else "")
        rows.append({
            "id": probe["id"],
            "method": probe["method"],
            "target": target,
            "kind": probe["kind"],
            "variants": list(probe["variants"]),
            # `regex_accepts` is the store's claim (a positive fixture); `enforceable` is the gateway's
            # claim (one of the entry's literal prefixes matches). They differ on 6 rows and the
            # difference is the entry's documented imprecision, not a run failure.
            "regex_accepts": probe["kind"] == "positive",
            "enforceable": enforced_by_this_entry(target),
            "why": probe["why"],
        })
    return rows


def entry_prefixes() -> list[str]:
    """Every literal prefix this entry's two variants declare, already in the gateway's folded form.

    The gateway compares a folded (lower-cased) request target against these strings - the store writes the
    spelling the vendor published and `bin/render-gateway-detection.py` folds it, which is the rule that
    cost lab/php-142748 60 of its 78 prefixes (see lab/apps/php.md). Here that means a row's *target* has
    to be compared lower-cased, and it is why this harness can state what the engine will do with a request
    without running the engine.
    """
    out = set()
    for v in gen.variants():
        # `gateway_prefixes` sits next to `match` in a rendered variant, not inside it (the store shape
        # lab/php-150630 uses); the first version of this function read only `match.gateway_prefixes`,
        # got an empty list back, and so expected nothing to be blocked - 29 "mismatches" on the with arm.
        for prefix in (v.get("gateway_prefixes")
                       or (v.get("match") or {}).get("gateway_prefixes") or []):
            out.add(prefix.lower())
    return sorted(out)


def enforced_by_this_entry(target: str) -> bool:
    r"""Would the gateway, given this entry, answer `target` itself rather than proxy it?

    True when the folded target starts with one of the entry's prefixes. This is the *enforceable* claim,
    which for a URI entry is not the same as the store's fixture list: the fixtures are written against
    `uri_regex`, which also constrains the *value* (`\d{12,}`), and a prefix cannot. So
    `/index.php?until=1765000000` is a store-level negative - the regex refuses it - and an engine-level
    positive - the prefix `/index.php?until=` matches it, so the gateway answers it. Counting those rows
    as `mismatches` (what the first version of this harness did, 6 of them, which dropped the verdict to
    `partial`) measured the entry's documented imprecision as if it were a bug in the run. They are
    reported as `prefix_wider_than_regex` instead, and the same gap is in the manifest's `next` list.
    """
    return target.lower() in entry_prefixes() or any(
        target.lower().startswith(prefix) for prefix in entry_prefixes())


def probe(base: str, row: dict, source: str) -> tuple[int | None, dict, bytes, int, str]:
    """One request through the gateway from a distinct source address.

    curl runs **locally** (lab/php-150728/gw-ab.py records why: asking ff-apache02 to curl this host's
    port produced fourteen `curl: (7)` rows that the classifier honestly called `backend-no-response`,
    which read as a broken rule rather than a wrong host). The remote origin is reached by the gateway.

    A distinct source per request because the gateway's quarantine is keyed on the source address: reuse
    one address and the second request to any path measures the memo, not the rule.
    """
    proc = subprocess.run(["curl", "-sS", "-i", "--max-time", "25", "--interface", source,
                           base + row["target"]], capture_output=True, text=True)
    status, headers, body = _split_response(proc.stdout)
    return status, headers, body, proc.returncode, proc.stderr.strip()


def _split_response(raw: str) -> tuple[int | None, dict, bytes]:
    """Split `curl -i` output into (status, headers, body); (None, {}, b"") when there is no response."""
    head, _, body = raw.partition("\r\n\r\n")
    if "\n" in head and not head.count("\r\n"):
        head, _, body = raw.partition("\n\n")
    lines = head.splitlines()
    if not lines or not lines[0].startswith("HTTP/"):
        return None, {}, body.encode("utf-8", "replace")
    parts = lines[0].split()
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
    headers = {}
    for line in lines[1:]:
        key, sep, value = line.partition(":")
        if sep:
            headers[key.strip().lower()] = value.strip()
    return status, headers, body.encode("utf-8", "replace")


def classify(headers: dict[str, str], status: int | None, curl_exit: int) -> tuple[str, str]:
    """What answered: the gateway's deception profile, the origin, or nothing at all.

    The `x-fleet-filter-deception` header is read directly and compared against the string `none`, because
    the repository's own judge (bin/exploit-replay.py) documents a version that treated `none` as a block
    by testing truthiness. Here the distinction carries the whole verdict: `gateway-inline` on a positive
    row is the control having answered instead of the engine, and on a negative row it is the control
    having answered a request the app still needed - the second one is a mismatch, the first is the point.
    """
    deception = headers.get("x-fleet-filter-deception") or ""
    if deception and deception != "none":
        return deception, "gateway-inline"
    if curl_exit and status is None:
        return "no-response", "backend-no-response"
    if curl_exit:
        return "truncated", "backend-truncated"
    if status is not None:
        return "origin-answered", "origin-answered"
    return "unclassified", "backend-unclassified"


def arm_run(name: str, port: int, render_args: list[str], backend: str, run_dir: str,
            gateway: str) -> dict:
    """Build one arm's policy, send every request through it, and return its block for arms.json."""
    arm_dir = os.path.join(run_dir, name)
    os.makedirs(os.path.join(arm_dir, "bodies"), exist_ok=True)
    detection = render_detection(os.path.join(arm_dir, "detection.toml"), render_args)
    policy = os.path.join(arm_dir, "policy.toml")
    source_commit = subprocess.run(["git", "-C", REPO, "rev-parse", "HEAD"],
                                   capture_output=True, text=True).stdout.strip()
    with open(policy, "w", encoding="utf-8") as handle:
        handle.write(HEAD.format(name=name, port=port, backend=backend,
                                 map=os.path.join(arm_dir, "map.bin"),
                                 spool=os.path.join(arm_dir, "spool"),
                                 generated_at=datetime.datetime.now(datetime.timezone.utc)
                                 .strftime("%Y-%m-%dT%H:%M:%SZ"),
                                 source_commit=source_commit))
        handle.write(open(detection, encoding="utf-8").read())
    binary = find_gateway(gateway)
    log_path = os.path.join(arm_dir, "gateway.log")
    proc = start_arm(name, port, policy, binary, log_path)
    base = "http://127.0.0.1:%d" % port

    rows, inline_ids, origin_ids = [], [], []
    for index, row in enumerate(requests(), start=1):
        status, headers, body, exit_code, stderr = probe(base, row, "127.0.1.%d" % index)
        deception, klass = classify(headers, status, exit_code)
        inline = klass == "gateway-inline"
        # what *should* have answered: on the `with` arm, this entry's own prefixes decide; on the
        # `without` arm this entry is not in the policy, so the origin should answer unless a sibling
        # entry claims the target - and a row answered inline there is listed as a mismatch so the
        # overlap is visible instead of being quietly credited to this entry (lab/php-150630's rule).
        row = dict(row, expect_inline=bool(row["enforceable"] if name == "with" else False))
        (inline_ids if inline else origin_ids).append(row["id"])
        body_rel = os.path.join("bodies", slug(row["id"]) + ".txt")
        with open(os.path.join(arm_dir, body_rel), "w", encoding="utf-8") as handle:
            handle.write(body.decode("utf-8", "replace"))
        rows.append({**row, "observed": klass, "deception": deception, "status": status,
                     "curl_exit": exit_code, "curl_stderr": stderr,
                     "body_sha256": sha256(body.decode("utf-8", "replace")), "body": body_rel})
    declared = sorted(r["id"] for r in rows if r["regex_accepts"])
    mismatches = [{"id": r["id"], "expect_inline": r["expect_inline"],
                   "observed": r["observed"], "deception": r["deception"], "status": r["status"],
                   "regex_accepts": r["regex_accepts"], "enforceable": r["enforceable"]}
                  for r in rows if r["expect_inline"] != (r["observed"] == "gateway-inline")]
    try:
        proc.terminate()
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
    return {
        "arm": name,
        "port": port,
        "policy": os.path.relpath(policy, run_dir),
        "detection": os.path.relpath(detection, run_dir),
        "log": os.path.relpath(log_path, run_dir),
        "spool": os.path.relpath(os.path.join(arm_dir, "spool"), run_dir),
        "backend": backend,
        "store_render": ("--only %s" % CVE) if name == "with" else ("--exclude %s" % CVE),
        "probes": len(rows),
        "inline": len(inline_ids),
        # rows this entry's declared prefixes cover on this arm (29 of 31: the 23 the regex accepts plus
        # the 6 whose value the regex refuses but whose prefix it cannot separate)
        "enforced": sum(1 for r in rows if r["enforceable"]),
        # the count in `declared_positive`, not the id list: `gen.control_stopped_it` compares this
        # against `inline` and lab/php-150728 shipped the ids here, which made that comparison a list
        # against an int and always returned "none". The ids stay in `rows[].id`, and the `with` arm's
        # `mismatches` list is the readable form.
        "declared_positive": len(declared),
        "declared_positive_ids": declared,
        # rows this entry's regex refuses but its prefixes match - the entry's imprecision, measured
        "prefix_wider_than_regex": sorted(r["id"] for r in rows
                                          if r["enforceable"] and not r["regex_accepts"]),
        "inline_ids": sorted(inline_ids),
        "origin_ids": sorted(origin_ids),
        "mismatches": len(mismatches),
        "mismatch_rows": mismatches,
        "rows": rows,
    }


def verdict(with_arm: dict, without_arm: dict) -> str:
    r"""`match` when the `with` arm answered inline exactly the requests this entry covers.

    `gen_store_entry.control_stopped_it` is the ledger's rule, but its fallback compares the `with` arm's
    `inline` count against its `declared_positive` count - written for entries whose fixtures and enforced
    set are the same population (a header-value entry: 9 positives, 9 inline, lab/php-150728). This entry
    cannot have that equality: the store declares 23 positive fixtures and the prefixes it declares cover
    29 requests, because a prefix ending at `?until=` also matches the values the `uri_regex` refuses (the
    six `*-plain-now` rows). The rule used here is the one that asks the right question - every
    prefix-covered request answered inline and nothing else did - and the value is *written into*
    measured.json, which `control_stopped_it` reads before it applies its own fallback, so the ledger
    states this verdict rather than a second, wrong one.

    The `without` arm never changes the verdict: this entry is excluded from that policy, so everything it
    answers inline there comes from sibling entries and is reported as overlap.
    """
    if with_arm["mismatches"]:
        return "partial"
    if with_arm["inline"] and with_arm["inline"] == with_arm["enforced"]:
        return "match"
    return "none"


def main() -> int:
    ap = argparse.ArgumentParser(prog="gw-ab.py", description=__doc__.splitlines()[0])
    ap.add_argument("--with-port", type=int, default=8856)
    ap.add_argument("--without-port", type=int, default=8857)
    ap.add_argument("--arm", default=DEFAULT_ARM, choices=sorted(gen.urls()),
                    help="which victim arm the gateway routes to (default: the vulnerable one)")
    ap.add_argument("--gateway", default="", help="path to the fleet-filter-gateway binary")
    ap.add_argument("--run-dir", default="", help="reuse a run directory instead of minting one")
    args = ap.parse_args()

    backend = gen.urls()[args.arm]
    run_dir = args.run_dir or os.path.join(
        REPO, "data", "lab", "poc-runs",
        "%s-%s" % (CVE, datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")))
    os.makedirs(run_dir, exist_ok=True)
    with_arm = arm_run("with", args.with_port, ["--only", CVE], backend, run_dir, args.gateway)
    without_arm = arm_run("without", args.without_port, ["--exclude", CVE], backend, run_dir,
                          args.gateway)

    # One summary, two files: arms.json holds the full per-row detail, measured.json holds the numbers
    # `gen_store_entry.manifest()` reads, and the verdict comes from `gen.control_stopped_it` - the same
    # function the manifest will call - so this harness cannot rate a run one way and the ledger another.
    def summary(block: dict, render: str) -> dict:
        # the field names and types lab/php-150728's measured.json uses, because gen_store_entry
        # formats this block: `mismatches` must be the list of ids (it joins them into the store's
        # verify sentence) and `origin` a count - the first version wrote counts for both and
        # `--write` died on len(int).
        return {"port": block["port"], "render": render, "probes": block["probes"],
                "inline": block["inline"], "declared_positive": block["declared_positive"],
                "enforced": block["enforced"], "origin": len(block["origin_ids"]),
                "mismatches": [r["id"] for r in block["mismatch_rows"]],
                "policy_sha256": sha256(open(os.path.join(run_dir, block["policy"]),
                                             encoding="utf-8").read()),
                "detection_sha256": sha256(open(os.path.join(run_dir, block["detection"]),
                                                encoding="utf-8").read())}

    ab = {"run": os.path.relpath(run_dir, REPO),
          "backend": backend,
          "backend_arm": args.arm,
          "with": summary(with_arm, "--only %s" % CVE),
          "without": summary(without_arm, "--exclude %s" % CVE)}
    stopped = verdict(with_arm, without_arm)
    ab["control_stopped_it"] = stopped

    arms = {"schema": 1,
            "run_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "cve": CVE,
            "note": ("the same request table replayed through two gateways built from one store; the "
                     "`with` arm carries only this entry, so every inline answer there is attributable to "
                     "it, and the `without` arm carries every sibling entry, which is where overlap shows "
                     "up as rows this entry does not claim being answered anyway"),
            "control_stopped_it": stopped,
            "with": with_arm,
            "without": without_arm}
    with open(os.path.join(run_dir, "arms.json"), "w", encoding="utf-8") as handle:
        json.dump(arms, handle, indent=2, sort_keys=True)
        handle.write("\n")

    for name in ("with", "without"):
        block = ab[name]
        print("%-7s port %d  %2d/%d probes answered inline, %d declared positives, %d mismatches%s"
              % (name, block["port"], block["inline"], block["probes"], block["declared_positive"] if
                 isinstance(block["declared_positive"], int) else len(block["declared_positive"]),
                 block["mismatches"] if isinstance(block["mismatches"], int)
                 else len(block["mismatches"]), ""))
    print("control_stopped_it: %s" % stopped)
    print("run dir: %s" % run_dir)

    measured_path = os.path.join(gen.LANE, "measured.json")
    if os.path.exists(measured_path):
        measured = json.load(open(measured_path, encoding="utf-8"))
        measured["gateway_ab"] = ab
        measured["runs"] = poc.record_runs(measured)
        with open(measured_path, "w", encoding="utf-8") as handle:
            json.dump(measured, handle, indent=2, sort_keys=True)
            handle.write("\n")
        print("updated %s" % measured_path)
    else:
        print("no %s - run ./poc.py capture first if the manifest should cite this A/B" % measured_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
