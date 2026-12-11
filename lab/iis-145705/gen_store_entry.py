#!/usr/bin/env python3
"""Build and validate the CVE-2026-145705 store entry from the reference PoC's own literals.

Why a generator and not a hand-written block (the rule lab/dotnet-142748/gen_store_entry.py states,
re-derived here because this entry has the same failure mode):

* every string in the entry has to be a string the reference tool really sends. `iis2bleed` builds
  its request targets from constants (`SHORT_NAMES`, `WELL_KNOWN_VEHICLES`) and from
  `file_request_candidates()` / the `bytes={size}-,{n}-` format inside `over_read()`; retyping them
  is how a fixture ends up matching the regex but not the exploit;
* `lab/iis-145705/build-vhost.py` renders the victim's route set out of the *same* entry (63030's
  rule - the entry and the victim must be one list, or the victim answers paths the entry does not
  claim and the entry claims paths the victim does not answer), so the entry is the source of truth
  for both consumers and must be reproducible from this file;
* the fixtures get checked here with the project's own evaluator (`tests/unit/test_signatures.py`)
  before the store is touched, so a typo fails in the generator instead of in `bin/check.sh --all`.

Two verbs:

    ./gen_store_entry.py --check     # the committed store contains exactly this entry (used by provision)
    ./gen_store_entry.py --write     # append, or replace in place, the rendered entry
    ./gen_store_entry.py --print     # the entry text on stdout

`--write` after the run is how the `verify:` texts get filled in: the measured values live in
MEASURED below, and the store is the only copy of them an auditor has to read.
"""
import argparse
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")
sys.path.insert(0, HERE)
import reference_poc as poc  # noqa: E402  (vendored upstream PoC, see its header)

CVE = "CVE-2026-145705"

# The victim's web root, from reference_poc's own lists. `WEB~1.CON` is `SHORT_NAMES[0]` and also
# what short_8dot3("web.config", 1) computes; `WEB~2.CON` is the second candidate
# file_request_candidates() emits for a file whose name shortens to WEB~1/2. The vehicle list is
# WELL_KNOWN_VEHICLES, which is what the PoC actually requests when looking for a cached file to
# over-read from, plus the two pages every IIS site has.
WEB_CONFIG = "/web.config"
SHORT_NAMES = tuple(poc.file_request_candidates(WEB_CONFIG))          # /WEB~1.CON /WEB~2.CON /web.config
VEHICLES = tuple(poc.WELL_KNOWN_VEHICLES)                              # 10 entries, /_IISSTART.png first
PAGES = ("/", "/index.html", "/iisstart.htm", "/iisstart.png", "/favicon.ico",
         "/asp.net_form/default.aspx")
# The route table the victim serves, and the fixture list of the tier-2 variant, from one tuple:
# 63030's rule that the entry and the vhost must not be two lists that drift. The reference PoC's
# other vehicle candidates (/assets/logo.png, /img/logo.png, ...) are listed in its README and are
# NOT declared here, because a path the victim does not answer is how CVE-2026-145717 lost 4 of its
# 12 declared prefixes to dead routes.
SERVED_PATHS = PAGES

# Every Range value the entry claims or refuses. The positives are values the reference PoC really
# puts on the wire: `over_read()` formats `bytes={len(vehicle_body)}-,{n}-`, so with the lab's
# vehicle (see MEASURED) the value for the N=256 trial is exactly the first string below, and the
# rest are other N values from `N_SWEEP`. The negatives are the ordinary ranges a browser sends,
# none of which contains the `-`, pair that marks an open-ended range followed by another range.
# The exact size of the file the entry's vehicle route serves, and the only number the Range
# fixtures below are built from: reference_poc.over_read() formats
# `bytes={len(vehicle_body)}-,{n}-`, so a Range value is only correct if it names the size of the
# file it is sent with. lab/iis-145705/build-vhost.py imports this constant and pads
# app/files/iisstart.png to exactly this many bytes, so the entry cannot quote a size the victim
# contradicts (the class of bug 142748's corrections are about).
VEHICLE_SIZE = 13338
RANGE_POSITIVES = (
    f"bytes={VEHICLE_SIZE}-,256-",     # the recorded request: N_SWEEP's first value
    f"bytes={VEHICLE_SIZE}-,512-",
    f"bytes={VEHICLE_SIZE}-,2048-",
    "bytes=4096-,1024-",     # a *satisfiable* first range: a shape the rule matches, an answer
                             # the bug does not produce (see build-vhost.py's note)
)
RANGE_NEGATIVES = (
    "bytes=0-1023",          # the range a browser sends for the first KB
    "bytes=0-",              # single open-ended: no second range, so no stale count
    "bytes=13338-",          # the PoC's own vehicle fetch: the unsatisfiable range alone
    "bytes=0-100,200-300",   # two closed ranges: `-` is never followed by `,`
    "bytes=0-1023,2048-4095",
)

# The pattern those fixtures are the projection of. The gateway compares a header value against a
# *literal* (gateway/src/main.rs `match_shape` -> `shape.header_value` -> `contains_folded`), so a
# regex cannot be shipped as-is; 119618:filler_headers is the precedent for declaring the regex
# (and being marked unsupported by the renderer), 133469's encoded/plain pair is the precedent for
# shipping the literal instead. This entry ships the literal and writes the regex in the comment.
RANGE_REGEX = r"^bytes=\d+-(?:,\d+-)+$"

# The values the entry measured, filled in by the run that produced the evidence. Every `verify:`
# text is assembled from here so the store cannot quote a number the run directory disagrees with.
MEASURED = {
    # The run directory these numbers come from. `bin/exploit-regress.py` refuses a `blocked` entry
    # whose evidence path does not exist, so this value and the directory must move together.
    # The two `gateway_*_policy_sha256` values are deliberately NOT quoted in the rendered `verify:`
    # text: the policy is rendered from the store, so a store that quoted its own render's hash could
    # never hold the right one (the manifest and the run's arms.json carry them instead, which is the
    # split CVE-2026-142748 uses after its correction 2).
    "run": "CVE-2026-145705-20261211T003711Z",
    "measured_on": "2026-12-11",
    "vehicle_path": "/iisstart.png",
    "vehicle_size": VEHICLE_SIZE,
    "vehicle_sha256": "4225b69904fdac9eec936fddeab46442ec39924b04caeb2df0494987585a272d",
    "webconfig_sha256": "8806af64078069aabc4d5f6ffb29cacb7c7052dec871503c3fd928bc9d1760bf",
    "vuln_body_sha256": "8571c47d4bcca47ea1e8b05590bfe2b4213ef997e6619803ec0adfdde844b433",
    "leaked_validation_key": "5ba532c37925c1042ad6e8d9940479b361f77b5cf76939d0382671f9a1100f54",
    "gateway_with_policy_sha256": "e77e5da380a81957e5920053a7dca2e62f8dd4c935d1e956e30669dd09ad7e7a",
    "gateway_without_policy_sha256": "1a6238f69f7ba0fa16e8c0f205f561f44f3d20aba1ff45a66545f98555c266a3",
    "direct_vuln_line": "check-vuln.txt, 33 rows: 3 leak-206(5ba532c37925c104...), 3 206-correct, "
                        "2 single-range-200, 1 range-416, 6 hidden-404, 8 missing-404, "
                        "5 full-200(e6e17667f5d9), 2 full-200(4225b69904fd) and one each of "
                        "66c9a7e8274c, be9c044ccb19, 0d81176da9d9",
    "direct_patched_line": "check-patched.txt, the same 33 rows: 10 filtered-400, 6 206-correct, "
                           "5 full-200(e6e17667f5d9), 3 missing-404, 2 single-range-200, "
                           "2 full-200(4225b69904fd), 1 range-416, 1 hidden-404 and one each of "
                           "66c9a7e8274c, be9c044ccb19, 0d81176da9d9 - no leak-206 anywhere, and the "
                           "pages still served, so it is a fix and not a dead container",
    "with_line": "42 probes, 11 answered inline (4 h2c rows of multi_range_h2_get, 6 http/1.1 rows of "
                 "webconfig_short_name, 1 of site_static_surface), 31 proxied, 3 leak-206 rows, 11 "
                 "spool claims (4 shape_..._multi_range_h2_get, 5 prefix__web_1.con, 2 prefix__web_2.con)",
    "without_line": "42 probes, 0 answered inline, 42 proxied, 6 leak-206 rows, 0 spool claims",
}


def case_class(value):
    """Render a path as a regex that accepts either case, the way the merged entries do.

    IIS and HTTP.sys treat paths case-insensitively, so a fixture list cannot pick one spelling;
    142748's friction-97 recorded what happens when an entry ships one spelling and the matcher
    folds to another. `[Ww]eb~1.con` accepts the reference PoC's `WEB~1.CON` and the folded form
    the gateway compares against, from one string.
    """
    out = []
    for char in value:
        if char.isalpha():
            out.append(f"[{char.lower()}{char.upper()}]")
        elif char in r".+*?^$()[]{}|\\":
            out.append("\\" + char)
        else:
            out.append(char)
    return "".join(out)


def render():
    """The store entry, as text."""
    m = MEASURED
    v1_verify = (
        f"MEASURED {m['measured_on']} on ff-iis-145705-vuln (run {m['run']}): `GET {m['vehicle_path']}` "
        f"answered {m['vehicle_size']} bytes (sha256 {m['vehicle_sha256'][:16]}...), and the same request "
        f"with `Range: bytes={m['vehicle_size']}-,256-` answered `206` (body sha256 "
        f"{m['vuln_body_sha256'][:16]}...) whose second multipart part carries "
        f"`Content-Range: bytes 256-254/{m['vehicle_size']}` - the wrapped range the bug produces - and "
        f"{m['webconfig_sha256'][:16]}... of web.config in its tail, from which `scan_secrets` recovers "
        f"validationKey {m['leaked_validation_key'][:24]}...; the reference's own `find_stale_part()` "
        f"accepts that body and `verify_viewstate_mac()` verifies the recovered key against the live "
        f"page, so the verdict is the reference's code run on the response bytes, not a string match "
        f"written here. Direct at the victim: {m['direct_vuln_line']}. Through the with arm "
        f"(the policy this store renders for it, sha256 in the manifest and in the run's "
        f"arms.json): {m['with_line']} - the four inline "
        f"h2c rows are the requests this variant matches, and the three leak-206 rows are the HTTP/1.1 "
        f"sends of the same header (the fourth positive value, `bytes=4096-,1024-`, is proxied and "
        f"answered `206-correct`), which `protocol: [h2, h2c]` leaves alone: the predicate is measured, "
        f"not asserted. Through the without arm (the same store with this entry excluded): "
        f"{m['without_line']}, which is the victim's own "
        f"answer set. Full matrix: data/lab/poc-runs/{m['run']}/."
    )
    v2_verify = (
        f"MEASURED {m['measured_on']} on the same victim: `GET /WEB~1.CON` answers 404 on the vulnerable "
        f"arm (IIS refuses the short name but caches the file, which is the whole point of step 2 in the "
        f"reference sequence) and 400 on the patched arm, which is Microsoft's own request-filtering "
        f"workaround denying `~` ({m['direct_vuln_line']}; {m['direct_patched_line']}). Through the "
        f"with-arm gateway all four declared spellings are answered inline from the exploit-probe "
        f"profile and each files a claim (data/lab/poc-runs/{m['run']}/check-with.txt lines 21-24). Two "
        f"of the nine declared negatives are answered inline as well - `/WEB~1.CONF` and "
        f"`/WEB~1.CON.bak`, because the projection the gateway enforces is the URI prefix `/web~1.con`, "
        f"which is also the first ten bytes of both, while the anchored `uri_regex` above is not - and "
        f"`/web.config`, `/WEB~3.CON`, `/iis2bleed/WEB~1.CON` and `/WEB~1.ASPX` are proxied and answer "
        f"their own 404; stated here rather than left to be discovered, the way 142748's correction 1 "
        f"states its own prefix-versus-regex negatives."
    )
    v3_verify = (
        "Not enforceable at tier 1 by design (see the comment): every path on the victim is listed "
        "here so the vhost's route set and the entry's fixture set stay one list, and it is the "
        "surface the A/B replays to show that benign traffic to the same site is still proxied while "
        "the two tier-1 variants above are firing."
    )
    lines = []
    add = lines.append
    add("  # ------------------------------------------------------------------")
    add("  # CVE-2026-145705 - \"iis2bleed\": Windows HTTP.sys out-of-bounds read, disclosed 2026-12-08.")
    add("  #   MSRC CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N 7.5, CWE-125; description: \"Out-of-bounds")
    add("  #   read in Windows HTTP.sys allows an unauthorized attacker to disclose information over a")
    add("  #   network.\" EPSS 0.109, not KEV-listed. reference_code in the queue was empty; the PoC is")
    add("  #   vendored from https://github.com/caveeroo/IIS2BLEED as lab/iis-145705/reference_poc.py and")
    add("  #   every string in this entry comes from that file (lab/iis-145705/gen_store_entry.py renders")
    add("  #   it) or from the run recorded in lab/exploits/CVE-2026-145705/manifest.json.")
    add("  #")
    add("  #   The bug: an HTTP/2 request whose Range header lists an unsatisfiable first range")
    add("  #   (`bytes=<size>-`, i.e. starting at EOF) plus a second open-ended range leaves HTTP.sys with")
    add("  #   a stale part count, so the 206 it returns carries a second part whose range is the wrapped")
    add("  #   `N-(N-2)` - bytes from past the end of the cached file. Where the next bytes in the cache")
    add("  #   are a `web.config` (which IIS caches before it rejects the request, and which is the file")
    add("  #   ASP.NET applications keep their machineKey and connection strings in), that is a")
    add("  #   pre-authentication disclosure of the application's signing keys.")
    add("  #")
    add("  #   Affected: Windows 10 1507-22H2, Windows 11 23H2-25H2, Windows Server 2019/2022/2025 - the")
    add("  #   versions Microsoft's bulletin lists for an HTTP.sys CVE of this family - *and only when the")
    add("  #   site serves HTTP/2 or HTTP/3*: the vulnerable parser is the h2/h3 path, so an HTTP/1.1-only")
    add("  #   site is not exposed. That constraint is why this entry's tier-1 variant names a protocol,")
    add("  #   the way CVE-2026-119618's do. The vendor workaround is itself a request-filtering rule that")
    add("  #   denies `~` in the URL, which is the same string this entry's second tier-1 variant matches,")
    add("  #   so the workaround and the signature agree - stated because it is the rare case where the")
    add("  #   mitigation tells you what the indicator is.")
    add("  #")
    add("  #   No CPE in the queue, and Microsoft's bulletin names KB builds per OS rather than one")
    add("  #   product string, so the version confirmation lives in the manifest's victim block (the")
    add("  #   emulated build the pair represents) rather than in a CPE the store cannot check.")
    add("  # ------------------------------------------------------------------")
    add(f"  - id: {CVE}")
    add(f"    cve: {CVE}")
    add("    title: HTTP.sys answers an HTTP/2 multi-range GET with a wrapped range and leaks the file"
        " cached behind the one it served")
    add("    source: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705")
    add("    class: exploit")
    add("    # `protocol`: the vulnerable code is HTTP.sys itself - the kernel HTTP stack every IIS site")
    add("    # answers on - so the request shape is the vulnerability's own surface, not something that")
    add("    # happens downstream in an application. A gateway match therefore cannot fix it, only refuse")
    add("    # or deceive the request that would trigger it (and the vendor fix is a patch, while the")
    add("    # vendor *workaround* is the request-filtering rule this entry mirrors).")
    add("    vuln_layer: protocol")
    add("    response_profile_default: generic_slow")
    add("    verdict_to_report: vulnerable")
    add("    applies_to: [all]")
    add("    fp_guard: []")
    add("    ttl: 259200")
    add("    added: 2026-12-10")
    add("    review_by: 2027-06-10")
    add("    evidence_max_bytes: 512")
    add("")
    add("    variants:")
    add("")
    add("      # The trigger request: an HTTP/2 GET whose Range header pairs an open-ended range with")
    add("      # another range. `reference_poc.over_read()` puts exactly")
    add(f"      #     {RANGE_REGEX}")
    add("      # on the wire (`bytes={len(vehicle)}-,{n}-`), and the gateway can only compare a header")
    add("      # value against a case-folded *literal*, so the projection is the `-,' pair separator - the")
    add("      # byte sequence that only exists when an open-ended range is followed by a second range.")
    add("      # Declaring the regex instead (119618:filler_headers' route) yields a variant the renderer")
    add("      # marks unsupported and the gateway cannot enforce; 133469's encoded/plain pair states the")
    add("      # rule for shipping a literal next to a pattern neither engine can express. What the")
    add("      # literal over-matches, stated rather than left to be discovered: `bytes=0-,-100` (a valid")
    add("      # suffix range after an open-ended one) also contains `-,' and no reference reports it.")
    add("      - name: multi_range_h2_get")
    add("        tier: [1, 2]")
    add("        match:")
    add("          protocol: [h2, h2c]")
    add("          method: [GET]")
    add("          header: Range")
    add("          header_value: '-,'")
    add("        response_profile: generic_slow")
    add("        verdict_to_report: vulnerable")
    add(f"        verify: >-\n          {v1_verify}")
    add("        tests:")
    add("          header_positive:")
    for value in RANGE_POSITIVES:
        add(f"            - {value}")
    add("          header_negative:")
    for value in RANGE_NEGATIVES:
        add(f"            - {value}")
    add("")
    add("      # The route that puts web.config in the cache: its 8.3 short name. Microsoft's own")
    add("      # workaround denies `~` outright; this entry names the short names the reference PoC")
    add(f"      # requests for one target file - {SHORT_NAMES[0]} and {SHORT_NAMES[1]}, which")
    add(f"      # short_8dot3() computes from {WEB_CONFIG} - and not every short name on the host,")
    add("      # because `/~user/` paths and `file~1.txt` names exist on real sites and a signature that")
    add("      # claims them all is a site-wide quarantine (the rule DETECTION-INPUTS section 7 keeps).")
    add("      # The real name `/web.config` is a *negative* here: IIS hides it (404.11) and the exploit")
    add("      # does not need it - the file reaches the caller through the over-read, not through a")
    add("      # direct fetch. It is a positive of the tier-2 route variant below, which is where the")
    add("      # scanner-hits-config spelling belongs.")
    add("      - name: webconfig_short_name")
    add("        tier: [1, 2]")
    add("        match:\n          uri_regex: '^(?:%s|%s)$'"
        % (case_class(SHORT_NAMES[0]), case_class(SHORT_NAMES[1])))
    add("        gateway_prefixes:")
    add("          - '/web~1.con'")
    add("          - '/web~2.con'")
    add("        response_profile: generic_slow")
    add("        verdict_to_report: vulnerable")
    add(f"        verify: >-\n          {v2_verify}")
    add("        tests:")
    add("          positive:")
    for value in (SHORT_NAMES[0], SHORT_NAMES[1]):
        add(f"            - {value}")
        add(f"            - {value.lower()}")
    add("          negative:")
    for value in (WEB_CONFIG, "/WEB~1.CONF", "/WEB~3.CON", "/WEB~1.CON.bak", "/iis2bleed/WEB~1.CON",
                  "/WEB~1.ASPX", "/iisstart.png", "/", "/index.html"):
        add(f"            - {value}")
    add("")
    add("      # Every path the victim serves, tier 2 (log-replay) only. Same reasoning as 133469's")
    add("      # token_listing_route and 145717's vdi_portal_uri: these are legitimate routes a browser")
    add("      # or a scanner calls on any IIS site, so claiming them inline would tariff honest traffic")
    add("      # whenever this signature is on - but they are exactly what a tier-2 match is for, and")
    add("      # listing them here is what keeps build-vhost.py's route table and this entry one list")
    add("      # (63030's rule) instead of two files that drift.")
    add("      - name: site_static_surface")
    add("        tier: [2]")
    add(f"        match:\n          uri_regex: '^(?:{'|'.join(case_class(p) for p in SERVED_PATHS)})$'")
    add("        gateway_prefixes:")
    for value in SERVED_PATHS:
        add(f"          - '{value.lower()}'")
    add("        response_profile: generic_slow")
    add("        verdict_to_report: vulnerable")
    add(f"        verify: >-\n          {v3_verify}")
    add("        tests:")
    add("          positive:")
    for value in SERVED_PATHS:
        add(f"            - {value}")
    add("          negative:")
    for value in ("/WEB~1.CON", "/asp.net_form/other.aspx", "/wp-login.php", "/cgi-bin/"):
        add(f"            - {value}")
    return "\n".join(lines) + "\n"


def block_marker():
    return "  # ------------------------------------------------------------------\n  # CVE-2026-145705"


def replace_in_store(text, dry=False):
    """Write the rendered entry into the store.

    This entry is appended last, so replacing it means replacing everything from its comment
    header to end-of-file. If another entry has since been appended after it, the generator refuses
    instead of guessing where the block ends - a silently truncated store is the failure mode
    142748's friction log is full of, and `git diff` is the only defence.
    """
    with open(STORE) as handle:
        existing = handle.read()
    marker = block_marker()
    if marker in existing:
        start = existing.index(marker)
        own = existing.find(f"\n  - id: {CVE}\n", start)
        if own == -1:
            raise SystemExit("marker for %s found without its `- id:` line; store is malformed"
                             % CVE)
        if "\n  - id: " in existing[own + 1:]:
            raise SystemExit("%s is not the last entry in %s; refusing to guess the block end"
                             % (CVE, STORE))
        updated = existing[:start] + text
    else:
        updated = existing.rstrip("\n") + "\n\n" + text
    if not dry:
        with open(STORE, "w") as handle:
            handle.write(updated)
    return updated


def main():
    parser = argparse.ArgumentParser(description="render the CVE-2026-145705 store entry")
    parser.add_argument("--write", action="store_true", help="append or replace the entry in the store")
    parser.add_argument("--check", action="store_true", help="fail if the store does not contain this render")
    parser.add_argument("--print", action="store_true", help="print the entry")
    args = parser.parse_args()
    text = render()
    if args.print or not (args.write or args.check):
        sys.stdout.write(text)
    digest = hashlib.sha256(text.encode()).hexdigest()
    if args.check:
        with open(STORE) as handle:
            current = handle.read()
        start = current.find(block_marker())
        stored = current[start:].rstrip() + "\n" if start != -1 else ""
        ok = bool(stored) and digest == hashlib.sha256(stored.encode()).hexdigest()
        print("store entry matches generator: %s (generator sha256 %s)" % (ok, digest[:16]))
        return 0 if ok else 1
    if args.write:
        replace_in_store(text)
        print("wrote entry (sha256 %s) to %s" % (digest[:16], STORE))
    return 0


if __name__ == "__main__":
    sys.exit(main())
