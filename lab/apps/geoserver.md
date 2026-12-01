# GeoServer

Runbook for provisioning and proving GeoServer CVE entries. Started from
CVE-2026-120705 (WFS GetFeatureById stored-query XML injection).

## CVE-2026-120705 - the pair that works and why

- **Victims (ff-apache02, 10.20.0.226, podman via `sudo -n` over the fleet key):**
  - `ff-geoserver-120705` = `docker.io/kartoza/geoserver:2.28.5` -> host `:8114` (the CVE version)
  - `ff-geoserver-120705-patched` = `docker.io/kartoza/geoserver:2.28.6` -> host `:8115` (the fix)
  - exact commands in `lab/geoserver-120705/provision.sh`; both rows are in `lab/manifest.json`.

- **Wall 1 - the registry namespace the advisories name does not exist.** `docker.io/osgeo/geoserver`
  answers `{"message":"object not found"}`; `podman search` returns only osgeo/gdal, osgeo/grass-gis
  and third-party builds (georchestra, geoservercloud, vulhub). kartoza publishes the exact
  advisory versions (2.27.7, 2.28.5, 2.28.6, 3.0.1, 3.0.2), so use kartoza and stop looking for osgeo.

- **Wall 2 - the seeded admin password.** kartoza does not ship `admin:geoserver`. The password is
  the content of `/opt/geoserver/data_dir/security/pass.txt` inside each container (per-container,
  random: read it with `sudo -n podman exec <c> cat /opt/geoserver/data_dir/security/pass.txt`;
  the username is `admin` per `security/usergroup/default/users.xml`). Every authenticated probe
  with the stock password answers a bare Tomcat 401 and looks like a locked-down instance - it is
  just the wrong password.

- **Wall 3 - boot time.** Tomcat + GeoServer needs ~60-90 s before :8080 answers; `curl -sf
  http://127.0.0.1:8114/geoserver/` until it answers before believing a provisioning failure.

- **The request that proves the victim vulnerable** (and the whole matrix):
  `data/lab/poc-runs/CVE-2026-120705-20261201T010500Z/matrix-direct.txt` sent to :8114 and :8115.
  Row `f_sbid_quote` (`GET /geoserver/wfs?service=WFS&version=2.0.0&request=GetFeature&
  storedQuery_id=urn:ogc:def:query:OGC-WFS::GetFeatureById&id=x%27`) answers 400 / 1116 bytes
  `java.lang.RuntimeException: org.xml.sax.SAXParseException; lineNumber: 1; columnNumber: 135;
  Element type "fes:ResourceId" must be followed by either attribute specifications, > or />` -
  the app parsing XML assembled around the attacker's value (the CVE's unescaped substitution).
  The well-formed xi:include payload (row g) parses and answers 404 `Could not find feature with
  specified id` - the GHSA's no-published-layer behaviour (the kartoza data_dir publishes none;
  echoing the file body requires a published layer). Negative controls: GetCapabilities 200/98916,
  `/geoserver/` 302, WFS 1.1.0 GetFeature 200/556, bare `/geoserver/wfs` 400.

- **Wall 4 (the big one) - the twins answer the built-in-query shapes identically, and that
  is not a provisioning bug.** The patched 2.28.6 compile() reads
  `catalog != null ? catalog.getResourcePool().getEntityResolver() : null` and the built-in DEFAULT
  query has no catalog (the upstream PR #9928 comment says so in prose: "Built-in DEFAULT queries
  have no catalog, so nothing is applied"). So the fix line cannot change the built-in query's
  answer on any instance; only catalog-backed (custom) stored queries and the validation paths can
  differ. Measured 2026-12-01 across the nine shapes the published matrix carries (rows a-i:
  GetCapabilities, `/geoserver/`, bare `/geoserver/wfs`, a WFS 1.1.0 GetFeature, GetFeatureById in
  both parameter spellings, the quoted and the xi:include `id` payloads, GetPropertyValue): every
  row equal in status, size and body, `c_wfs_bare` excepted - its body prints the servlet's own
  identity hash (`MonitorServletRequest@69ae44eb` on the vuln twin, `@5fa43b72` on the patched
  one), so the matrix earns 'equal', not 'byte-equal'. The authenticated CreateStoredQuery XXE
  probe with `file://` and `http://` entities - `Entity resolution disallowed for ...` on both
  sides, gt-metadata 34.5's resolver already refusing local entities while 34.6 added redirect
  checks, the gt-metadata half of the fix - is recorded here as a lab observation: its exchange is
  not part of the published evidence set. Consequences for the ledger entry:
  `verdict_to_report: absent` (the 41773 pattern - the request identifies the CVE's exploit, not
  the target's version state), and the version claim rests on the decompiled jars (the 2.28.5
  class is pre-PR upstream verbatim; the 2.28.6 class matches the PR) plus the upstream advisory,
  not on a differential answer. Do not burn hours hunting a built-in-query differential; if a
  future GeoServer CVE names the custom-stored-query path, the differential is there.

- **Wall 5 - the gateway only matches FOLDED prefixes.** `match_detection` (gateway/src/main.rs)
  folds the request target (lowercase, lowercased percent-hex) but compares the stored prefixes
  verbatim. A camelCase prefix like `/geoserver/wfs?service=WFS&...` can never match anything; the
  store must carry the all-lowercase spelling as the effective literal (the `%2E` lesson from
  CVE-2026-136716 generalised to mixed-case paths). The first live A/B caught exactly this: the
  spec-spelling (`stored_query_id`) target walked through until the folded prefix was added
  (`adadb5b`). Check any new GeoServer entry's prefixes against `fold_for_matching` semantics
  before deploying: every literal must be equal to its own lowercase form.

- **Wall 6 - the advisory's second parameter name does not resolve on the vuln build.**
  The GHSA's examples use `storedQuery_id` *and* the OGC 2.0 spelling `stored_query_id`, and the
  entry claims both - but row `h_spec_sbid_quote` measures the underscore form answered
  `The query should specify either typeName, featureId filter, or a stored query id` (400/573),
  the same answer the app gives a request with no stored query at all (row `i_gpv`,
  GetPropertyValue). Only `storedQuery_id` resolves the built-in query on 2.28.5. Claim the spec
  spelling anyway: a different build resolves it, and the cost of a missed claim there is a silent
  walk-through. Do not read row h as "the payload did not work" - it is the *parameter name*
  being rejected, and the same payload under the camelCase name is the row f exception above.

- **Wall 7 - the same value written percent-encoded is a different literal to the gateway.**
  The app percent-decodes KVP values (that is exactly what makes `id=x%27` injectable), so
  `storedQuery_id=urn%3Aogc%3Adef%3Aquery%3AOGC-WFS%3A%3AGetFeatureById` is the same request to
  GeoServer. The gateway fold lowercases the target and its percent-hex but never decodes
  (`fold_for_matching`, gateway/src/main.rs), so before this was fixed the encoded spelling was
  proxied unseen: 400/1120 direct on :8114 (row j, the same SAX family as row f), served by the
  gateway instead of answered inline. The PR #63 review found it; the store now carries the
  folded `%3a` prefixes and their fixtures, and the A/B row (through arm 404 exploit-probe) is in
  `ab-direct-vs-through.json`. The general rule for any new entry: enumerate the **encodings** of
  every literal the rule claims, not only the case foldings - `%2E`/`%2e` on CVE-2026-136716,
  `%3A` here, and the `%2F` in the xi:include URL (row g's measured request writes
  `http:%2F%2Fwww.w3.org%2F2001%2FXInclude` where the store's fixture writes plain slashes; the
  prefix ends before `id=`, so one fixture covers both, and the store comment says so).
  The same round caught the mirror image of Wall 5: the entry's `uri_regex` had been widened to
  `urn(?::|%3A)ogc(?::|%3A)...`, which fullmatches 64 per-position colon encodings per spelling
  while the prefix set can only ever carry the two uniform ones - a regex can claim more than a
  prefix projection can enforce, so 62 of those spellings (`urn%3Aogc:def:...` and friends) were
  claimed and unmatched: the app decodes them, the gateway proxies them. The regex now lists the
  uniform spellings only and the mixed spellings sit in `negative` to keep the claim honest.

- **Wall 8 - a commit hash quoted in prose goes stale on every rebase.** The manifest and the
  corpus cited `cc71865` for the folded-prefix fix; after the branch was rebased that object is
  no longer the commit, and the branch's own commit is `adadb5b`. The PR #63 review caught it. If
  a doc line cites a commit, re-check the hash after a rebase instead of trusting the copy.

- **Wall 9 - two sessions wrote two versions of the same entry.** The PR #63 fix round landed in
  the *private checkout*'s working tree (uncommitted) while this CVE's worktree held a different,
  later version of the same three files plus the %3A evidence. Diff the worktree against
  `/home/user/projects/fleet-filter`'s working tree before committing - and stash rather than
  discard whatever only exists there - because `release-cve.sh` refuses a dirty private checkout
  at the `merge --ff-only` step and a `checkout --` silently deletes the other half of the work.

- **Wall 10 - a re-render that forgets `--bind` changes the listener without moving it.**
  The 2026-12-01T02:26Z render of `var/deploy/policy.toml` was made without `--bind
  127.0.0.1:8806`, so the file declared `0.0.0.0:8080` while the running process kept its
  `127.0.0.1:8806` socket - a reload applies the new policy but never rebinds, so nothing broke and
  nothing looked wrong until the next `restart`. Read the whole `policy reload ok:` line, not just
  its `ok`: it prints the bind and the sha of what was loaded on both sides of the arrow. The
  current policy (sha256 3e85b58d..., reloaded 2026-12-01T03:28:17Z) renders with the bind the
  manifest records.

- **Wall 11 - the three evidence files describe the same requests from three vantage points.**
  `matrix-direct.txt` rows a-i were recorded on the victim host (Host: 127.0.0.1:8114/8115), its
  j/k rows and `ab-direct-vs-through.json` from the gateway host (Host: 10.20.0.226:8114), and
  GeoServer echoes the origin URL in its bodies, so the same response measured through the longer
  origin is bigger - in the lab 4 bytes per occurrence (f: 1116 vs 1120, a: 98916 vs 99004 = 22 x
  4); the exported copy renames that origin to a shorter address, where the same arithmetic comes
  out at 2 (Wall 13). The a-i block also quotes an XML error body's `<ows:ExceptionText>` where j/k
  and the A/B quote the document start. The file now carries this provenance in its own header;
  write it at recording time next time, or the next reviewer reads it as a contradiction (the PR
  #63 verifier did, then the PR #64 verifier found the header itself was wrong - Wall 12 - and the
  PR #65 reviewer found this sentence break under the export - Wall 13).

- **Wall 12 - a provenance header written by reasoning miscounted the thing it described (PR #64).**
  The header the PR #63 round added credited the session's `bodies/007.body` with "that origin URL
  exactly 22 times", meaning `127.0.0.1:8114` - the a row's origin. The file holds 0 occurrences of
  that and 22 of `127.0.0.1:8806`, because the recorded response is the *proxied* one, so GeoServer
  echoed the listener address. The size argument survived the error because those two addresses are
  the same length - which is exactly how a wrong attribution hides: that body is 98916 bytes like
  the a row either way. The PR #64 fix corrected it; this session re-counted the three addresses in
  that file (22 / 0 / 0) and re-measured the live row-f pair on the victim (400/1116 with the matrix
  row's own request form, 400/1120 with the A/B's), so Wall 11's numbers stand even though the
  sentence about them did not. The rule for writing such a header: when the claim is a count, run
  `grep -o -F <string> file | wc -l` at the moment of writing and name the file it was run in; a
  size that agrees by coincidence is not corroboration.

- **Wall 13 - the fix's own sentence broke under the export (PR #65).** The first version of Wall 11
  explained the per-occurrence constant by character count - 13 characters of the victim address
  against the 9 of `127.0.0.1`, in the lab's spelling - and the export renames that address to an
  11-character one, so the published file claimed 13 characters of an 11-character string and the
  arithmetic stopped reproducing (the PR #65 reviewer counted it; the round-2 fix states both
  constants, 4 in the lab and 2 as published, instead of one that is true in only one tree).
  `bin/export-public.py` renames lab addresses and touches no numbers, which is the whole hazard:
  a length-derived claim must not sit in the same sentence as a string the exporter rewrites. Two
  rules fall out of it: write such a claim without the string whose length it depends on, and read
  the exported file before calling a doc change done - `bin/publish-review.py --pr N --show-diff`,
  or the same file at the PR's head sha. The same round flagged the private hash quoted in Wall 12:
  hashes are not rewritten by the export either, so name the PR (`PR #64`) and keep the hash where
  it resolves - the commit message. The older `adadb5b` and `cc71865` in Walls 5 and 8 predate that
  rule and stay as they are.

- **Deploy pattern (unchanged from drupal/php precedents):** render with
  `bin/render-topology.py --topology behind-lb-plain --host build01.lab --backend
  http://10.20.0.226:8114 --trusted-proxy 10.20.0.0/24 --bind 127.0.0.1:8806 --spool-dir
  var/deploy/spool --map /etc/fleet-filter/quarantine.map --source-commit $(git rev-parse HEAD)
  --out var/deploy/policy.toml`, recreate the transient unit with
  `sudo -n systemd-run --unit=fleet-filter-gateway --uid=operator --property=WorkingDirectory=$PWD
  --property=StandardOutput=append:$PWD/var/deploy/gateway.log --property=StandardError=append:...
  <binary> --policy $PWD/var/deploy/policy.toml`, take the MainPID into `var/deploy/gateway.pid`
  with `systemctl show -p MainPID --value` (never `$!`), and prove the reload with
  `bin/gateway-reload.sh --pid var/deploy/gateway.pid --log var/deploy/gateway.log`. Also re-render
  `deploy/topologies/*/policy.toml` (tracked) from any store edit or `check.sh` fails "stale".
  Re-checking a deployment that is already recorded costs two curls, and the whole 127.0.0.0/8 is
  local on `lo` so a fresh source costs nothing (no `ip addr add` needed - the A/B's `.70-.78` are
  not persistent aliases and are simply bindable): measured 2026-12-01T04:36Z, `--interface
  127.0.0.91` with the row-f path -> `404` + `X-Fleet-Filter-Deception:
  exploit-probe;drip_ms=2550;chunks=52` + a new spool claim, `--interface 127.0.0.92` with
  `GetCapabilities` -> `200`/98916 from the app with no deception headers. Only the .91 half
  leaves artefacts - `var/deploy/spool/1796099801-127.0.0.91-...json` and a `detection
  peer=127.0.0.91` line in `var/deploy/gateway.log`, both under `var/`, which `.gitignore`
  excludes (the gateway logs detections, not proxied 200s, so the .92 half has no line to point
  at) - so the shipped record stays the recorded session and a doc line is the only trace of the
  re-check; say the path anyway, per Wall 12's rule.

- **A/B harness:** `data/lab/poc-runs/CVE-2026-120705-20261201T010500Z/gw-ab.py` (the 126714
  pattern). Note: `--interface` binding only works for the local listener; the direct arm against
  the remote victim must send from the host's routed address (no `--interface`), and stale
  `/tmp/ab-body` files from failed curls must be deleted per request or the row pair lies. The
  harness assigns a fresh `127.0.0.7x` source per probe (six shape arms `.70-.75`, three benign
  arms `.76-.78` in the current run) - a control sent from a source the gateway already memoises
  returns the quarantine profile and proves nothing. Re-run the harness **and** re-record the
  session (`bin/lab-session.py`) after any store edit: `session.json` pins `policy_sha256` and
  `store_sha256`, and a session recorded against the old render is what makes the manifest quote a
  hash the shipped policy no longer has.

## Next GeoServer CVE

Start from this file plus `lab/exploits/CVE-2026-120705/manifest.json`; the kartoza 2.28.5/2.28.6
pair is already provisioned and the listener currently serves this store's render.
`CVE-2026-129243` is the other GeoServer advisory from the same October release train; the
custom-stored-query path is where a patched/vulnerable differential actually exists (Wall 4).
