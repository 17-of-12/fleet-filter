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

## CVE-2026-129243 - the second advisory on the same pair, and the host that fell over

- **The request that proves it** (and the shape of the evidence):
  `data/lab/poc-runs/CVE-2026-129243-20261201T064104Z/matrix-victims.txt` sends every probe in
  `lab/exploits/CVE-2026-129243/probes.json` *three* ways - the CVE version, the fix, and the
  gateway - because this entry's verdict rests on the first two differing. `POST /geoserver/wfs`
  with `<wfs:CreateStoredQuery service="x/WFS" ... id="ffp001">` answers 200/507
  `CreateStoredQueryResponse` on 2.28.5 and 401/723 `HTTP Status 401` on 2.28.6; the
  byte-identical body with `service="WFS"` answers 401/723 on **both**, and through the gateway that
  control is *proxied* at 401/723 with no deception header - the negative control that keeps the
  entry from claiming the whole `/geoserver/wfs` surface. `GET ...&service=x/WFS&
  request=DescribeStoredQueries&storedQuery_id=ffp001` then answers 200/805 on the vuln (the
  created query is real and readable) for all eight claimed encodings, and the
  `DropStoredQuery` that follows answers 200/505 on the vuln / 401/723 on the patched twin.
- **Precondition the advisory assumes and the image does not announce**: the bypass is only
  observable because the data_dir restricts something. Read it before probing -
  `sudo -n podman exec <c> grep -E 'wfs.(Create|Drop)StoredQuery' /opt/geoserver/data_dir/security/services.properties`
  - which on kartoza returns `wfs.CreateStoredQuery=ADMIN,GROUP_ADMIN` and
  `wfs.DropStoredQuery=ADMIN,GROUP_ADMIN`. On a data_dir with no rules at all the same request is
  simply legal on both twins and the entry would prove nothing; the same file is what makes
  `service="WFS"` the negative control.

- **Wall 14 - the victim host went down because of a fourth GeoServer JVM, and "port open, no
  answer" is what that looks like.** The pair for this CVE was first created on ff-apache02
  (`:8116`/`:8117`, images already present from 120705, so no pull), answered the differential
  above, and ~10 minutes later the host stopped answering *everything*: sshd accepted the TCP
  connection and then timed out in banner exchange, and every HTTP listener on the box (8080,
  8090, 8114-8117) timed out while `ping` kept answering at 0.37 ms. A listening socket in the
  kernel's backlog answers `connect()` even when the process behind it never runs, so "it
  connected" is not "it is alive" - the check is a banner or a response, not a TCP probe. Four
  kartoza containers on a host that also runs the WordPress/PHP/Drupal victims is what did it:
  an uncapped kartoza container sizes its JVM from the *host's* RAM, not the container's share.
  The entry's evidence was therefore recorded on ff-apache01's pair (`10.20.0.225`, same ports,
  created with `-m 2g -e JAVA_OPTS="-Xms512m -Xmx1g -XX:MaxMetaspaceSize=320m"`), and the
  ff-apache02 pair is declared in `lab/manifest.json` with its history rather than deleted.
  Re-check it when the host returns: `gw-ab.py` in the run directory is the check that the two
  pairs agree.

- **Wall 15 - a rerun from a dirty victim lies about the first row, and a *claimed* create leaves
  it dirty in the other direction.** The matrix's create probe uses
  a fixed stored-query id (`ffp001`) so the entry can *name* the effect, and the drop at the end of
  the probe list is what makes the run re-entrant. The first pass at 06:41Z was run after a manual
  curl had already created `ffp001`, so the vuln's create answered 400/526 (`stored query ffp001
  already exists`) instead of 200/507 - still a bypass (an app error, where the role check answers
  401) but not the row the store quotes. Either drop the id first or trust the harness to have
  dropped it; the committed pass is the clean one and the artefact is recorded here rather than
  hidden by a rewrite (the same rule as Wall 12's "say the path anyway").
  The PR #67 review found the second half of the same trap: the manifest described the *session*
  (06:46Z) and quoted the *A/B*'s number for the control read - `GET service=WFS
  ...storedQuery_id=ffp001` 200/801 - when the session's own recorded answer is 400/525
  (`No such stored query: ffp001`). The A/B had created and then dropped the id; the session's
  create was claimed by the rule and therefore never forwarded, so nothing re-created it. Two
  rules fall out. Quote the numbers of the artefact the sentence names, not of the nearest one that
  has the shape you want. And know what your harness records: `gw-ab.py` keeps the first 300 bytes
  of each response, so a 200 whose interesting text starts after byte 300 cannot be quoted from it
  - the id appears in the recorded heads only in bodies short enough to fit it (the 400s), and the
  200 body has to be read in full to be quoted.

- **Wall 16 - the patched twin answers 400 where you expected 401, on the read only.** For
  `service=x/WFS&request=DescribeStoredQueries` the 2.28.6 twin answers 400/529
  `No such stored query: ffp001` - not 401 - because the fix routes the request to the resolved
  service and *that* service answers the question honestly: the query does not exist there, since
  the create on that twin was refused by the rule the bypass skips. `DescribeStoredQueries` needs no
  role on either build (only Create and Drop are restricted), so this row can never be a role
  answer. Read the row table for which claims are role-backed (create, drop) and which are
  state-backed (the reads), and say so in the store comment instead of writing "401 on the patched
  build" for all three shapes - the first draft of this entry's store comment did, and the
  measurement corrected it.

- **Wall 17 - a body marker with a quote produced a policy the gateway could not parse, and the
  tests could not see it.** `bin/render-gateway-detection.py` built every `[detection]` array with
  `'%s'`; `service="x/WFS"` rendered as `"service="x/WFS""`, which is not a TOML string, so the
  rendered policy for this entry would have been rejected on load. The `body_marker` variant shape is
  exactly the one that can carry quotes, and 126714's marker (`PHP_SESSION_UPLOAD_PROGRESS`) happened
  not to have any, so the bug sat under the renderer since then. Fix: `toml_string()` escapes `\` and
  `"`, verified by rendering the HEAD store with both renderers and diffing (byte-identical apart
  from the `store:` path line), and the test now `tomllib.loads()` the rendered section instead of
  grepping for substrings - `check('"%s"' % prefix in rendered)` can never notice a quoting bug,
  because it asks the same wrong question the renderer answered.

- **Wall 18 - the tracked render and the CLI default disagree about the spool directory.**
  `tests/unit/test_topologies.py` renders each shipped topology through `render_policy(...)` with
  the args in its own `EXAMPLE_INPUTS`, whose `spool_dir` default is
  `/var/lib/fleet-filter-gateway/spool`; the CLI's `--spool-dir` default is
  `/var/lib/fleet-filter/spool`. Re-rendering `deploy/topologies/behind-lb-plain/policy.toml`
  without `--spool-dir` therefore changes a line the test compares and fails
  `test_the_spool_directory_is_one_the_unit_may_write` (the unit's `ReadWritePaths=` is
  `/var/lib/fleet-filter-gateway`). Same class of wall as Wall 10: render the tracked files with
  the args the test carries, not with the CLI's defaults, and read which fields a comparison
  treats as volatile before trusting a "matches" result.

- **Deploy for this entry** (the pattern in the 120705 section, one variable changed):
  `bin/render-topology.py --topology behind-lb-plain --host build01.lab --backend
  http://10.20.0.225:8116 --trusted-proxy 10.20.0.0/24 --bind 127.0.0.1:8806 --spool-dir
  var/deploy/spool --map /etc/fleet-filter/quarantine.map --source-commit $(git rev-parse HEAD)
  --out var/deploy/policy.toml`, then `sudo -n systemd-run --unit=fleet-filter-gateway ...` onto
  *this* worktree's policy (the transient unit is shared: pointing it at a new worktree is what
  moves the listener, and the previous policy hash is in the reload line, so the move is auditable:
  `sha256=f0650f64... -> sha256=bdfba1f7...`). A gateway started seconds ago answers a SIGHUP with
  `policy reload: unchanged (...)`, which `gateway-reload.sh` accepts - and Wall 10's rule applies
  to the `unchanged` form too: read the bind and the backend inside the parentheses before
  believing it, because that line is the only statement of what the process is now serving.

- **Wall 19 - the pull request is reviewed and merged by a different timer than the one that made
  the release, so "open, with no verdict" is a snapshot and not a fact.** Attempt 2 of this item
  (lifecycle `working` at 2026-12-01T07:55:44Z) opened on a worktree whose content already equalled
  main: `exploit-status.py --require-deploy` printed 9 of 9 and `work-state.py` answered
  `merged (ahead=0)` - correctly, since that question is asked of the local worktree and the local
  `origin/main` (`/home/user/git/fleet-filter.git`) and never of GitHub. GitHub said the release
  was still in flight: at 08:00:40Z `pulls/67` -> `state: open`, `merged: false`, head
  `release/cve-2026-129243` at `314f59413392`, base `main` at `990f33ad0b2d`, and
  `commits/314f5941.../check-runs` -> one run, `gate` `success` at 07:54:11Z, no `agent-review`.
  Three minutes later that PR carried `agent-review` `success` (posted 08:03:13Z) and was merged
  (`merged_at: 2026-12-01T08:03:17Z`) - not by this session. It was merged by
  `fleet-filter-pr-review.service`, the review lane's own timer - `OnCalendar=*:0/10` with
  `RandomizedDelaySec=60`, so ten minutes, not the "~8 min" this line first carried. That eight was
  two rows of `systemctl list-timers` subtracted as if they were one interval: `02:56:19` is
  `fleet-filter-policy-publish.service` starting, and `03:04:16` is this unit starting late - the
  queued elapse that ran the moment the #67 review instance (started 07:00:25Z, 1h3m51s long) shut
  down, not a ten-minute tick. The four consecutive firings of this unit that end at the run which
  merged #67 are 06:30:14Z, 06:40:41Z, 06:50:39Z and 07:00:25Z - 10m27s, 9m58s and 9m46s apart,
  each inside the unit's own 60 s of jitter - and its journal line for that last run reads
  `pr-review-worker: pull request #67 has a verdict`. Two rules fall out of it.
  (a) A verdict on a release PR is another process's product as much as the worker session's: read
  `journalctl -u fleet-filter-pr-review.service` and the PR's check-runs before writing "nobody
  reviewed it", and re-read them at the moment you act - Wall 12's "run the count at the moment of
  writing" applies to a mutable remote exactly as it does to a file, and a three-minute-old `open`
  became `merged` mid-sentence. (b) A *merged* PR is not reused: `release-cve.sh` reuses the branch
  and prints "an existing one for this CVE is reused, not duplicated", but
  `bin/publish-open-pr.py` reuses an *open* PR, so this session's publish opened **PR #68** (head
  `389556c1d5c7`, base `d1639f54fc6a`, one file, +47/-0) - the number the script prints is the
  truth, the sentence beside it is not. Same run, same log: `publish-public.sh`'s
  `--force-with-lease` push failed with `! [rejected] ... (stale info)` and its documented fallback
  push succeeded (`bin/publish-public.sh` documents a clone that fetched only `main` holding a stale
  tracking ref), so the branch moved anyway - `git ls-remote` over the file's `ls`, per Wall 12.

- **Wall 20 - a branch left behind by a merge commit will not fast-forward, and the hashes in that
  merge's own message are the pre-rebase twins.** The same commit `f2ea58b` has parents
  `9034b66` and `d19ed1e` and its tree *is* `d19ed1e`'s tree, so the branch tip sat one merge behind
  main: a new commit made on `d19ed1e` is not a fast-forward of `f2ea58b`, so
  `release-cve.sh`'s `merge --ff-only` would refuse it - "not a fast-forward; rebase the branch on
  main first", the error message that names the fix, for the case where the branch is *behind*
  rather than ahead. `git rebase origin/main` moves the tip to `f2ea58b` with nothing to replay;
  this session rebased before running the release, and the merge then fast-forwarded clean (local
  main `f2ea58b` -> `d1dc9cb`). The same commit is Wall 8 again, this time inside a commit message
  rather than in prose: its subject cites `837943a` and `6c62697`, and measuring the objects shows
  why those are not the branch's commits - `tree(837943a) == tree(e8cea1b) == 71b5652...` and
  `tree(6c62697) == tree(d19ed1e) == 149b8fb...`, with each subject identical to its twin's. The
  branch carries the rebased pair; the message remembers the pre-rebase one. Check a cited hash
  against `git cat-file -t` and `git rev-parse <obj>^{tree}` before repeating it, which is the same
  rule as Wall 12's "run the count, name the file".

- **Re-check, this attempt, 2026-12-01T08:00:00Z** (the two-curl form above, on the same listener,
  and it is worth the two curls because the manifest's `reload_confirmed` is only a quotation until
  someone re-reads the socket): `sha256sum var/deploy/policy.toml` is still the
  `8ac43757...` the manifest quotes as the policy the process loaded, and
  `controller/signatures/signatures.yaml` is the `011d7425...` the 07:35:39Z session records, so the
  file the unit points at and the store the entry ships are the same pair the session was recorded
  against. `--interface 127.0.0.101` with the claimed KVP shape -> `404`
  `X-Fleet-Filter-Deception: exploit-probe;drip_ms=2550;chunks=52`, spool claim
  `1796112000-127.0.0.101-prefix__geoserver_wfs_service_x_wfs.json`, log line
  `detection peer=127.0.0.101 ... claim=prefix:/geoserver/wfs?service=x/wfs spool=written`;
  `--interface 127.0.0.102` with `service=WFS&request=GetCapabilities` -> `200` / 98916 bytes from
  the app with no `X-Fleet-Filter-*` header. The addresses here survive the export unchanged - the
  exporter rewrites only the lab-victim and estate ranges, never `127.0.0.0/8`, so unlike Wall
  13's length claim this sentence says the same thing in both trees.

## Next GeoServer CVE

Start from this file plus `lab/exploits/CVE-2026-120705/manifest.json` and
`lab/exploits/CVE-2026-129243/manifest.json`; the store's render is deployed on this host's
listener with `10.20.0.225:8116` as the backend, and the kartoza pair for 129243 exists on both
victim hosts. Both GeoServer advisories from the October release train are now in the ledger; the
remaining GeoServer-shaped gap is a CVE whose fix lives in a path the lab's own data_dir exercises
(120705's Wall 4 is the cautionary case, 129243 the case where the fix is on every request's path).
