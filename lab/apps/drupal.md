# Drupal runbook

## Versions and images

- `docker.io/library/drupal:11.4.x` ships the `/opt/drupal/web` docroot layout (`/var/www/html`
  is a symlink to it). Confirm the layout from the image before placing files: it is what the
  `web/modules/x.php` class of paths depends on.
- Drupal advisories enumerate exact ranges with `lessThan` semantics (SA-CORE-2026-017:
  0.0.0..10.6.22, 11.0.0..11.3.22, 11.4.0..11.4.13; SA-CORE-2026-019: <10.6.23,
  11.0.0..11.3.23, 11.4.0..11.4.14). **The fix and the mitigation are different
  documents on this product**: a fixed release can keep the vulnerable route reachable. Check the
  advisory's *mitigation* section, not only the version line, before concluding a patched
  installation is not exploitable.

## Preconditions the advisory assumes

- **The site must be *installed*.** An uninstalled `drupal` image serves the installer trivially -
  that is what an empty site is - and proves nothing about installer-state bugs. Install properly
  before testing: the image's canonical `dr install` cannot take a `--db-url` and refuses a docroot
  that already has a `settings.php`, so go through drush (installed via the
  `/usr/local/bin/composer` the image ships):
  `composer create-project drush/drush && drush site:install standard --db-url=... -y`.
- **Database pool size is a reproduction parameter** for reinstall-race exploits: the Fail2Install
  write-up measured ~12% re-entry per request only with the pool saturated (25-connection MariaDB).
  A default pool makes their exploit rare, not absent.
- The stock `.htaccess` deny on non-core `.php` files only inspects the URL's tail:
  `/modules/x.php` → 403 but `/modules/x.php/core/x.php` → 200 *and executes*. Unchanged in the
  fixed releases - if a test relies on file placement, test both spellings.

## Build

```bash
lab/drupal-132165/provision.sh          # the record of the exact podman + drush commands
lab/drupal-136716/provision.sh          # the CVE-2026-136716 pair (:8106/:8107), same recipe
```

Run the same provisioning against a second database for the fixed twin (`11.4.13`) - for this CVE
the pair measures that the fix does not remove the reachable installer, which is what makes the
gateway rule (not the vendor patch) the thing that stops reachability. The 136716 pair
(`11.4.13`/`11.4.14`, ports 8106/8107, databases `drupal_f`/`drupal_fp`) is provisioned as its own
containers: both 132165 victims are inside the 136716 affected range, and sharing victims between
two CVE ledgers means one CVE's run mutates the other's evidence.

## Verification

- The request that proves it: `GET /core/install.php?langcode=en&profile=standard` on the
  *installed* site answers 200 `Drupal already installed` - anonymous, on a site that finished
  installing. The vendor's check set adds `curl -I /core/install.php` and
  `curl -I /core/install.php/foo`; the root `/install.php` answers the site's own 301 to the core
  location (capture it without `-L` - the 301 *is* the finding).
- The negative control for file-placement claims: the same file directly (`403`) vs through the
  PATH_INFO path (`200` + body).
- The installer spellings, measured. Re-run this before quoting a size at anyone:

```bash
for p in /core/install.php /core/install.phpx /core/install.php-old /core/install%2Ephp \
         //core/install.php /core/../core/install.php /a/b/../../core/install.php; do
  printf '%-30s %s\n' "$p" "$(curl -s -o /dev/null -w '%{http_code} %{size_download}' \
    --path-as-is "http://10.20.0.226:8104$p")"
done
# measured 2026-11-28T20:41Z, re-run 2026-11-28T21:23Z: 16474 16463 16466 16476 16455 16452 16488
# every one reproduces byte for byte - the store comment's numbers and this loop agree
```

- The CVE-2026-136716 spellings, measured on its own pair (full matrices with body hashes in
  `data/lab/poc-runs/CVE-2026-136716-20261129T002847Z/victim-matrix-{vuln,patched}.txt`):

```bash
for p in /core/install.php /core/install.php/foo /core/install%2ephp /core/install%2Ephp \
         /core/../core/install.php /a/b/../../core/install.php /./core/install.php \
         //core/install.php /install.php //install.php /install%2ephp /install%2Ephp \
         /install.php/foo //install.php/foo /update.php /; do
  printf '%-46s %s\n' "$p" "$(curl -s -o /dev/null --path-as-is \
    -w '%{http_code} %{size_download}' "http://10.20.0.226:8106$p")"
done
# measured 2026-11-29T00:28Z: 16474 16468 16476 16476 16452 16488 16477 16455 then six 371-byte
# 301s, a 403/157 (/update.php, separate advisory, kept as a control) and the 12323-byte front
# page - the core-family sizes agree with the 132165 matrix at :8104 wherever the served address
# has the same length. Rejected by measurement, kept off the fixture list: /core/install%2e.php
# (decodes to install..php - 404) and /../install.php (Apache 400, dot-dot above the docroot).
```

```bash
# PR #39 round-2 review re-measurements, 2026-11-29T02:24Z - the interior-spelling siblings the
# entry documents but does not claim: /core//install.php 200 16461, /core/./install.php 200
# 16452, /core/%2e/install.php 200 16454, /./install.php 301 371, //install%2ephp 301 371.
# Apache merges slashes and collapses dots anywhere in the path, so this family is open-ended;
# the store comment carries these measurements and leaves the forms unclaimed, the way 132165
# left its own gap documented ("the projection cannot enumerate arbitrary filenames").
```

## Putting the gateway in front of it (this host)

```bash
# start the listener on the rendered policy, detached from the session's shell
setsid nohup ~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway \
  --policy var/deploy/policy.toml > var/deploy/gateway.log 2>&1 < /dev/null &
# record the pid from the process line, not from $!:
echo "$(pgrep -f "^$HOME/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway --policy var/deploy/policy.toml$")" \
  > var/deploy/gateway.pid
bin/gateway-reload.sh --pid var/deploy/gateway.pid --log var/deploy/gateway.log
# expect: gateway-reload: confirmed: policy reload: unchanged (policy version=... sha256=...)
```

`journalctl -u fleet-filter-gateway` printed `-- No entries --` on this host for as long as the listener
was only ever a child of a worker session: there was no such unit, so the log file was the only reload
evidence. The form that outlives the session that starts it (measured 2026-11-28T19:53Z) is a transient
systemd unit, and it is the one to use now:

```bash
sudo -n systemd-run --unit=fleet-filter-gateway.service --uid=operator \
  --property=WorkingDirectory="$PWD" \
  --property=StandardOutput=append:"$PWD/var/deploy/gateway.log" \
  --property=StandardError=append:"$PWD/var/deploy/gateway.log" \
  ~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway --policy "$PWD/var/deploy/policy.toml"
echo "$(systemctl show -p MainPID --value fleet-filter-gateway.service)" > var/deploy/gateway.pid
```

`WorkingDirectory` is not optional (see the wall below) and `--uid=operator` keeps the map and spool
files owned by the account that owns them; the journal then shows the unit's own lines while the
gateway's lines stay in `var/deploy/gateway.log`, because stdout is redirected rather than journalled.

The unit is recreated per CVE deploy and its ExecStart path names the worktree it runs from: since
2026-11-29T01:04:26Z it is `tmp/worktrees/CVE-2026-136716/var/deploy/policy.toml` (before that
`tmp/worktrees/CVE-2026-132165/...`, before that earlier renders). When a runbook or manifest
quotes "the" policy, disambiguate with `systemctl cat fleet-filter-gateway.service` plus the
sha256 - a stale worktree's file can look current from inside the wrong tree.

## Walls

- **A patched twin answers identically.** If you expect the fixed release to 404 the installer, you
  will record a false "not vulnerable": the fix closes the reinstall race, the route keeps serving
  (measured on 11.4.12 and 11.4.13 side by side). Same for 019 on 11.4.14 vs 11.4.13
  (CVE-2026-136716 run, 2026-11-29: the fixed twin answers the whole spelling set with the same
  pages - every body hashed in victim-matrix-patched.txt, sizes equal to the vulnerable twin
  wherever the served address has the same length) - for both CVEs the fixed release cannot be
  the control, and the gateway A/B is.
- **An encoded-dot fixture must encode the filename's dot.** `/core/install%2e.php` is not the
  encoded spelling of `install.php` - it decodes to `install..php` and answers 404 (measured on
  both 136716 twins, a 10128-byte Drupal 404 page). The fixture that matches what Apache serves
  is `/core/install%2ephp` (200, the exact size the 132165 matrix recorded for `%2Ephp`). A
  draft of the entry carried the `.php` form and passed the store's own fixture test; the victim
  is what caught it. Same-class trap: `/../install.php` walks above the docroot and Apache
  answers 400 (347 bytes) - it never reaches the app, so the gateway would be claiming Apache's
  error page, not the installer; dot segments only count while they stay inside the docroot
  (`/core/../core/install.php` does, `/a/b/../../core/install.php` does).
- **The client you measure with can erase the thing under test.** `curl` normalises dot segments
  and collapses `//` unless `--path-as-is`; Python `urllib.request` does not normalise but it
  does follow redirects - and following the victim's own `301` on `//install.php` lands the
  request on `/core/install.php`, where the sibling 132165 rule claims it and the spool records
  the claim against a path the bypass set only reaches via the redirect (measured 2026-11-29:
  the first harness reported `//install.php -> gateway-inline` in the WITHOUT arm, and the
  arm's spool showed it as `prefix:/core/install.php`). For exact-target measurement use
  `curl --path-as-is` or `http.client` (no redirect following) - `lab/drupal-136716/poc.py`
  switched transports for this reason.
- **The gateway folds percent-encoding case and nothing else.** `fold_for_matching` lowercases
  ASCII and the hex digits of `%xx` (so `%2E` == `%2e` in one prefix), but does not collapse
  `//`, resolve dot segments, or decode `%2f`. A signature must declare every notation family
  it wants claimed (`gateway_prefixes` per family, the CVE-2021-41773 pattern) - measured both
  directions in the 136716 run: `/core/../core/install.php` is NOT claimed by the 132165 entry
  (proxied 200 in the without arm), and each declared prefix claims its family in the with arm.
- **One source address per request in an A/B harness.** The detection memoises a claimed peer
  (`map_memo_ttl`), so the second request from an already-claimed source is answered from the
  memo (`source=memo`) and cannot tell you which rule answered. The first 136716 harness run
  sent the whole path set through one source and both arms read "19/19 inline" - an answer with
  no information. The fixed harness gives every request its own `127.0.0.x` and confines the
  PoC-aggregation to paths the entry-under-test owns; the sibling's canonical paths (claimed in
  both arms) go through separate sources so their claims cannot poison the rest.
- **Parse gateway responses by normalising CRLF first.** The gateway emits bare-LF header
  terminators on some response classes; a `partition("\r\n\r\n")` on the raw `curl -D -` output
  silently returned empty bodies (all sizes recorded 0) while status lines parsed fine - the
  worst kind of bug, since the half that broke was the half being hashed. Normalise
  (`out.replace("\r\n", "\n")`) before splitting, and never trust a size you have not spot-checked.
- `dr install` failing on "already has a settings.php" is not a broken image - it means a previous
  install left state; an installed site answering `/core/install.php` is the CVE's premise, not a
  misconfiguration.
- The full exploit needs the DB pool race; a single request without the flood gets "Drupal already
  installed", not the reinstall form. That response is the attack surface, not a null result - the
  race frequency is the exploit's delivery rate, and the missing-authentication class stands without
  it.
- **`setsid nohup cmd &` lies about its pid.** `$!` (and a loose `pgrep -f`) returns the `setsid`
  wrapper, which exits once it has forked; the gateway is alive on the port while `gateway-reload.sh`
  says `kill: (2397096) - No such process`. Take the pid from the exact binary+policy command line (or
  from `ss -ltnp`). Measured 2026-11-28; the plain `nohup cmd & echo $!` form is fine.
- **A listener started by an agent session dies with it.** This host has no `fleet-filter-gateway`
  unit, so a gateway started from a worker session's shell is in that service's cgroup and gets
  SIGTERM'd when the session ends - the deployment record then quotes a dead pid (the 16:38Z session's
  pid 2361824 was gone 40 minutes later, port 8806 closed, `curl` returning `000`). Before quoting or
  trusting a deployment row: `kill -0 $(cat var/deploy/gateway.pid)` and `ss -ltn | grep 8806`, then
  restart and re-verify rather than inheriting the claim.
- **Rendering the quarantine map needs directory write, not file write.**
  `/etc/fleet-filter` was `drwxr-x--x root:root` with a 644 `quarantine.map` owned by the gateway
  user: the gateway could *read* the map, but `adaptive-tarpit.py` renders with
  `tempfile.mkstemp(dir=...)` + `os.replace`, which needs `w` on the directory - it fails `EACCES`
  however the file itself is owned. `chown` on the file and `chmod o+x` on the directory (the two
  earlier fixes) do not cover it; the working form is `sudo -n chgrp operator /etc/fleet-filter &&
  sudo -n chmod 1775 /etc/fleet-filter` (root stays owner, sticky keeps group members from clobbering
  each other's files).
- **A session recorded without a drain still prints claims.** `bin/lab-session.py` runs the spool
  drain only when the probe list contains a group named `after`; without one, the spool is snapshotted
  and the map stays empty, so a manifest can say "the spool and the map round-trip" while the map is 0
  bytes (that is what PR #30's record said). Record the `after` group (or run the drain) whenever the
  entry's evidence claims the map was written.
- **`source=` in the response header names where the class came from.** `map`, `stale-map` (older than
  `map_ttl = 300`) and `memo` are different answers; an unlisted source reads `normal;source=map`, a
  listed one reads `tarpitted;source=map`, and a source the gateway still remembers reads `source=memo`.
  The 403 the 20261128T175315Z session captured for a listed source (`bodies/006.headers`) reads
  `X-Fleet-Filter-Class: tarpitted;source=map` with
  `X-Fleet-Filter-Deception: generic;drip_ms=2600;chunks=53` - `quarantined` is a deception value, not
  a class, and an earlier draft of this line called the class `quarantined`. Quote
  the header verbatim instead of the shape you expect - and wait out `map_memo_ttl` (`--settle`) before
  crediting a quarantine to the map.
- **`systemd-run` without `WorkingDirectory` breaks the spool, not the answer.** `[spool] dir =
  "var/deploy/spool"` in the rendered policy is a *relative* path, so the gateway resolves it against
  its cwd; a transient unit started without `--property=WorkingDirectory=<worktree>` runs with cwd `/`
  and logs `spool write failed (2 total): create var/deploy/spool: Permission denied (os error 13)` on
  every detection while still answering each request correctly. The symptom is the worst kind of
  evidence: a session with perfect deception answers and an empty spool, and a drain that reports
  `ok: no queued claims in var/deploy/spool`. Measured 2026-11-28T19:45Z - that first recording was
  deleted, the unit restarted with the property set, and the run recorded a newly second-stamped dir
  (`cve-2026-132165-deploy-20261128T195331Z`) instead.
- **`bin/lab-session.py --name` is a directory name, not a prefix.** The timestamp is appended only
  when `--name` is omitted, so `--name cve-2026-132165-deploy` in a tree that already carries that
  session overwrote its recorded `bodies/*.headers` and added a `drain.log` and `map-*.txt` the commit
  never had. Pass the full stamped name you mean to commit; recover with
  `git checkout -- <dir>` plus removing the untracked extras.
- **A store hash belongs to individual runs; count them before writing "every session".** Each
  dir's `session.json` (a poc-run dir keeps its record in `summary.json`) carries its own
  `store_sha256` (the file `bin/lab-session.py` hashed at run time), and an entry whose sessions
  span store edits has several values. PR #36's second-round review
  measured the six evidence dirs this entry cites - `281d3690`: the 142000Z poc-run and the
  16:38:07Z and 173737Z sessions; `8112d6e1`: the 175315Z and 195331Z sessions; `f8c58323` (the
  current store): the 205119Z session - and the line said `the store every session below recorded`
  beside one of the three. It fitted none of them. Hash the file per dir (`session.json`, or
  `summary.json` where the dir is a poc-run) and write the counts per hash, or say which dirs you
  mean.
- **A recorded `git_head` is the HEAD of the branch *that checkout* had, not the newest commit in the
  repository.** `bin/lab-session.py` records `git -C <repo-of-the-script> rev-parse HEAD`. PR #36's
  second-round review called the 20261128T195331Z session's `git_head d7ab6a6` "76 s stale" by
  reasoning from commit dates: `8832d35` was committed 19:52:15Z and the run started 19:53:31Z. The
  reflog refutes it - in the window that claim is about, between the 19:52:15Z commit and the run's
  end at 19:58:52Z: `8832d35` was written to `main` at 14:52:15-05:00 and the
  `cve/CVE-2026-132165` ref moved next only at 15:06:05-05:00 (20:06:05Z, after the run ended), so
  the worktree the tool ran from had exactly the recorded HEAD for the whole run. The ref's other
  positions (7620840 at 12:53:15-05:00, then 9c327f2 and 6ba7e7d after 20:50:20Z) sit outside that
  window; scope a reflog claim to the window it was checked over. A commit date says when the object was written, not
  which refs pointed at it; check `git reflog show <the branch the tool ran on>` before calling a
  recorded sha stale, and check the *right* ref - on this repo `main` and the CVE branch move apart
  between a commit and the release that merges it.
- **An empty `raw/` cannot be committed, so do not list it as an artifact.** `bin/lab-session.py`
  creates `bodies/`, `raw/`, `spool/` and `victim/` in every session dir, but `raw/` only receives
  files for probes that carry raw bytes (an HTTP/2 preface, a malformed request line). A session of
  ordinary requests leaves it empty, git drops the empty directory from the commit, and a manifest
  that names `raw/` then points at nothing in the tree - name what the commit carries, and keep the
  run's own dir on disk.
- **The CLI's `--spool-dir` default is not `render_policy`'s default.** `bin/render-topology.py`
  defaults `--spool-dir` to `/var/lib/fleet-filter/spool`, while `render_policy()` - and every shipped
  `deploy/topologies/*/policy.toml` - uses `/var/lib/fleet-filter-gateway/spool`. The topology test
  strips only `generated_at` and `source_commit`, so re-rendering the shipped examples through the CLI
  without `--spool-dir` ships a content diff that reads like a store stamp and is really a moved spool
  path. Pass it explicitly, and take host/cert/key/proxies from `EXAMPLE_INPUTS` in
  `tests/unit/test_topologies.py`.
- **The export reads `HEAD`, not the working tree.** `bin/export-public.py` materialises the repo with
  `git archive HEAD`, so an uncommitted store edit cannot be seen in a local export: exporting before
  the commit and after it produce byte-identical trees. Commit first, then export, then quote the store
  hash - that ordering is why a manifest's published-store hash always trails the store edit that
  produced it by one commit.
- **A body size belongs to a request line *and* a Host, so quote both.** PR #34's reviewer read
  the store comment's `/core/../core/install.php 200/16452` as contradicting the session's
  recorded `16448` for the same path. Both are right, and the gap is one string: the page embeds
  the address it was served on - the victim's own address when Apache answers it directly,
  `127.0.0.1:8806` when the gateway forwards the same request - and with that substitution the two
  bodies are byte-identical (`curl -H 'Host: 127.0.0.1:8806'
  http://10.20.0.226:8104/core/../core/install.php` hashes to the recorded `body_sha256`). The
  same trap on the *path*: seven spellings, seven sizes (16452..16488), because the installed-site
  page echoes the request in a `path-*` body class, a `baseUrl` and an "existing site" link - so
  "these requests resolve onto the same script, so their sizes must match" is a false premise.
  Measure a quoted number before arguing with it; it is also cheaper than fixing a record that
  quoted the wrong one.
- **Never quote a character count for an identifier the exporter rewrites.** The revision of the
  bullet above that PR #34 published put "(18 chars)" beside the victim address and "(14)" beside
  the listener's. Those are the lengths of the two *host:port* forms, and their difference (4) is
  exactly the 16452 - 16448 gap they were offered to explain - but neither quoted literal is that
  long once the `http://` scheme is included (23 and 21), and `bin/export-public.py` republishes the
  victim address under a shorter alias, so the same sentence is a true number in the private tree
  and a wrong one in the published one. Quote a length only where the export cannot move it:
  `127.0.0.1:8806` is 14 characters in both trees, the victim address is 18 in one and 16 in the
  other. Otherwise quote the address itself, or its hash, and leave the arithmetic out.
- **`var/` and `tmp/` are gitignored, so a commit cannot carry a file from either.** `git ls-files
  var` is empty here, yet the message of the commit that recorded the 20:51Z session says it
  "carries the probe matrix (`var/deploy/probes-132165-r5.json`) and the session log beside it" -
  neither is in that commit, and `bin/export-public.py`'s own note says the same ("files the
  private tree keeps under `var/` ... are not published at all"). Name a `var/` file as the place
  the work happened, never as an artefact a commit ships; if the matrix has to be evidence, copy it
  under `data/lab/<role>/`.
- **Any store edit invalidates every policy hash on the branch, comment-only edits included.** The
  rendered policy stamps `store_sha256:` in its `[detection]` header, so a fix that only touches a
  comment in `controller/signatures/signatures.yaml` still moves the hash of every topology render and
  of `var/deploy/policy.toml`. A concurrent commit changed the store on `origin/main` while this branch
  was open: the branch's pins (`85678c6a` from store `281d3690`) went stale under it and the drift
  guard in `check.sh` fails until all three topologies *and* the host policy are re-rendered from the
  new store and the manifest's quoted hashes follow. So: fetch `origin/main` before releasing, and if
  it moved, re-render, reloaded the listener, and record the session *after* the re-render - a session
  recorded on the superseded render proves nothing about the policy the new commit ships. Re-render
  with the arguments the shipped examples were built from (`tests/unit/test_topologies.py`
  `EXAMPLE_INPUTS` is the source of truth for `deploy/topologies/*`); rendering with the wrong `--host`
  is a content diff, not a stamp diff.
  The rule bites hardest on *review-fix* commits: PR #39's `ec8881c` edited only `verify:` prose in the
  store and left the three shipped renders at the previous commit's stamp, so the head failed
  `test_topologies` in round 2 with the exact drift this bullet describes - the fix commit that edits
  the store is not finished until the renders in the same commit follow it.
- **`check.sh` wants cargo on PATH, which this host only grew later (03:13Z record).** The
  rustup binary is `~/.cargo/bin/cargo`; until 2026-11-29T03:40Z the only route onto PATH was
  `bin/release-cve.sh:53-56`, which prepends `~/.cargo/bin` for the release gate - a direct
  `bin/check.sh --all` from a shell without `export PATH="$HOME/.cargo/bin:$PATH"` printed
  `rust:    cargo not on PATH` and `result:  1 check(s) failed` (spacing verbatim from
  `bin/check.sh:111,175`) with the gateway build current, and the export is what greened it.
  The dotfiles were amended after the record: `~/.bashrc` began sourcing `. "$HOME/.cargo/env"`
  at 03:40:04Z and `~/.local/bin/cargo` appeared at 03:48:16Z (`~/.profile:26` adds that
  directory) - today a clean-environment shell (`env -i HOME=$HOME bash -c 'command -v cargo'`
  - the cron/systemd-worker case) is the only one that still misses it, measured rc=1. The
  lesson past the fix: date host-state claims and quote the dotfile, because the host drifts
  under the runbook (PR #40's two earlier phrasings were each overtaken within minutes).
- **Re-rendering the deployed policy changes its hash every time, and a reload must say so.**
  `render_policy` stamps `generated_at` into `var/deploy/policy.toml`, so a re-render from the same
  store and the same `--source-commit` still produces a different file hash. The 12:30:01Z SIGHUP for
  the 154269 branch answered `policy reload ok: ... sha256=eaa42a5b... -> ... sha256=f02969ff...`
  where the 11:43:49Z one had answered `policy reload: unchanged (...) sha256=eaa42a5b...` - both
  correct, one minute apart, because a render happened between them. So an `unchanged` line after a
  re-render is the failure signal (the gateway kept the old bytes), and a `-> sha256=<new>` line is
  what to quote when a manifest claims a new render is live. Then the recorded session has to come
  after: `session.json.policy_sha256` is the hash of the file at run time, so a session recorded on
  the superseded render cannot certify the new one (the 151754 review's `quote the run's numbers and
  the render the session used` is the same complaint in the other direction).
- **`bin/render-topology.py` does not create a missing `--map` file, and the gateway needs it.**
  Rendering onto a `var/deploy/policy.toml` whose `[map]` path no longer exists leaves the map absent
  (the render only carries an existing map forward), and the transient unit then starts against a
  policy naming a file that is not there. Recreate it first with the two header lines the tool writes
  (`# Generated by adaptive-tarpit at <utc> - do not edit by hand.` / `# source of truth: the
  controller store; this file is a build artifact.`) - an empty entry list means an empty quarantine,
  which is what you want before a recording. Related, and the reason a re-recording can *change* the
  answers: the quarantine lives in that file, so a source the previous session got quarantined comes
  back `403 158 generic;drip_ms=2600;chunks=53` on paths that are normally proxied - measured on
  `/jsonapi`, the tier-[2] row, in the 12:30Z recording of this lane: the same request answered
  `200 2728` from the origin once the map was cleared and the unit restarted. Clear the map, or
  expect the quarantined class instead of the origin's bytes.
- **`bin/check.sh` grades the checkout `FLEET_FILTER_REPO` points at, not the worktree it lives in.**
  `bin/check.sh:321` runs `$REPO_ROOT/bin/coherence.py check` (`REPO_ROOT` is the script's own
  directory, line 54), and `coherence.py` then resolves the tree through `$FLEET_FILTER_REPO` - the
  same resolution order `bin/correction.py` documents. From this worktree with the dispatch env
  (`FLEET_FILTER_REPO=<repository>`) the step failed with findings about
  `bin/close-published-releases.py`, `bin/pipeline-health.py` and `bin/prs-needing-review.py`, three
  scripts the worktree does not contain, while the same command with the variable unset printed
  `coherence: every room connects`. Two consequences: in a worktree session export
  `FLEET_FILTER_REPO=$PWD` before running the gate (or expect to be graded on the main checkout), and
  rebase onto the checkout's current head - which `bin/release-cve.sh` needs anyway for its
  `merge --ff-only`.
