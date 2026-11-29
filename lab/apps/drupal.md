# Drupal runbook

## Versions and images

- `docker.io/library/drupal:11.4.x` ships the `/opt/drupal/web` docroot layout (`/var/www/html`
  is a symlink to it). Confirm the layout from the image before placing files: it is what the
  `web/modules/x.php` class of paths depends on.
- Drupal advisories enumerate exact ranges with `lessThan` semantics (SA-CORE-2026-017:
  0.0.0..10.6.22, 11.0.0..11.3.22, 11.4.0..11.4.13). **The fix and the mitigation are different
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
```

Run the same provisioning against a second database for the fixed twin (`11.4.13`) - for this CVE
the pair measures that the fix does not remove the reachable installer, which is what makes the
gateway rule (not the vendor patch) the thing that stops reachability.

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

## Walls

- **A patched twin answers identically.** If you expect the fixed release to 404 the installer, you
  will record a false "not vulnerable": the fix closes the reinstall race, the route keeps serving
  (measured on 11.4.12 and 11.4.13 side by side).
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
