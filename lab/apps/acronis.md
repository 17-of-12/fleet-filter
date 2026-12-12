# Acronis Backup — plugin for cPanel & WHM, extension for Plesk

The lab knows this app because of CVE-2026-87887 (Acronis SEC-12645, CISA KEV 2026-12-03, CVSS 7.5,
CWE-863): the cPanel & WHM plugin before build 1.9.3.1031 — and the 1.9.4 line, and the Plesk
extension before 1.8.12.659 — discloses sensitive data because it does not authorise the caller.
Nothing about it is in `config/estate.yaml` (the estate lists apache, php, wordpress, openssl) and no
public source names a request, so everything below is derived from the vendor package itself.

Lab record: `lab/exploits/CVE-2026-87887/manifest.json`. Store entry: `CVE-2026-87887` in
`controller/signatures/signatures.yaml` (three variants). Corpus write-up:
`docs/EXPLOIT-CORPUS.md`, "CVE-2026-87887: routes nobody published, derived from the package".

## Where the victims live

| container | host | port | image | role |
|---|---|---|---|---|
| `ff-acronis-87887` | ff-apache02 (10.20.0.226) | 8118 | `localhost/ff-acronis-87887:1.9.3.1031-vuln` | the pre-fix front end; the A/B and deploy evidence were recorded against this one |
| `ff-acronis-87887-patched` | ff-apache02 | 8119 | `localhost/ff-acronis-87887:1.9.3.1031-patched` | the fixed front end: every route answers 401 |
| `ff-acronis-87887` | this host (docker) | 8132 | same Containerfile, `docker build` | the first build, kept while the pair moved to ff-apache02 |

Ports 8118/8119 are the first free ones in ff-apache02's allocation (8090–8117 were taken). The
worktree's deployed policy points its `default_backend` at `http://10.20.0.226:8118`, which is the
per-CVE pattern (132165 → 8104, 136716 → 8106, 133469 → 8108, 129243 → 8116).

## Getting the vendor's code — `fetch-vendor.sh`

```bash
lab/acronis-87887/fetch-vendor.sh            # → lab/acronis-87887/tmp/
#   url     https://dl.acronis.com/u/ci/cpanel/stable/deb/acronis-backup-cpanel_1.9.3.1031_amd64.deb
#   sha256  32ac7e733dad58f8ecc96cf6827ccfe739abd91993148083eee54cf86e958a07   (the hash the
#           repo's own Packages index publishes for Version: 1.9.3.1031; the script re-verifies it)
```

Two things that cost time and are encoded in the script:

* **`dpkg-deb -c` prints `./usr/...`, `dpkg-deb -x` needs the archive, not a file list.** Building the
  file list with `awk '{print $NF}'` and then re-adding the `./` prefix produced a nested `tmp/usr/usr`.
  The script lists with `sed 's|^\./||'` and extracts with `dpkg-deb -x` into the stage directory.
* **`Lib` vs `lib`.** The plugin's directory is `usr/local/cpanel/base/3rdparty/acronisbackup/lib`
  (lower-case). A `Lib` in a note or a shell glob costs a confusing `ls:` error and nothing else.
* The script prunes `python/` and the bundled `acronis-backup-srv` runtime from the stage, because the
  image replaces that backend with `app/fake-srv.php`; shipping it would only make the image bigger
  and the fake backend's existence deniable.

**Only the fixed build is downloadable.** The CDN carries `1.9.3.1031` (the fix) and no 1.9.3.1030 /
1.9.4.1022. So the image is the *fixed* plugin's PHP and the pre-fix state is reproduced in Apache
config. That is the honest shape of this victim and the manifest says so; if Acronis ever publishes an
affected deb, rebuild the vuln arm from it and re-run the A/B (the `next` list in the manifest).

## The image, and the parts cPanel itself has to provide

`Containerfile` — `FROM php:8.4.27-apache`, `ARG ARM=vuln`, and one COPY per dependency the plugin
assumes exists outside its own package:

| file in the image | why the image has to provide it |
|---|---|
| `/usr/local/cpanel/base/…`, `/usr/local/cpanel/whostmgr/…` | the plugin's own PHP, byte-for-byte from the deb |
| `/usr/local/cpanel/php/cpanel.php`, `/usr/local/cpanel/php/WHM.php` (`app/cpanel.php`, `app/WHM.php`) | the plugin `require`s the panel's classes; the set it calls was found by `grep -rho "cpanel->[a-zA-Z]*(" / grep -rho "WHM::[a-zA-Z]*("`. Their contract is one sentence: *report the identity the web server authenticated*. The vuln arm's answer is `root` (the AppConfig ships `user=root`), which is exactly why the CVE leaks a root-owned view. |
| `/opt/ff-acronis-srv/server.php` (`app/fake-srv.php` + `app/srv-seed.json`) | the plugin's data source is a daemon on a unix socket speaking length-prefixed JSON-RPC (`lib/Srv/SocketClient.php`). The fake speaks the same framing, so every HTTP byte shown in the evidence is vendor rendering code over lab data. |
| `/usr/local/cpanel/base/3rdparty/acronisbackup/srv/config.ini` (`conf/srv-config.ini`) | the packaged one points at a root-owned socket directory; the image's copy points at `/run`, which is writable. |
| `/usr/local/cpanel/base/3rdparty/acronisbackup/srv/client_secret.json` (`app/client_secret.json`) | `BaseController::isClientCredentialsExist()` — without this file the app does not render the dashboard at all, it renders "finish configuring the connection". A victim that returns the wrong page looks broken, not vulnerable. |
| `/var/cpanel/users/{alice,bob,carol,root}` (`app/var-cpanel-users/`) | `UserManager::getAccountInfo()` refuses any account with no `/var/cpanel/users/<user>` file, so every account the lab names must exist. |
| `/etc/apache2/sites-enabled/000-default.conf` ← `conf/${ARM}.conf` | **the only difference between the twins.** `conf/vuln.conf` serves the routes without authenticating; `conf/patched.conf` requires valid users (`conf/htpasswd.users`) so `REMOTE_USER` is real, which is what the fixed deployment does. |

The build ends with a smoke test baked into the image (`test -f` on the three entry points, `grep` the
version out of `config.php`, `php -l` each PHP file). Keep it: it is what tells you an arm is missing a
file before you start reading a 500.

## Build and run

Local (this host has `docker`; `RUNTIME=podman` is supported):

```bash
cd lab/acronis-87887 && ./provision.sh                 # defaults :8132 / :8133
VULN_PORT=8118 PATCHED_PORT=8119 ./provision.sh        # or the port pair the policy will point at
```

On ff-apache02 (podman behind `sudo -n`, and **no `rsync` on that host** — the build context has to
travel as tar):

```bash
tar -C lab/acronis-87887/tmp --exclude='*.deb' --exclude=rootfs -czf - . \
  | ssh -i ~/.ssh/fleet_dispatch_key operator@10.20.0.226 \
      'rm -rf build-ff-acronis-87887 && mkdir -p build-ff-acronis-87887 && tar -xzf - -C build-ff-acronis-87887'
ssh -i ~/.ssh/fleet_dispatch_key operator@10.20.0.226 \
  'cd build-ff-acronis-87887 && for a in vuln patched; do sudo -n podman build --network host \
     --build-arg ARM=$a -t localhost/ff-acronis-87887:1.9.3.1031-$a .; done'
ssh -i ~/.ssh/fleet_dispatch_key operator@10.20.0.226 \
  'sudo -n podman run -d --name ff-acronis-87887 -p 8118:80 localhost/ff-acronis-87887:1.9.3.1031-vuln; \
   sudo -n podman run -d --name ff-acronis-87887-patched -p 8119:80 localhost/ff-acronis-87887:1.9.3.1031-patched'
```

`--network host` on the build matters for the base-image pull on that host, not for the COPYs.

## The requests that prove it

Everything the PoC sends is read out of the store (`lab/acronis-87887/poc.py` discovers the fixtures
rather than keeping its own list, which is the fix for the class of bug that made CVE-2026-133469's PoC
test paths nobody had agreed to):

```bash
lab/acronis-87887/poc.py check   --target http://10.20.0.226:8118 --arm vuln    # matrix + verdict
lab/acronis-87887/poc.py exploit --target http://10.20.0.226:8118 --arm vuln    # EXPLOITED: the
#   1567-byte dashboard HTML, and the 483-byte client_secret.json read in cleartext
lab/acronis-87887/poc.py check|exploit --target http://10.20.0.226:8119 --arm patched   # NOT-VULNERABLE, 401
```

The **negative control** is the patched arm's 401 on the same URL, not a made-up path: it is what turns
"the vuln arm returns 200" into "the vuln arm returns a page the caller was not entitled to". The
store's negative fixtures then protect the rule itself (`/cgi/mainui`, `/whostmgr/favicon.ico`,
`/frontend/jupiter/index.html`, `/frontend/paperclang/…`, `/3rdparty/wp/config/app.json`, …).

Gateway A/B and live session, in the shape every CVE here uses:

```bash
lab/acronis-87887/gw-ab.py --repo . --run data/lab/poc-runs/<CVE>-<TS> \
    --backend http://10.20.0.226:8118 --port-with 8817 --port-without 8818
bin/lab-session.py --name cve-2026-87887-deploy-<TS> \
    --probes data/lab/poc-runs/<CVE>-<TS>/session-probes.json --url http://127.0.0.1:8806 \
    --policy var/deploy/policy.toml --gateway-log var/deploy/gateway.log --spool var/deploy/spool \
    --map /etc/fleet-filter/quarantine.map --no-victim-log --drain --settle 16
```

## Signature notes you cannot get from the CVE text

* **The app answers the same file at four URLs**, and Apache's `DirectoryIndex` makes the directory
  spellings (`/cgi/acronisbackup/`, `/whostmgr/cgi/acronisbackup/`) serve `index.php` too. The store
  claims all four because the *application* answers all four, not because a scanner enumerated them.
* **`index.live.php` is theme-scoped** (`/frontend/<theme>/…`): `jupiter` and `paper_lantern` are the
  two real cPanel themes; `paperclang` exists in the deb and is not a theme entry point — it is a
  negative fixture precisely so a future "close enough" regex gets caught.
* **A prefix is wider than the regex it came from.** `match_detection` compares stored *prefixes*, so
  `…/index.php` also owns `…/index.php.bak` and `…client_secret.json.gz`. The run records both extras
  by name instead of reporting a suspiciously clean number (same asymmetry CVE-2026-129243 documents).
* **The `.json` variant answers a different profile**: `api-probe;drip_ms=1100;chunks=23` with a 68-byte
  body rather than the origin's 483 bytes — for a credential-file leak, withholding the bytes is the win.
* The jupiter page embeds the address it was served on, so the same page measures 2003 B direct, 1991 B
  via the gateway (drupal.md's per-path size lesson, again).

## Walls

| what it looked like | what it was |
|---|---|
| the plugin won't render the dashboard, only a "configure" page | `srv/client_secret.json` missing — the app checks it exists before serving anything |
| `UserManager` rejects the account | every account needs a `/var/cpanel/users/<user>` file |
| 500 about a socket it can't connect to | the packaged `srv/config.ini` points at a root-owned socket dir; the image ships one pointing at `/run`, and `log/`, `storage/`, `update/` are chowned to `www-data` (the package ships them root-owned because cPanel runs as root) |
| `/cgi/acronisbackup/index.php.bak` matched the signature | a prefix has no end boundary; see the note above — documented, not "fixed" |
| a route 404s on one arm and 200s on the other, and it is not the bug | the two arms differ in authentication, so anything the vuln arm serves anonymously is 401 on the patched arm — check the arm before checking the bug |
| `docker build` fails on ff-apache02 | that host runs podman behind `sudo -n`; `docker` there is not the local runtime, and there is no `rsync` to ship the context (tar over ssh) |
| the A/B's first arm answers its own negatives | if a probe reuses a source address the arm already claimed, the map answers it, not the rule: one fresh `--interface` per probe (`gw-ab.py` does this) |
| `bin/gateway-reload.sh` prints "could not signal … Access denied" and exits 0 through a pipe | the unit form needs `sudo -n`; the `--pid/--log` form is the one that works from a non-tty session (also recorded in `bin/friction.py`) |
| `bin/render-topology.py --out var/deploy/policy.toml` → FileNotFoundError | a fresh worktree has no `var/deploy`; `mkdir -p` it first (`bin/friction.py`) |
| `pkill -f "…CVE-2026-87887…"` killed the shell that ran it | procps matches the shell's own command line; `pgrep` then `kill <pid>` (`bin/friction.py`). The harness now refuses `pkill` outright (`~/.pi/agent/extensions/ban-pkill.ts`); stop a listener with `bin/gateway-stop.sh` (`--unit`, `--port` or `--pid`) |

## Related CVEs for this app

CVE-2026-87887 is the only one the lab has. The advisory covers two products (cPanel & WHM plugin,
Plesk extension) and two version lines (1.9.3.x before 1.9.3.1031, and 1.9.4); the Plesk route
(`/modules/acronis-back/`) is deliberately unclaimed until it is measured on a Plesk host.
