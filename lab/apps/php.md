# PHP runbooks

## Versions and images

- `docker.io/library/php:8.4.26-apache` builds a full Apache+mod_php target from one image; the
  fleet's `ff-php` is the same image family. It is **NTS** - `php -i | grep -i 'Zend Thread Safety'`
  says `disabled` - and for a given version the official registry publishes only `-apache`, `-cli`
  (NTS) and `-zts`; there is no `-zts-apache`, so a thread-safe mod_php victim cannot be built from
  an official tag and a ZTS victim has to run `php -S` (see CVE-2026-150185 below).
- PHP's security releases land most months (8.4.x), so **check the affected range against the
  version in the image before building anything**. A victim outside the range cannot reproduce the
  bug however the payload is shaped - that mistake was made once with a WordPress build and once
  would have been made with a PHP one.

## Preconditions the advisory assumes

- **Serializer state is not the image default.** `ff-php` runs with `session.serialize_handler = php`
  globally. Bugs that need `php_serialize` or `php_binary` written and `php` read require a victim
  whose ini says so, plus an application that switches the handler at runtime
  (`ini_set('session.serialize_handler', 'php')` before `session_start()`). See `lab/php-115560/`.
- `upload_progress.*` is disabled in most base images; enable it explicitly for upload-progress bugs.
- `use_strict_mode=0` is required for an attacker-chosen session id to be adopted.

## Build

```bash
podman run -d --name <name> --network <net> -p <port>:80 \
  -v "$PWD/lab/conf/99-vuln.ini:/usr/local/etc/php/conf.d/99-vuln.ini:ro" \
  -v "$PWD/lab/src:/var/www/html:ro" \
  docker.io/library/php:8.4.26-apache
```

Two containers from one image, differing by one ini line, gives the mitigated twin - the control arm -
which is required evidence, not an optional extra.

## CVE-2026-126714 (phpAfterShell): the victim needs a memory limit, not only an ini

The build that worked (on `ff-apache02`, which runs podman, from `lab/php-126714/`):

```bash
sudo -n podman build --build-arg PHP_VERSION=8.4.26 --build-arg LAB_INI=conf/vuln.ini \
    -t localhost/ff-php-126714:8.4.26-vuln .
sudo -n podman run -d --name ff-php-126714 -p 8110:80 --memory=64m --memory-swap=64m \
    -v /tmp/ff-poc/sessions:/tmp localhost/ff-php-126714:8.4.26-vuln
```

Preconditions the advisory states and the image does not ship, now written into
`lab/php-126714/conf/vuln.ini` instead of inferred:

- **a memory-bounded cgroup.** This is what "interrupt a write at a suitable point" means and no
  Dockerfile can express it: the interruption is a *cgroup* OOM, not PHP's `memory_limit`, so the
  container has to run `--memory=64m --memory-swap=64m` (their compose's `mem_limit: 64m`). A PHP
  container with no memory limit cannot reproduce this CVE at all - the worker never dies, so the
  write always completes. The PoC's whole geometry (`F_MAX`, the headroom bracket
  `stage2_oom.py` searches) is calibrated to that 64 MiB, which is why "same image, different
  runtime" changes the result (see Walls).
- **a writable docroot** (`chmod 777 /var/www/html`), because the injected `FileCache` gadget's
  proof is a file it writes; and **a readable session directory**: the image ships `/tmp` as 0700,
  so `sess_*` is invisible to anything not `exec`'d into the container. Bind-mounting `/tmp` out
  *and* setting `1777` in the entrypoint is what makes the session file readable as evidence - a
  volume mount replaces the image's mode, so the `chmod` belongs in the entrypoint, not only in the build.
- **`session.use_strict_mode = 0`**, so the app adopts the session id the attacker names - the only
  way the exploit can aim at a file it can then read back.

The request that proves the victim is vulnerable, and its negative control:

- proof on the fleet's own version: `poc/stage1_splice.py 8110` -> `STAGE1 RESULT: PASS (object
  injection via spliced session)`, webshell answers `uid=33(www-data)`; proof of the mechanism
  itself: `poc/stage2_oom.py` on the reference's own docker victim -> `{'k': 2003227, 'file_len':
  4013361, 'hit': True}` (the aborted `pwrite`/`ftruncate` leaving `R[:k] || C[k:]`).
- negative control, two of them: the same bytes with `session.upload_progress.enabled = 0`
  (`ff-php-126714-mit`, :8111) remove the entry path the advisory names, and the same request sent
  *through the gateway* answers 404 `exploit-probe` and leaves **no** `sess_<id>` file on the victim
  - the write never happened, so there is nothing to interrupt. A `GET /gadget.php` from the same
  fresh source is proxied and answered in 2 ms, which is what proves the 404 is a verdict on the
  request and not the victim being down.

## CVE-2026-128988 (legacy-charset `escapeshellcmd`): the victim needs a locale, not only an ini

The build that worked (on `ff-apache02`, from `lab/php-128988/`; `deploy.sh` rsyncs the lane to the
host, builds both arms and waits for each to answer):

```bash
bash lab/php-128988/deploy.sh                     # or the three commands it runs, one per arm:
sudo -n podman build -t localhost/ff-php-128988-vuln:8.4.26 .
sudo -n podman build --build-arg PHP_VERSION=8.4.29 -t localhost/ff-php-128988-patched:8.4.29 .
sudo -n podman run -d --name ff-php-128988-vuln    -p 8140:80 localhost/ff-php-128988-vuln:8.4.26
sudo -n podman run -d --name ff-php-128988-patched -p 8141:80 localhost/ff-php-128988-patched:8.4.29
```

Precondition the advisory states and no PHP image ships: **the legacy locale has to be both installed
and selected.** `escapeshellcmd()` decides what one character is from `LC_CTYPE`, and a
Debian bookworm `php` image ships only `C`, `C.UTF-8` and `POSIX`, so `setlocale(LC_CTYPE,
'zh_CN.GBK')` returns false on the unmodified base and the escaping runs single-byte - where the
affected and the fixed release agree on every input (647 measured byte-identical pairs). The image
therefore runs `apt-get install locales` + `locale-gen zh_CN.GBK zh_CN.GB18030` and the app calls
`setlocale(LC_CTYPE, getenv('LAB_LOCALE'))` on every request; the app records what it got in
`X-Lab-Locale`, because a locale the app *asked for* and did not *get* is the difference between a
victim and a picture of one. Bookworm's `locales` also has no `zh_TW.Big5` and no `ja_JP.Shift_JIS`
(glibc's Japanese set is `ja_JP.UTF-8` and `ja_JP.EUC-JP`; the space-separated `zh_TW BIG5` is what
generates), so the advisory's Shift_JIS is exercised through the GBK/GB18030 paths and the gap is
recorded rather than claimed.

The app must call the function the CVE is in. `escapeshellarg()` wraps the value in single quotes, so
a trail byte cannot break out of it and the two arms produce identical output
(`X-Lab-Arg-Esc: 27c15c27` on both, measured); only `escapeshellcmd()`-processed input differs. A
victim whose app uses only the arg form cannot demonstrate this CVE at all - the table in
`lab/php-128988/gen_store_entry.py`'s `MEASURED` is the record of which rows differ and which do not,
and the signature's fixtures are limited to exactly the differing rows.

The requests that prove it, and their negative controls:

- proof: `GET /index.php?cmd=%c1%7cid` on :8140 answers `X-Lab-Cmd-Esc: c17c6964` and
  `exec_out uid=33(www-data) gid=33(www-data) groups=33(www-data)` - the value's own `id` executed;
  the same URL on :8141 answers `c127275c7c6964` and no `id`.
- the full table: `lab/php-128988/arms/{vuln,patched}.json`, 19 rows each, replayed with
  `python3 lab/php-128988/poc.py --url http://10.20.0.226:8140 check` ->
  `OK: 19 of 19 recorded answers match on the vuln arm`.
- the request the *body* variant matches (`POST /index.php` with body `cmd=%c1%5c`) is in
  `data/lab/poc-runs/CVE-2026-128988-20261217T180003Z/post-body-arms.txt`: `c15c` on the affected
  arm, `c127275c5c` on the fixed arm, and the arg-mode header equal on both - the half the entry
  declines to claim, measured instead of argued.
- the gateway side: `python3 lab/php-128988/gw-ab.py --direct` renders the store with and without
  this entry onto two ports and drives the same probes through both
  (`data/lab/poc-runs/CVE-2026-128988-20261217T180003Z/`), and `bin/lab-session.py` records the
  deployed listener's answers in `data/lab/sessions/cve-2026-128988-deploy`.

## CVE-2026-150185 (stale multibyte state in `escapeshellarg`/`escapeshellcmd`): the SAPI is half the vulnerability

The build that worked (on `ff-apache02`, from `lab/php-150185/` - one Containerfile, one `ARG ARM`
for all three arms, and a `deploy.sh` that builds and starts the trio):

```bash
sudo -n podman build --build-arg ARM=vuln    -t localhost/ff-php-150185-vuln:8.4.26-zts .   # php:8.4.26-zts-bookworm
sudo -n podman build --build-arg ARM=patched -t localhost/ff-php-150185-patched:8.4.29-zts .
sudo -n podman build --build-arg ARM=nts     -t localhost/ff-php-150185-nts:8.4.26-cli .    # php:8.4.26-cli-bookworm
sudo -n podman run -d --name ff-php-150185-vuln -p 8142:80 localhost/ff-php-150185-vuln:8.4.26-zts
./deploy.sh --serve-only        # re-derives src/values.json from the store and restarts the three arms
```

- **The advisory's first condition is a build type, not an ini line.** "On thread-safe (ZTS) builds
  ... Non-thread-safe builds with glibc are not affected" means the pair that proves this CVE is the
  same version with and without threads, and the official registry has no `-zts-apache`. The CLI arm's
  image runs `php -S 0.0.0.0:80 -t /var/www/html`, which is also the *better* rig for a per-thread
  bug: one process serves every request, so "the state that thread kept" is unambiguous. Verify with
  `php -i | grep -i 'Zend Thread Safety'` inside each container and put the answer in the manifest - the
  fleet's own `php:8.4.26-apache` is NTS, which is why the ledger word here is `blocked` (signature
  proven) and not `detected` (this fleet was never exposed).
- **A stateful bug needs two probe tables, not one dict.** A freshly started container answers
  `X-Lab-Cmd-Esc: c1` for `\xc1`; the same container after 256 value requests answers empty. So
  `probes/<arm>.tsv` is captured one `php -r` process per value (no prior state, the only comparable
  condition across arms) and `probes/served/<arm>.tsv` is the running container's own answers in
  ascending byte order (the table the A/B sees). `lab/php-128988/gen_store_entry.py` keeps its
  `MEASURED` dict inline and its cache in `.measured.json`; this one keeps real files, and
  `--check-sync` compares the store against them instead of against a string someone retyped.
- **Three arms settle which sibling entry owns a value.** vuln-vs-NTS is 115 values, vuln-vs-patched
  is 117, patched-vs-NTS is 2 - and those 2 (`c15c`, `e3815c`) are CVE-2026-128988's, so they differ
  between *versions* but not between *thread-safety* arms and belong to that entry, not here. With a
  version pair alone the 117 could have been attributed to either cause; the NTS arm at the same
  version is what separates them (see the 128988 section for why that entry cannot claim these).
- **The advisory's *effect* did not reproduce, and the lane says so.** The advisory promises the next
  escaping call on that thread *hangs*; over HTTP on the `php -S` victim both the poison request and the
  following benign one returned in well under a millisecond. What does reproduce, deterministically and
  across the whole byte class, is the corruption the hang is made of (`2727` under `zh_CN.GBK` versus
  `5c636c61...` under `C`, same binary). A future lane that wants the literal hang needs a threaded
  Apache/ZTS victim, which no official image provides.

## CVE-2026-150387 (PHP-FPM status page XSS): the vulnerable artifact is a file, not a function

The build that worked (on `ff-apache02`, from `lab/fpm-150387/` — one Containerfile, `ARG
PHP_VERSION`, two tags, and a `deploy.sh` that syncs the lane, builds both and starts both arms):

```bash
podman build --build-arg PHP_VERSION=8.4.26 -t localhost/ff-fpm-150387:8.4.26-vuln .
podman build --build-arg PHP_VERSION=8.4.29 -t localhost/ff-fpm-150387:8.4.29-patched .
./deploy.sh                        # both arms; ARMS=vuln ./deploy.sh for one
./deploy.sh --refresh-status-page  # re-extract status.html from an image into the lane
lab/fpm-150387/poc.py --arm vuln    check --out <run>   # 27 of 27 declared fixtures match
lab/fpm-150387/poc.py --arm patched check --out <run>   # 27 of 27 declared fixtures match
```

- **`pm.status_path` is the precondition, and it is unset in the stock image.** `php-fpm -tt` on
  `php:8.4.26-fpm` prints `pm.status_path = undefined`, so there is no `/status`, no scoreboard, and
  the sample page has nothing to render — the advisory assumes an administrator set it, the same class
  of wall as CVE-2026-129289's `fastcgi_keep_conn on`. Set it in the pool config and **verify it
  landed**: the build greps the merged config dump for the exact line and fails the build otherwise.
  Two traps in one line: the dump is `-tt` (`-t` only says whether the config parses, `-m` lists
  modules — the first version of the Containerfile said `-ttm` and was grepping a module list, a check
  that cannot fail for the right reason), and the *value* is configurable, so a pool that sets
  `/fpm-status` needs its own prefix in the entry rather than inheriting `/status`.
- **For this CVE the version pair is a pair of files, and the pair is the proof.** The vulnerable
  artifact is `sapi/fpm/www/status_scripts_src/status.html` inside the image, so `web/vuln/status.html`
  (`e198a42d…`) and `web/patched/status.html` (`fb509eb4…`) are copied out of the two images by
  `deploy.sh`, committed with their `.sha256`, and `poc.py` hashes the **served** page against them —
  otherwise the A/B is comparing a page the lane wrote with a page nobody shipped (lab/php-126714's
  "a doc claiming an image's own byte count from a previous draft").
- **A `payload-execution.json` beats a plausible payload.** `innerHTML` parses a string but not every
  XSS-looking string runs: `details/open/ontoggle=document.title=1` executes, `<img/src=x/onerror=…>`
  parses the remainder as the `src` value so the attribute never exists, `%3c`-encoded markup renders
  as inert text, and a `<script>` inserted by `innerHTML` never executes. The first release shipped a
  store entry naming the retired `img`/`svg` tags because the payload table was corrected after the
  entry was generated and the entry was never regenerated — `gen_store_entry.py --check-sync` catches
  exactly this and exits 1, and no gate runs a lane generator's `--check-sync`, which is how three
  green gates shipped it. If you edit a lane's generator, run `--dump-entry` and land the entry.
- **A finished request disappears from the scoreboard, and the page caches its own fetch.** The read
  has to happen while the plant still holds a worker (the app's own `X-Lab-Sleep-Ms` header is what
  makes that possible over HTTP), and the browser half has to force the page's own refresh and read the
  JSON with a `no-store` fetch, or the second render shows the *previous* plant and the transcript looks
  reproduced when it is stale.
- **Two arms cannot be run at once, and the failure is silent.** `poc.py` writes every response to one
  shared scratch path (`/tmp/ff-poc-150387/{headers,body}.<slot>` and `sha-body`), so a second
  invocation in flight overwrites the first one's body: run the two arms' exploits in parallel and the
  vuln transcript reports the *patched* page hash and `verdict NOT PROVEN`. Run arms sequentially and
  read the transcript, not just the exit code.

## CVE-2026-150630 (`virtual()`/SSI abort leaves the caller on freed memory): the SAPI *and* the ini are half the vulnerability

The build that worked (on `ff-apache02`, from `lab/php-150630/` - one Containerfile, `ARG PHP_FLAVOR`
+ `ARG LAB_INI`, five tags, and a `deploy.sh` that syncs, builds and starts every arm in `arms.tsv`):

```bash
./deploy.sh                        # every arm in arms.tsv; --build-only / --start-only are the halves
podman build -t ff-php-150630:8.4.26-vuln --build-arg PHP_FLAVOR=8.4.26-vuln .   # the one line, expanded
lab/php-150630/poc.py capture --all      # 5 arms x 11 requests -> lab/php-150630/probes/*.json
lab/php-150630/poc.py check --all        # re-send and diff; exit 1 when an arm's answer moved
lab/php-150630/gw-ab.py --run data/lab/poc-runs/CVE-2026-150630-<ts>   # the store rendered with/--exclude
```

Two preconditions, both invisible in the advisory and both decisive:

- **`opcache.enable=0`.** The bug is a use-after-free; whether the freed slot still holds the value the
  script reads depends on whether opcache keeps the compiled string alive. `php:8.4.x-apache` ships
  opcache **on**, and the reference's own build (an image compiled from source) has it off. Same
  version, same file: with opcache on the vulnerable arm answers `200` + `noops`; with `opcache.enable=0`
  it answers `200` + an empty body and `curl: (18) transfer closed with outstanding read data remaining`
  - the worker is gone. The lane therefore keeps *both* arms of 8.4.26 (`conf/99-vuln.ini`,
  `conf/99-opcache-on.ini`) so the "the app printed nothing" answer and the "the app died" answer are
  both on record, and the fixed 8.4.29 answers empty-with-no-error, which is the third case.
- **`Options +Includes` for the document root**, if you intend to test the SSI half (see
  `lab/php-150630/conf/apache-lab.conf` and the friction-161 entry below).

## CVE-2026-150728 (`ext/session` files handler stats the path before validating the id): the ini *is* the vulnerability

The build that worked (on `ff-apache02`, from `lab/php-150728/` - one Containerfile, `ARG PHP_VERSION` +
`ARG LAB_INI`, four tags, and a `deploy.sh` that syncs with a tar pipe, builds each row of `arms.tsv`, and
starts a container per arm after `podman rm -f`):

```bash
./deploy.sh                        # four arms: vuln 8.4.26, patched 8.4.29, fleet 8.4.26, probe-28 8.4.28
podman build -t ff-php-150728:8.4.26-vuln --build-arg PHP_VERSION=8.4.26 --build-arg LAB_INI=99-vuln.ini .
lab/php-150728/poc.py capture      # 4 arms x 14 requests + the fix's three .phpt bodies per arm
lab/php-150728/poc.py check        # re-send and diff: `in sync: 4 arms, 56 requests reproduce the recorded answers`
lab/php-150728/gw-ab.py --run data/lab/poc-runs/CVE-2026-150728-<ts>   # the store rendered --only / --exclude
bin/lab-session.py --name cve-2026-150728-deploy --probes lab/php-150728/session-probes.json \
  --url http://127.0.0.1:8806 --no-victim-log --policy var/deploy/policy.toml --drain   # the listener's own session
```

Two preconditions, and the second one is the difference between four arms and one number:

- **`session.use_strict_mode=1`.** The advisory says so and the image disagrees: `php:8.4.x-apache` ships
  `use_strict_mode=0`, and with 0 the handler rejects `x/../../index.php` as "Session ID is too long or
  contains illegal characters" *without ever consulting the filesystem*. The vuln, patched and probe-28
  arms set it to 1 in `conf/99-vuln.ini`; the `fleet` arm keeps the image's own value, which is why that
  arm is a control for the **precondition** and not a second measurement of the bug. Reading its row as
  "the vulnerability on the fleet's PHP" is the mistake this section exists to prevent: the fleet is in
  range by version and outside it by configuration, and `affected.scope` in the manifest says so.
- **a `sess_x` directory under `session.save_path`, and a `save_path` one level below the docroot.** The
  handler builds `save_path/<id>` and stats it, so to observe "exists" the id has to name something that
  exists: `save_path=/var/www/html/sessions`, the app plants `sessions/sess_x`, and the attack cookie
  `PHPSESSID=x/../../index.php` resolves to `/var/www/html/index.php`. That is the upstream `.phpt`'s own
  shape (`save_path` is `__DIR__.'/...-cookie'`, the target is `__FILE__`), reproduced with HTTP instead of
  CLI; `src/cli-probe.php` carries the three `.phpt` FILE bodies verbatim so the CLI matrix can be compared
  with the upstream `--EXPECT--` byte for byte (the 8.4.29 arm matches all three; 8.4.26 and 8.4.28 differ
  on exactly the lines the fix changes).

## CVE-2026-150739 (`DateTimeZone::getTransitions()` walks to the end year with no limit): the version is the vulnerability and a number is the payload

The build that worked (on `ff-apache02`, from `lab/php-150739/` - one Containerfile, `ARG PHP_VERSION`,
three tags, and a `deploy.sh` that syncs with a tar pipe, builds every row of `arms.tsv`, and starts a
container per arm):

```bash
./deploy.sh                        # vuln 8.4.26 :8156, patched 8.4.29 :8157, probe-28 8.4.28 :8158
podman build --build-arg PHP_VERSION=8.4.26 -t localhost/ff-php-150739:8.4.26-vuln .
lab/php-150739/poc.py capture      # 31 requests per arm -> probes/<role>.json + measured.json
lab/php-150739/gw-ab.py            # the store rendered --only / --exclude this CVE, ports 8866/8867
lab/php-150739/gen_store_entry.py --write   # one write: store entry + manifest + session-probes.json
bin/render-topology.py --topology behind-lb-plain --host build01.lab \
  --backend http://10.20.0.226:8156 --trusted-proxy 127.0.0.1/32 --bind 127.0.0.1:8806 \
  --spool-dir var/deploy/spool --map var/deploy/quarantine.map \
  --source-commit <the commit that contains the store> --out var/deploy/policy.toml
bin/gateway-reload.sh --pid <pid> --log var/deploy/gateway.log   # the unit runs as operator
```

Which file owns which record (PR #166 produced four corrections because these were conflated):

- `gen_store_entry.py` generates **both** the store entry and `lab/exploits/<CVE>/manifest.json`
  (SHAPE/SCOPE/NEXT/RELATED constants and `_proof()`/`_verify()`). Editing the manifest or the store
  by hand is undone by the next `--write`; a wording fix is an edit to the generator.
- `measured.json` is owned by `poc.py capture`. It used to rebuild the file from an empty dict on the
  full-capture path, so `deployment` (which `bin/exploit-status.py --require-deploy` reads out of the
  manifest) and `gateway_ab` were dropped by any re-run; the `verify` line also read
  `data.get("cli_sweep", "")` and printed `not recorded` beside the sweep file it summarises, because
  capture records the HTTP arms and never wrote that key. Both are now derived/carried in `poc.py` and
  the store says `3 arm sections (...), 24 rows, sha256 c781de7bbfbd`.
- Corrections go through `bin/correction.py <CVE> --repo <this worktree> --was --what --why` (it
  refuses a correction with no reason, and `--repo` matters because `$FLEET_FILTER_REPO` points at the
  main checkout while you are working in a worktree). Pass the text from a Python heredoc, not a
  double-quoted shell string: backticks inside double quotes are command-substituted, so
  `` `--only CVE-2026-150739` `` became empty and the record still exited 0.
- `deploy-verify.txt` is a text file, not a heredoc: the first version carried literal `\'` escapes
  from the shell that wrote it (check `grep -c "\\\\'" ` before trusting a `.txt` that looks odd).

Preconditions the advisory reasons from and the image does not ship:

- **`date.timezone` has to name a zone with a DST rule.** The advisory excludes zones without
  transitions (UTC, `Asia/Tokyo`), and `php:8.4.x-apache` ships `date.timezone = UTC`, so an
  application that omits the zone can never reach the bug: every no-`tz` request would be a control.
  `conf/99-lab.ini` sets `date.timezone = Europe/Berlin` and the app also accepts `?tz=`, reporting the
  effective value in `X-Lab-Tz` - the same "asked for" versus "got" distinction as the 128988 locale.
  `Europe/Tokyo` is not a zone name at all: it raises `DateInvalidTimeZoneException`, so non-DST
  control rows use `UTC` or `Asia/Tokyo` (measured: `Asia/Tokyo` with a huge range returns 1 transition
  on every arm).
- **`memory_limit` and `display_errors` are part of the measurement, not decoration.** The ini states
  `128M` explicitly so that a `134217728` in a response is the lane's own number and not the image's
  default, and `display_errors = On` so the fatal text lands in the *body*: without it a memory-fatal
  request answers 200 with an empty body and the capture cannot tell which engine died. Extract it by
  deleting tags (`re.sub(r'<[^>]+>', '', body)`) and then matching `Fatal error:` - substituting tags
  with a space yields `Fatal error :` and never matches, and the naive
  `r'Fatal error</b>:\s*(.*?)</b>'` captures a stray `<b>/var/www/html/index.php` that the message
  itself contains.
- **an application that passes the timestamp.** The fleet image has no caller, so
  `src/index.php` *is* the application (the six route files are one-line `require`s of it), and it
  spells every argument back in `X-Lab-*` headers *before* calling, so a request that fatals still
  reports the arguments that killed it. A missing `since`/`until` is filled with `0`/`2147483647`
  rather than passed as `null` - passing null is deprecated on 8.1+ and the notice pollutes the body -
  and a non-integer value is refused with 400 before the call, so a typo cannot be recorded as the
  vulnerability's answer.

Which value discriminates the two engines, measured (not copied from the advisory):

- the **CPU shape**, `since == until` far in the future, is the one that separates the versions:
  `since=until=100000000000000` answers `n=1` in 125.5 ms on 8.4.26 and 0.0 ms on 8.4.29 - the same
  one-entry answer at a 10\*\*5 cost ratio, because the unfixed loop starts at the last stored
  transition year (2037) and walks to the requested year while the fix starts at the year of the start
  timestamp. `until=9999999999999999` costs 12 445 ms on 8.4.26 for `n=1`.
- the **memory shape** (`until >= 5e12`) does **not** discriminate: 8.4.26 and 8.4.29 both die with
  `Fatal error: Allowed memory size of 134217728 bytes exhausted`, differing only in the allocation
  size - 4096 bytes on 8.4.26 versus 2097152 on 8.4.29 - which is the allocator chunk, and the
  fingerprint of which engine answered. A lane that proves this CVE with the memory shape alone cannot
  tell "fixed" from "failed", which is the same lesson as 150630's empty-body-versus-dead-worker pair.
- **8.4.28 is the arm that separates "the request failed" from "the worker died"**: it is the last
  pre-fix 8.4 release *and* the first 8.4 release carrying the hard memory limit (added in 8.4.27), so
  it reproduces the CPU cost of 8.4.26 (128.7 ms and 12 499 ms against 125.5 ms and 12 445 ms) while
  producing the newer `Hard memory limit of 268435456 bytes exhausted` sentence. The fleet's own
  version is 8.4.26, so the entry says `vulnerable`, not `blocked-by-configuration`, and the fleet is
  an NTS build: a memory fatal ends one request, not every request the process serves (the NVD text
  says the latter for thread-safe builds), and the manifest limits its claim to the NTS blast radius.
- **the caller's ceiling and the engine's cost are different numbers.** `until=9223372036854775807`
  costs hours on an unfixed engine, so that row carries a 3 s curl ceiling and poc.py marks the
  response `capped: true` instead of hashing a partial body; and the web-SAPI cost of a shape is not
  the CLI cost of the same call (0.0738 s over HTTP versus 12 445 ms in the standalone sweep for
  `since=until=1e14` on 8.4.26), so a number has to name the context it was measured in - the rule is
  recorded as correction 2 on the ledger entry.

The gateway side:

- the trigger is a *value*, and the gateway matches literal prefixes against the folded request target,
  so the entry enumerates the six date routes with `?until=` / `?since=` as the two variants - the
  approach CVE-2026-129474 used for its route set - and the value predicate `\d{12,}` lives in
  `uri_regex` only. Prefixes are written ASCII-lowercase because the renderer folds before comparing
  (the skill's table says it; CVE-2026-142748 shipped 77 of 98 prefixes in upper case and only the 18
  lower-case ones ever answered).
- the variant's `uri_regex` must **fullmatch** its own fixtures
  (`tests/unit/test_signatures.py:145`), so a prefix-style regex (`^...\?until=(\d{12,})`) fails its
  own positives the moment the real URL continues with `&tz=...&fn=...`; and the same harness compares
  `apache_inline`'s RewriteCond regex with `uri_regex`, so the two must be one string - written twice,
  they differed by the `$`. Both are recorded as correction 1 on the entry.
- the fix to that - `(?:&.*)?$` - then failed a *different* harness. `tests/unit/test_render_rules.py`
  runs every shipped regex through `bin/render-signature-rules.py:redos_assessment`, whose
  `NESTED_QUANTIFIER_RE` (`\([^()]*(?:[+*]|\{[0-9]+,?[0-9]*\})\)[+*?]`) refuses a quantified group
  whose body is itself a quantified atom - `(?:&.*)?` is exactly that shape - next to `.*.*` and
  patterns over 256 characters, because Apache evaluates the pattern with PCRE on every request the
  vhost serves. The shipped form is now `&.*$`: every positive of both variants carries a `&`, checked
  against the rendered entry rather than assumed, so nothing is given up. Why only `check.sh` caught it:
  the *other* harness reads the value with `uri_regex:\s*\"?([^\"'\n]+)\"?`, so a single-quoted value
  is invisible to it and most older PHP entries are quoted - `lab/php-150630/gen_store_entry.py`
  documents that escape for its own regex, which is why 150739 became the entry where it bit.
- the A/B is `lab/php-150739/gw-ab.py` (ports 8866/8867, `--only` and `--exclude` this CVE) and the
  listener's own session is `bin/lab-session.py` against `var/deploy/policy.toml`, recorded in
  `data/lab/sessions/cve-2026-150739-deploy`. Count the spool, don't restate it: that session filed 18
  claims and the manifest described 13 (10 + 3) - `ls data/lab/sessions/cve-2026-150739-deploy/spool
  | sed 's/^[0-9]*-//'` gives 15 claims naming this entry's prefixes (10 from 127.0.0.3, both
  spellings; 5 from 127.0.0.4, `?until=` only) and 3 reading `prefix:/index.php`.
- a **prefix is not a regex**: it carries no value, so the enforced set is *wider* than the fixture on
  one axis (the six ten-digit `until` rows the `\d{12,}` refuses are answered anyway - the A/B files
  them as `prefix_wider_than_regex` and counts them as zero mismatches) and *narrower* on another
  (the victim reads the two slots under eight parameter names and a prefix only matches a query that
  begins with the name, so `?end=5000000000000&tz=...` costs the engine the call and matches nothing).
  The A/B cannot show either gap - it replays the declared fixture table - so both now live in
  `next`; a claim about coverage has to be derived from the policy, not from the run that used it.

## CVE-2026-151055 (`ext/soap` recursive `xsd:attribute ref`): a two-line WSDL kills the worker before the call

The build that worked (on `ff-apache02`, from `lab/php-151055/`; ports 8159 vuln / 8160 patched - the
first free pair after 150739's 8156/8157):

```bash
./deploy.sh                        # arms.tsv: vuln 8.4.26 :8159, patched 8.4.29 :8160
# the Containerfile needs two lines the 150739 one does not:
#   RUN apt-get install -y --no-install-recommends libxml2-dev \
#    && docker-php-ext-install soap && rm -rf /var/lib/apt/lists/*
#   RUN chmod 1777 /tmp            # see Walls
lab/php-151055/poc.py capture      # 17 requests per arm -> probes/<role>.json + measured.json
lab/php-151055/gw-ab.py            # ports 8860/8861; body-aware probe + body-aware enforced set
lab/php-151055/gen_store_entry.py --write   # store entry + manifest + session-probes.json
bin/render-topology.py --topology behind-lb-plain --host build01.lab \
  --backend http://10.20.0.226:8159 --trusted-proxy 127.0.0.1/32 --bind 127.0.0.1:8806 \
  --spool-dir var/deploy/spool --map var/deploy/quarantine.map \
  --source-commit <the commit that contains the store> --out var/deploy/policy.toml
bin/gateway-reload.sh --pid var/deploy/gateway.pid --log var/deploy/gateway.log
```

Preconditions the advisory reasons from and the image does not ship:

- **the victim must have ext/soap at all.** `php:8.4.26-apache` ships without it (`php -m | grep -i
  soap` is empty), and `docker-php-ext-install soap` then fails because the image carries only the
  pkg-config transitional package - the Containerfile installs `libxml2-dev` first (the friction-155
  family: a failed `podman build` behind `| tail -5` exited 0 and the deploy loop sailed past the dead
  arm). The rebuilt Containerfile also *gates*: it runs `php -m | grep -qi soap` so a silent
  extension-less image cannot become a victim that "agrees" with the patched arm.
- **`soap.wsdl_cache_enabled=0`.** The fix never caches a WSDL that crashes, but a lab victim with the
  cache on would serve a poisoned cached schema and blur which parse produced the answer; `conf/99-lab.ini`
  sets it to 0 so every request re-parses.
- **`/tmp` must be writable by www-data** (see Walls) - without it the crash does not happen and the
  failure looks like a fixed engine.

The discriminating answers, measured: the vuln arm answers a crashing WSDL with `curl: (52) Empty
reply from server` (status 0) plus `AH00052: child pid N exit signal Segmentation fault (11)` in the
container log - the lane counts the segfault lines before and after every batch (25 to 35 for the
official capture) because the *response* alone cannot name the cause; the patched arm answers the same
bytes with `HTTP/1.1 500` and the fix's exact words, `SOAP-ERROR: Parsing Schema: recursive attribute
'ref' attribute 'urn:cycle:A'`, which the store records as the patched arm's body_sha256
(d3a5ed09...). The app (`src/index.php`) prints its id in one header line before constructing
anything, which is what makes the *answering* rows parseable by poc.py's `-D -` capture (the
150739 header contract); a request that kills the worker answers nothing at all - the headers die
in PHP's buffer with the child - and is identified by curl's `000`/`(52)` against the probe table
plus the container's segfault line, not by any header.

The signature pair (uri_regex over the six `index|soap|api.php[?]wsdl[=url]` spellings plus the
literal body marker `xsd:attribute`) has a documented blind spot the harness measures instead of
hiding: `server.wsdl` and `xsd-import.wsdl` crash the engine but contain no marker string - the marker
lives in the schema they *import*. The A/B files those two POST rows as unclaimed (answered by the
origin on the with-arm) and the store's verify says 12 of 17 inline, not 14. The A/B run is
`data/lab/poc-runs/CVE-2026-151055-20261219T022732Z`; the deployment pair is
`lab/php-151055/deploy-verify.txt`.

## CVE-2026-151056 (`ext/soap` unbounded `xsd:group`/`xsd:attributeGroup` references): the crash is a chain length, not a cycle

The build that worked (on `ff-apache02`, from `lab/php-151056/`; ports 8161 vuln / 8162 patched - the
next free pair after 151055's 8159/8160, both checked with a `/dev/tcp` probe before `arms.tsv` was
written, and `arms.tsv` is the only place a port exists in the lane):

```bash
./deploy.sh                        # arms.tsv: vuln 8.4.26 :8161, patched 8.4.29 :8162
#   per arm, exactly what deploy.sh runs (the build's own exit status, not tail's - friction-155):
#   tar -C lab/php-151056 -cf - . | ssh <host> "rm -rf /tmp/lane-151056 && mkdir -p /tmp/lane-151056 \
#       && tar -xf - -C /tmp/lane-151056"
#   ssh -n <host> "sudo -n sh -c 'podman build --build-arg PHP_VERSION=8.4.26 \
#       -t localhost/ff-php-151056:8.4.26-vuln /tmp/lane-151056 > /tmp/podman-build-vuln.log 2>&1; \
#       rc=$?; tail -8 /tmp/podman-build-vuln.log; exit $rc'"
lab/php-151056/poc.py capture      # 20 requests per arm -> probes/<role>.json + measured.json
lab/php-151056/poc.py differential # the two arms' answers side by side, all 20 rows
lab/php-151056/gw-ab.py            # ports 8863/8864, the store rendered --only / --exclude this CVE
lab/php-151056/gen_store_entry.py --write   # store entry + manifest + session-probes.json, one write
bin/render-topology.py --topology behind-lb-plain --host build01.lab \
  --backend http://10.20.0.226:8161 --trusted-proxy 127.0.0.1/32 --bind 127.0.0.1:8806 \
  --spool-dir var/deploy/spool --map var/deploy/quarantine.map \
  --source-commit 0c60dd30 --out var/deploy/policy.toml
bin/gateway-reload.sh --pid var/deploy/gateway.pid --log var/deploy/gateway.log
```

The three 151055 preconditions carry over unchanged (ext/soap is not in the image and needs
`libxml2-dev` before `docker-php-ext-install soap`; `RUN chmod 1777 /tmp`; `soap.wsdl_cache_enabled = 0`
in `conf/99-lab.ini` so a parsed schema is never served from cache). This lane adds two of its own:

- **the Containerfile gates on the *behaviour* the CVE is about, not only on the version tag.** Beyond
  `test "$(php -r 'echo PHP_VERSION;')" = "${PHP_VERSION}"` (the mislabelled-image class from
  lab/php-150185), the build loads `src/wsdl/group-chain-600.wsdl` with `SoapClient` and requires the
  answer the fix predicts for that version - `ok` on 8.4.26, `SOAP-ERROR: Parsing Schema: nesting level
  too deep` on 8.4.29 - and fails otherwise. That difference *is* CVE-2026-151056, so an image that
  answers like its sibling cannot be one arm of a differential; finding out at build time costs a
  rebuild, finding out at review costs the evidence set.
- **the fixtures are generated from the upstream drivers, not written by the lane.** `ref/` vendors
  `GHSA-2j6r-mvv5-p6pf.phpt`, `GHSA-2j6r-mvv5-p6pf-attrgroup.phpt` and the two older
  `schema-selfref-*.phpt` from php-src PHP-8.4; `gen_fixtures.py` reproduces their generator functions
  and heredoc templates byte for byte and writes the fourteen documents in `src/wsdl/`;
  `src/wsdl/fixtures.json` records which upstream case each file is, and `gen_store_entry.py` re-hashes
  every one of them before it will render the entry. A WSDL the lane invented is evidence; a WSDL the
  vendor's own test suite generates is evidence *about the vendor's claim*.

Which bytes discriminate the two engines, measured (`probes/cli-fixture-matrix-8.4.26.txt` and
`-8.4.29.txt`, both arms, every fixture the lane ships) - this is the part the advisory does not say:

| fixture | 8.4.26 | 8.4.29 |
|---|---|---|
| `group-cycle.wsdl` (self-reference) | `SoapFault: recursive group 'ref' attribute 'urn:test:A'` | same fault |
| `attrgroup-cycle.wsdl` | `SoapFault: recursive attributeGroup 'ref' attribute 'urn:test:A'` | same fault |
| `group-chain-600.wsdl` | `ok` | `ok` |
| `group-chain-30000` / `-32000.wsdl` | 30000 loads in 102 ms; **31000+ SIGSEGV** (139) | `nesting level too deep` |
| `attrgroup-chain-64000.wsdl` / `-96000.wsdl` | 64000 loads in 306 ms; **96000 (11.5 MB) SIGSEGV** | `nesting level too deep` |

The work queue had recorded the 8.4.26 crash as *inferred from code inspection*, and the GHSA says
outright that 8.4.26 already rejects a **cycle** - both true, and both measured above. The crash comes
from chain **length**, not from recursion-without-base-case, so the entry's crash fixtures are chains
and the two cycles stay in the table as the rows that measure the claim. A lane that shipped only the
cycle fixtures would have recorded "not vulnerable" on the arm that is.

Two more walls, both specific to putting this behind this gateway:

- **the marker literal has to be a string the victim actually receives, and upstream's spelling is not
  the one in the advisory text.** The .phpt drivers declare the XSD namespace as the *default*
  namespace, so their documents contain `<group>` and `<attributeGroup>` and the literal `xsd:group`
  never appears - nor, in the attributeGroup fixtures, does 151055's `xsd:attribute`. Each marker here
  is therefore the longest literal both spellings share: `group ref=` covers `<group ref=` and
  `<xsd:group ref=`; `attributeGroup ref=` covers `<attributeGroup ref=` and `<xsd:attributeGroup
  ref=`. They cannot collide with each other (`attributeGroup ref=` contains `Group ref=`, not
  `group ref=` - case matters), and each variant's negative fixture set includes the *other* class's
  body so the test suite would catch it if they did.
- **an 11.5 MB fixture cannot be POSTed to this gateway.** `limits.max_body_bytes` is 8388608, so a
  body marker is only searched in the first 8 MB; `attrgroup-chain-96000.wsdl` is 11,583,605 bytes and
  appears in the request table as a **fetched** document (`?wsdl=http://...`) only. Shipping the POST
  row anyway would put a request in the fixture table that the control structurally cannot honour - the
  same class as 150739's "a prefix is not a regex" gap, and it lives in `next` rather than in `verify`.

The rest of the surface is shared with 151055 and the sharing is documented rather than discovered
again: this entry's `uri_regex` is the string 151055 already ships, so on the shared listener one
`GET /soap.php?wsdl` is attributable to either entry and the spool records one claim. Attribute it two
ways, as 150728's rule says - the A/B rendered `--only CVE-2026-151056` (ports 8863/8864), and one
request to a route neither entry's regex or prefix set declares, `POST /soap.php?x=1`, whose spool file
is `1797678992-127.0.0.44-body_group_ref_.json` with `claim_key: body:group ref=`. That single request
is the whole argument that this entry adds coverage rather than duplicating it: 151055's own
deploy-verify lists that exact shape as one that "matches neither the regex nor a prefix".

The evidence set: `data/lab/poc-runs/CVE-2026-151056-20261219T085832Z` (poc.py capture - per-arm
`<role>.json`/`<role>.requests.json`, the segfault ledger before and after the batch, and the derived
crash table) and `data/lab/poc-runs/CVE-2026-151056-20261219T091042Z` (gw-ab.py - `arms.json`, `with/`
and `without/` policy, detection, gateway.log, spool and bodies from one commit). The deployment record
is `lab/php-151056/deploy-verify.txt` and the manifest's `deployment` block; the benign control is
`GET /` from a fresh source answered 200 by the very arm the crashes were measured on
(`X-Powered-By: PHP/8.4.26`, `X-Lab-App: php-151056`), which is what separates "the gateway answered" from
"the origin is down".

### Review (PR #169, packet `tmp/review-169`) - what the adversarial pass found and what it cost

The release published as PR #17-of-12/fleet-filter#169 (export commit `59e04a4`, private head
`cb03dfb3`) and was reviewed adversarially, then every finding was re-measured before anything was
changed. Four findings, all confirmed, and the fixes they forced:

- **a fixture the enforcement contradicts** (`/soap.php?wsdlx=1`). The variant declares it negative and
  the gateway claims it: `match_detection` is `target.starts_with(prefix)` over the folded target with
  no parameter boundary, and the serve form's target *is* `/soap.php?wsdl`, so no literal prefix
  separates the two. Measured on a gateway built from this tree and run on the shipped policy: the
  request answers 404 with `X-Fleet-Filter-Deception: exploit-probe` and spools
  `prefix:/soap.php?wsdl`. No gate can see the direction - `bin/render-gateway-detection.py` only
  checks prefix -> positive - and the class is store-wide: 399 fixtures sit on variants that declare
  prefixes, 86 of them are strings a declared prefix claims, and all 86 are refused by the variant's
  own regex, across 19 of the 34 entries. CVE-2026-151055 admits this in a generator comment; this
  lane's generator had the same fixture with no comment and the manifest said nothing, so the
  admission now lives in `next` (the fix is a boundary-aware matcher in the gateway, not a wider regex).
- **a number no builder printed** - "34 live variants, deduped from 40 across 18 CVEs" in
  `deploy-verify.txt`. The store the same line quotes renders as 34 entries / 82 variants (46 enforced,
  14 by body marker, 4 unsupported, 16 log-only, 2 disabled) with 230 prefixes, 12 body markers and 7
  shapes; 34 is the entry count. Correction 1, and the skill's "quote a size from the builder, not from
  the previous draft" wall hit a second time in the same lane.
- **a claim stronger than its own corroboration** - "the vuln arm's five segfaults". The capture flags
  five rows `crashed` and the container's log gained three segfault lines for that run (20 before, 23
  after, pids 37/39/41 within 0.33 ms), and `poc.py:33-36` makes that ledger the corroboration for a
  claimed crash, so three crashes are corroborated and two rest on `curl_exit=52` alone. Correction 2;
  the note now states it at the strength the ledger supports. A `crashed:true` row is a curl-exit
  inference - quote the ledger next to it.
- **fetch spellings the folded target hides** - `GET /soap.php/x?wsdl=<deep>`, `GET /%73oap.php?wsdl=<deep>`
  and `GET /soap.php?x=1&wsdl=<deep>` each reach the `isset($_GET['wsdl'])` branch and each ends the
  worker (curl 52), while matching neither prefix nor regex (the fold decodes no percent-escapes and a
  query matches a prefix only when it starts with `wsdl`), so the gateway proxies them, takes the 502 the
  dead child leaves behind and records no claim; a GET has no body for the marker variants either. The
  sibling documents the `?x=1&wsdl=` half; the path-info and percent-encoded halves are now in `next`.

Four walls from the release plumbing itself, all general to this repo rather than to php:
`bin/check.sh --all` resolves the repository to lint through `$FLEET_FILTER_REPO` (`bin/commit-lint.py:79`),
so in a worktree session it grades the primary checkout's history instead of the branch under release -
the gate that certified this lane passed while the branch's own `feat(lane)` subject (91 characters,
limit 72) was unexamined, and went red the moment main moved onto it (friction-169; the remedy is the
repo's own, precedent `69095652`: raise `.commit-lint-baseline`, which this lane now does);
`bin/release-cve.sh --open-only` runs the public publish in the foreground and that publish's own export
gate takes ~11 minutes, so wrapping it in `timeout 1500` kills the run *after* the merge has already
landed and the PR has to be opened afterwards with `bin/publish-public.sh --worktree tmp/public-clone
--token-file /var/lib/fleet-filter/installation-token --pr --branch release/cve-... --message ...`
(run detached, poll the log); and `bin/review-packet.sh` is a program with its own shebang - running it
through `.venv/bin/python`, as the venv habit suggests, is a SyntaxError; and the same run needs
`FLEET_FILTER_CLONE` set to `<repository>/tmp/public-clone`, because
`bin/review-packet.sh` derives the public clone from the repo root it was asked about
(`bin/review-packet.sh:119,125`) - point `FLEET_FILTER_REPO` at a worktree (friction-169's fix) and the
cloned tree moves to a path that never exists, the packet loses its `public clone:` row and
`tests/unit/test_review_packet.py` fails with "the published head ... names no private commit"
(friction-170).

## CVE-2026-151070 (`ext/mysqlnd` gb18030 escaping): the version is the vulnerability and two bytes are the payload

The build that worked (on `ff-apache02`, from `lab/php-151070/`; ports 8163 vuln / 8164 patched - the
next free pair after 151056's 8161/8162, both checked with a `/dev/tcp` probe before `arms.tsv` was
written, and `arms.tsv` is again the only place a port exists in the lane):

```bash
ARMS=all ./build.sh                            # every arms.tsv row, through one Containerfile
#   ARMS=vuln ./build.sh rebuilds one arm; the default is all
#   per arm, exactly what build.sh runs (the build's own exit status, not tail's - friction-155):
#   tar -C lab/php-151070 -cf - . | ssh <host> "rm -rf /tmp/lane-151070 && mkdir -p /tmp/lane-151070 \
#       && tar -xf - -C /tmp/lane-151070"
#   ssh -n <host> "sudo -n sh -c 'podman build --build-arg BASE_IMAGE=docker.io/library/php \
#       --build-arg PHP_VERSION=8.4.26 --build-arg LAB_ARM=vuln \
#       -t localhost/ff-php-151070:8.4.26-vuln /tmp/lane-151070 > /tmp/podman-build-vuln.log 2>&1; \
#       rc=$?; tail -8 /tmp/podman-build-vuln.log; exit $rc'"
./build.sh --from-image localhost/ff-php-151070:8.4.26-vuln    # re-run the gates against a built tag
./deploy.sh                      # starts ff-mysql-151070 (network ff-151070, alias mysql) + both arms
./poc.py                         # every value in the lane's table to both arms -> probes/measured.json
./gw-ab.py                       # with/ and without/ gateway A/B -> data/lab/poc-runs/<run>/arms.json
./gen_store_entry.py --write-store --write-manifest    # the store entry and the ledger, from the table
```

**The precondition the advisory assumes and the base image does not ship.** `php:8.4.26-apache` and
`php:8.4.29-apache` are built `--enable-mysqlnd` but ship **neither `mysqli` nor `pdo_mysql`** -
`extension_loaded` is false for both and `/usr/local/src` is empty, so the two functions the advisory
names do not exist until the Containerfile runs `docker-php-ext-install mysqli pdo_mysql`. Compiled
that way they link against the mysqlnd *compiled into that image's own php binary*, which is what
makes 8.4.26 versus 8.4.29 the discriminator rather than whichever client library happened to be
installed. The Containerfile therefore refuses the build unless `php -i`'s mysqlnd version equals
`PHP_VERSION` - the fix lives in `ext/mysqlnd/mysqlnd_charset.c`, so a lane that silently fell back to
`libmysqlclient` would be testing a library the fleet does not run.

**The second precondition is a connection charset, and the app proves it rather than assuming it.**
The escaping is only wrong on a *gb18030 connection*: a UTF-8 app that never calls
`mysqli::set_charset('gb18030')` is not vulnerable at any version. Every response therefore carries
`X-Lab-Charset-Applied: gb18030` and `X-Lab-Conn-Charset`, the latter read back from
`SELECT @@character_set_client, @@character_set_connection, @@character_set_results`, so the evidence
shows the server agreed to gb18030 instead of the app having asked for it. The shared `conf/99-lab.ini`
pins `mysqli.allow_persistent = Off` and `mysqli.max_persistent = 0` so a persistent link cannot carry
one request's charset into the next, and the two arms use the ini byte-for-byte identically.

**The payload is two bytes and the fixture list is the measurement, not a guess.** `GET
/index.php?username=%81%27` is the whole attack on the mysqli side: on 8.4.26 `real_escape_string`
answers `815c27...` (lead byte copied bare, quote escaped) so the string closes and the query
authenticates (`X-Lab-Login: LOGIN OK as admin (role=admin)`), and on 8.4.29 it answers
`5c815c27...` (`X-Lab-Login: login failed`). `lab/php-151070/probes/measured.json` is the table - 26
responses over 13 values, each row holding the value, the route and what each arm answered - and the
entry's fixtures are exactly its contents: the six values whose escaped hex differs between the arms
(`8127`, `81`, `8122`, `8130`, `8127204f5220313d31202d2d202d`, `812729204f5220313d3123`) are the six
positive fixtures of each variant, and the seven the arms agree on (`815c`, `a15cb05cf05c`, `c141d04e`,
`27`, `61646d696e`, `27204f5220313d312d2d202d` and the empty value) are the negatives. The two `.phpt`
files the fix adds are vendored in `ref/` and are the *pattern* those rows are checked against - every
`81`-prefixed value is `5c81...` escaped on the patched arm and bare `81...` on the vulnerable one, as
`ext/mysqli/tests/ghsa-2pc2-jj6q-5rph.phpt` specifies - rather than a copy of its fixture list. Deriving the fixture set from measurement is what stops the entry from claiming a byte pair
nobody observed: `81 5c 81 30 81 30 27`, a valid 2-byte character followed by an escaped quote, looks
like the shape but is answered identically on both arms, so it is a negative. The PDO half is derived
from the same table (`27` + the mysqli escaping + `27`) and cross-checked against
`ref/php-src-af41f33-ext-pdo_mysql-ghsa-2pc2-jj6q-5rph.phpt`; measured `/quote.php?v=%81%27` answered
`27815c2727` on the vulnerable arm, as predicted.

**Choosing 8.4.26 over the reference's 8.4.28 was deliberate.** The GHSA range covers both and 8.4.26
is the build the fleet itself runs (`lab/manifest.json` `ff-php`), so the reference PoC's own numbers at
8.4.28 and the `.phpt`'s `--EXPECT--` bytes at 8.4.29 are independent cross-checks on what this lane
measures - a mismatch would itself be a finding, and none was found.

Walls this section exists for: `PHP_MAJOR_MINOR` is not a PHP constant (friction-172), `php -r` accepts
exactly one code argument so a program spread over several quoted strings silently runs only the first
one (friction-173), `php -r ... > /var/www/html/facts.json` inside `podman build` produces a *file*
where the deployed container has a *directory* and `podman cp` then puts the file inside it
(friction-158), `podman exists` is not a command on this host (friction-174), and the SAPI gate had to
be rewritten because inside a build the only runnable php is the CLI one - see the Walls entries below.

## CVE-2026-151113 (`sapi/apache2handler` re-entry for a PHP `ErrorDocument 400`): the Apache directive is the precondition, and one request shape is the payload

The build that worked (on `ff-apache02`, from `lab/php-151113/`; ports **8165 vuln / 8166 patched /
8167 mitigation**, the next free trio after 151070's 8163/8164, each checked with a `/dev/tcp` probe
before `arms.tsv` was written; gateway A/B ports **8867 with / 8868 without**, the pair after 151070's
8865/8866):

```bash
ARMS=all ./build.sh                            # three arms from one Containerfile
#   rows: 8.4.26-vuln (ErrorDocument 400 /err.php), 8.4.29-patched (same), 8.4.26-mit
#   (ErrorDocument 400 default). The eleventh column, `error_document`, is what lets the
#   Containerfile grep back the exact directive line the row declares - this lane's arms differ
#   from each other by an Apache line, not only by a php version.
./deploy.sh                    # starts the three containers and checks each against its facts.json
./poc.py                       # 14 request shapes x 3 arms -> probes/measured.json + summary.txt
python3 lab/php-151113/gw-ab.py --repo . --run-dir data/lab/poc-runs/CVE-2026-151113-<ts>
python3 lab/php-151113/gen_store_entry.py --write-store && \
python3 lab/php-151113/gen_store_entry.py --check-sync
python3 bin/render-topology.py --topology behind-lb-plain --host build01.lab \
    --backend http://10.20.0.226:8165 --trusted-proxy 127.0.0.1/32 --bind 127.0.0.1:8806 \
    --spool-dir var/deploy/spool --map var/deploy/quarantine.map --source-commit 7f8d8c1d \
    --out var/deploy/policy.toml
python3 bin/gateway-reload.sh --pid var/deploy/gateway.pid --log var/deploy/gateway.log
python3 bin/lab-session.py --name cve-2026-151113-reload-<ts> \
    --probes lab/php-151113/session-probes.json --url http://127.0.0.1:8806 --no-victim-log \
    --policy var/deploy/policy.toml --gateway /home/operator/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway \
    --gateway-log var/deploy/gateway.log --spool var/deploy/spool --map var/deploy/quarantine.map
```

**The precondition the advisory assumes and the base image does not ship.** `docker.io/library/php:*
-apache` configures Apache with `ErrorDocument`s pointing at its *own* static page list - so the bug
(`php_handler()` re-entered to render a PHP error page from inside a PHP request) cannot occur on a
stock container. The lane's `conf/<arm>.conf` installs `ErrorDocument 400 /err.php` and the Containerfile
gates on the installed line matching the `arms.tsv` row byte-for-byte; the third arm installs the
advisory's **workaround**, `ErrorDocument 400 default`, on the same vulnerable php. Without that arm the
verdict would rest on a version number alone; with it the same request bytes are shown to be answered by
Apache's static page on 8.4.26 with no PHP involved, which is the control that separates "8.4.29 fixed
it" from "any 400 kills the worker".

**The request that proves it, and its negative controls.** `POST /index.php` with
`Transfer-Encoding: chunked`, `Content-Type: multipart/form-data; boundary=X` and one valid chunk
followed by the size line `zzzz\r\n` - the reference's exact bytes, which `poc.py` reproduces. On the
8.4.26 arm the connection dies (`status 0`) and the container log gains
`zend_mm_heap corrupted` + `AH00052: child pid ... exit signal Abort (6)`; on 8.4.29 the same bytes are
answered `400` with `/err.php`'s body (the deferred error document the fix ships) and on the
`ErrorDocument 400 default` arm they are answered `400` with Apache's static page. The three negative
controls the lane records are the same routes without the framing (`GET /index.php`, `POST /index.php`
with a `Content-Length`) and the well-framed chunked body with no bad chunk - all answered `200`/
`400` with the worker alive on every arm - so the crash is attributed to the framing, not to the route.

**The gateway half, and the sentence it can honestly use.** The store entry declares a *shape* and no
`uri_regex`, so the only way to show it firing is `lab/php-151113/gw-ab.py`: render the policy with the
entry and without it, replay the identical bytes through both, and diff the rows (8 inline / 6 proxied
with, 4 / 4 / 6 refused without, `mismatch: []`). The live-listener session then supplies the claim the
verdict hangs on - `shape:CVE-2026-151113:chunked_multipart_post` in the spool, a claim key no other
entry can file - because a shape with no prefix has no namespace of its own until something files it.

Walls this section exists for: the A/B harness shipped four in two hours and all four are in
`lab/php-151113/gw-ab.py` now - a hand-copied policy `HEAD` from a partial read (friction-484 class:
`prefixes` is a folded list, and `re.M` is required to read it), `max_entries` and the `[posture]` keys
missing so the arm died at startup and the harness reported a failed run rather than a wrong one,
`build_probes` copying the `Host: {0}` placeholder instead of `poc.py`'s substitution (Apache answers
`400` for a request whose Host is the literal `{0}`, which reads exactly like the bug), and
`request_raw` parsing status/headers only on the EOF path so a keep-alive answer became `status 0`. The
harness also refuses to start an arm on a port that is already listening - the reason the second run
reused a fresh timestamped run-dir instead of overwriting, which is how the earlier run survived as
evidence. `bin/gateway-reload.sh` is a bash script: `python3 bin/gateway-reload.sh ...` is a
`SyntaxError` (friction filed as this lane's tool entry).

## Verification

- The request that proves it: run the PoC and show it working (`uid=33` is the apache user).
- The negative control: the same request with the ini line flipped must fail. If it does not, the
  "vulnerability" is the application's behaviour, not the bug.
- For a body-marker control, also show the *absence of the effect*: the file the request would have
  caused (a session, a dropped shell) must exist on the direct arm and not exist on the arm the
  gateway answered. A status code alone cannot tell "blocked" from "the app ignored it".

## Walls

- **`docker-php-ext-install soap` fails on `php:8.4.26-apache`, and the failure hides two ways.** The
  image ships no ext/soap and only the pkg-config transitional libxml2 package, so compiling soap
  aborts with `Could not find libxml2` (fixed by `apt-get install -y libxml2-dev` before the install);
  and the sibling `deploy.sh` build step pipes the remote build through `tail -5`, so the ssh exit
  status is tail's and a failed build exits 0 while the error text sits only in the log (friction
  CVE-2026-151055; both arms now build behind a `set -o pipefail` capture and the Containerfile gates
  with `php -m | grep -qi soap`). (CVE-2026-151055)
- **`cp -a` of a web root gives `/tmp` the web root's mode.** The first deploy tar-piped the lane's
  `src` into `/var/www/html` and the build's copy step also touched `/tmp` - `/tmp` became 0755 owned
  by root, `tempnam()` returned false for www-data, `SoapServer` construction failed *without
  segfaulting*, and the vulnerable arm read "no crash, lost headers" for a bug that is pure crash.
  Apache needs a sticky 1777 `/tmp`: `RUN chmod 1777 /tmp` in the Containerfile. (CVE-2026-151055)
- **recreating the transient gateway unit without `--property=User=operator` breaks
  `gateway-reload.sh --pid`.** The script's pid branch runs a bare `kill -HUP` (no sudo - by
  design, line 40); a `sudo systemd-run` recreate defaults to root, and the next documented reload
  dies with `kill: (463646) - Operation not permitted`. The sibling units all carry
  `User=operator`; recreate with it or the worktree's pid file cannot be signalled by the lane's own
  user. (CVE-2026-151055)
- **the header block an app prints is a protocol with its harness.** `poc.py._parse_curl` splits
  `curl -D -` output on the probe-id line; the first 151055 `index.php` printed headers on multiple
  lines *after* the body, the parser found no status line and called live answers "crashed" - the
  false-positive direction of the same file that hid the tempnam bug. Print `id` first and every
  header on one line, exactly as the 150739 app does. (CVE-2026-151055)

- **`/var/log/apache2/access.log` in the `php:*-apache` image is a symlink to `/dev/stdout`** (and
  `error.log` to `/dev/stderr`, `other_vhosts_access.log` to `/dev/stdout`), so
  `podman exec <container> tail -n 40 /var/log/apache2/access.log` never returns - it is reading the
  live stream - and a capture that reads the arm's access log that way hangs while the arm itself
  answers in 0.13 s. Read it with `sudo -n podman logs --tail 60 <container> 2>&1`, which is where the
  vhost's `fleetlab` lines actually land; a regular file the app writes itself (`/var/log/lab/app.jsonl`)
  is fine to `tail -c`. Cost one 20-minute hang and one rebuild to learn (CVE-2026-150739).
- **one ssh per request is the slow part, not the requests.** An arm's 31 probes plus its facts and logs
  took minutes per arm over ssh; `poc.py` now makes exactly three ssh calls per arm (facts, the whole
  request batch behind one remote shell loop that prints a `@@ff@@<probe-id>` marker before each
  response, logs) and parses the stream on that marker. A capture that buffered all three arms and wrote
  nothing until the end also left nothing on disk when it was interrupted, while `check` and
  `--check-sync` kept reading the stale `measured.json` - write per arm, not per run.
- **`a2enmod include` loads the module; it does not make a `.shtml` server-parsed.** The php:*-apache
  images set `Options +Indexes +FollowSymLinks +MultiViews` for `/var/www/html`, without `Includes`, so
  mod_include refuses the file - `AH01374: Options +Includes (or IncludesNoExec) wasn't set, INCLUDES
  filter removed` - and serves the document as static text while `apache2ctl -M | grep include_module`
  exits 0. Every arm then "agrees", which is what a static file looks like. (friction-161; fixed by
  `lab/php-150630/conf/apache-lab.conf`.)
- **A client that hides a truncated body hides the vulnerability.** Python's `urllib` reports a response
  whose chunked body never finishes as a plain `200` with an empty body - the same answer a correctly
  fixed engine gives - so a harness built on it cannot tell a killed worker from a fixed one. `curl`
  reports it (`curl: (18) transfer closed with outstanding read data remaining`, exit 18), which is also
  what the reference PoC prints. Send with curl, or read `Content-Length`/chunk state, before concluding
  what an arm answered.
- **The url in a probe table is not the url the probe sends.** The first `lab/php-150630/poc.py` sent
  every request to the arm's base url and ignored the row's `path`, so 11 rows measured `/` eleven times
  and still looked like a table. `--print-request` and `check` exist because a table can be correct while
  the code that reads it is not.
- **A fresh CVE often has no CPE set at NVD.** CVE-2026-126714 is `vulnStatus: Awaiting Analysis`
  with `configurations` absent, so "NVD's CPE set names 8.4.0-8.4.26" - which this entry said in
  four files - is not sourced by anything; the real range is the advisory's (`8.2.* < 8.2.36`,
  `8.3.* < 8.3.37`, `8.4.* < 8.4.28`, `8.5.* < 8.5.13`). Quote the GHSA or the NVD *description*,
  and check `configurations` before attributing a range to a CPE set.
- **A harness's own path arithmetic is part of the evidence.** `gw-ab.py` derived the repo root with
  three `dirname` calls from `<repo>/data/lab/poc-runs/<run>/gw-ab.py`, which lands in
  `<repo>/data/lab`, so it grepped `<repo>/data/lab/var/deploy/gateway.log` - a file that has never
  existed - and the archived A/B records `gateway_log_lines_for_that_peer: []` while
  `var/deploy/gateway.log` has two lines for that peer. Before reading an empty field as an absence,
  print the path it came from and `ls` it.
- **An archived session's `store_sha256` names the private store, not the published one.** The
  export rewrites estate identifiers inside `signatures.yaml`, so the same file hashes differently
  once published (measured on PR #51, 2026-11-29: `c96442b8...` in the private tree, `23321c8a...`
  in the published one - two hashes for one file, and both move again on the next release). Hash the
  published blob when reviewing a release; do not conclude the chain is broken because a private
  hash does not appear in the public tree, and do not "fix" the session by copying the public hash.
- **A runbook or manifest written from a log summary drifts from the log.** Three files repeated
  "every attempt 'rst', pushed 0" for a run whose own log shows 48 rst in 50 attempts and 26 non-zero
  `pushed` values; the fix was to quote the log, not to defend the summary. When a review finds a
  number that disagrees with an artefact in the same directory, the artefact wins.
- **A correction applied to the files you remember leaves the same claim in the files you forgot.**
  The PR #51 review removed the "NVD's CPE set names 8.4.0-8.4.26" attribution from four files,
  PR #52's review found it in three more (the manifest's `scope`, the run summary's victim row,
  `lab/php-126714/README.md`), and PR #53's review found a fourth - `run-direct.sh:24`, a shell
  comment nobody re-reads because it is a script and not a record. Two rounds of "we fixed that"
  each fixed the files the reviewer remembered. The sweep is `grep -rn '<the phrase>' .` over the
  whole tree, and it is what makes the claim true; a partial fix is not a fix, it is a second
  contradiction with a commit message over it.
- **Quote a size from the builder, not from the previous draft of the doc.** "the PoC's 8 MiB upload
  payload" was copied forward through three records, and the next draft measured the carrier at
  "8,388,886 bytes" - the cap plus the 278 bytes the record trimmed. `lab.py:45-52` is the only
  answer: `DATA_CARRIER = b"X" * 8000` in **both** profiles (`set_geometry`, :60-63, mutates only
  `LEN2`, `L1`, `CL_R`), so `L1 = 8_000_000` - the big profile's bio-store payload - is not the
  carrier's data either; the carrier body is 8,265 bytes and the replacement
  (`LEN2 = 2_000_000` + `DATA_REPL = 16_384`) is 2,019,640. 8 MiB (8388608) is `post_max_size` and
  the gateway's `limits.max_body_bytes`, a cap neither body reaches. Same class of mistake as
  `pushed`: a number from a different field, re-used because it looked right.
- **Before changing a citation, open the line it points at.** A review of PR #53 said the
  file-part `Content-Disposition` line is `lab.py:471` - true - and the fix applied `:471` to two
  notes that had been citing `:468`, the *progress-field* line, correctly. The citation was
  "fixed" and the claim it supports became wrong: the notes describe the field named
  `PHP_SESSION_UPLOAD_PROGRESS`, which is `:468`, while `:471` is the file part. Confirm the
  target line is the one under discussion before renumbering it, and name the field: `shape`
  says `the field line at :468`, `gw-ab.py` now says `progress-field line is lab.py:468 and its
  file-part line is lab.py:471`.
- `php://input` does not see multipart bodies. A bug in multipart parsing needs a different probe.
- FastCGI bugs need a literal `SCRIPT_FILENAME` no front end rewrites; nginx in front of FPM is the
  way to make that unavoidable.
- A 404 from a REST route is often a rewrite/permalinks problem, not a missing route.
- **The image's `/tmp` is mode 0700.** "The session file is missing" usually means "I looked from
  outside the container". Read it through a bind mount or through `exec` before concluding the write
  did not happen - the absence of a file is only evidence once you have proven you can see the files
  that *do* exist (the vendored `lab.py` reads sessions with `docker exec` for this reason).
- **`docker restart` against a podman-run container takes ~11 s** (`podman stop` waits out Apache's
  SIGWINCH fallback because apache2 does not shut down the way a 10 s readiness poll assumes), and
  `poc/lab.py` polls for 10 s. Every stage then dies with `ConnectionRefusedError` on the first
  request and it looks like the victim is broken or the bug is gone. Patch the restart, not the
  exploit: `lab.restart_victim = lambda: subprocess.run(["docker", "restart", lab.CONTAINER])` plus
  a 6 s sleep (the exact wrapper is in `data/lab/poc-runs/CVE-2026-126714-20261129T174142Z/run-direct.sh`).
- **`podman update --memory 0` is an error where docker's means "unlimited".** That is the call
  `stage2_oom.py` uses to lift the limit between calibrations, so stage 2 cannot run on podman at
  all while the same image on docker runs it: the runtime is part of a memory-accounting bug's
  reproduction, not incidental to it. The same mismatch is why the reference's `remote.py` never
  lands on a podman victim at 64 m - 48 `victim: 'rst'` in 50 attempts (attempts 1-2 are connection
  errors) with `pushed` walking from 16 000 000 down to 0, and `nooom` once swap is added. Read the
  numbers before repeating them: `pushed` is the bytes pushed to the *filler* sockets
  (`poc/remote.py:353`), not the carrier body, and "every attempt pushed 0" was true of 22 of 50.
- **A passing `stage1_splice.py` and a failing `remote.py` are not contradictions.** Stage 1 writes
  the spliced session by hand, so it proves the *consumer* half (object injection, `__destruct`,
  the webshell) and says nothing about whether the race can be won on your host; `remote.py` is the
  chain that has to win it. Record which one you ran next to the result you record.
- **A `body_marker` claim on a shared path may belong to another CVE's entry.** `[detection]
  prefixes` is a literal projection of every path any variant names, so a POST to `/index.php` can
  be claimed by `CVE-2026-129496`'s `uri_regex` while your own marker is never consulted. To
  attribute a stop to your variant, send the same body to a path no prefix names and read
  `claim_key` in the spool record (`body:PHP_SESSION_UPLOAD_PROGRESS`) instead of reading the status.
- **A gateway started by `systemd-run` needs `WorkingDirectory`** or the relative `var/deploy/spool`
  path resolves against `/` and every claim fails to write while every request still answers
  correctly - the worst kind of evidence, a session full of correct answers and an empty spool.
- **`header()` after any `echo` loses the header and the failure is silent.** A front controller that
  prints the banner before setting `X-Lab-Cmd-Esc` gets `Cannot modify header information - headers
  already sent` and the header simply is not in the response, so a `check` that reads the body still
  passes while the evidence a signature is built from is missing. Set every `X-Lab-*` header first,
  then write the body (this bit `lab/php-128988/src/index.php` and cost an image rebuild).
- **`deploy.sh` that splits a container spec on `:` cannot parse a qualified image name.**
  `localhost/ff-php-128988-vuln:8.4.26` becomes `localhost/ff-php-128988-vuln` and podman then asks a
  registry for an image that does not exist there; the loop starts the *wrong* container or none, and
  the loop's own exit status is still 0. Use `|` as the field separator for `name|image|port` triples.
- **Read the container's own `X-Powered-By` before quoting a port on `ff-apache02`.** One probe of
  :8141 in this lane answered `PHP/8.4.28 / Apache/2.4.69` while the current
  `ff-php-128988-patched` container reports `PHP/8.4.29 / Apache/2.4.72` - the port, not the image,
  was the moving part, and the answer looked entirely plausible. `sudo -n podman ps --format
  '{{.Names}}|{{.Image}}|{{.Ports}}'` plus the response's own `X-Lab-PHP` is two commands and is what
  makes a version claim in a manifest yours.
- **A `gateway-reload.sh` run whose output is `kill: '' ... could not signal the process` did not
  reload anything** (this is the "exits having done nothing" class). On this host the listener is a
  transient `systemd-run` unit, so the only handle is `var/deploy/gateway.pid`; get the number from
  `systemctl show fleet-filter-gateway.service -p MainPID`, write it into that file, and then require
  both output lines - `sent SIGHUP` and `confirmed: policy reload: ... sha256=<the sha256sum of the
  policy you rendered>`. A `confirmed` whose sha is not the file you just rendered is a reload of
  something else.
- **`bin/gateway-reload.sh` with no `--log` exits 1 on a transient unit whose stdout is
  `StandardOutput=append:FILE`, and the reload did happen.** The script's journal branch greps
  `journalctl` for the `policy reload ...` line; an `append:`-redirected unit writes that line to the
  file and never to the journal, so the run reports `no reload confirmation within 15s` while
  `journalctl` shows `Sent signal SIGHUP to main process ...` and the log holds the confirmation. Use
  the `--pid var/deploy/gateway.pid --log var/deploy/gateway.log` form for any unit started this way, and
  check the sha in the confirmed line against `sha256sum var/deploy/policy.toml` (friction-168;
  CVE-2026-151056 - same root cause as the `kill: ''` entry above, a different symptom).
- **`bin/lab-session.py` takes `--probes` (also spelled `--probe-file`), `--victim` (also
  `--victims`), `--policy`, `--spool`, `--map`** - and there is no `--containers`: the manifest reads
  the victim's own containers over ssh and records them as `victim_containers`, so no flag takes that
  value. CVE-2026-128988 lost two recordings to that mismatch (friction-155) - argparse exited 2 on
  `--probe-file lab/php-128988/session-probes.json`, and the retry with the argument dropped recorded a
  different experiment - so both spellings parse now, and `session.json` carries `probes_source` next to
  the rows: the file the run read, or the literal `built-in matrix`. The defaults point at
  `var/lab-gw/`, so recording against the deployed listener needs `--policy var/deploy/policy.toml
  --spool var/deploy/spool --map var/deploy/quarantine.map` explicitly; the probe list file is the
  lane's `session-probes.json` (a JSON *list* of `{group, source, method, path, ua, note}`), and a run
  that omits it silently records the built-in Apache matrix - which is how a session can look full and
  say nothing about the variants it was supposed to exercise.
- **`pgrep -f "fleet-filter-gateway --policy"` finds the unit, not the lane's gateway, and `pkill` is
  refused by the harness.** A lane that starts a second gateway on an ephemeral port for an A/B ends up
  with several processes and only the systemd one matches a pattern containing `--policy .../var/deploy`.
  Use `pgrep -x fleet-filter-gateway`, or the owner of the socket - `ss -ltnp | grep :<port>` and read
  `pid=` - then `kill <pid>`. A run that was killed mid-flight leaves a partial `arms.json` that looks
  complete, which is how CVE-2026-150185 shipped a first `arms.json` whose numbers came from a gateway
  that had already died; the re-run is what the store quotes.
- **A second capture invalidates every sentence rendered from the first, and `git commit -a` will not
  tell you.** The store's `verify:` line and the manifest's `verification` block are generated from
  `measured.json`, so re-running `poc.py capture` and committing leaves the *store* describing the older
  run - `git commit -a` stages tracked files only, so a commit can carry the new `measured.json` and the
  old rendering of it and still exit 0. CVE-2026-150728's first commit shipped a store that said "Gateway:
  no gateway A/B recorded yet" next to a manifest pointing at an A/B, and an evidence path of
  `data/lab/poc-runs/` with the run directory missing. The order that works is `poc.py capture` ->
  `gen_store_entry.py --write` -> `git add -A` -> commit, and `--check-sync` is the gate that catches it.
- **The `missing` half of the reference matrix looks like the patched answer.** On 8.4.26 a probe of
  `PHPSESSID=x/../../missing` returns `session_start() = true` with a minted id - the same pair the *fixed*
  build produces for that row - so one request cannot tell a vulnerable arm from a fixed one. The `.phpt`
  prints two bools per probe for exactly this reason: `existing -> false`, `missing -> true` is the
  vulnerability, `true/true` on both rows is the fix. A lane that samples one cookie can conclude "not
  vulnerable" on the arm that is.
- **On a shared listener, an inline answer is not attribution.** `/index.php` is claimed by
  CVE-2026-150630's entry, so a request to it with this CVE's cookie being answered inline proves nothing
  about this rule. Attribute it two ways: the A/B rendered `--only <CVE>` (where nothing else can match),
  and one request to a path no entry claims (`/lab-check.txt`), whose spool file names the rule -
  `claim_key: shape:CVE-2026-150728:sid_x_traversal`. For a header-signature lane, record both.
- **`var/` is gitignored and a systemd-started gateway writes where its cwd says.** The rendered
  `var/deploy/policy.toml`, the `gateway.log` and the `spool/` never reach the commit (as in every lane -
  the manifest's `deployment` block is the record), and a transient unit started without
  `--property=WorkingDirectory=$PWD` resolves the policy's relative spool to `/var/deploy/spool`, not the
  worktree's (friction-163). Set the property, or read the claims from `/var/deploy/spool` and copy them
  into the session, but do not let `lab-session.py --spool` point at a directory the gateway never wrote.
- **`php -r` takes exactly one code argument; every quoted chunk after it is `$argv`, not code.** The
    first revision of `lab/php-151070/Containerfile` wrote `facts.json` with a program split across
    several single-quoted strings, so only the first fragment ran, the file was never written, and the
    step still exited 0 (friction-173). The same class of mistake killed the version gate two
    revisions earlier: `PHP_MAJOR_MINOR` is not a constant PHP defines, so `echo PHP_MAJOR_MINOR` is a
    fatal `Undefined constant` on every image (friction-172) - build the string as
    `PHP_MAJOR_VERSION . "." . PHP_MINOR_VERSION`. Both live in the ledger now; neither project
    Containerfile warned about either at the time. (CVE-2026-151070)
- **Inside `podman build`, the only php you can run is the CLI one, so `php -r 'echo PHP_SAPI'` answers
    `cli` in a `php:8.4.26-apache` image.** A Containerfile that asserts `PHP_SAPI` equals the SAPI the
    arm table declares fails the build of every apache image ever built this way. Assert the *build*
    SAPI is `cli`, record the declared SAPI and the `apache2 -v` string as separate facts
    (`sapi`, `build_sapi`, `server_version`), and let the running container prove its own SAPI in
    `X-Lab-Sapi`; the 150728 and 151056 Containerfiles never gated on SAPI at all, so nothing in the
    tree warned about this. (CVE-2026-151070)
- **An `ARG` before `FROM` is not visible in a `RUN` after it.** The rewrite of the 151070 Containerfile
    re-declared only `LAB_ARM` after `FROM` and the build died with `/bin/sh: 1: BASE_IMAGE: parameter
    not set`; `lab/php-150728/Containerfile:41` documents the rule, and re-declaring every arg after
    `FROM` is now the lane's habit. Related, and the reason `build.sh` now renders `build-args/<role>.json`
    instead of interpolating columns into shell strings: a row with a tab or a quote silently arrives as
    a default, and the arms.tsv header has to be an *uncommented* row because every reader is
    `grep -v '^#' | tail -n +2`. (CVE-2026-151070)
- **`GET /` from a fresh source is the only request that proves a victim is behind a shared listener.**
    A session that probes only paths some entry claims cannot separate "the gateway answered" from "the
    origin answered": on the first 151070 recording, every `/quote.php` negative from the bystander
    address came back `403 generic` - the quarantined-source profile - because that address had already
    been claimed, and the origin never appeared in the record. Send one unclaimed request from an address
    with no prior claim *first*, then the claimed ones: the second recording has
    `GET / -> 200 Server: Apache/2.4.69 (Debian), X-Powered-By: PHP/8.4.26, X-Lab-App: php-151070` in
    row 1 and the inline answers after it. (CVE-2026-151070)
