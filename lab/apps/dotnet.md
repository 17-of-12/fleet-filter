# .NET / IIS runbook

Applies to any CVE whose affected product is **ASP.NET on IIS** (`.NET Framework`), which the lab
cannot run natively. First entry: CVE-2026-142748 (NemesIIS). The per-CVE evidence for it is in
[../exploits/CVE-2026-142748/manifest.json](../exploits/CVE-2026-142748/manifest.json) and
[../dotnet-142748/README.md](../dotnet-142748/README.md); this file is what carries across the next
.NET CVE.

## Versions

- The affected range the December 2026 bulletin gives is **.NET Framework 4.6.2 - 4.8.1**, and the
  file version of `System.Web.dll` is what tells the two apart. The reference PoC's own table
  (`reference_poc.FIXED_BUILDS`) is the only reliable map:
  `4.8 -> 4.8.4813.0`, `4.8.1 -> 4.8.1.9366.0` (written `4.8.9366.0`), `4.7 -> 4.7.4152.0`; the
  4.6 line has **no** published fixed version, so a 4.6.2 box can only be argued from installed
  updates, not from the build string.
- **The in-box build of Windows Server 2022 is 4.8.4161.0.** Use that string for a "vulnerable 4.8"
  twin and the fixed build from the table for the patched twin. Any other 4.8.x number invites the
  question the manifest then cannot answer.
- Windows 10 1507 / Server 2016 ships 4.6.x, Server 2019 ships 4.7.2, Server 2022 ships 4.8,
  Server 2025 / Win11 ship 4.8.1. WinSxS directory names differ per build and architecture
  (`x86_netfx4-aspnet_webadmin_..._4.0.15806.0_none_ef6ed2fb18694515` and its `amd64` twin); the
  reference PoC lists 46 of them and `gen_store_entry.py` uses the real list rather than inventing.

## Build (the shape that works)

No Linux image hosts IIS, so the victim is an **nginx vhost that answers the exact request targets
the signature declares**, built from one Containerfile with one `ARG ARM`:

```bash
cd lab/dotnet-142748
<repository>/.venv/bin/python build-vhost.py        # -> tmp/conf.d/{vuln,patched}.conf
<repository>/.venv/bin/python build-vhost.py --check # refuse a vhost that drifted from the store
SSH=operator@10.20.0.226 ./provision.sh   # podman build x2, run x2; stages tmp/ with ssh+tar (no rsync there)
```

- The Containerfile `COPY`s the rendered conf to **`/etc/nginx/nginx.conf`**, not to
  `conf.d/default.conf`. Checking `/etc/nginx/conf.d/*.conf` on a running victim shows the stock
  nginx default and will mislead you about what the container actually serves - check
  `/etc/nginx/nginx.conf` and compare its md5 with `tmp/conf.d/<arm>.conf`.
- The `RUN` line runs `nginx -t` **and** greps the arm's own answer strings (`NEMESIIS-RCE:...`,
  `4.8.4161.0`, and *not* `Bad Request` on the vuln arm), so a hand-edited conf fails the build
  instead of shipping a site that answers the wrong things.
- Port allocation: read `lab/manifest.json` **and** `podman ps` on the host. The host is often ahead
  of the merged manifest (8126/8127 were taken by an unmerged lane while this pair's 8124/8125 were
  free), and building into a port another container holds costs a rebuild.

## Preconditions the advisory assumes and the image does not ship

- **nginx's own URI normalisation.** `location = "/path"` matches the *normalised* URI, and nginx
  removes a dot segment keeping the parent directory's slash: `/a/b/.` is `/a/b/`, `/a/b/x/..` is
  `/a/b/`. A location written as `/a/b` will not answer `/a/b/..`. This matters more here than on
  any other app in the lab because the exploit's own path **ends in `/..`** (the padding that pushes
  the file name past `MAX_PATH`), so a vhost generated with `posixpath.normpath` - which drops that
  slash - answers the reference PoC's own request with the landing page. See *Walls* below.
- **The vhost must be generated from the store entry, never written.** `build-vhost.py` renders one
  `location =` per declared fixture and a `map $request_uri` for the raw spellings; `--check` is what
  makes a stale committed conf fail the build rather than silently shrink the tested surface.
- nginx lowercases `map` keys, so two raw targets that differ only by case cannot both be keys
  (`[emerg] conflicting parameter`); render one key per case-folded target and keep every spelling
  as a `location`.

## Verification

- **Vulnerable arm:** request a path the `cookieless_vb_injection` variant declares and require the
  body `NEMESIIS-RCE:<host>` **plus** the `X-NemesIIS: <nonce>` header whose value is the nonce that
  was inside the path. The header check is the reference PoC's own second condition and it is what
  separates "the injected page ran" from "the server answered something with 200".
- **Patched arm:** the same request must answer `400` with exactly the 11-byte body `Bad Request`
  (`reference_poc.who_sent_400()` names that shape as the fixed .NET's), *and every other path must
  still answer identically to the vulnerable arm* - home page, `default.aspx`, `web.config`, the
  static assets. If the twins differ anywhere else, the pair proves nothing.
- **Negative control:** `GET /` on both arms, byte-identical. Without it the patched arm could be a
  dead container and `400` could be an outage.
- Record both arms' full matrices (`poc.py check`) *and* the verdict lines (`poc.py exploit`), then
  the gateway A/B in the same run directory; `bin/exploit-regress.py` reads the verdict back off the
  directory, not off prose.

## Walls

- **`location = /x` does not answer `/x/..`** (nginx keeps the trailing slash when a dot segment is
  removed). This is the wall that ate the first build of this lane: 12 of the 16 exploit-path
  fixtures - the 12 that end in `/ssss.../..`, i.e. the reference PoC's own paths - returned the IIS
  landing page on the *vulnerable* victim, and only the 4 short `/defaultpages/(S(...))/a%22b.aspx`
  spellings answered the marker. A signature can be right while the victim cannot answer it.
- **curl removes `.` and `..` from a URL unless `--path-as-is`.** Interpolated raw, a path with an
  apostrophe also splits into two shell arguments and the answer is `000`, not `200`. Quote and pass
  the flag on every probe (provision.sh does; `poc.py` uses `http.client`, which sends the target
  verbatim).
- **A 200 is not the effect.** Classify the answer (`rce(...)`, `aspnet-bad-request(...)`,
  `app-page(<title>)`, `gateway-inline(<profile>)`) and put the class in the record; "200" for a
  path the vhost does not have a location for is a landing page, not exploitation.
- **`http.sys` and ASP.NET both answer 400** and their bodies differ (`Invalid URL`, `Bad Request`,
  a `maxUrlLength` complaint, `potentially dangerous Request.Path`). The reference PoC distinguishes
  them in `who_sent_400()`; reuse it instead of writing a new 400 heuristic.
- Do not generalise a .NET Framework result to **IIS on Windows 11 vs Server**, or to ASP.NET Core:
  the CVE is in `System.Web` (Framework), and Core sites have neither `default.aspx` nor WinSxS.

## Gotchas (one line each, in the order they cost time)

- `check.sh` in a worktree needs the shared venv linked: `ln -s <repository>/.venv .venv`.
- The vhost's location set and the entry's fixture set must be one list; if you hand-add a path to
  the conf, add it to the entry (or regenerate) or the next `--check` fails the build.
- Quote every URL you shell out for; the exploit paths contain `'`, `"`, `(`, `)`, `%` and spaces.
- Ruff's 120-column limit will bite the fixture lists: put the `.NET build` comment on the line above
  a long path, not after it.
- If a review corrects an entry, run `bin/correction.py` - the correction belongs to the entry, not
  to the commit message that noticed it.
