# The `agent` service account and its one privileged verb

Created 2026-12-12 on `operator-Venus-series`. This is the write-down for the account, the sudoers
rule, and what is still missing before the five `User=agent` units can run. It exists because a
sudoers grant with no record is a grant nobody can audit or revoke.

## What exists now

| item | value |
|---|---|
| account | `agent`, uid 997, gid 973, `--system`, home `/home/agent`, shell `/usr/sbin/nologin` |
| privileged path | `/usr/local/sbin/fleet-filter-unit` (from `bin/fleet-filter-unit`), root:root 0755 |
| sudoers | `/etc/sudoers.d/50-fleet-filter-agent`, root:root 0440 -- **revoked 2026-12-12** (file removed, `visudo -c` clean); the account and the wrapper are kept, and without the grant both are inert |
| the grant, in full | `agent ALL=(root) NOPASSWD: /usr/local/sbin/fleet-filter-unit` -- the line to reinstate if the account is used again |

The wrapper accepts exactly `kill|stop|start|restart|reload` on `fleet-filter-*.service` and
`fleet-filter-*.timer`, appends `.service` to a bare name the way `systemctl` does, and refuses
anything else -- including `/`, `..`, and suffixes other than those two. It is the security
boundary: a command spec with no argument pattern permits any arguments.

## Why a wrapper and not a rule with a pattern

This host runs **sudo-rs 0.2.13**, not classic sudo. It refuses wildcards in command arguments
outright:

```
$ visudo -c -f /tmp/wildcard.conf
/tmp/wildcard.conf:24:5: syntax error: wildcards are not allowed in command arguments
    /usr/bin/systemctl kill --signal=HUP fleet-filter-*, \
```

So `systemctl restart fleet-filter-*` cannot be expressed at all. A root-owned wrapper with the
allowlist inside it is the same grant with the check in a file that can be read and tested.

## Why not `NOPASSWD: ALL`

Every unit that would run as `agent` execs a script out of a git checkout
(`/home/agent/projects/Fleet-Filter`). Full sudo would make write access to that checkout equal to
root. Deliberately **not** granted: `podman` (root-equivalent -- it can mount the host rootfs; only
`bin/prune-build-host.py --include-root` wants it, that flag is opt-in, and the script skips
silently when sudo is unavailable), `install`/`tee`/`cp` (the direct route to overwriting a unit or a
sudoers file), and `daemon-reload`.

## Tested 2026-12-12

| test | result |
|---|---|
| `sudo -u agent sudo -n fleet-filter-unit restart fleet-filter-digest.timer` | rc 0, timer active afterwards |
| `... restart fleet-filter-gateway` (bare name -> `.service`) | systemd answers "unit not found" -- authorised, and the suffix logic works |
| `... restart ssh` | refused by the wrapper: "not a fleet-filter unit" |
| `... restart 'fleet-filter-../../etc/passwd.service'` | refused: "is not a unit name" |
| `... restart fleet-filter-x.socket` | refused: "not a .service or .timer" |
| `... disable fleet-filter-digest.timer` | refused: verb not in the list |
| `sudo -u agent sudo -n /usr/bin/systemctl restart ssh` | refused by sudo itself |
| polkit events during the whole matrix | **zero** |

## Still missing before the `User=agent` units can start

None of these are defects in the grant; they are why those units have never run on this host.

1. **The tree.** `/home/agent/projects/Fleet-Filter` does not exist. Either a second checkout or a
   bind mount of the working tree; a second checkout drifts, so decide before creating it.
2. **The interpreter.** `fleet-filter-build-prune.service` and `fleet-filter-ui.service` name
   `/usr/bin/python3.9`; this host has 3.14 (`.venv/pycvenv.cfg`). Those units need repointing at
   the venv, not a 3.9 install.
3. **`fleet-filter-gw`** does not exist either, so `fleet-filter-gateway.service` cannot run.
4. `fleet-filter-gateway-rebuild.service` starts `.../bin/rebuild-gateway.sh`. This row first said
   that script "is not in the repository at any path", which is wrong: it exists and is tracked
   (`bin/rebuild-gateway.sh`, 4,483 bytes), as `deploy/HANDOFF-20261212-POLKIT.md` records. The unit
   fails for the reason the other rows give -- the tree in its `WorkingDirectory` does not exist here.

## Revocation

```bash
sudo rm /etc/sudoers.d/50-fleet-filter-agent
sudo rm /usr/local/sbin/fleet-filter-unit
sudo userdel -r agent        # -r also removes /home/agent
```

Removing only the sudoers file leaves the wrapper installed but unauthorised, which is inert.

## The check that keeps it so

`bin/check-privilege.sh` fails on any mutating `systemctl` in `bin/` that is not `sudo -n` --
including the path-qualified and quoted forms (`/usr/bin/systemctl`, `["sudo","-n","systemctl"]`),
and skipping `bin/fleet-filter-unit` itself, which is the wrapper. `bin/check.sh` runs it as the
step "privilege: systemctl under sudo -n". Tested red on four planted forms and green on the tree.
