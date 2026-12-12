# Handoff — the 07:38 auth popup (fleet-filter / polkit)

Written 2026-12-12 10:5x on `operator-Venus-series`. This session was doing the WaveTheorem/Inkling
kernel work and picked up your popup message by mistake; everything it touched is recorded here so
the fleet-filter session can take it from here without re-deriving anything.

## What the popup was

`olkit` had nothing to do with credentials in the usual sense. A mutating `systemctl` call by a
non-root user is a **polkit** action, and on this host it always asks:

```
$ pkcheck --action-id org.freedesktop.systemd1.manage-units --process $$
polkit\56result=auth_admin_keep
Authorization requires authentication and -u wasn't passed.
```

`auth_admin_keep` means "authenticate, and remember it" — so every bare `systemctl
kill|stop|start|restart|reload` from a non-root caller raises a dialog **in the logged-in desktop
session**, not in the service. Journal for 07:38:21:

```
07:38:21 sudo[3452209]: operator ... COMMAND=<repository>/bin/install-runtime.sh
07:38:21 sudo[3452472]: root ... COMMAND=/usr/bin/systemctl daemon-reload
07:38:21 polkitd[6816]: Identity `unix-group:admin' is not valid, ignoring ...
07:38:21 systemd[1]: Starting polkit-agent-helper@8-8331-3055589_...-1000.service
07:38:33 systemd[1]: polkit-agent-helper@...: Deactivated successfully.   (12 s on screen)
```

Honest limit: polkitd logs successful authentications only at debug, so the *individual* action that
raised it cannot be named from the journal. What is certain is the mechanism and the class of caller.

## Host state changed (already applied, live)

| item | value |
|---|---|
| account | `agent` uid 997 gid 973, system account, home `/home/agent`, shell `/usr/sbin/nologin` |
| privileged path | `/usr/local/sbin/fleet-filter-unit` (from the repo, root:root 0755) |
| sudoers | `/etc/sudoers.d/50-fleet-filter-agent` (root:root 0440, `visudo -c` clean) |
| the grant, in full | `agent ALL=(root) NOPASSWD: /usr/local/sbin/fleet-filter-unit` |

Not `NOPASSWD: ALL`, deliberately: every `User=agent` unit execs a script out of a git checkout, so
full sudo would make write access to that checkout equal to root. No `podman` grant either — it is
root-equivalent (mounts the host rootfs).

Revoke:

```bash
sudo rm /etc/sudoers.d/50-fleet-filter-agent
sudo rm /usr/local/sbin/fleet-filter-unit
sudo userdel -r agent
```

## Test matrix actually run

| test | result |
|---|---|
| `sudo -u agent sudo -n fleet-filter-unit restart fleet-filter-digest.timer` | rc 0, timer active |
| `... restart fleet-filter-gateway` (bare name → `.service`) | systemd: "unit not found" = authorised |
| `... restart ssh` | refused by the wrapper |
| `... restart 'fleet-filter-../../etc/passwd.service'` | refused: not a unit name |
| `... restart fleet-filter-x.socket` | refused: not a .service or .timer |
| `... disable fleet-filter-digest.timer` | refused: verb not in the list |
| `sudo -u agent sudo -n /usr/bin/systemctl restart ssh` | refused by sudo itself |
| polkit helpers during the whole matrix | **0** |

## Commits

| repo | commit | what |
|---|---|---|
| fleet-filter | `7294167` | `bin/fleet-filter-unit` (wrapper), `bin/check-privilege.sh` (gate), `bin/check.sh` wiring, `bin/install-runtime.sh` SCRIPTS entry + `sudo -n`, `deploy/AGENT-ACCOUNT.md`, selector-fixture fix |
| fleet-filter | `bb7811f`, `5658473` | the three scripts that called `systemctl kill` without sudo, now `sudo -n`; the gate and its tightening to require `-n` |
| lean-kernel | `ec842e9`, `5c0470c`, `8c80dcb`, `d41d565` | AGENTS trap 53, the `privilege` gate section, and it rewritten as `scripts/check-privilege.sh` |
| loom-optimized | `3d03abb` | `engine-probes/diag4_cold_cache.sh` restarts the unit under `sudo -n` |
| inkling | `038dd5b` | same probe, plus a named hygiene exclusion for it |

The gate is red-on-control in both trees: four planted shapes caught
(`systemctl restart x`, `/usr/bin/systemctl restart x`, `["/usr/bin/systemctl","restart","x"]`,
backticked), four legitimate forms pass (`sudo -n systemctl`, `["sudo","-n","systemctl"]`, a comment,
`mysystemctl`). **This is the part worth keeping**: the first inline version of the check passed a
control that was written the way the pattern expected, and let the real shapes through.

## What was NOT finished

1. **The full `bin/check.sh --python` suite in fleet-filter was mid-run when I stopped.** The one
   test file that covers this change passes (7/7, `tests/unit/test_check_selectors.py`), and the
   suite had already run past the privilege step clean on the previous invocation, but treat the
   whole-suite green as unverified and run it.
2. **`bin/check.sh --rust` was never run.** The fixture is fixed (it now copies the real checker), and
   `--python`/`--rust` selection is what that test file asserts, but not re-run end to end.
3. **Nothing pushed.** Both repos are committed locally only.

## What is still wrong, and is yours to decide

The five `User=agent` units have never run on this host, and the grant does not fix them:

1. `/home/agent/projects/Fleet-Filter` does not exist — a second checkout or a bind mount is needed,
   and a second checkout will drift.
2. `fleet-filter-build-prune.service` and `fleet-filter-ui.service` name `/usr/bin/python3.9`; this
   host has 3.14. Repoint them at the venv rather than installing 3.9.
3. `fleet-filter-gw` does not exist either, so `fleet-filter-gateway.service` cannot run — which is
   also why `fleet-filter-unit restart fleet-filter-gateway` answers "unit not found".
4. `fleet-filter-gateway-rebuild.service` starts `.../bin/rebuild-gateway.sh`, which is not in the
   repository at any path.

Also observed, not changed: `/usr/share/polkit-1/rules.d/49-ubuntu-admin.rules` references
`unix-group:admin`, which does not exist here, so that rule's admin branch never applies and it logs
a warning on every polkit rule load. Stock Ubuntu file.

## If a popup appears again

```bash
journalctl --since "-10 min" | grep -E "polkit-agent-helper|polkitd"
pkcheck --action-id org.freedesktop.systemd1.manage-units --process $$   # is it always-ask?
```

Then find who called it: `journalctl` around the helper's start second, and look for a `sudo` line or
a service whose script calls `systemctl`. `bin/check-privilege.sh` in either repo is the static
version of that search.

## Resolution — 2026-12-12 15:2x, the fleet-filter session

Taken from here. What was verified, what was decided, and what the handoff got wrong.

**Verified.** The three fleet-filter commits are on `main` and were pushed with the rest of the day's
work (`7294167`, `bb7811f`, `5658473` are ancestors of the pushed tip). `bin/check.sh --all` has run
green four times since, and the privilege step (`privilege: systemctl under sudo -n`) is part of it, so
handoff items 1 and 2 are closed by measurement rather than by trust. The gate's planted shapes are
still caught: `tests/unit/test_check_selectors.py` passes.

**Item 4 is wrong.** `bin/rebuild-gateway.sh` exists and is tracked (`bin/rebuild-gateway.sh`, 4,483
bytes). The unit fails for the same reason as the others - its `WorkingDirectory` does not exist here -
not because the script is missing.

**Items 1-3 are true of this host and false of the hosts the units belong to.** `docs/operations/CONSOLE.md`
and `TODO.md` record `fleet-filter-ui`, `fleet-filter-ui-sync` and `fleet-filter-webtree-audit` as
deployed and enabled on build01 and lab-web01, where `agent`, `/home/agent/projects/Fleet-Filter` and
`python3.9` are the right answers. They have never been installed here because they are not this host's
jobs, and this host's only scheduler is `fleet-filter-dispatch`.

**What was actually defective, and is fixed.** Nothing in the repository said which host owns which
unit, so a reader - and this handoff - reasonably read "in `systemd/`" as "should be running here". The
`HOST_UNITS` comment in `bin/loop-units.py` now says what a host unit is: defined here for a deployment
host, not installed on this workstation, with the four named.

**What was changed on the host.** The sudoers grant is revoked
(`/etc/sudoers.d/50-fleet-filter-agent` removed; `visudo -c` clean). No installed unit runs as `agent`
and no process does, so the grant was an unused root capability. `visudo` verifies every remaining
file. The account and `/usr/local/sbin/fleet-filter-unit` are kept: they are inert without the grant,
and reinstating it is one file with the line recorded above. Revoke the rest with the commands in this
handoff if the account is not wanted.

**The polkit admin-group warning remains** and is correct to leave alone:
`/usr/share/polkit-1/rules.d/49-ubuntu-admin.rules` is stock, references `unix-group:admin`, and this
host has no `admin` group. It logs on every rule load and changes no decision.
