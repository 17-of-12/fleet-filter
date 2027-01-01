#!/usr/bin/env bash
# publish-public.sh - publish the derived public tree as ordinary, incremental commits.
#
# Purpose
# -------
# The public repository is a *derived* artifact: `bin/export-public.py` rewrites estate identifiers,
# re-renders policies and drops what must not ship. The private history cannot be published, but that
# is not a reason for the public history to be absent.
#
# The earlier procedure rebuilt the repository from scratch on every publish - `git init`, one
# commit, `git push --force`. That destroyed the previous commit each time, so every file's date moved
# to the push time, `git log` showed a single entry, and nobody could see that a push had changed two
# files rather than a thousand. Described here because the symptom (all timestamps change) does not
# point at the cause (history rewritten), and the next person will hit it again otherwise.
#
# Design
# ------
# * A persistent local clone of the public repository keeps the history. Each publish syncs the fresh
#   export into that clone, commits the delta, and pushes a fast-forward. No force, ever: if the push
#   is rejected, this clone is behind and the right answer is to pull, not to overwrite.
# * A publish that changes nothing makes no commit, so the log stays a record of releases rather than
#   of timer firings.
# * A publish onto an existing release branch stacks its commit on that branch's existing head
#   instead of cutting fresh from origin/main (friction item 71, PR #91: its fix commit 1997c5e8f75a
#   replaced d28275788c00 as the head of release/drift-20261207, both children of the base
#   c0e543dff3c4, so the commit the review read became a sibling and bin/publish-review.py's --head
#   refused to pin the verdict to it). The published tree is identical either way - only the ancestry
#   changes. A branch that does not exist yet is still cut from origin/main.
# * ...and it refuses to stack onto a branch that has moved off main (friction item 171, PR #162).
#   Stacking keeps the *ancestry*; it cannot keep the *content* small, because the export is the whole
#   private HEAD. A stage-3 fix is committed to private main and republished onto release/cve-2026-150185,
#   whose base was 55ef8a05b9ca: the packet reviewed cc28a603 as 365 files, the republish pushed
#   351874a as 1455 files over the same base, and the extra 1090 were the php-151056 lane that had
#   landed on main since that base. The pull request is widened rather than updated, and nothing can
#   warn earlier - the packet's changed_files still describes the export it was built from - while
#   afterwards bin/publish-review.py refuses the verdict (exit 3, base stale) and bin/recut-pr.py
#   exits 1 with "the branch conflicts with main", so the review of #162 cannot be recorded at all even
#   though the fix is on the branch. The order the tool now enforces is recut first, then republish:
#   bin/recut-pr.py puts the branch's own content on current main, and only then does a republish of
#   the private HEAD differ from that base by the fix. Refusing is the conservative half - a publish
#   nobody can review is worse than a publish that waits - and `--allow-stale-base` or
#   `FLEET_FILTER_PUBLISH_BASE=0` publishes anyway, naming the widening on the line it prints.
# * ...and since friction item 195 that refusal quotes the answer it is pointing at. The sentence "Re-cut
#   the pull request first: bin/recut-pr.py --pr N" sent a session into a second refusal - the re-cut
#   conflicted, exited 1 and named only `--squash` - so it took `--allow-stale-base` and published 149
#   files where the packet had reviewed 5, then closed #179 in favour of #181 to land the fix. An
#   instruction the caller cannot follow without trying it is not a remedy, so the line now carries
#   `bin/recut-pr.py --plan --clone <this clone> --base <main> --head <branch>`: the form that re-cut
#   takes and the path count it costs, asked of the two refs the step already fetched, no token, no push.
# * ...and a run that gates nothing refuses to move a ref whose head the gate record says passed
#   (friction item 122, PR #130). What the entry recorded: PR #130's head 979422d had `gate=success`;
#   the stage-3 republish pushed 4397424 - the export of 51b1f41, which also carried the content of
#   main's 72bcfe9 - that head's gate went to failure, and the PASS stayed where it was, pinned to a
#   commit the pull request no longer merges from, so the merge was refused (`publish-review: #130
#   cannot merge: agent-review=success, gate=failure`). The entry's last clause is the part still true
#   here: "publish-review/publish-public never compare the new head's gate with the reviewed one before
#   asking for the merge". The republish half has since been closed above - `3555cb3` runs the gate on
#   the committed export before the push, so a red export is never pushed, and 154 gave that gate a
#   flag and a memory - and the verdict half by 100's `head_checks` read in bin/publish-review.py. What
#   is left is the one path where a head moves with no measurement of its own: `--no-gate`. Step 0c now
#   asks the record what the head being replaced carries before it says what replaces it, and a run that
#   gates nothing may only move an unmeasured head unless the caller names the override -
#   `--allow-ungated-replace`, the flag form of `FLEET_FILTER_PUBLISH_HEAD_GATE=0`. A branch this run
#   creates is not a head it replaces, so a first publish - gated or not - is untouched by the rule.
# * The message is the caller's, so the log says why the release happened - and it is composed into the
#   shape bin/commit-lint.py enforces before it is committed. The first version of this script passed
#   --message straight to git, so a caller's one-line sentence became the subject, and the published
#   tree carried commits its own gate refuses: "pr-review #91 fixes: read published blobs with
#   errors=replace; pin structure.txt header counts" is 94 characters (friction-49). The wording
#   survives; the subject is what the check asks for, with the rest of the text moved into the body.
# * The export gate's answer is remembered per tree (friction item 154), and a run says what it is
#   about to run. What the entry recorded: a session published, the script committed, then ran
#   `bin/check.sh --all` with its 1200s ceiling while every line of it went to a file, printed nothing
#   for seven minutes, outlasted the session budget and had to be killed with the release commit made
#   and unpushed. The gate still runs by default, so what changed is three things: `--no-gate` is the
#   flag form of `FLEET_FILTER_EXPORT_GATE=0` (the way bin/review-packet.sh has `--no-fetch`), because
#   an escape hatch written nowhere a caller reads is knowledge rather than interface; a pass is
#   recorded in `$FLEET_FILTER_STATE/export-gate.cache` and reused while it is fresh, keyed on the
#   tree's own git object id, because a re-committed release keeps its tree and not its commit id; and
#   the script states the ceiling and the log path before it runs, so a quiet minute means "running".
# * ...and since friction item 197 the ceiling a run states is the *whole* ceiling, and a gate that could
#   not run is a third answer. What the entry recorded: `--pr` on a tree nobody had gated committed the
#   export, stood in step 3b for over 900s with nothing printed, was killed, and the release commit had
#   to be pushed by hand - a push that took 2.0s. Two causes, both in this file. (a) The number the run
#   prints, `ceiling 1200s`, is bin/check.sh's *per-step* TIMEOUT; the second number that bounds the run
#   was never printed - `LOCK_WAIT`, the wait for the shared cargo target, 900s by default, the very wait
#   friction-194 named from the other side ("revisit it if releases routinely spend their window inside
#   LOCK_WAIT rather than in front of a verdict"). (b) `if ! bin/check.sh` collapsed the three answers
#   194 gave that gate (0 passed, 1 failed, 75 could not run) back into two, so an unmeasured tree was
#   refused as a bad one and the commit the run had just made was reset away - which is exactly the state
#   the entry's session had to recover by hand. Now the gate is handed
#   `--gate-lock-wait` / `FLEET_FILTER_EXPORT_GATE_LOCK_WAIT` (60s: a publish does not queue a quarter
#   hour behind another lane's build) and prints that number next to the per-step one, so "nothing for a
#   while" has a size; a 75 keeps the commit, prints the push that finishes the release, and exits 75
#   instead of 1, deferring rather than refusing; only a 0 pushes. The call, recorded because it is a
#   policy call: refuse to move a ref the gate did not measure - the same answer 122 gives an ungated run
#   - because a push that waits costs one timer tick and a push nobody measured costs a review round. What
#   would change it: reports of releases deferring on contention that would have cleared, in which case
#   the wait goes up (or the shared target directory is split, 194's other open question), not the rule.
# * ...and the gate sets its own umask, because the caller's umask was failing it for a reason that has
#   nothing to do with the tree (friction item 243). What the entry measured on one tree:
#   `tests/unit/test_gateway_reload.py` is 10 passed at umask 022 and 1 failed at umask 077. That suite
#   starts its fake gateway with `sudo`, so the responder writes `gateway.pid` with the *caller's* umask -
#   at 077 a root-owned 0600 file the unprivileged test cannot read - and a session wearing 077, the mode
#   this project's own tooling uses for a token file (bin/publish-if-drift.sh writes its token with
#   `umask 077`), got a refused publish decided by a mode nothing in the export sets. The answer is meant
#   to be a fact about the tree, so the environment has to be the gate's own: step 3b runs
#   `bin/check.sh --all` in a subshell that sets `umask 0022` before it opens the gate log, so the run's
#   children and its artefact carry one mode instead of whatever the caller wore. Two calls, recorded
#   because they are scope calls. 0022 is fixed rather than a new `FLEET_FILTER_*` knob: a knob is how a
#   caller puts the variance back, and nothing has asked to tune it. And it is normalised here, in the
#   publish gate, rather than in bin/check.sh - the same class one level up for anyone who runs the gate
#   by hand from a masked shell. Reopen it on a red `bin/check.sh --all` measured in the private checkout
#   (the fix then moves into check.sh and this line retires with it), or on a deployment that needs
#   group-only modes, the one reason to grow the variable.
# * ...and the scratch a run leaves is now removed by a step that checks it was removed (friction item
#   201). What the entry recorded: a publish that printed eight `cannot delete non-empty directory` lines
#   - for tmp/tmp04qof49c, tmp/tmp03o6g4vg and tmp itself - still exited 0, so every publish
#   accumulated more stale workdirs for the next session to guess about. Those paths are not in the
#   private `tmp/` the report read them in; they are inside the clone, and they are what the run's own
#   export gate leaves behind. Step 3b runs `bin/check.sh --all` in the clone, the exported suites write
#   their scratch into `$WORKTREE/tmp` as `tmpXXXXXXXX` fixture trees, and `rsync -a --delete --exclude
#   .git` can never remove one - `checkout/.git` inside it is exactly what the exclude protects, so the
#   directory survives every later publish with a warning nobody acts on (2,138 entries live in
#   tmp/public-clone/tmp today). The `trap 'rm -rf "$EXPORT_DIR"' EXIT` the entry called `cleanup` named
#   only the export directory, and discarded whether that removal worked, so a publish could leave its
#   scratch standing and still report success. There is one `cleanup()` now, the name the entry used:
#   it removes the paths the run claimed - the export directory it built, and `$WORKTREE/tmp` when the
#   tree being shipped has no `tmp` of its own, the way bin/publish-site.sh:43 clears its destination
#   instead of trusting rsync - and it looks at each one afterwards. A path that is still there is named
#   with what `rm -rf` said; if the run owned it, a publish that would otherwise claim success exits 1,
#   and if somebody else owns it the run reports it and keeps its answer, which is the rule
#   bin/prune-scratch.py:589 applies to a root-owned entry for the same reason. A run that already had
#   an answer - 1, or 197's 75 - keeps it: a cleanup complaint must not relabel a deferral as a failure.
#   Two limits, stated because they are the edges of what a trap can promise: a caller-supplied
#   `--export-dir` is not this run's to delete (bin/publish-if-drift.sh:163 hands one directory to its
#   dry run and its live publish), and a SIGKILLed run never reaches the trap at all, which is what
#   bin/prune-scratch.py's 48-hour sweep exists for.
# * ...and that removal now puts the run's own lock down first, and stops calling a filesystem's
#   leftover name its own residue (friction item 219). What the entry recorded: `--pr` exited 1 although
#   the export gate had passed and the branch had pushed - `rm -rf` on the clone's scratch left a
#   `.nfsXXXX` behind and answered `Directory not empty`, so 201's rule turned a published release into a
#   failed one and `bin/release-cve.sh` died on `set -e` at its `BRANCH=$(...)` before
#   `bin/publish-open-pr.py` ever ran; the pull request had to be opened by hand. Two causes, one fix
#   each. (a) The rm ran while the publish lock was still open on fd 8, and on a filesystem that renames
#   an open unlink instead of removing it - `.nfs<inode>` on NFS, `.__smbXXXX` on SMB/CIFS, both measured
#   on this host, where the NFS home unlinks an open file cleanly and the CIFS mounts at /mnt/array* do
#   not - a run cannot remove a file it is holding. Where the state root lives inside the tree being
#   removed, which is the layout the entry describes, the run is holding the very file it is trying to
#   delete, so `cleanup` now closes fd 8 before it removes anything: the lock guards the clone's git state
#   and the gate cache, both settled before the push, and `bin/worktree-lock.sh`'s sourced mode releases
#   its own fd the same way for the same reason. (b) It called anything it could not remove "residue". An
#   entry named like one of those stubs is not content - the bytes are already unlinked and the name goes
#   when the last descriptor closes - so such a path is reported and survived, while a path with real
#   files in it still costs the run its exit status, which is what the 201 case in
#   tests/unit/test_publish_public_cleanup.py keeps pinning. The call, recorded because it is one: an
#   exit status this run cannot fix is not a verdict, the same reasoning that lets a root-owned leftover
#   through for 133. What would change it: a report of a scratch that is *only* stubs and still has to be
#   acted on, in which case the fix is to surface it where a human reads it, not to relabel a push that
#   happened as one that did not.
# * ...and step 4 says what it is running, and a failed push now carries git's own answer
#   (friction item 223). What the entry recorded: the script printed nothing until it exited ten minutes later, so its
#   caller could not tell "still exporting/pushing" from "dead"; the session pushed the commit by hand,
#   put the token in the *username* slot of the URL - `https://ghs_xxx@github.com/...` - and got
#   `exit 128: could not read Password`, which the pipe it ran through (an interactive shell, no
#   `pipefail`) reported as a 0; the commit sat unpushed in tmp/public-clone and the round went into
#   diagnosing it. Three causes in the step the entry names, three fixes. (a) Silence: 154 gave the gate
#   an announce line and left the steps either side of it quiet, so the export, the token read or mint,
#   and every push are now printed before they run - the command, the ref, and which token it is
#   spending - and the token value itself is never printed (base64 is not a secret, and
#   bin/publish-site.sh:56 keeps credentials out of argv for that reason). (b) The wrong diagnosis: a
#   failed push had one sentence, `push rejected: this clone is behind the remote (pull, do not force)`,
#   and git's own line was thrown away by `--quiet` - so an auth failure read as a stale clone. The push
#   output is captured now and `push_why` names the cause it can recognise (credentials, a
#   non-fast-forward, a stale lease, an unreachable host), falling back to `git exited N`; the old
#   sentence survives as the non-fast-forward answer. (c) The token slot: a token belongs in the password
#   position - `x-access-token:<token>`, which is what this script base64s into `http.extraheader`, the
#   form bin/publish-site.sh:61 documents and bin/recut-pr.py:83 re-implements - while
#   `https://<token>@host/path` names a user with no password, so git asks for one and GIT_TERMINAL_PROMPT=0
#   turns the ask into exit 128. Measured here on 2026-12-25 with a fresh installation token: the
#   password form authenticates, the username form exits 128 with exactly that sentence. So the value is
#   checked before it reaches git (`require_token`): empty, or a URL where a token belongs, is refused in
#   one sentence naming both forms. The call, recorded because it is one: refuse shapes rather than
#   allowlist prefixes, because bin/release-cve.sh:95 keeps `ghp_`/`github_pat_` token files valid and
#   the suites here pass a fixture token - what would change it is a broker minting a shape GitHub
#   refuses, in which case the allowlist belongs in bin/github-token.py:53, which already refuses
#   anything that is not `ghs_`, not in each of its callers.
# * ...and a long publish can be watched, and taken apart (friction item 232). What the entry recorded:
#   the documented stage-3 republish took longer than any short command budget - the export plus the
#   pre-push gate, over 600s - and printed nothing until it exited, so the call that timed out lost its
#   output, the export commit `c34e86f1` sat unpushed in `tmp/public-clone`, its scratch
#   `tmp/export.qbvH8p` stayed on disk, and the branch had to be pushed by hand. The entry names it as
#   the shape 201 and 219 filed for this script and neither fixed: a long run gives its caller no way to
#   *watch* it and no way to *split the commit from the push*. Both halves are interface, and both were
#   answered before in the middle only - 223 prints the steps, 154 puts the gate's output in a file - so
#   everything a run says still lived in that one process's stdout, and the one printed path a caller can
#   predict (`<state>/export-gate.log`) holds only step 3b. Three changes, one per fact:
#   (a) the transcript is a file. Every `note` and `die` line is also appended, timestamped, to
#   `FLEET_FILTER_PUBLISH_LOG` (`<state>/publish-public.log`), the same argument 154 made for the gate's
#   output - a caller that loses stdout still has one predictable path - and the path is the first line
#   the run prints, so it is learnable from a run rather than only from this header. One file per run,
#   overwritten, so it never grows past a publish; a state directory that will not take it costs one
#   warning, not the release, the way a gate cache that cannot be written costs the next run its time.
#   (b) `--commit-only` stops after step 3/3b - commit made, gate answered, push not attempted - and
#   prints the command that finishes the release. It answers 75, not 0: 0 is documented as "the push
#   happened", and a caller that lost the output has only the exit code to read, so a 0 for a release
#   still sitting in the clone is exactly the accident this entry filed. 75 is the code 197 introduced
#   for "not finished, and here is the push that finishes it", and it is the code the cleanup rule below
#   already ranks above a residue complaint.
#   (c) `--push-only` is the other half: no export, no gate, no commit - the token, and the push of the
#   commit the clone already carries, so the second half is run by this script rather than by a hand-typed
#   git command (223 is what that costs). It asks 122's question of the record instead of a new
#   measurement - a ref the record passed moves to another head only if the record passed that one too,
#   unless `--allow-ungated-replace` - because the push is the step that asks for the merge and a
#   push-only run measures nothing of its own.
#   The call, recorded because it is one: three mutually exclusive modes (`--dry-run`, `--commit-only`,
#   `--push-only`) for one run, refusing a combination rather than guessing which half the caller meant;
#   `--push-only` inherits `--allow-ungated-replace` rather than getting a switch of its own, because a
#   second flag for one decision is how two answers to it start disagreeing. What would change it: a
#   caller that needs `--push-only` to *not* consult the record - an operator pushing a tree they judged
#   by eye - which is what the existing override already says. A `--message` or an `--export-dir` handed
#   to a push-only run is reported as unused rather than accepted silently, for the same reason 223
#   refuses a token shape: a value this run will not use is named, not quietly taken.
# * ...and every call to the remote is bounded (friction item 234). What the entry recorded: a
#   `--worktree tmp/public-clone --pr --branch release/cve-2026-155980` publish ran ten minutes and
#   never pushed the export it had already committed - `f799dc72` sat in the clone
#   while `origin/release/cve-2026-155980` stayed `c34e86f1` and `tmp/export.sK7MVK` stayed on disk - and
#   the transcript it left behind showed `silent_for` climbing 9s, 89s, 169s, 249s, 329s, 409s against a
#   `stall_after` of 1800s, so nothing in the lane could tell a hung push from a slow one; a direct
#   `git push` of that same commit to that same remote completes in under 30s. The script already states
#   two ceilings (bin/check.sh's per-step TIMEOUT and the cargo-lock wait, 197) and both bound work the
#   script does itself; neither bounds a call to the remote, which is the only kind that can hang on
#   somebody else's answer. So `remote_git()` is now the one way this script asks the remote anything -
#   `git_with_token` runs through it, and the `git fetch` and `git ls-remote` calls that used to call
#   `git` directly now do too - and it runs each one under `timeout "$REMOTE_TIMEOUT"`: 300s,
#   `FLEET_FILTER_PUBLISH_REMOTE_TIMEOUT`, flag form `--remote-timeout`, the same one-switch-two-spellings
#   shape 154 requires of every numeric switch. A call killed at the ceiling is named as a kill by
#   `push_why` (`git exited 124`: this script stopped it, the remote never answered, so it is not a
#   verdict on the tree) instead of being left to read as a push failure or as silence.
#   The call, recorded because it is one: 300s - not the 600s budget a short command gets and not the 30s
#   the entry measured. A ceiling has to sit above the thing it bounds (a push over a slow link, a pack
#   the remote takes time to accept) and below the way a hang is noticed today (1800s), and the only
#   measured number in the entry is "under 30s", so ten times that is the defensible point; the whole
#   reason the entry exists is that the number watching this script was 30x too large to be useful.
#   What would change it: a report of a *legitimate* push - a first publish of a large tree, or a remote
#   that genuinely takes minutes to accept a pack - exceeding 300s, in which case the number goes up for
#   that caller through the flag, and the next entry to write is the one that measures pushes per tree.
# * ...and the commit a run leaves behind is the next run's to find (friction item 238). What the entry
#   recorded: a stage-3 republish was killed at 900s - the caller's command window, not a ceiling this
#   script prints - with the release commit made and the push not done, and the retry then committed the
#   same tree under a second sha. Measured on the host it happened on: `e3e491c0` (1798413688) and
#   `7a639df5` (1798414617) are both tree `fa052946dc16` - one review fix, two commits, the first one
#   unreachable, and two full gate runs paid for one change. That first commit was not lost because git
#   forgot it (the clone's reflog still names it); it was lost because step 0a moves the branch back onto
#   the remote's head (`git checkout -B "$BRANCH" origin/"$BRANCH"`) while the step above it states, in
#   prose, "this clone holds no work of its own". It does: a commit this script made and never pushed is
#   work, it is exactly the half 197's deferral hands to the caller as
#   `git -C <worktree> push origin <sha>:<ref>`, and a run that ends with the push outstanding - killed,
#   crashed, or stopped at `--commit-only` (232) - is the common way to end with one. Two rules follow:
#     * step 0a keeps a branch's own tip when that tip is the remote's tip plus commits, instead of
#       resetting it back to `origin/<branch>`; a run that ended with a commit and no push leaves one
#       commit behind, not one per attempt;
#     * step 3 reuses that commit when the export still produces its tree - the sha the first run printed
#       keeps existing, and it is the sha that gets pushed - and amends it when the tree moved, which is
#       what "one commit per release" above asks for; stacking a second commit on top of the unpushed one
#       would put a dead release commit in front of the live one in every pull request that names it.
#   `--dry-run` commits nothing, so it creates no unpushed commit to keep, and `--push-only` exists
#   precisely to push what is already there; both are unchanged. The call, recorded because it is one:
#   unpushed work is kept only when it sits on the very ref this run moves, and is never carried across
#   refs by inference - `AGateRunIsRememberedPerTree` (154) pins the same tree published on *another*
#   branch as a new commit with a cached gate, and treating a commit from a different branch as this one's
#   would widen 232's `--push-only` from "the commit this clone carries" to "a commit from somewhere
#   else". What would change it: a report of a run killed with its commit on one branch while the next
#   publish targets another - which `--push-only` answers today for the branch that was named, and would
#   mean teaching step 3a to prefer a local branch that already exists over minting a new name.
# * ...and a --pr publish run by a lane that is not the publish lane declines the gate (friction item
#   239). What the entry recorded: the review lane's stage-3 republish of `release/drift-20261227`
#   printed `gate: bin/check.sh --all ... ceiling 1200s per step`, spent the session's whole 900s
#   window inside step 3b and died with the release commit made and unpushed - a push done by hand -
#   while the same prompt states eight lines above the command it prescribes: "do not run
#   bin/check.sh --all; CI runs it". For a `--pr` run that sentence is simply true, and this step knew
#   it already ("CI runs this command on this tree; so does this, before the push"): the `gate` job of
#   `.github/workflows/checks.yml` runs `bin/check.sh --all` on the exported tree, and
#   `bin/publish-review.py` lists `gate` in its REQUIRED_CHECKS and will not merge until it reports,
#   so step 3b measures a tree CI is going to measure either way and the caller pays for one answer
#   twice. The call, recorded because it is one: the *caller* declines, the script keeps its default.
#   `bin/pr-review-worker.sh` now prescribes `--no-gate --allow-ungated-replace` for its stage-3
#   republish - the second flag being 122's override, because a run that gates nothing may not move a
#   head the record passed without saying so - and `bin/release-cve.sh` and `bin/publish-if-drift.sh`
#   keep the gated default, because for them the publish *is* the job and 154, 197 and 232 were all
#   written from their runs. Why not make `--pr` ungated in here instead: that would ungate those two
#   lanes by implication, and 239 is a cost complaint from a lane that was told not to pay, not a
#   verdict on the gate. What would change it: a report of a review-lane release that shipped a tree
#   CI then refused - the pre-push warning earning its keep - in which case the answer is a cheaper
#   tier for that caller (232's `--commit-only`/`--push-only` pair around the budget, or a `check.sh`
#   selection beside `--all`), not a flag each lane has to remember to pass.
#
# Usage
# -----
#   bin/publish-public.sh --worktree ~/src/fleet-filter-public --message "Add CVE-2026-XXXX signature"
#   bin/publish-public.sh --worktree DIR --message MSG --token-file ~/.config/fleet-filter/token
#   bin/publish-public.sh --worktree DIR --token-file PATH --pr --message MSG   # as a pull request
#   bin/publish-public.sh --worktree DIR --message MSG --no-gate   # publish without running the gate
#   bin/publish-public.sh --worktree DIR --message MSG --commit-only
#                                                          # make the release commit, stop before the push (232)
#   bin/publish-public.sh --worktree DIR --token-file PATH --push-only
#                                                          # push the commit the clone already carries (232)
#   bin/publish-public.sh --worktree DIR --pr --branch BR --message MSG --allow-stale-base
#                                                          # republish onto a branch that moved off main (171)
#   bin/publish-public.sh --worktree DIR --pr --branch BR --message MSG --no-gate --allow-ungated-replace
#                                                          # ship ungated over a head that was gated (122),
#                                                          # which is what the review lane's stage 3 runs (239)
#   bin/publish-public.sh --worktree DIR --message MSG --gate-lock-wait 60
#                                                          # how long the gate may wait for the cargo lock (197)
#   bin/publish-public.sh --worktree DIR --message MSG --remote-timeout 300
#                                                          # ceiling on each git call to the remote (234)
#
# Files it runs, and what a copy of this script has to carry (friction item 225)
# --------------------------------------------------------------------------------
# Every helper is found from REPO_ROOT, and REPO_ROOT is the directory the script itself lives in - the
# `$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)` below, never the caller's directory. That is what
# lets the script be run from anywhere, and it is also why a *copy* of the script is not self-contained:
# move the script and REPO_ROOT moves with it, so every file below has to be staged beside the copy or
# the run dies when it reaches the step that wants it. Nothing recorded that rule until 225, and the
# entry came from the first test ever to run the script from a copy - AMintedTokenIsAlsoAnnouncedAndChecked
# in tests/unit/test_publish_public_push.py, added by PR #202 - which copied the script without its
# linter, watched step 3 print `bin/commit-lint.py: No such file or directory`, and read the run's one
# remaining sentence ("--message cannot be made into a commit message the gate accepts") as a rejected
# message. Every suite before it had run the script at its real path, where the helpers are already in
# place, so the requirement existed only in practice; this section is the practice written down, the
# stages are in that test, and AScriptRunFromACopy in the same file pins both halves.
#
#   bin/commit-lint.py    step 3, always - it composes --message, which is why a missing one used to
#                         read as a bad message; step 3 now checks it before asking it anything.
#   bin/export-public.py  step 1's export, unless --export-dir hands the tree over. Step 0b also asks it
#                         for the stamp and reports "not checked (no bin/export-public.py in this tree)"
#                         when this tree has none - the exported tree's own case, and the only helper
#                         whose absence the script already handled before 225.
#   bin/github-token.py   step 4, unless --token-file supplies the value; the mint is announced first (223).
#   bin/recut-pr.py       optional - 195's --plan line is printed only when it is executable, and the
#                         check is named here rather than numbered (friction-12: a cited line number goes
#                         stale the moment anything above it grows - the 548 this row carried was 582 in
#                         the tree that shipped it, which is friction-226's complaint and the drift this
#                         PR's own HELP_LAST_LINE fix removes, and why the suite named after this script now
#                         refuses a parenthesised number in this header that is not a friction item).
#   bin/check.sh          step 3b's gate, but from $WORKTREE, the published clone, not from REPO_ROOT:
#                         the gate measures the tree being shipped. $VENV does default to
#                         ${REPO_ROOT}/.venv, so a copy needs a venv of its own or one named in VENV.
#
# Environment the gate reads, all of it now listed here instead of only inside the script (154):
#   FLEET_FILTER_EXPORT_GATE          1 (run it) | 0 (skip, the same thing --no-gate does)
#   FLEET_FILTER_EXPORT_GATE_TIMEOUT  1200  seconds of ceiling handed to bin/check.sh's TIMEOUT, which
#                                     is per step - the run's other bound is the lock wait below (197)
#   FLEET_FILTER_EXPORT_GATE_LOCK_WAIT 60   seconds bin/check.sh waits for the shared cargo lock before
#                                     it answers `not measured` (exit 75); --gate-lock-wait is its flag (197)
#   FLEET_FILTER_EXPORT_GATE_LOG      <state>/export-gate.log   where the gate's output is kept
#   FLEET_FILTER_EXPORT_GATE_CACHE    <state>/export-gate.cache where a pass is remembered (154)
#   FLEET_FILTER_EXPORT_GATE_CACHE_TTL 86400 seconds a recorded pass stays reusable; 0 disables reuse
#   FLEET_FILTER_VERIFY_STAMP         1 (refuse a tree that moved, unless this export carries the
#                                        public change) | 0 (publish it anyway, friction-143)
# Environment the run's own transcript is written to (232):
#   FLEET_FILTER_PUBLISH_LOG          <state>/publish-public.log where every `note` and `die` line of
#                                     the run is appended, timestamped, for the same reason 154 puts the
#                                     gate's output in a file - a caller that loses stdout (a timed-out
#                                     call, a pipe through `tail -3`) still has the run's own words to
#                                     read; the path is the first line every run prints
# Environment every call to the remote is bounded by (234):
#   FLEET_FILTER_PUBLISH_REMOTE_TIMEOUT 300  seconds any single git call to the remote may take before
#                                     this script stops it and says so; --remote-timeout is its flag form
# Environment the branch check reads, same shape (171):
#   FLEET_FILTER_PUBLISH_BASE         1 (refuse a branch off main) | 0 (publish anyway, --allow-stale-base)
# Environment the head-gate check reads, same shape (122):
#   FLEET_FILTER_PUBLISH_HEAD_GATE    1 (an ungated run may not move a head with a recorded pass) |
#                                     0 (publish anyway, --allow-ungated-replace)
# Exit status is 0 when the push succeeded or there was nothing to publish, 1 on any failure, and 75
# when the run stopped with a commit made and the push not done - either because the gate could not
# measure the tree (the code bin/check.sh answers with for "not measured", and the one this script used
# to read as a failing tree, 197) or because --commit-only asked for exactly that half (232). The 1 now
# also covers the run's own scratch still being on disk afterwards (friction items 201 and 219,
# `cleanup` above), and a 75 outranks it: a cleanup complaint must not relabel a deferred release as a
# failed one, which is why a --commit-only run whose export directory refuses to come off still answers
# 75 and names the residue instead of turning a finished half of a release into a failure. `--push-only`
# answers 0 when the push it was asked for succeeded and 1 otherwise; it builds no export and so owns no
# scratch, which leaves the 201 rule with nothing to say about it.

set -euo pipefail

# The last header line `--help` prints, and the only number in this file that has to move when the
# header grows. A fixed range is the second half of friction-223's complaint about --help (a stale end
# silently drops the lines below it) and the reason tests read the printed text instead of the file:
# deriving the end from the header itself removes the number that goes stale, so the only hand-maintained
# number left is the `3` at the start, which is the first line after the shebang and the title.
HELP_LAST_LINE=$(awk 'NR > 3 && $0 ~ /^#/ { last = NR } NR > 3 && NF && $0 !~ /^#/ { exit } END { print last }' "$0")

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# One sentence for a switch given a value it does not accept. Every numeric switch's two spellings - the
# variable read here and the flag parsed below - go through it, because two copies of a refusal message
# is how a flag starts wording its own refusal differently from its variable's.
seconds_error() {  # NAME VALUE -> exit 1 naming the switch, or nothing when VALUE is a whole number
    case "$2" in
        '' | *[!0-9]*) echo "publish-public: $1 must be a whole number of seconds, got '$2'" >&2;
                       exit 1 ;;
    esac
}

# Scratch space belongs to the project, not to the shared /tmp: the export carries a full copy of the
# tree, and the worktree is a git clone. `tmp/` is gitignored, which is the point - neither is source.
SCRATCH="${REPO_ROOT}/tmp"

# The transcript (friction item 232). Until now everything this script said lived in the process's own
# stdout and stderr, so a caller that loses that stream - a command killed at its budget, a pipe through
# `tail -3`, which is how bin/publish-if-drift.sh reads a publish - lost the run's answer along with the
# run: 232's session had the commit `c34e86f1` in the clone and no record of its own saying so. 154
# already gives step 3b a file for exactly this reason; this is the same argument applied to the whole
# run, and one predictable path rather than a per-run name the caller cannot guess. One file per run,
# overwritten, so it never grows past one publish and `tail -f` on it stays live; the path is the first
# line a run prints once it has accepted its arguments, so a caller can learn it from a run, which is
# what 154 said about a switch written nowhere a caller reads.
LOG_FILE="${FLEET_FILTER_PUBLISH_LOG:-${FLEET_FILTER_STATE:-/var/lib/fleet-filter}/publish-public.log}"
LOG_DIR=${LOG_FILE%/*}                                    # created on the first write, not at parse time
[ -n "$LOG_DIR" ] || LOG_DIR=.                            # a bare filename: the current directory
LOG_ON=1       # off after the first failed write, so a read-only state dir costs one warning (154's rule)

log_off() {  # stop logging, once, and say where the run lost its transcript (232)
    LOG_ON=0
    printf 'publish-public: %s is not writable; stderr only from here (232)\n' "$LOG_FILE" >&2
}

log_line() {  # LINE -> append it, UTC-stamped, to the transcript; always returns 0 (232)
    [ "$LOG_ON" = 1 ] || return 0
    # The directory is made here, on the first line that needs it, so `--help` and a refused argument
    # leave nothing behind - the same promise the gate's log makes for its own file (154).
    if [ ! -d "$LOG_DIR" ] && ! (mkdir -p -- "$LOG_DIR") 2>/dev/null; then
        log_off
        return 0
    fi
    # The write runs in a subshell so the shell's *own* message for a failed redirection - `sh: line N:
    # <path>: No such file or directory` - is silenced with it: a bare `printf ... >>file 2>/dev/null`
    # still prints that line, and the suite that exists to keep raw shell errors out of the script's
    # output (AScriptRunFromACopy) fails on it. A transcript is never worth killing a publish for, so
    # the first failed write turns logging off rather than repeating the complaint on every line.
    if ! (printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" >>"$LOG_FILE") 2>/dev/null; then
        log_off
    fi
    return 0
}

WORKTREE=""
MESSAGE=""
REMOTE="https://github.com/17-of-12/fleet-filter.git"
TOKEN_FILE=""
EXPORT_DIR=""
DRY_RUN=0
# The two halves of a long publish, each runnable on its own (friction item 232): the run that stops
# after the commit, and the run that only pushes what the clone already carries.
COMMIT_ONLY=0
PUSH_ONLY=0
VIA_PR=0
BRANCH=""
# The export gate, on by default; --no-gate is the flag form of FLEET_FILTER_EXPORT_GATE=0 (154).
GATE="${FLEET_FILTER_EXPORT_GATE:-1}"
# The variable is documented two-value (`1 | 0`) and the script compared it with `[ "$GATE" = 1 ]`, so
# every other value - `on`, `true`, a stray space - fell into the else branch and shipped the tree
# ungated with one line on stderr. A documented switch refuses its third value (friction-154).
case "$GATE" in
    1|0) ;;
    *) echo "publish-public: FLEET_FILTER_EXPORT_GATE must be 1 or 0, got '$GATE'" >&2; exit 1 ;;
esac

# The branch check, on by default; --allow-stale-base is the flag form of FLEET_FILTER_PUBLISH_BASE=0
# exactly the way --no-gate is the flag form of the switch above, so a caller never has to know which
# variable a flag stands for (154's rule). 1 refuses a republish onto a branch whose base is no longer
# main, because the export would widen the pull request instead of updating it (friction-171).
BASE_POLICY="${FLEET_FILTER_PUBLISH_BASE:-1}"
case "$BASE_POLICY" in
    1|0) ;;
    *) echo "publish-public: FLEET_FILTER_PUBLISH_BASE must be 1 or 0, got '$BASE_POLICY'" >&2;
         exit 1 ;;
esac

# The head-gate check, on by default; --allow-ungated-replace is the flag form of
# FLEET_FILTER_PUBLISH_HEAD_GATE=0, one switch with two spellings like the two above (154's rule).
# 1 refuses a run that gates nothing while the ref it is about to move carries a recorded pass, because
# that pass is the verdict the pull request merges on and an unmeasured head cannot inherit it
# (friction-122, PR #130).
HEAD_GATE_POLICY="${FLEET_FILTER_PUBLISH_HEAD_GATE:-1}"
case "$HEAD_GATE_POLICY" in
    1|0) ;;
    *) echo "publish-public: FLEET_FILTER_PUBLISH_HEAD_GATE must be 1 or 0, got '$HEAD_GATE_POLICY'" >&2;
         exit 1 ;;
esac

# How long one git call to the remote may take before this script stops it (friction item 234). The entry
# watched a push that the same commit pushes in under 30s run for ten minutes with no answer, because the
# only clock on it was a session stall timer of 1800s. The two ceilings this script already states (197)
# bound work the script does itself; this one bounds the calls that wait on somebody else's reply, and it
# is stated on the line that makes the call so "nothing for a while" has a size the way 154 asked. 300s is
# ten times the measured push and half the budget a caller usually gets; raise it for a tree whose pack the
# remote genuinely takes minutes to accept. --remote-timeout is this variable's flag form.
REMOTE_TIMEOUT="${FLEET_FILTER_PUBLISH_REMOTE_TIMEOUT:-300}"
seconds_error "FLEET_FILTER_PUBLISH_REMOTE_TIMEOUT" "$REMOTE_TIMEOUT"

# How long the export gate may wait for the shared cargo target before it calls the tree unmeasured
# (friction-197). bin/check.sh's own default is 900s, which is right for a gate that *is* the job and
# wrong for a step of a publish: a release that spends fifteen minutes queued behind another lane's build
# is a release the caller loses, and 194 - the entry that gave check.sh its 75 answer - asked for this
# exact revisit. 60s lets a lock that is about to free through and refuses to wait for one that is not;
# raise it, or set it to check.sh's own 900, if releases start deferring on contention that would have
# cleared. --gate-lock-wait is this variable's flag form.
GATE_LOCK_WAIT="${FLEET_FILTER_EXPORT_GATE_LOCK_WAIT:-60}"
seconds_error "FLEET_FILTER_EXPORT_GATE_LOCK_WAIT" "$GATE_LOCK_WAIT"

# The file mode the export gate runs under, fixed rather than read from the environment (friction item 243).
# The gate's answer is supposed to be a fact about the tree; while it inherited the caller's umask, a caller
# at 077 - the way bin/publish-if-drift.sh protects a token file - turned a root-spawned test fixture's
# 0600 pid file into an unreadable file and refused a tree that was fine (10 passed at 022, 1 failed at 077,
# one tree). 0022 is what a plain shell on this host runs with and what the container suite pins its writes
# to, so it is the mode the gate's fixtures were written against; it is not a knob, because a knob is how a
# caller reintroduces the variance the entry is about. Applied to the gate's own subshell in step 3b, so the
# run's other writes - the transcript, the clone - still answer to whoever ran them.
GATE_UMASK=0022

die() {  # one line on stderr, the same line in the transcript, and the run ends 1 (232)
    local line="publish-public: $*"
    printf '%s\n' "$line" >&2
    log_line "$line"
    exit 1
}
note() {  # one line on stderr, the same line in the transcript (232); never the token's value
    local line="publish-public: $*"
    printf '%s\n' "$line" >&2
    log_line "$line"
}

# Step 4's primitives, defined here rather than where step 4 runs (friction item 232).
#
# Step 4 used to be the tail of the script - an inline token read and the two push calls, written under
# every step that comes before them - and that shape is why the push could not be run on its own: the
# only way to reach `push_must` was to fall out of step 3. So 232's "no way to split the commit from the
# push" had no fix that did not also re-export and re-commit. Everything step 4 does is now in the seven
# functions below, above the mode fork, so `--push-only` and a normal publish call the *same* code and
# cannot drift apart. Their 223 wording travels with them unchanged: it documents behaviour the push
# suites pin, not the address of the code.

# Mint one token and print it. The call is announced first (223): bin/github-token.py goes through the
# broker over sudo and can take the better part of a minute, and that minute used to be silent. The
# value leaves on stdout only - never argv - for the reason bin/publish-site.sh:56 gives: a command line
# is world-readable in `ps` on a host that runs agent sessions beside its releases.

mint_token() {  # -> the fresh token on stdout, said first, or die naming the broker
    note "token: minting one through ${REPO_ROOT}/bin/github-token.py"
    local minted
    minted=$("${REPO_ROOT}/bin/github-token.py") || die "could not mint a GitHub token"
    printf '%s' "$minted"
}

# The one check a token gets before it is spent on a push (friction-223).
#
# The entry's session, given no command to copy, built one: `git push https://ghs_xxx@github.com/repo.git
# main`. Git reads `ghs_xxx` as a username with no password, GitHub answers the push, git asks for the
# password it was never given, and GIT_TERMINAL_PROMPT=0 turns the ask into `fatal: could not read
# Password ...: terminal prompts disabled`, exit 128. Measured on this host on 2026-12-25 with a fresh
# installation token, same repo:
#
#     https://x-access-token:$TOKEN@github.com/...   -> authenticated (the password slot; what the
#                                                       script sends as `http.extraheader`, see below)
#     https://$TOKEN@github.com/...                  -> 128 could not read Password
#
# So a token that is empty - a file that exists and holds a newline, which `-r` happily accepts - or that
# is a URL, is refused here, in one sentence naming the two forms, instead of reaching git and coming
# back as a push failure. Refusing shapes rather than allowlisting prefixes is the call:
# bin/release-cve.sh:95 keeps `ghp_`/`github_pat_` token files valid and this repo's suites pass a fixture
# token, so a prefix list would refuse tokens the project says are fine; the broker's own rule (`ghs_`
# only) lives in bin/github-token.py:53.

require_token() {  # VALUE SOURCE -> 0, or die
    local value=$1 source=$2
    [ -n "$value" ] ||
        die "the token from ${source} is empty: git needs a password, and an empty one is the 128 that reads as a missing credential (223)"
    case "$value" in
        *@* | *'://'*)
            die "the token from ${source} is a URL or a user@host pair, not a token: a token belongs in the password slot - https://x-access-token:<token>@host/path, or the header this script sends - and https://<token>@host/path is a username with no password, which git answers with 'could not read Password' and exit 128 (223)"
            ;;
    esac
}

# resolve_token: read --token-file or mint one, then put it through the one check a token gets (223).
#
# TOKEN_SOURCE names, in every message, where the spent value came from, and it has to be assigned on
# every path before require_token reads it - pr-review #202 is the crash that taught that, and a file
# re-minted for age must stop naming the file it no longer uses (223's own misattribution class).
resolve_token() {
    if [ -n "$TOKEN_FILE" ]; then
        note "token: reading ${TOKEN_FILE}"          # 223: said before the read, not only after the push
        [ -r "$TOKEN_FILE" ] || die "cannot read token file: ${TOKEN_FILE}"
        TOKEN=$(tr -d '[:space:]' < "$TOKEN_FILE")
        TOKEN_SOURCE=$TOKEN_FILE
        # An installation token lives an hour. A file older than that authenticates as nothing, and git
        # reports the 401 as "could not read Username" - which reads like a missing credential rather
        # than an expired one, and cost an hour of debugging here.
        AGE=$(( $(date +%s) - $(stat -c %Y "$TOKEN_FILE") ))
        if [ "$AGE" -gt 3000 ]; then
            note "token file is ${AGE}s old (installation tokens live 3600s); minting a fresh one"
            TOKEN=$(mint_token)
            TOKEN_SOURCE="${REPO_ROOT}/bin/github-token.py (minted for a ${AGE}s-old file)"
        fi
    else
        TOKEN=$(mint_token)
        TOKEN_SOURCE="${REPO_ROOT}/bin/github-token.py (minted)"
    fi
    require_token "$TOKEN" "$TOKEN_SOURCE"
}

# The one way this script asks the remote for anything (friction item 234): `git`, wrapped in
# `timeout $REMOTE_TIMEOUT`. Until now the only ceiling on a remote call was the session watchdog
# watching from 1800s away, so a push that hung cost the whole round and never said so; a script that
# states a ceiling for the work it does itself (197) has to state one for the work it waits on too.
# Every remote call goes through here or through git_with_token below - the `git fetch` and
# `git ls-remote` calls that used to call `git` directly now call this, which is the only way one number
# can bound all of them. One verb is exempt and it is named rather than overlooked: `git clone` in step 0.
# It is not a per-run cost like a fetch or a push - it happens once per worktree, and what it takes
# depends on the size of the repository rather than on the release in front of the run - so giving it the
# push's 300s would let a large tree fail at a number that was measured on something else. Local git calls
# (`add`, `commit`, `rev-parse`, `checkout`, `reset`) are not remote calls and are not wrapped.

remote_git() {  # [git args...] -> git, killed at REMOTE_TIMEOUT seconds; `git clone` is the exempt verb
    timeout "$REMOTE_TIMEOUT" git "$@"
}

# The one way this script authenticates a git call over https: the token goes to git through the
# environment and never into argv (bin/publish-site.sh:56), as `AUTHORIZATION: basic
# base64(x-access-token:<token>)` - the password position, the slot a GitHub token belongs in (223).
# The git it runs is a remote_git call, so a push cannot be both authenticated and unbounded (234).

git_with_token() {
    GIT_CONFIG_COUNT=1 \
    GIT_CONFIG_KEY_0=http.extraheader \
    GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$TOKEN" | base64 -w0)" \
        remote_git "$@"
}

# What a failed push means, in the one clause its caller has to act on (friction-223). The old code had
# one sentence for every failed push - "this clone is behind the remote" - and `--quiet` threw git's own
# line away with it, which is how a refused credential read as a stale clone. Keep the answer, name the
# cause when this script can recognise one, and say `git exited N` when it cannot.

push_why() {  # RC OUTPUT -> the cause, or `git exited N` when nothing here matches
    local rc=$1 output=$2
    # A call this script stopped is checked before git's words are read, because there are none: `timeout`
    # answers 124 (137 when it had to escalate to KILL) and prints nothing of its own, so without this
    # branch a hung remote would be reported as `git exited 124` with the ceiling that produced it left
    # out - the exact invisibility friction item 234 was filed for.
    if [ "$rc" = 124 ] || [ "$rc" = 137 ]; then
        echo "git exited ${rc}: stopped by this script after ${REMOTE_TIMEOUT}s, the ceiling it gives every call to the remote (--remote-timeout / FLEET_FILTER_PUBLISH_REMOTE_TIMEOUT) - git never answered, so this is a remote that is slow or unreachable, not a verdict on this tree (234)"
        return 0
    fi
    case "$output" in
        *'could not read Password'* | *'could not read Username'*)
            echo "git exited ${rc}: authentication - git had no usable credential from ${TOKEN_SOURCE}. A GitHub token is a *password*: send it as https://x-access-token:<token>@host/path (this script sends AUTHORIZATION: basic base64(x-access-token:<token>)), never as https://<token>@host/path, which names a user with no password (223)" ;;
        *'Authentication failed'* | *'Bad credentials'* | *'bad credentials'* | *'401 Unauthorized'*)
            echo "git exited ${rc}: authentication - the remote refused the token from ${TOKEN_SOURCE}; installation tokens live one hour (bin/github-token.py mints a fresh one)" ;;
        *'stale info'*)
            echo "git exited ${rc}: the --force-with-lease lease was stale - the ref moved since the fetch above, so somebody else owns it now" ;;
        *'fetch first'* | *'non-fast-forward'* | *'failed to push some refs'* | *'[rejected]'*)
            echo "git exited ${rc}: this clone is behind the remote (pull, do not force)" ;;
        *'Could not resolve host'* | *'Could not read from remote repository'* | *'unable to access'* | *'Connection timed out'*)
            echo "git exited ${rc}: the remote was unreachable - not a verdict on this tree" ;;
        *)
            echo "git exited ${rc}" ;;
    esac
}

PUSH_LINE=""   # the exact command the last push ran, ceiling included and credential left out (234)
PUSH_SAID=""   # git's own answer from that run, collapsed onto one line
PUSH_WHY=""    # what push_why made of it; empty while the push succeeded

# push_step [git push args...] -> one `git push --quiet`, printed before it runs (223), with git's
# answer kept in $PUSH_SAID for whoever has to report it. It returns git's exit code instead of dying,
# because one caller here has a second attempt to make; the ones that have none use push_must. The
# printed command is the command - `timeout` and all (234) - for the reason 223 gives for printing the
# push at all: a caller who copies it gets the behaviour the run had, not an unbounded one.

push_step() {
    local args=("$@") output="" rc=0
    PUSH_LINE="timeout ${REMOTE_TIMEOUT}s git push --quiet ${args[*]}"
    PUSH_SAID=""
    PUSH_WHY=""
    note "push: ${PUSH_LINE} (token: ${TOKEN_SOURCE})"
    output=$(git_with_token push --quiet "${args[@]}" 2>&1) || rc=$?
    [ -n "$output" ] && PUSH_SAID=$(printf '%s' "$output" | tr '\n' ' ' | tr -s ' ')
    [ "$rc" = 0 ] || PUSH_WHY=$(push_why "$rc" "$output")
    return "$rc"
}

# push_must LABEL [git push args...] -> the push happens, or the run ends naming the command, the cause
# and git's own words - which is the point a caller used to have to reconstruct by hand (223).

push_must() {
    local label=$1
    shift
    push_step "$@" || die "${label}: ${PUSH_WHY}${PUSH_SAID:+ | git said: ${PUSH_SAID}}"
}

# push_and_report: the token, then the push, then the two lines that used to end the script - the branch
# plus the `bin/publish-open-pr.py` command that opens it, or the sha that went to main. The token is
# resolved here rather than by each caller, so a `--push-only` run cannot spend one on a push it is about
# to refuse (232), and the normal publish cannot skip the check 223 added.
push_and_report() {
    resolve_token
    if [ "$VIA_PR" -eq 1 ]; then
        # A retry re-exports from the current tree and commits on top of the branch's tip only if that tip
        # is an ancestor; otherwise the export is a sibling of the previous attempt and a plain push is
        # rejected as non-fast-forward. The branch is this tool's own, so a lease is the correct guard:
        # force only if nobody else moved it.
        # --force-with-lease compares against the branch's remote-tracking ref; a clone that last fetched
        # only `main` holds a stale one, so the lease fails on the very retry it exists to enable. The
        # fetch needs the same credentials, or git stops for a password.
        note "fetch: timeout ${REMOTE_TIMEOUT}s git_with_token fetch --quiet origin ${BRANCH} (refreshes the ref the lease compares against; a branch the remote does not have yet is not an error, so its status is not read)"
        git_with_token fetch --quiet origin "$BRANCH" >/dev/null 2>&1 || true
        if ! push_step --force-with-lease "origin" "$BRANCH":"$BRANCH"; then
            # The lease answer is said before the second attempt runs: the old chain dropped it on its way
            # to a plain push, so a caller could not tell which of the two pushes failed (223).
            note "push: ${PUSH_LINE}: ${PUSH_WHY}; trying again without the lease"
            push_must "could not push the release branch" "origin" "$BRANCH":"$BRANCH"
        fi
        note "pushed branch ${BRANCH}"
        note "  bin/publish-open-pr.py --branch ${BRANCH} --title \"$(git log --format=%s -1)\""
        exit 0
    fi

    push_must "push rejected" origin "HEAD:main"
    note "pushed $(git log --format=%h -1) to ${REMOTE}"
}

# push_only: the second half of a split publish (friction item 232). No export, no stamp, no rsync, no
# commit, no gate - the ref to move, the 122 answer, then the token and the push. It exists because the
# only thing a caller could do with a commit it already had was type a push, and 223 is what that costs;
# it also has to answer 122 without re-running a gate it is not allowed to re-run, which is why the
# answer comes from the record rather than from a new measurement.
push_only() {
    local ref pushed_sha="" remote_sha=""
    if [ "$VIA_PR" -eq 1 ]; then
        # The branch this run pushes is the branch the run that made the commit named in 3a. A caller who
        # leaves --branch out gets the clone's own answer, and both wrong answers are named rather than
        # guessed at: a detached HEAD is no ref, and `main` is not where a release travels in pr mode.
        [ -n "$BRANCH" ] || BRANCH=$(git branch --show-current)
        case "$BRANCH" in
            release/*) ;;
            *) die "push-only --pr: '${BRANCH:-<detached HEAD>}' is not a release branch, so there is no ref to push the commit to; name the one the publish used with --branch (step 3a prints it, and ${LOG_FILE} keeps it)" ;;
        esac
        ref="$BRANCH"
        pushed_sha=$(git rev-parse --quiet --verify "refs/heads/$BRANCH") ||
            die "push-only --pr: ${WORKTREE} has no branch '${BRANCH}' to push; the run that made the commit creates it (step 3a), so re-run that half or name the ref with --branch"
    else
        ref="main"
        remote_git fetch --quiet origin main || die "push-only: could not fetch origin/main from ${REMOTE}"
        pushed_sha=$(git rev-parse --quiet --verify HEAD) ||
            die "push-only: ${WORKTREE} has no commit to push"
    fi
    # The head being replaced, asked of the remote rather than of a local guess - the rule 122 has always
    # applied to a normal run (a merged-and-deleted branch leaves a stale origin/<branch> behind, and an
    # empty answer means this push creates the ref instead of moving it).
    remote_sha=$(remote_git ls-remote origin "refs/heads/$ref" 2>/dev/null | awk 'NR == 1 { print $1 }') ||
        die "push-only: could not ask the remote whether '${ref}' exists; refusing to move a ref it cannot see"
    # 122, read from the record instead of measured again (the call recorded in 232's header): a pass
    # belongs to the tree it was earned on, so the pass the replaced head carries is looked up, and so is
    # the one the commit being pushed carries. Refuse only the case 122 exists for - measured head moving
    # onto an unmeasured commit - and let the gate's own flag waive it, the same flag the publish honours.
    local gate_now="" gate_before="" tree=""
    tree=$(git rev-parse --quiet --verify "${pushed_sha}^{tree}") ||
        die "push-only: ${pushed_sha} has no tree, so it is not a commit"
    gate_now=$(gate_record_lookup "$GATE_CACHE" "$tree")
    [ -n "$remote_sha" ] &&
        gate_before=$(gate_record_lookup "$GATE_CACHE" "$(git rev-parse --quiet --verify "${remote_sha}^{tree}" 2>/dev/null)")
    if [ -n "$gate_before" ] && [ -z "$gate_now" ] && [ "$HEAD_GATE_POLICY" = 1 ]; then
        die "head-gate: '${ref}' carries a recorded ${gate_before} in ${GATE_CACHE} and ${pushed_sha} carries none, so this push would replace a measured head with a commit no gate read (122). Run the publish without --push-only to gate it, or pass --allow-ungated-replace / FLEET_FILTER_PUBLISH_HEAD_GATE=0."
    fi
    note "head-gate: push-only moves '${ref}' to ${pushed_sha:0:12}: ${gate_now:-no recorded gate} in ${GATE_CACHE}${remote_sha:+, replacing ${remote_sha:0:12}: ${gate_before:-no recorded gate}} (122)"
    push_and_report
    exit 0
}


# The scratch this run owns, and the one place that removes it (friction item 201).
#
# Until now the whole cleanup was the `trap 'rm -rf "$EXPORT_DIR"' EXIT` inside step 1: it named the
# export directory, and nothing else the run fills - not the scratch directory inside the clone that
# step 3b's gate writes, which `rsync --delete` cannot remove and every later run walks past - and it
# threw away the exit status, so a publish whose scratch survived still reported success (the entry's
# complaint, word for word). Two named variables, one per fact the run can own, because a list built as
# a string is a third thing that can drift from the two it holds.
TEMP_EXPORT=""      # the export directory this run built; empty when the caller supplied one
CLONE_SCRATCH=""    # $WORKTREE/tmp, once step 2 has shown the shipped tree carries no `tmp` of its own
LOCK_OPENED=0       # 1 while the publish lock below holds fd 8 open; cleanup has to close it (219)

# Is a leftover entry something the filesystem could not forget? A name like `.nfs<inode>` (NFS) or
# `.__smbXXXX` (SMB/CIFS) is what those filesystems give a file that was already unlinked while somebody
# still holds a descriptor on it: the bytes are gone, the entry outlives the unlink, and it disappears
# when the last descriptor closes. Measured here - the NFS home removes an open file without a trace, and
# the CIFS mount at /mnt/array2 answers `rm` on one with `Directory not empty` and leaves `.__smb002F`
# (friction-219 saw the `.nfsXXXX` shape on the host it ran on; the two names are the same artefact).
open_file_stub() {  # PATH -> 0 when the last component of PATH is such a name
    case "${1##*/}" in
        .nfs* | .__smb*) return 0 ;;
    esac
    return 1
}

# ...and is a directory nothing but that? A tree of real files answers 1, so a scratch the run really did
# leave behind still costs it its exit status (201), and an unreadable directory does too - which is the
# case `ScratchThatRefusesToComeOff` chmods its way to. The 500-entry cap is the same reasoning: a
# directory that big holding nothing but stubs is a tree, not this run's one open file.
stub_only() {  # PATH -> 0 when every entry left under PATH is an open-file stub
    local path=$1 entry n=0
    open_file_stub "$path" && return 0
    [ -d "$path" ] && [ -r "$path" ] || return 1
    for entry in "$path"/* "$path"/.[!.]*; do
        [ -e "$entry" ] || continue          # an empty glob leaves the pattern itself behind
        open_file_stub "$entry" || return 1
        n=$((n + 1))
        [ "$n" -ge 500 ] && return 1
    done
    [ "$n" -gt 0 ]
}

# Put the lock down before anything is removed (friction-219, half (a)): a run that removes a tree
# containing a file it still has open cannot finish the job, and fd 8 is the descriptor this script owns
# without ever having asked for one. Releasing it at the start of the last step costs nothing - the lock
# serialises the clone's git state and the gate cache, both settled before the push - and it is what
# `bin/worktree-lock.sh`'s sourced mode does before it removes its holder sidecar. The braces hold the
# silence: a bare `exec 8>&- 2>/dev/null` would leave that redirection on every later command too.
release_lock() {
    [ "$LOCK_OPENED" = 1 ] || return 0
    LOCK_OPENED=0
    note "cleanup: released the publish lock (fd 8) before removing the scratch (219)"
    { exec 8>&- ; } 2>/dev/null || true
}

# Remove the claimed paths, say what refused, and be the reason the run does not exit 0 when its own
# scratch is still there. 219 adds two rules to it - close the lock fd first, and report a path that is
# left as nothing but a filesystem's open-file stub without costing the run its status - and both are
# pinned by tests/unit/test_publish_public_cleanup.py. Called by the EXIT trap installed below, so every
# way out of this script -
# `die`, the two documented `exit 0`s, and 197's `exit 75` - goes through it exactly once: bash does not
# re-run an EXIT trap that was entered by an `exit` inside it, and the statuses 1 and 75 are pinned
# contracts (tests/unit/test_publish_public_gate.py), so a cleanup complaint downgrades a 0 to a 1 and
# never touches anything else. An entry owned by somebody else is reported and survived rather than
# failed, the way bin/prune-scratch.py treats the root-owned leftovers friction-133 filed: a failure no
# later run can fix must not be the reason a release that pushed reads as one that did not.
cleanup() {
    local code=$? paths="" path output stubs
    [ -z "$TEMP_EXPORT" ] || paths="$TEMP_EXPORT"
    [ -z "$CLONE_SCRATCH" ] || paths="$paths"$'\n'"$CLONE_SCRATCH"
    release_lock                                        # 219, before the rm that cannot finish over it
    local residue=""
    while IFS= read -r path; do
        [ -n "$path" ] || continue
        [ -e "$path" ] || continue
        output=$(rm -rf "$path" 2>&1) || true
        if [ -e "$path" ]; then
            # 219: an entry whose only content is a filesystem's open-file stub *was* removed - the
            # bytes are unlinked and the name waits on somebody else's descriptor - so it is reported
            # without costing the run its status. A path holding real files still costs it a 1.
            if [ -O "$path" ] && stub_only "$path"; then
                stubs=$(ls -A "$path" 2>/dev/null | head -n 3 | tr '\n' ' ')   # trailing space separates
                note "cleanup: $path is still there only as ${stubs:-an open-file stub}, a name the filesystem keeps for a file it already unlinked while a descriptor still holds it open; reported, not failed (219)"
            elif [ -O "$path" ]; then
                note "cleanup: $path is still there; rm -rf said: ${output:-it was not empty}"
                residue=1
            else
                note "cleanup: $path is still there and is owned by $(stat -c %U "$path" 2>/dev/null ||
                    echo 'another user'), so this run cannot remove it; reported, not failed"
            fi
        fi
    done <<<"$paths"
    if [ -n "$residue" ] && [ "$code" = 0 ]; then code=1; fi
    exit "$code"
}
trap cleanup EXIT

# The record's path and its reuse window, named here rather than inside step 3b (where they lived until
# friction-122) because step 0c now has to read the same file: two copies of one path is how one of them
# drifts, and the 154 suite pins the override variable to this exact location.
GATE_CACHE="${FLEET_FILTER_EXPORT_GATE_CACHE:-${FLEET_FILTER_STATE:-/var/lib/fleet-filter}/export-gate.cache}"
GATE_CACHE_TTL="${FLEET_FILTER_EXPORT_GATE_CACHE_TTL:-86400}"

# The gate's memory (friction item 154): one line per tree the export gate has passed -
#
#     pass <tree-object-id> <commit> <epoch-seconds>
#
# Plain text rather than json, because this script has no interpreter in front of its own work - it
# calls bin/check.sh, bin/commit-lint.py and bin/export-public.py as commands - and parsing json in
# bash is how a cache becomes a second, staler copy of the truth (friction-12's rule against a
# hand-written duplicate of a format). Writes go through a temp file and `mv`, and a write that fails
# is reported and survived rather than fatal: the rule bin/packet-tests.py:527 states for its cache -
# a cache is not the product, so losing it costs the next run its time and nothing else. The whole file
# is rewritten under the publish lock taken on fd 8 below, so two publishers cannot interleave in it.
gate_cache_lookup() {  # CACHE TREE NOW TTL -> "<commit> <age_seconds>", or nothing
    awk -v tree="$2" -v now="$3" -v ttl="$4" \
        'BEGIN { n = ttl + 0 } n > 0 && $1 == "pass" && $2 == tree && $4 + 0 > 0 && now - $4 <= n \
            { printf "%s %d\n", $3, now - $4; exit }' "$1" 2>/dev/null || true
}

# What the record says about a tree, ignoring the TTL: `pass`, or nothing. The TTL bounds how long a pass
# may be *reused* (154), not how long it stays true - a verdict does not expire because a day passed - so
# the head-gate check (122) asks this instead of gate_cache_lookup, whose whole job is reuse.
gate_record_lookup() {  # CACHE TREE -> "pass", or nothing
    awk -v tree="$2" '$1 == "pass" && $2 == tree { print $1; exit }' "$1" 2>/dev/null || true
}

gate_cache_record() {  # CACHE TREE COMMIT NOW TTL -> 0 when the pass is in the file
    local temporary="${1}.tmp.$$"
    # The state directory is created by the lock step above, but an overridden cache path may live
    # elsewhere; a missing parent is a reason the cache is unusable, not a reason to die over it.
    mkdir -p "$(dirname "$1")" 2>/dev/null || true
    {
        printf 'pass %s %s %s\n' "$2" "$3" "$4"
        awk -v now="$4" -v ttl="$5" -v tree="$2" \
            'BEGIN { n = ttl + 0 } n > 0 && $1 == "pass" && $2 != tree && $4 + 0 > 0 && now - $4 <= n' \
            "$1" 2>/dev/null || true
    } >"$temporary" 2>/dev/null && mv -f "$temporary" "$1" 2>/dev/null ||
        { rm -f "$temporary" 2>/dev/null; return 1; }
}

while [ $# -gt 0 ]; do
    case "$1" in
        --worktree) WORKTREE=${2:?--worktree needs a path}; shift 2 ;;
        --branch) BRANCH=${2:?--branch needs a name}; shift 2 ;;
        --message) MESSAGE=${2:?--message needs text}; shift 2 ;;
        --remote) REMOTE=${2:?--remote needs a URL}; shift 2 ;;
        --token-file) TOKEN_FILE=${2:?--token-file needs a path}; shift 2 ;;
        --export-dir) EXPORT_DIR=${2:?--export-dir needs a path}; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        --commit-only) COMMIT_ONLY=1; shift ;;      # commit, then stop before the push (232)
        --push-only) PUSH_ONLY=1; shift ;;          # push the clone's existing commit, nothing else (232)
        --pr) VIA_PR=1; shift ;;
        --no-gate) GATE=0; shift ;;
        # The flag form of the variable the same block validates; re-checking the value here is what keeps
        # the two spellings one switch, the way --no-gate and FLEET_FILTER_EXPORT_GATE=0 are one (154's
        # rule), so `--gate-lock-wait 5x` cannot be accepted while `FLEET_FILTER_EXPORT_GATE_LOCK_WAIT=5x`
        # is refused.
        --gate-lock-wait) GATE_LOCK_WAIT=${2:?--gate-lock-wait needs a number of seconds}
            seconds_error "FLEET_FILTER_EXPORT_GATE_LOCK_WAIT" "$GATE_LOCK_WAIT"; shift 2 ;;
        --remote-timeout) REMOTE_TIMEOUT=${2:?--remote-timeout needs a number of seconds}
            seconds_error "FLEET_FILTER_PUBLISH_REMOTE_TIMEOUT" "$REMOTE_TIMEOUT"; shift 2 ;;
        --allow-stale-base) BASE_POLICY=0; shift ;;
        --allow-ungated-replace) HEAD_GATE_POLICY=0; shift ;;
        # The range is the header block: lines 3 to the end of the comment (98, then 105, then 131, then
        # 156, then 157, then 179, now 206), which moved when the message rule above was written, when the stacking rule joined the
        # design list, again when that rule was credited to friction item 71, again for the gate note
        # friction item 154, again for the base rule friction item 171, again for the head-gate rule
        # friction item 122, again for the gate-ceiling rule friction item 197, again for the cleanup
        # rule friction item 201, the lock-and-stub rule friction item 219, and the push-voice rule
        # friction item 223. A fixed range is how --help silently drops the usage lines.
        --help|-h) sed -n "3,${HELP_LAST_LINE}p" "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done

# Three modes of one run, and one of them at a time: `--dry-run` looks, `--commit-only` commits and
# stops, `--push-only` pushes what the clone already carries. Asking for two is refused rather than
# resolved by an order of precedence, because the answer the caller acts on differs per mode - a 0, a
# 75 and a push - so a silent winner would be a guess (friction item 232).
if [ $((DRY_RUN + COMMIT_ONLY + PUSH_ONLY)) -gt 1 ]; then
    die "--dry-run, --commit-only and --push-only are three modes of one run; pass one (--dry-run syncs and reports, --commit-only commits and stops short of the push, --push-only pushes the commit the clone already carries)"
fi

# A message is what the run writes down, and `--push-only` writes no commit, so it is the one mode that
# may be asked without one. Given anyway, it is reported as unused rather than swallowed - the rule 223
# states for a token: a value this run will not use is named, not quietly accepted.
if [ -z "$MESSAGE" ] && [ "$PUSH_ONLY" != 1 ]; then
    die "--message is required: the log should say why this release happened (--push-only is the one mode that makes no commit to carry it)"
fi

# The transcript is named before anything else runs, so a caller that loses stdout still learns where the
# run wrote itself (friction item 232; the same reason 154 makes the gate announce its log path).
MODE=publish
if [ "$PUSH_ONLY" = 1 ]; then MODE=push-only
elif [ "$COMMIT_ONLY" = 1 ]; then MODE=commit-only
elif [ "$DRY_RUN" = 1 ]; then MODE=dry-run
fi
note "log: $LOG_FILE (mode: $MODE)"
if [ "$PUSH_ONLY" = 1 ]; then
    [ -n "$MESSAGE" ] &&
        note "message: given and not used - --push-only makes no commit, so there is nothing to write it on"
    [ -n "$EXPORT_DIR" ] &&
        note "export: given and not used - --push-only ships the commit the clone already carries, so nothing is exported (232)"
fi

if [ "$VIA_PR" -eq 1 ] && [ -z "$TOKEN_FILE" ]; then
    # Without a token the branch push cannot happen, and falling through used to reach the legacy
    # direct push while HEAD was the release branch: a stray branch plus a raw git error from the
    # ruleset, instead of the one sentence that explains the problem.
    die "--pr needs --token-file: the branch push and the merge both authenticate with it"
fi

# Absolute, because the script `cd`s into the clone and later reuses this path: a relative --worktree
# made rsync try to create "tmp/public-clone" inside the clone it had just entered.
mkdir -p "$WORKTREE"
WORKTREE=$(cd "$WORKTREE" && pwd)

# Same reason for the token: it is read after the `cd` into the clone, so a relative --token-file
# (the way the path is normally typed) failed the readability check only after the export had been
# committed in the clone - the commit existed, nothing was pushed, and the message blamed the token.
if [ -n "$TOKEN_FILE" ] && [ -f "$TOKEN_FILE" ]; then
    TOKEN_FILE=$(cd "$(dirname "$TOKEN_FILE")" && pwd)/$(basename "$TOKEN_FILE")
fi

if [ ! -d "$WORKTREE/.git" ]; then
    note "no clone at $WORKTREE; creating one from $REMOTE"
    git clone --quiet "$REMOTE" "$WORKTREE"
fi

# 0. The clone must be current before anything is cut from it. Without this the release branch is
#    created from whatever main looked like when the clone was last used; if another release merged
#    since, the branch conflicts with main, GitHub cannot build the pull-request merge ref, and the
#    required check never runs - so the review waits for a check that cannot exist until it times out.
#    That is the rule for a branch that does not exist yet. An existing one is continued instead:
#    the new commit stacks on its existing head, so the commit a reviewer already read stays an
#    ancestor of the head and the verdict can be pinned to it. Cutting fresh from origin/main
#    orphaned it, and the verdict ended up on the fix commit instead of the commit the review read.
cd "$WORKTREE"

# The clone is shared state and there are three writers: this script called by a release, by the
# review fix loop, and by the drift timer. They each held their own lock, which serialized nothing -
# interleaved exports in one worktree can land one writer's tree on another's branch. The lock lives
# here, at the only place that touches the clone, so every caller is serialized by construction.
LOCK_DIR="${FLEET_FILTER_STATE:-/var/lib/fleet-filter}"
mkdir -p "$LOCK_DIR" 2>/dev/null || true
exec 8>"$LOCK_DIR/publish-public.lock" || die "cannot open the publish lock"
LOCK_OPENED=1   # named here so `cleanup` above knows the fd is ours to close (friction-219)
flock 8 || die "cannot take the publish lock"

# 0-pre. The mode fork (friction item 232). `--push-only` is the second half of a publish and needs
#        nothing the steps below do - no export, no stamp, no rsync, no commit, no gate - so it ends here
#        instead of re-running them. The lock it holds is the same lock a publish takes, because moving a
#        ref is a mutation of the shared clone. Everything below this point is the half that makes commits.
if [ "$PUSH_ONLY" = 1 ]; then
    push_only
fi

# A dry run leaves the worktree dirty by design (it syncs and prints status). The next run then cannot
# `checkout -B main origin/main` if public main moved on a file that export touches, and it fails the
# same way every hour afterwards. Reset first: this clone holds no work of its own.
git reset --quiet --hard || die "could not reset the clone"
git clean -q -fd -e .git || die "could not clean the clone"
remote_git fetch --quiet origin main || die "could not fetch origin/main"

# The commit this clone is standing on, read here because this is the last moment before the checkout
# below moves a ref (friction item 238). A `reset --hard` cannot move a branch and a `checkout -B` can,
# so the commit a killed run left behind is visible only between these two commands; 238 is the entry
# that read "this clone holds no work of its own" above and found the half that is false - the files are
# not the work, the commit is.
ENTRY_BRANCH=$(git branch --show-current 2>/dev/null) || ENTRY_BRANCH=""
ENTRY_HEAD=$(git rev-parse --quiet --verify HEAD 2>/dev/null) || ENTRY_HEAD=""

# Whether to stack on the branch's existing head or cut fresh from origin/main, asked of the remote:
# the local refs are shared state and may have moved or gone stale since the last run (a branch
# merged and deleted by bin/publish-review.py leaves a stale origin/<branch> behind), and the
# question the review depends on is what the remote actually carries. An unreadable answer is a
# refusal, not a licence to cut fresh - cutting fresh is the defect, so it may only happen when the
# branch is known to be absent.
STACK_ON=""
if [ "$VIA_PR" -eq 1 ] && [ -n "$BRANCH" ]; then
    REMOTE_REF=$(remote_git ls-remote origin "refs/heads/$BRANCH" 2>&1) ||
        die "could not ask the remote whether '$BRANCH' exists; refusing to cut the branch blind"
    if [ -n "$REMOTE_REF" ]; then
        remote_git fetch --quiet origin "$BRANCH" || die "could not fetch '$BRANCH' from the remote"
        STACK_ON="origin/$BRANCH"
    fi
fi
# 0a.1. The ref this run moves, what the remote holds for it, and what this clone holds that the remote
#       never got (friction item 238). A run that ends after step 3 and before step 4 - killed at a
#       caller's ceiling, crashed, or stopped at 232's --commit-only - leaves its release commit on one
#       named ref, and 197 hands that commit to the caller by sha (`git -C <worktree> push origin
#       <sha>:<ref>`) without recording it anywhere else. Until 238 the next run for that ref threw that
#       commit away (`git checkout -B "$BRANCH" origin/"$BRANCH"` in 0a below) and wrote the same tree
#       under a second sha, which is how e3e491c0 became unreachable and 7a639df5 was charged a second
#       gate. So the unpushed commit is found here, where it is still visible, and carried to step 3.
#       Work is only inherited from the ref this run actually moves: a commit sitting on some other local
#       branch is that branch's business (154's suite pins the same tree on another branch as a new
#       commit), and a --pr run whose branch name has not been minted yet (3a) has no ref to inherit from.
if [ "$VIA_PR" = 1 ]; then
    MOUNT_REF="$BRANCH"   # empty when 3a still has to mint the name, and an unnamed ref carries no work
    REMOTE_TIP=""
    if [ -n "$STACK_ON" ]; then
        REMOTE_TIP=$(git rev-parse --quiet --verify "$STACK_ON" 2>/dev/null) || REMOTE_TIP=""
    fi
else
    MOUNT_REF="main"
    REMOTE_TIP=$(git rev-parse --quiet --verify refs/remotes/origin/main 2>/dev/null) || REMOTE_TIP=""
fi
UNPUSHED=""
if [ -n "$MOUNT_REF" ] && [ -n "$ENTRY_HEAD" ] && [ "$ENTRY_BRANCH" = "$MOUNT_REF" ]; then
    if [ -z "$REMOTE_TIP" ]; then
        # 0a asked the remote for refs/heads/$MOUNT_REF above and got nothing back, so the remote carries
        # no branch by that name *now*: either this clone minted it and never pushed, or it was merged and
        # deleted and the clone is still standing on it. Both are work the remote does not have here; the
        # second is the case 0a's own comment names, so the claim is scoped to what the ask proved.
        UNPUSHED="$ENTRY_HEAD"
    elif [ "$ENTRY_HEAD" != "$REMOTE_TIP" ] &&
         git merge-base --is-ancestor "$REMOTE_TIP" "$ENTRY_HEAD" 2>/dev/null; then
        UNPUSHED="$ENTRY_HEAD"   # the branch is ahead of the remote: a commit was made here, never pushed
    fi
fi
# The commit the checkout below puts that ref on: the work it already carries when there is any to keep,
# and otherwise the tip the remote has for it (which is exactly what the run did before 238).
if [ -n "$UNPUSHED" ]; then
    MOUNT_AT="$UNPUSHED"
elif [ -n "$STACK_ON" ]; then
    MOUNT_AT="$STACK_ON"
else
    MOUNT_AT="origin/main"
fi

if [ -n "$STACK_ON" ]; then
    # 0a. The base the branch sits on, before anything is written on top of it (friction item 171).
    #     Stacking preserves the ancestry the review needs and nothing else: the export is the whole
    #     private HEAD, so republishing onto a branch that is no longer on main puts every file main has
    #     gained since that base into the same pull request - PR #162's 365 reviewed files became 1455
    #     published ones, and the verdict and the re-cut were both refused afterwards. Asked of the two
    #     refs the fetch above just refreshed, so it costs no API call and no token: the branch's base is
    #     its merge-base with origin/main, and that equals main exactly when main is already an ancestor
    #     of the branch. Anything else is a branch that needs bin/recut-pr.py first, and a recut cannot
    #     repair a branch whose head has already been replaced by a widened export - which is why the
    #     refusal happens here, before the export is built and long before the push.
    MAIN=$(git rev-parse --quiet --verify origin/main 2>/dev/null) ||
        die "cannot name origin/main in $WORKTREE; refusing to republish '$BRANCH' blind"
    BASE=$(git merge-base origin/main "$STACK_ON" 2>/dev/null) ||
        die "'$BRANCH' and origin/main share no history; refusing to republish onto it (friction-171)"
    if [ "$BASE" = "$MAIN" ]; then
        note "base: $BRANCH forks from origin/main ${MAIN:0:12}; the pull request updates in place"
    elif [ "$BASE_POLICY" = 1 ]; then
        # 195. The refusal's remedy was a command the caller had to run to learn whether it worked. The
        #      session on CVE-2026-154269 read "Re-cut the pull request first", ran it, hit a second
        #      refusal naming a flag it had never seen, and took --allow-stale-base instead of the
        #      remedy it was told to use: 149 files published where the packet reviewed 5, #179 closed in
        #      favour of #181. So the refusal now quotes bin/recut-pr.py's answer for the two refs the
        #      fetch above already refreshed - the form that re-cut takes and the path count it costs, no
        #      token, no API, nothing written. An unreadable answer leaves the old wording intact rather
        #      than inventing one, the same way step 0b handles a tree it cannot stamp. The
        #      --allow-stale-base note below is deliberately left alone: its text is pinned byte-for-byte
        #      against the variable form (test_the_flag_and_the_variable_are_the_same_switch), and the
        #      plan of a branch changes every time a publish moves that branch's head.
        RECUT_PLAN=""
        if [ -x "${REPO_ROOT}/bin/recut-pr.py" ]; then
            RECUT_PLAN=$("${REPO_ROOT}/bin/recut-pr.py" --plan --clone "$WORKTREE" \
                             --base "$MAIN" --head "$STACK_ON" 2>/dev/null) || RECUT_PLAN=""
        fi
        RECUT_SAYS=""
        if [ -n "$RECUT_PLAN" ]; then
            RECUT_SAYS=" which for these two commits answers: ${RECUT_PLAN#recut: }"
        fi
        die "base: $BRANCH does not sit on origin/main (its base is ${BASE:0:12}, main is ${MAIN:0:12}), so this export would add everything main has gained since that base instead of only the fix - PR #162's packet reviewed 365 files and the stage-3 republish pushed 1455 (friction-171), and afterwards bin/publish-review.py refuses the verdict (exit 3, base stale) and bin/recut-pr.py exits 1. Re-cut the pull request first: bin/recut-pr.py --pr <the pull request whose head is $BRANCH>${RECUT_SAYS}. To publish this way anyway, pass --allow-stale-base or FLEET_FILTER_PUBLISH_BASE=0."
    else
        note "base: $BRANCH is behind origin/main (base ${BASE:0:12}, main ${MAIN:0:12}); publishing anyway (--allow-stale-base / FLEET_FILTER_PUBLISH_BASE=0): the pull request widens to everything the export carries, not only the fix"
    fi
    if [ -n "$UNPUSHED" ]; then
        # 238: keep the commit instead of moving the branch back to the remote's head.
        git checkout --quiet -B "$MOUNT_REF" "$MOUNT_AT" ||
            die "could not keep '$MOUNT_REF' at ${UNPUSHED:0:12}, the commit this clone made and never pushed (238)"
        note "clone at $MOUNT_REF $(git rev-parse --short HEAD) - kept, not reset to ${REMOTE_TIP:-origin/$MOUNT_REF} (238)"
    else
        git checkout --quiet -B "$BRANCH" "$STACK_ON" ||
            die "could not stack '$BRANCH' on '$STACK_ON'"
        note "clone at $BRANCH $(git rev-parse --short HEAD)"
    fi
else
    if [ -n "$UNPUSHED" ]; then
        # 238: this ref carries work the remote never got; `-B main origin/main` would delete it.
        git checkout --quiet -B "$MOUNT_REF" "$MOUNT_AT" ||
            die "could not keep '$MOUNT_REF' at ${UNPUSHED:0:12}, the commit this clone made and never pushed (238)"
        note "clone at $MOUNT_REF $(git rev-parse --short HEAD) - kept, not reset to ${REMOTE_TIP:-origin/$MOUNT_REF} (238)"
    else
        git checkout --quiet -B main origin/main || die "could not reset the clone to origin/main"
        note "clone at origin/main $(git rev-parse --short HEAD)"
    fi
fi

# 0b. The tree already in the clone, measured against the stamp it carries, before anything replaces it.
#     A published tree can gain content that no private commit authored: dependabot opens and merges
#     pull requests on the public repository, and a fix pushed onto a release branch moves that tree
#     while the export that produced it stays where it was. Friction item 143 is what that costs - PR
#     #148's head was a dependabot commit, the `.published-tree` it inherited still named private
#     807703e, and the change only reached the private tree when the review reconstructed it by hand
#     after the release had gone out, because nothing had ever compared the two. `--verify-stamp` asks
#     the tree itself: it rehashes the worktree against its own stamp and answers `changed` when the two
#     disagree.
#
#     Refusing is the conservative half of the fix. Without it, rsync below quietly reverts the
#     public-only file and the log never records that a change was lost - the second copy of the loss is
#     the one that costs a session. It is escape-hatched the way step 3b's gate is:
#     FLEET_FILTER_VERIFY_STAMP=0 publishes anyway, so a tree this script cannot check cannot stop every
#     future release, and a tree with no stamp - or a stamp from before exports recorded a content hash -
#     answers `unstamped` and is accepted. The line below is printed either way, so the log always says
#     what was checked and what it found.
#
#     A `changed` answer is decided in step 1b, once the export exists, because the question the refusal
#     is really about needs both trees: would overwriting this tree revert a public-side change that the
#     export does not carry? After a dependabot bump merged on public and replayed into private (the
#     ingest path in bin/pr-review-worker.sh), every path that moved on public is byte-identical in the
#     export, so the publish reverts nothing and only rewrites the stamp - the refusal used to hold
#     there until someone set FLEET_FILTER_VERIFY_STAMP=0, and that wedged every drift publish on
#     2026-12-23 (18:28Z and 19:33Z, after a028f07c and 31332f52 merged on public and were replayed into
#     private as c72283da and 7ae05630).
STAMP="not checked (FLEET_FILTER_VERIFY_STAMP=0)"
STAMP_MOVED=0
if [ "${FLEET_FILTER_VERIFY_STAMP:-1}" = 1 ] && [ ! -x "${REPO_ROOT}/bin/export-public.py" ]; then
    # The exporter is not published, so a run from the exported tree (its tests drive this script)
    # has nothing to ask. In the private checkout the check is always on.
    STAMP="not checked (no bin/export-public.py in this tree)"
elif [ "${FLEET_FILTER_VERIFY_STAMP:-1}" = 1 ]; then
    STAMP=$("${REPO_ROOT}/bin/export-public.py" --verify-stamp "$WORKTREE" 2>&1) || STAMP_MOVED=1
fi

# 0c. The gate answer the head being replaced carries, next to the answer this run produces for the head
#     replacing it - the comparison friction item 122 says the tool never made ("publish-review/
#     publish-public never compare the new head's gate with the reviewed one before asking for the
#     merge", PR #130: head 979422d green, republish 4397424 red, the PASS left on a commit the pull
#     request no longer merges from). The push in step 4 is what asks for the merge, so the two answers
#     are compared long before it and the head being replaced is read from the ref the checkout above
#     just synced rather than from a stale local guess.
#
#     Two ways exist for a head to move - stack onto a branch's existing head (71) and move main (the
#     direct publish) - and both are checked. A `--pr` whose branch the remote does not have creates a
#     head instead of replacing one, so there is nothing to inherit and the run says so. With the gate
#     on, step 3b decides the new head's answer and refuses before pushing if it is a failure, so the
#     only way to move a head with no answer of its own is `--no-gate`; that is what the rule refuses,
#     escape-hatched by `--allow-ungated-replace` / `FLEET_FILTER_PUBLISH_HEAD_GATE=0` the same way 143
#     and 171 are, because a refusal nobody can decline stops every later release after one mismatch.
if [ -n "$STACK_ON" ]; then
    REF="$BRANCH"
    HEAD_BEFORE=$(git rev-parse --quiet --verify "$STACK_ON" 2>/dev/null) ||
        die "head-gate: cannot name $STACK_ON in $WORKTREE; refusing to replace an unnamed head (122)"
elif [ "$VIA_PR" -eq 1 ]; then
    REF="${BRANCH:-the branch this run names}"
    HEAD_BEFORE=""
else
    REF="main"
    HEAD_BEFORE=$(git rev-parse --quiet --verify HEAD 2>/dev/null) ||
        die "head-gate: cannot name main in $WORKTREE; refusing to replace an unnamed head (122)"
fi
GATE_BEFORE=""
if [ -n "$HEAD_BEFORE" ]; then
    HEAD_BEFORE_TREE=$(git rev-parse --quiet --verify "${HEAD_BEFORE}^{tree}" 2>/dev/null) ||
        die "head-gate: cannot name the tree of ${HEAD_BEFORE}; refusing to replace it (122)"
    GATE_BEFORE=$(gate_record_lookup "$GATE_CACHE" "$HEAD_BEFORE_TREE")
fi

if [ -z "$HEAD_BEFORE" ]; then
    note "head-gate: $REF does not exist yet, so this run creates a head rather than replacing one (122)"
elif [ "$GATE" = 1 ]; then
    note "head-gate: $REF ${HEAD_BEFORE:0:12} carries ${GATE_BEFORE:-no recorded gate} in ${GATE_CACHE}; this run gates the export that replaces it (122)"
elif [ -n "$GATE_BEFORE" ] && [ "$HEAD_GATE_POLICY" = 1 ]; then
    die "head-gate: $REF's head ${HEAD_BEFORE:0:12} carries a recorded ${GATE_BEFORE} in ${GATE_CACHE} and this run gates nothing (FLEET_FILTER_EXPORT_GATE=${GATE}; --no-gate), so the verdict pinned to that head would be carried onto a head no gate has read - PR #130's head 979422d was green, its republish 4397424 was red and the merge was refused (122). Run the gate, or pass --allow-ungated-replace / FLEET_FILTER_PUBLISH_HEAD_GATE=0 to publish ungated anyway."
elif [ -n "$GATE_BEFORE" ]; then
    note "head-gate: $REF ${HEAD_BEFORE:0:12} carries a recorded pass and this run gates nothing; publishing anyway (--allow-ungated-replace / FLEET_FILTER_PUBLISH_HEAD_GATE=0)"
else
    note "head-gate: $REF ${HEAD_BEFORE:0:12} carries no recorded gate, so an ungated run replaces an unmeasured head with another (122)"
fi

# 1. Fresh export. Built every time, so the published tree cannot drift from the private one.
if [ -z "$EXPORT_DIR" ]; then
    mkdir -p "$SCRATCH"
    EXPORT_DIR=$(mktemp -d "${SCRATCH}/export.XXXXXX")
    # Owned by this run, so this run is the one that has to report it if it does not come off
    # (friction-201); the removal itself belongs to `cleanup` above, the trap this line used to set in
    # place of naming the fact. A directory the caller handed over through --export-dir is never
    # claimed: bin/publish-if-drift.sh:163 passes one export to its dry run and then to its live
    # publish, and deleting it here would empty the second call.
    TEMP_EXPORT="$EXPORT_DIR"
    # Said before it runs (friction-223): the exporter's own output goes to /dev/null, so this line is
    # all a caller has to read while step 1 works - the same reason 154 gave the gate its announce line.
    note "export: ${REPO_ROOT}/bin/export-public.py --out ${EXPORT_DIR} --force (its own output is not shown; the tree it writes is what step 2 ships)"
    "${REPO_ROOT}/bin/export-public.py" --out "$EXPORT_DIR" --force >/dev/null ||
        die "the exporter refused this tree"
else
    note "export: ${EXPORT_DIR} (supplied with --export-dir, so this run ships it without rebuilding it)"
fi
[ -f "$EXPORT_DIR/README.md" ] || die "the export looks wrong: no README.md in $EXPORT_DIR"

# 1b. Settle a stamp that answered `changed` now that the export exists: refuse only if the publish would
#     revert a public-side change that the export does not carry. `--public-changes-carried` is the
#     exporter's own answer to that question (0 carried, 1 reverts, 2 could not look) and its detail is
#     printed in either outcome, so the log says why. A refusal here still happens before step 2's rsync.
if [ "$STAMP_MOVED" -eq 1 ]; then
    CARRIED=""
    CARRIED_RC=0
    CARRIED=$("${REPO_ROOT}/bin/export-public.py" --public-changes-carried "$WORKTREE" "$EXPORT_DIR" 2>&1) \
        || CARRIED_RC=$?
    if [ "$CARRIED_RC" -eq 0 ]; then
        STAMP="${STAMP}; ${CARRIED} - this publish carries the public change and rewrites the stamp"
    else
        die "the published tree is not the tree its .published-tree claims: ${STAMP}; ${CARRIED}"
    fi
fi
note "stamp: ${STAMP}"

# 2. Sync the export into the persistent clone. --delete because a file removed from the private tree
#    must disappear publicly; it is also the only way a stale file silently survives.
#
#    Claim the clone's scratch before the rsync that fails to remove it (friction-201): `tmp/` is
#    gitignored and excluded from the export, so it is not the clone's to keep, and rsync -a --delete
#    cannot delete a directory holding a `.git` - the `--exclude .git` above protects it - which is why
#    every run printed `cannot delete non-empty directory`, exited 0 like nothing had happened, and left
#    the same scratch behind (measured: one such directory costs rsync five of those lines and still
#    returns 0). Claimed whether or not it exists yet, because the scratch this run writes arrives later
#    - step 3b runs the gate inside the clone and the suites it runs create `tmpXXXXXXXX` directories
#    there - and claimed only when the tree being shipped carries no `tmp` of its own, so a published
#    tree that ever does track one keeps it.
if [ ! -e "$EXPORT_DIR/tmp" ]; then
    CLONE_SCRATCH="$WORKTREE/tmp"
fi
rsync -a --delete --exclude '.git' "$EXPORT_DIR"/ "$WORKTREE"/

cd "$WORKTREE"
CHANGED=$(git status --porcelain)
if [ -z "$CHANGED" ] && [ -z "$UNPUSHED" ]; then
    note "nothing to publish: the export matches the published tree"
    # In --pr mode the caller needs a branch name to open, and the published commit is already on
    # one: HEAD is that branch, put there by the run that created it. Exiting silently here costs
    # the caller its answer, so the branch is reported in both paths.
    if [ "$VIA_PR" -eq 1 ]; then
        current=$(git branch --show-current)
        case "$current" in
            release/*) note "release branch: $current" ;;
            *) note "nothing to report: HEAD is on '${current:-detached}', not a release branch" ;;
        esac
    fi
    exit 0
fi

# 2a. The export matches what the ref already carries, but that commit was never pushed (friction-238).
#     "nothing to publish" is the wrong answer here - the release is half done, not done - and the old
#     code did not even reach it: it reset the branch away and committed the same tree a second time. This
#     run now gates and pushes the commit it inherited, which is what 197's printed
#     `git -C <worktree> push origin <sha>:<ref>` was trying to hand over.
REUSED=""
if [ -n "$UNPUSHED" ] && [ -z "$CHANGED" ]; then
    REUSED="$UNPUSHED"
    # Friction-223's class, filed against this file: the caller has to learn what a run will do from what
    # it prints. A --dry-run exits three lines below without committing or pushing, so it cannot announce
    # a push it will not perform; the wording splits on DRY_RUN and the fact stays in both branches.
    if [ "$DRY_RUN" -eq 1 ]; then
        note "nothing to commit: $MOUNT_REF already carries this tree at $UNPUSHED (238); --dry-run: would gate and push that commit instead of replacing it"
    else
        note "nothing to commit: $MOUNT_REF already carries this tree at $UNPUSHED (238); this run gates and pushes that commit instead of replacing it"
    fi
elif [ -n "$CHANGED" ]; then
    note "changes to publish:"
    # -uall, not the default: porcelain collapses an untracked *directory* into one line, so a new
    # five-file directory was counted as one path and PR #96 was titled "12 path(s)" while carrying 16
    # files. The count is what bin/publish-if-drift.sh puts in the pull request title.
    git status --porcelain --untracked-files=all | sed 's/^/  /' >&2
fi

if [ "$DRY_RUN" -eq 1 ]; then
    note "--dry-run: not committing or pushing"
    exit 0
fi

# 3. One commit per release, authored as the App bot so the record matches who pushed it.
#
#    A run that inherits an unpushed commit (238) writes no new one: it reuses the commit when the export
#    still produces its tree, and amends it when the tree moved. Both keep the rule in the heading - one
#    commit per release - where committing normally would leave the aborted run's commit under the live
#    one, and a release branch showing two commits for one change is what the caller of --commit-only or
#    of a killed run has to review.
#
#    The linter is asked for before anything is staged (friction item 225). Called blind, a copy of this
#    script with no bin/commit-lint.py beside it - the case the header's "Files it runs" section exists for -
#    printed the shell's own `No such file or directory` and then died with "--message cannot be made into a
#    commit message the gate accepts", so the script's missing file was reported as the caller's sentence and
#    the next round went into the message. Two facts get two sentences now, and the check sits ahead of the
#    `git add` so a run that cannot write its message leaves nothing staged and no commit made. The clone
#    itself is not pristine at that point - steps 0-2 have already fetched and rsynced it - so the check
#    withholds the commit, which is the half the test asserts, not the working tree. A run that only reuses
#    a commit has no message to compose, so it asks for no linter either.
if [ -n "$REUSED" ]; then
    note "commit: reuses $REUSED (238)"
else
    [ -x "${REPO_ROOT}/bin/commit-lint.py" ] ||
        die "bin/commit-lint.py is missing or not executable in ${REPO_ROOT}/bin, so there is nothing to compose --message with: the script finds its helpers next to itself, so a copy of it has to be staged with them (see Files it runs in the header, friction-225)"
    git add -A
    # The message is composed by the same check the published tree runs, so this script cannot create a
    # commit that tree refuses. Asking commit-lint.py is the alternative to a second copy of the 72-character
    # width and the prefix rules in bash, which is the place a copied rule drifts from the real one.
    COMPOSED=$(printf '%s\n' "$MESSAGE" | "${REPO_ROOT}/bin/commit-lint.py" \
        --message-file - --compose --prefix "chore(release)") ||
        die "--message cannot be made into a commit message the gate accepts: see bin/commit-lint.py"
    if [ -n "$UNPUSHED" ]; then
        # 238, the tree moved: replace the unpushed commit in place rather than stack a second release
        # commit on it. The sha the earlier run printed stops existing here, which is the price of
        # amending, and 0a established that no remote ref names it now - either it was never pushed, or
        # the branch it lived on has since been merged and deleted.
        git -c user.name="pragma-17of12[bot]" \
            -c user.email="5922290+pragma-17of12[bot]@users.noreply.github.com" \
            commit --quiet --amend -m "$COMPOSED" ||
            die "could not replace the unpushed commit ${UNPUSHED:0:12} with this export (238)"
        note "commit: replaces ${UNPUSHED:0:12} (238), so the branch carries one release commit for this tree rather than one per attempt"
    else
        git -c user.name="pragma-17of12[bot]" \
            -c user.email="5922290+pragma-17of12[bot]@users.noreply.github.com" \
            commit --quiet -m "$COMPOSED" || die "could not commit the export"
    fi

    # State the scope, and state it from this tree. Computing it from the private branch produced "7 files
    # changed" for a release that published seventy-seven: the two trees differ in ways the private diff
    # cannot see.
    SCOPE=$(git diff --stat "HEAD~1" "HEAD" 2>/dev/null | tail -1 | sed 's/^ *//')
    if [ -n "$SCOPE" ] && ! git log --format=%B -1 | grep -qF "$SCOPE"; then
        git -c user.name="pragma-17of12[bot]" \
            -c user.email="5922290+pragma-17of12[bot]@users.noreply.github.com" \
            commit --quiet --amend -m "$(git log --format=%s -1)

$(git log --format=%b -1)

${SCOPE}"
        note "scope: ${SCOPE}"
    fi
    note "committed $(git log --format=%h -1): $(git log --format=%s -1)"
fi

# 3a. Name the ref this run moves, before the gate that may stop it (friction-197). Step 4a used to mint
#     the branch name *after* the gate, which is why a run that died in the gate left a commit nobody could
#     name - the session had to read the sha out of the clone and work out the push itself. Naming it here
#     costs nothing (the ref is still created where it always was, in 4a) and it means every answer step 3b
#     gives can say which ref it is holding back.
#     The name is either given or dated. Given, because a release that runs twice - a retry after a
#     timeout, a fix after a failed review - must update the pull request it already opened instead of
#     opening another one; three attempts at one signature produced three pull requests before that rule.
if [ "$VIA_PR" -eq 1 ] && [ -z "$BRANCH" ]; then
    BRANCH="release/$(date -u +%Y-%m-%dT%H%M%SZ)"
fi
if [ "$VIA_PR" -eq 1 ]; then
    DEST_REF="$BRANCH"
    # The ref is created here, at the commit, and not only in 4a after the gate. Friction-197 moved the
    # *name* ahead of the gate so a run that stopped there could still say what it was holding back, but it
    # left the ref itself behind the gate, so a run killed mid-gate - the 2027-01-01 06:20Z pass, which the
    # dispatcher stopped at its own ceiling - left its export commit sitting on `main` with no release
    # branch, and `--push-only --pr` then refused to finish it ("the run that made the commit creates it").
    # A release then waits on a commit that was already made and already gated, and moving it takes a
    # hand-written push. Naming it and creating it are one act now, so every later half-run has a ref.
    git checkout --quiet -B "$BRANCH" ||
        die "could not create ${BRANCH} at $(git rev-parse --short HEAD)"
else
    DEST_REF="main"
fi

# 3b. The gate the pull request would run, run here first and against the artefact that will be
# published - the committed export in the clone, not the private checkout. On 2026-12-15 three gate
# failures (a callback host the exporter rewrote inside a signature regex, and two tests that read the
# private checkout's tmp/ and cited files) passed the private gate and turned the release PR red in
# CI hours after the lane that opened it had moved on. CI runs this command on this tree; so does
# this, before the push. Committed first so the tree is the commit CI will check out, and so
# commit-lint sees the release commit; the range is stated because the clone's full history lets the
# exported baseline resolve, which CI's shallow checkout never does (see bin/commit-lint.py).
# A failure resets the clone: nothing has been pushed and the next run starts from the remote.
if [ "$GATE" = 1 ]; then
    # Kept in a file as well as on stderr: the drift lane pipes this script through `tail -3`, so a
    # failed gate arrived as "the publish failed" with every failing line cut off (2026-12-16).
    EXPORT_GATE_LOG="${FLEET_FILTER_EXPORT_GATE_LOG:-${FLEET_FILTER_STATE:-/var/lib/fleet-filter}/export-gate.log}"
    # GATE_CACHE and GATE_CACHE_TTL come from the block beside the switches at the top of the file, so
    # step 0c and this step read one path rather than two spellings of it (friction-122 moved them).
    GATE_TIMEOUT="${FLEET_FILTER_EXPORT_GATE_TIMEOUT:-1200}"
    # GATE_LOCK_WAIT comes from the same block as the other gate switches, so the number printed below is
    # the number passed to bin/check.sh - the same pin the suite holds TIMEOUT to (197).
    # The key is the tree the gate reads, not the commit that carries it. A retry of a release that
    # was committed and never pushed - the state friction-154 describes - commits the same bytes with
    # a new committer timestamp, so the commit id changes and the tree id does not, and a cache keyed
    # on the commit would miss the one case it exists for. bin/check.sh reads files, so files are what
    # a pass is a fact about; commit-lint cannot be fooled by the reuse, because the message the commit
    # carries was composed by bin/commit-lint.py --compose above before the commit existed.
    TREE=$(git rev-parse --quiet --verify 'HEAD^{tree}' 2>/dev/null) ||
        die "cannot name the tree the gate would check (git rev-parse 'HEAD^{tree}' in $WORKTREE)"
    CACHED=$(gate_cache_lookup "$GATE_CACHE" "$TREE" "$(date +%s)" "$GATE_CACHE_TTL")
    if [ -n "$CACHED" ]; then
        note "gate: cached pass for tree ${TREE} (${CACHED##* }s ago, commit ${CACHED%% *}) in ${GATE_CACHE}"
        note "gate: bin/check.sh --all not re-run"
    else
        # The line friction-154 asked for. Every line of the gate goes to a file, so a run that takes
        # seven minutes looked exactly like a run that had hung; saying the ceiling and the path is
        # what makes "nothing printed for a while" mean "it is running" rather than "it is stuck".
        # Since 197 it names both numbers that bound the run: the per-step TIMEOUT and the wait for the
        # cargo lock. One number was the entry's complaint - `ceiling 1200s` is what one *step* may take,
        # and the 900s the session watched was the lock wait in front of the first step, not the gate.
        note "gate: bin/check.sh --all in ${WORKTREE}, ceiling ${GATE_TIMEOUT}s per step, ${GATE_LOCK_WAIT}s waiting for the cargo lock, output ${EXPORT_GATE_LOG}"
        # FLEET_FILTER_REPO/STATE point at the private checkout and are unset for the gate: bin/lane-registry
        # prefers $FLEET_FILTER_REPO/config/lanes.json, so with them set the export's own test_lane_registry
        # compared the clone's rewritten config against the private one and failed (2026-12-16). CI has
        # neither variable; the gate in the export must not see the tree it is exporting.
        #
        # The answer is read as three values, not two (friction-194 gave bin/check.sh 0/1/75; this script
        # ran `if !` over it and turned 75 - "a step could not run" - into "the tree is bad"):
        #   0   passed  -> record the pass, push.
        #   75  unmeasured -> keep the commit, name the push that finishes it, exit 75. Pushing an
        #                     unmeasured tree is what 122 refuses an ungated run for, and resetting it -
        #                     the old behaviour - is the loss 197's session paid for.
        #   any other failed   -> the tree is the problem: print the failing lines, reset the clone, die 1.
        GATE_RC=0
        # `umask "$GATE_UMASK"` first, and the log opened after it (friction-243): a redirect is created
        # with the umask in force when it is opened, so putting the umask inside the subshell and the
        # redirect after it gives both the gate's children and the gate's own artefact the same, fixed
        # mode instead of the caller's.
        ( umask "$GATE_UMASK" && exec >"$EXPORT_GATE_LOG" 2>&1 && cd "$WORKTREE" &&
                env -u FLEET_FILTER_REPO -u FLEET_FILTER_STATE \
                VENV="${VENV:-${REPO_ROOT}/.venv}" \
                FLEET_FILTER_COMMIT_RANGE="origin/main..HEAD" \
                TIMEOUT="$GATE_TIMEOUT" LOCK_WAIT="$GATE_LOCK_WAIT" bin/check.sh --all ) || GATE_RC=$?
        if [ "$GATE_RC" = 0 ]; then
            # Only a pass is recorded. A failed gate kills the publish anyway, so caching the failure
            # would save nothing the caller has not already paid for - and one flake (0d17858 fixed two)
            # would then refuse an otherwise good tree for the rest of the TTL. Re-running a failure is
            # today's behaviour exactly; the cache changes only the case where the answer cannot change.
            gate_cache_record "$GATE_CACHE" "$TREE" "$(git rev-parse HEAD)" "$(date +%s)" "$GATE_CACHE_TTL" ||
                note "gate: the pass could not be written to ${GATE_CACHE}; the next run will re-run it"
        elif [ "$GATE_RC" = 75 ]; then
            # One sha, read once, and named in the push instead of `HEAD`: this branch leaves the commit in a
            # clone whose HEAD the next run moves (`reset --hard` + `checkout -B` in step 0c), and the push
            # this run prints is run by hand, outside the `flock 8` publish lock - so by the time somebody
            # runs it, `HEAD` can name a commit this gate never measured, which is the 122 mistake this very
            # branch exists to avoid. Naming the sha makes the printed command move exactly what was gated.
            KEPT_COMMIT=$(git log --format=%h -1)
            note "gate: not measured - bin/check.sh --all in ${WORKTREE} exited 75, its code for a step that"
            note "  could not run (see ${EXPORT_GATE_LOG}); the tree is neither passed nor refused, so this"
            note "  run will not move ${DEST_REF}: the release commit ${KEPT_COMMIT} stays in"
            note "  ${WORKTREE}, uncached. Finish it once the lock frees - before a later run resets this"
            note "  clone, and by the sha below rather than HEAD, which a later run also moves:"
            note "  git -C ${WORKTREE} push origin ${KEPT_COMMIT}:${DEST_REF}   (or re-run; the gate will measure it again)"
            exit 75
        else
            grep -E 'FAIL|result:' "$EXPORT_GATE_LOG" | head -12 >&2 || true
            # `reset --hard HEAD~1` undoes the commit this run made. When the run is standing on a commit
            # it inherited instead of one it made (238: UNPUSHED set, so HEAD is the reused or amended
            # commit), resetting it away re-creates the exact loss 238 filed - the work vanishes with no
            # push and no sha left to name - so keep it and refuse the push, as the 75 branch above does.
            if [ -z "$UNPUSHED" ]; then
                git reset --hard --quiet HEAD~1 2>/dev/null || true
                # The reset moves only the ref HEAD stands on, and 3a moved HEAD onto ${BRANCH}. When 0c
                # mounted this run on `main` (a --pr branch with no remote tip and nothing to stack), main
                # is left pointing at the refused commit, and the next run reads it as 238's unpushed work
                # and publishes a tree the gate refused. Put main back where 0c put it.
                if [ "$VIA_PR" = 1 ] && [ -z "$STACK_ON" ] && [ -n "${MOUNT_AT:-}" ]; then
                    git update-ref refs/heads/main "$MOUNT_AT" 2>/dev/null || true
                fi
            else
                note "gate: keeping ${UNPUSHED:0:12} (238), the commit this run inherited rather than made"
            fi
            die "the gate failed in the export; refusing to push a tree CI will reject (${EXPORT_GATE_LOG})"
        fi
    fi
else
    # Said out loud, because the drift lane's log is the only record of a release and a reader of it
    # cannot otherwise tell a gate that passed from a gate that never ran.
    note "gate: skipped (FLEET_FILTER_EXPORT_GATE=${GATE}; --no-gate): this tree ships ungated"
fi

# 4a. Pull-request mode: the release travels as a PR so an agent review can gate it. The merge
#     itself is done by bin/publish-review.py after the reviewer has read the diff.
# The branch name was settled in 3a (given or dated - 197 moved the naming ahead of the gate so a run that
# stops there can name what it was holding back); the ref is created here, at the commit the run made.
if [ "$VIA_PR" -eq 1 ]; then
    # The ref was created in 3a, at the commit and before the gate; the line stays where the caller has
    # always read it, and it now names a ref that exists even when the gate below never answered.
    note "release branch: $BRANCH"
fi

# 4b. Stop here when the run was asked for the commit only (friction item 232). The commit exists, the
#     gate has answered for the tree it carries, and the push is named instead of run - so a caller with a
#     short command budget can spend the long half on the export and the gate, and finish with a two-second
#     `--push-only` instead of leaving the commit stranded in the clone (which is how c34e86f1 came to sit
#     unpushed). The exit is 75, not 0: 0 would tell a caller who only reads the status that the release
#     shipped, and the header has always reserved 0 for "the push succeeded or there was nothing to
#     publish". The command it prints is spelled the way the Usage block above spells every invocation -
#     `bin/publish-public.sh ...`, from the repository root - and it is the script's own command rather
#     than a raw `git push`, because the credential only ever reaches git through resolve_token, so a
#     copied git line cannot authenticate (223).
if [ "$COMMIT_ONLY" = 1 ]; then
    NEXT="bin/publish-public.sh --worktree $WORKTREE"
    [ "$VIA_PR" -eq 1 ] && NEXT="$NEXT --pr --branch $BRANCH"
    [ -n "$TOKEN_FILE" ] && NEXT="$NEXT --token-file $TOKEN_FILE"
    note "commit-only: this run stops before the push; the release commit is $(git log --format=%h -1)"
    note "  finish it with: $NEXT --push-only"
    exit 75
fi

# 4. Push: the token, then the push. Both are functions now, defined above with the script's other
#    primitives, because friction item 232 moved step 4 off the end of the file so `--push-only` can run
#    the push on its own. Nothing about what the step prints changed - the 223 wording is with them.
push_and_report
