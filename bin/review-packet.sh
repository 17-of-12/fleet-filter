#!/usr/bin/env bash
# review-packet.sh - assemble everything a reviewer needs, content and git record, in one directory.
#
# Why: `--show-diff` gives the content of a change and nothing else. A commit message can describe
# files it does not touch, unrelated edits can ride along, and a branch can be based on yesterday's
# main - none of that is visible in a patch. A reviewer that only sees the diff can pass all three.
#
# Reuse: a packet is a snapshot, so a build asks the packet in --out whether it still matches the pull
# request *before* it writes anything (friction item 64). A current one is reused and nothing is
# rebuilt; a stale one, or one that cannot be judged, or one whose diff.patch is gone, is rebuilt. A
# current verdict is only ever read off a packet that still holds the product it is a verdict about, so
# reuse also requires a non-empty diff.patch - the stamp is written last and says nothing about the
# rest of the directory. The answer friction item 166 added - a packet whose head still matches while its
# pull request has moved off its base, `stale_base`, PR #161 published at 55ef8a05b9ca with main now at
# 56fb1267a42d - is reused as well, so long as its diff.patch is intact, because a rebuild rewrites the
# same diff over an unchanged pull request and the fix lives in bin/recut-pr.py; on a pull request past
# 300 files the rebuild it used to start is not merely wasted, it cannot be done at all (friction
# item 60). The rule the skill gave instead - reuse tmp/review-N whenever it exists - could not tell
# those two apart, and it contradicted
# this script's own test, which deletes a scratch packet because "a stale one reads as a packet for
# whatever pull request is next": PR 83 was reviewed from a cached packet describing head 4f11164
# (285 files) after the pull request had been recut to 044b588 (1 file), and stage 3 had to build a
# second packet to see the diff it was supposed to review. The decision now lives here, in the one
# command every caller already runs, instead of in prose a caller may not follow. That answer is printed
# in every case now (friction item 101): a --out directory that did not exist beforehand was the one
# answer that printed nothing but the closing summary, so a caller could not tell "built now" from
# "rebuilt" without opening the stamp.
#
# A fourth answer, and the one that used to be wrong: MERGED (friction item 207). PR #189 merged and its
# packet went on answering STALE_BASE - "base moved ... the pull request needs bin/recut-pr.py", which is
# what every merged pull request says, because main moves to the merge commit while the pull request keeps
# the base it was cut from - so a session following the skill rule set out to re-cut a pull request that
# had already merged. `bin/publish-review.py --merge-only` was fixed for that in friction item 130 and
# answers "already merged" with exit 0; the freshness module now answers `merged`, and a build that hears
# it leaves the packet alone and says so instead of reusing it as if it were merely current or rebuilding
# it as if a merge could be undone by fetching a diff.
#
# Refresh: a build also fetches the pull request's own head commit into that same clone before it writes
# anything (friction item 101). PR 121's packet was built while the clone still sat at the pull request's
# *base* (0fbe9447), so structure.txt could only fall back to the private checkout (056a22ea), whose
# gateway/Cargo.toml still carried the pins the reviewed head (b7b4e77f) had already replaced - the
# packet printed a raw URL that serves the published content and then described a different tree, and
# stage 2 had to fetch the head itself before it could measure anything. `--no-fetch` keeps the old
# behaviour. The fetch is never fatal and never creates a clone: a missing clone or a failed fetch is
# reported and the build continues on the labelled private fallback, because a packet with a fallback
# still answers its other questions while an aborting one answers none.
#
# The refresh asks for two refs now, one `git fetch` each (friction item 181), because the head was not
# the only ref a packet needs and could not prove: `refs/pull/$PR/head`, and `refs/heads/<base>` - `main`
# unless a --pull payload names another ref, the same preference bin/packet-freshness.py's base_ref()
# applies when it decides which ref to ask GitHub about. One command listing both refspecs is shorter and
# wrong: measured on this host, `git fetch origin refs/heads/main refs/heads/nosuch` exits 128 with
# `fatal: couldn't find remote ref` and fetches *neither* ref, so a base branch that stops existing would
# cost the head fetch this paragraph exists for, and two refspecs in one FETCH_HEAD leave the
# `... is now an object there` sha ambiguous. The base ref is fetched as
# `+refs/heads/<base>:refs/remotes/origin/<base>`, which refreshes the clone's view of the branch without
# moving its HEAD or its own `main` - the value published.txt prints and the invariant
# tests/unit/test_review_packet.py pins for every build in that class.
#
# Produces, under --out:
#   diff.patch      the content, behind the header that stamps those bytes (friction item 80): the
#                   pull request, the exact command that produced the file, what those bytes were then
#                   put through (friction item 123), and the line
#                   `# sha256 of everything below this line: <hash>`. Five lines of header, and the
#                   bytes under them are what that command prints once bin/diff-index.py has spelled
#                   every object name in the patch's `index` lines in full. PR 101's patch matched
#                   neither the command that wrote it - `print` appended a newline, so the file was 63
#                   lines where the diff is 62 - nor `git diff` in the clone, because GitHub renders the
#                   heading after `@@ -N,M +N,M @@` from its own pattern and can name a different
#                   enclosing definition than git does, and because it abbreviates object names to 8
#                   characters where git on this host writes 7 - the second half is friction item 123,
#                   and a reviewer comparing the packet with git got a false mismatch on every file
#                   until the names were spelled out. The reviewer and the verifier each spent their
#                   first calls proving the patch was the tree; the header answers that without them.
#   commits.txt     the pull request's commits with their bodies, plus every private commit that
#                   accounts for the exported paths - what the merge actually brings in (the rule
#                   and its limits live in bin/private-commits.py)
#   commits.json    the same commits as data: sha, author, message
#   files.txt       per-file change counts, every page of them
#   files.json      the same file list as data, straight from the API
#   meta.json       every key the builder writes, by name: `number` `title` `base` `base_tip`
#                   `head` `head_sha` `generated_at` `pr_updated_at` `merged_at` `head_ref`
#                   `public_clone` `public_clone_has_head` `private_head` `structure_sources` `commits`
#                   `changed_files` `files_listed` `mergeable_state` `ahead` `behind`
#                   `compare_error` `body`. The three age fields are computed by
#                   bin/packet-freshness.py (friction item 41) along with `merged_at`, GitHub's merge
#                   timestamp and the field friction item 207 was filed over: the packet carried
#                   `mergeable_state`, so it could tell a *blocked* pull request from a mergeable one but
#                   nothing in it could tell a *merged* one from a drifted one, and PR #189's packet read
#                   as "the pull request needs bin/recut-pr.py" after the pull request had merged - the
#                   same cost friction item 130 recorded for `bin/publish-review.py --merge-only`, which
#                   now answers "already merged". It is "" while the pull request is open, and
#                   bin/packet-freshness.py reads a payload that leaves the field out as merged. The
#                   other half of what that module measures is `base_tip`: the current tip of the base
#                   branch, which the check has always
#                   printed and the packet never stored until now - PR #166 answered "the packet was
#                   built on 52f52a5feaf5, main is now 12f72cbad621" from a meta.json that named only the
#                   first half of that sentence, so the claim that made the packet stale was the one thing
#                   its reviewer could not verify (friction item 181). It is "" when the ref cannot be
#                   read. `head_ref` is the branch
#                   stage 3 republishes (friction item 28), `public_clone` and `public_clone_has_head`
#                   answer "can I hash a file as published" (friction item 4), `private_head` and
#                   `structure_sources` say which tree structure.txt was cut from (friction item 48),
#                   and `ahead` and `behind` say how far the head sits ahead of and behind the base
#                   commit - `behind` being zero is what "the head is on current main" means only for a
#                   branch whose base *is* main, and only as of `generated_at`: the packet records the
#                   base's sha and never a ref, so it cannot show that the base is main, and main moving
#                   on later does not move `behind`. The `compare_error` says why the two are null when
#                   GitHub's compare endpoint cannot be
#                   read (friction item 129: this entry promised "ahead/behind counts" while the writer
#                   emitted neither, so PR 137's reviewer could not tell that from the packet, could not
#                   read why mergeable_state answered "blocked", and measured head^ against base with
#                   git to settle it). `body` is the pull request's body in full, with no cap (friction
#                   item 147: it was `[:2000]` with no comment and no cap advertised here, so PR 150's
#                   body reached the packet ending mid-word at "Report mis" and a reviewer could not
#                   tell a truncated body from a short one; the cap is removed rather than documented,
#                   because an honest cap needs a second key saying whether the body was cut, and the
#                   2000 characters the writer kept were never stated anywhere a reader could find them).
#                   Listing the keys instead of describing them is what makes
#                   tests/unit/test_review_packet.py able to check the two agree.
#   structure.txt   top-level definitions with line numbers for every changed file, so a finding
#                   about where a definition sits is settled from the packet (friction item 2); the
#                   content is the published blob whenever the clone can read it and the private file
#                   otherwise, and each section names which one it was cut from (friction item 48).
#                   A section whose path has no file at private HEAD carries an `exported-only` line:
#                   the exporter wrote or renamed it, so it has no private source to edit
#                   (friction item 253).
#                   A shell file's section carries its header block as well as its functions
#                   (friction item 227: PR #204 changed four header lines of bin/publish-public.sh and
#                   its section showed the function rows and no header text - the entry counts eleven,
#                   the file as published measures sixteen, and no earlier packet survives to settle
#                   which that section showed (friction item 228) - so both review stages
#                   ran `git show` and `bash bin/publish-public.sh --help` to read what the diff had
#                   just shown)
#   published.txt   the head sha and the head branch, the local clone of the published tree and the
#                   commands that read or hash a file exactly as published, *and the rule that the
#                   exporter rewrites every body on the way out*, so a published hash is never the
#                   private file's hash (friction item 119), *and the paths it renames on the way out*,
#                   printed from the exporter's own table (friction item 141), *and a pointer to
#                   rewrites.txt*, which holds the rewrite table this file only describes (friction
#                   item 218) - the branch is the value stage 3 republishes with --branch
#   rewrites.txt    the export mapping in full - every `REWRITES` row, in the order the exporter applies
#                   them, and every `RENAMES` row beside them - read out of `bin/export-public.py` at the
#                   private commit this packet's export was built from (friction item 218: PR #198's
#                   stage 1 hashed the published `with/` and `without/` policy.toml files, could not match
#                   them to the digests the pull request's own evidence cites, and returned FAIL on "a
#                   possible post-run alteration"; the verifier rebuilt the rewrite offline to reproduce
#                   the cited digests byte-exactly, which is the friction item 9 / friction item 119 cost
#                   paid a third time). The export itself is not published, so the private checkout is the
#                   only source and the file names the commit and the sha256 it read; the text is written
#                   by bin/export-rewrites.py, and published.txt names the file rather than copying it
#   checksums.txt   the registry checksum for every pin this pull request changes in a changed
#                   lockfile, so a version-pin bump can be verified without leaving the packet (friction
#                   item 9); crates.io answers HTTP 403 to a request with no User-Agent, which is why
#                   the request is built in one place - bin/upstream-checksums.py - and not re-typed
#                   per session
#   tests.txt       every test file that names a path this pull request changes - the friction item 35
#                   rule, as a product instead of a prompt (friction item 125). The rule is "run every
#                   test file that names a changed path", looked up by file *name* and never by path,
#                   because a test holds `prs-needing-review.py` and not `bin/prs-needing-review.py`;
#                   it used to live only in two worker prompts, so every session re-derived it by hand
#                   and a reviewer told to stay inside the packet ran two of the six files that cover
#                   PR #132 - the one that fails on this host being one of the four it did not. The
#                   lookup is bin/packet-tests.py, and the file names the paths that have no test at all
#                   instead of leaving "nothing here" to be mistaken for "nothing to run"
#
# Completeness: the eleven names above are the packet, and the script holds them as a list now (friction
# item 185: PR #169's packet shipped nine of the ten it then had and exited 0 - the header, the skill and
# the test
# that compares those two documents agreed with each other and none of them looked at the directory, so
# the friction-35 lookup this packet exists to replace was hand-redone by every session after it, and the
# missing file was the one bin/packet-tests.py had already been asked to produce). A build that leaves one
# out is a failed build rather than a smaller packet, and the run ends by naming the gap:
#   review-packet: tmp/review-169 holds 9 of the 10 documented products, missing: tests.txt
# A packet already in --out that is being reused gets the three products a single command writes -
# checksums.txt and tests.txt, written by bin/upstream-checksums.py and bin/packet-tests.py from
# files.json, and rewrites.txt, written by bin/export-rewrites.py from the repository's exporter -
# filled in before the reuse is reported, because rebuilding is not the only answer to a
# file one command writes, and past 300 changed files rebuilding is no answer at all (friction item 60).
# The other eight come from the API and the clone, so a reuse names them missing instead of rebuilding a
# packet it has just called current. `--check` still writes nothing, and its exit code still answers only
# the freshness question (friction item 41). What would change the call: a per-product fallback for those
# eight - the way bin/upstream-checksums.py answers `unavailable` instead of going quiet - so a missing
# structure.txt could be rewritten from the clone instead of only reported.
#
# Usage: review-packet.sh --pr 12 --out tmp/review-12
#        review-packet.sh --pr 12 --out tmp/review-12 --check
#                   ask only whether the packet in --out still matches pull request 12 (friction item
#                   41) - and, since friction item 207, whether that pull request has since merged -
#                   and change nothing, instead of rebuilding a packet to find out
#        review-packet.sh --pr 12 --out tmp/review-12 --pull pr.json
#                   answer that question from a saved pull request payload instead of the API - the
#                   offline seam bin/packet-freshness.py documents, so a test (or a reviewer holding a
#                   fetched payload) can ask it without a token
#        review-packet.sh --pr 12 --out tmp/review-12 --no-fetch
#                   build without fetching the head into the public clone (friction item 101);
#                   structure.txt then falls back to the private checkout as it always did before

set -euo pipefail

# Which checkout this run describes: `$FLEET_FILTER_REPO` when a caller names one, otherwise the
# directory the script is standing in (friction item 169's rule, as implemented at
# bin/commit-lint.py:104 `resolve_repo` - a caller that knows what it is gating says so, and a script
# inside a checkout reports on that checkout rather than on whatever the environment points at).
REPO=${FLEET_FILTER_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}

# main_checkout ROOT - the primary checkout ROOT was linked from, or nothing when ROOT is not a linked
# worktree. `git worktree list --porcelain` names the main checkout first from any worktree of a
# repository; `rev-parse --git-common-dir` answers with a `.git` path and needs surgery. The same four
# lines as bin/check.sh:144, deliberately duplicated rather than sourced: bin/check.sh cannot be sourced
# without running the gate, and bin/repo-python.sh is the only other sourced helper and answers a
# different question (the interpreter). Duplication is the cheaper defect - the alternative is a shared
# library neither script can source without dragging the other one in.
main_checkout() {
    local root="$1" listing=""
    listing="$(git -C "$root" worktree list --porcelain 2>/dev/null)" || return 0
    printf '%s\n' "$listing" | sed -n '1s/^worktree //p'
}

# The persistent clone of the *public* repository, resolved exactly the way bin/publish-if-drift.sh:16
# resolves it and the way docs/operations/RELEASE-LOOP.md:241 documents it. The packet needs the path
# because it is the only place on this host where a published commit object exists locally (friction
# item 4); the resolution has to be the same expression the publisher uses, or the packet points at a
# clone nobody keeps up to date.
CLONE=${FLEET_FILTER_CLONE:-$REPO/tmp/public-clone}
# friction item 170: that expression is right for a normal checkout and wrong for a linked worktree,
# because `tmp/` is gitignored (.gitignore:16) and so exists only in the *main* checkout - every path
# under it, the clone included, including in the `tmp/worktrees/<CVE>` and `tmp/lanes/<lane>` worktrees
# the workers create inside it. A lane that ran this script with `FLEET_FILTER_REPO` set to its own
# worktree - which is what friction item 169 forces once a worktree is to be reviewed instead of main -
# therefore got `.../tmp/worktrees/CVE-x/tmp/public-clone`, a path that has never existed on this host;
# structure.txt fell back to the private checkout and tests/unit/test_review_packet.py::PacketShape::
# test_commits_txt_accounts_for_every_changed_path failed with "the published head <sha> names no
# private commit", because the clone the packet named could not read the head it described. The fix
# corrects only the *derived* default - a value the caller actually set with $FLEET_FILTER_CLONE is
# never second-guessed, the same way bin/commit-lint.py:104 lets `--repo` outrank the tree - and it
# moves only when the repository it belongs to has a clone at all, so a scratch checkout with no clone
# still gets the "absent - create it with: git clone ..." answer rather than an invented path (friction
# item 28). What would change the call: a host that keeps a separate public clone per checkout would want
# the old `$REPO`-relative answer back, and the answer there is to set $FLEET_FILTER_CLONE per checkout.
#
# `[ -e "$REPO/.git" ]` is the guard that keeps the correction honest, and it is the same test
# `refresh_public_clone` below applies to the clone for the same reason: git walks *up* from any
# directory to the repository that owns it, so asking `worktree list` inside a plain directory - a
# `stub_repo_root` fixture, a directory someone handed to `--repo`, a scratch directory under a real
# checkout - answers with that enclosing repository and would move the clone on a checkout that is not a
# worktree at all. A directory that holds neither a `.git` directory nor a `.git` file is not a checkout,
# so its derived path stands (bin/commit-lint.py:104's `is_checkout` is the same test on the python side).
if [ -z "${FLEET_FILTER_CLONE:-}" ] && [ -e "$REPO/.git" ]; then
    main=$(main_checkout "$REPO") || main=""
    if [ -n "$main" ] && [ "$main" != "$REPO" ] && [ ! -e "$CLONE/.git" ] \
            && [ -e "$main/tmp/public-clone/.git" ]; then
        CLONE="$main/tmp/public-clone"
    fi
fi

# The products `--out` is supposed to hold, declared as one list (friction item 185).
#
# Before this the ten names lived in two documents and ten write sites, which is how a build of PR #169
# ended up holding nine files with exit status 0: the packet-tests.py call further down ran, could not
# answer, printed its complaint and wrote nothing, while the header, the skill and the test that pins the
# header against the skill agreed with each other without ever looking at the directory - friction item
# 35's shape, a check that reads one artefact and vouches for the rest. `report_products` now compares
# this list against the directory on every path that ends a run, and `write_derived_products` fills in the
# two products whose input is the packet itself before a packet is called reused.
#
# Declared rather than parsed back out of the header comment for the reason `meta.json`'s fields are
# listed in backticks instead of described (friction item 129): a name a test can read is a name a test
# can hold the writer to, and this repository already prefers repeating a small expression in the form
# each caller needs (bin/commit-lint.py:104, bin/check.sh:144) over inventing a library neither can
# source. tests/unit/test_review_packet.py::ScriptDocumented pins this list against the header entry and
# against the write sites in both directions, so a product can no longer be added, renamed or dropped in
# one place only.
PRODUCTS=(diff.patch commits.txt commits.json files.txt files.json meta.json structure.txt
          published.txt checksums.txt tests.txt rewrites.txt)

# missing_products DIR - every documented product DIR does not hold, or holds empty, one per line. An
# empty file counts as absent: bin/packet-tests.py and bin/upstream-checksums.py write a report or
# nothing, so a zero-byte product is a step that ran and answered nothing (friction item 33).
missing_products() {
    local name
    for name in "${PRODUCTS[@]}"; do
        if [ ! -s "$1/$name" ]; then
            printf '%s\n' "$name"
        fi
    done
}

# report_products DIR - one line saying whether DIR holds the list above, and the exit status that goes
# with it: 0 when nothing is missing, 1 when something is, so no caller has to read the line to find out.
# Every path that ends a run prints it; `--check` is the one answer that does not, because its output and
# its exit code are the freshness answer and nothing else (friction item 41).
report_products() {
    local dir="$1" present=0 missing="" name
    for name in "${PRODUCTS[@]}"; do
        if [ -s "$dir/$name" ]; then
            present=$((present + 1))
        else
            missing="$missing $name"
        fi
    done
    if [ -n "$missing" ]; then
        printf 'review-packet: %s holds %s of the %s documented products, missing:%s\n' \
               "$dir" "$present" "${#PRODUCTS[@]}" "$missing"
        return 1
    fi
    printf 'review-packet: %s holds all %s documented products\n' "$dir" "${#PRODUCTS[@]}"
    return 0
}

# write_derived_products DIR [FORCE] - the three products one command writes. Two of them take their
# input from the packet itself: checksums.txt (bin/upstream-checksums.py) and tests.txt
# (bin/packet-tests.py), each of which takes `--packet DIR --out DIR/<name>` and reads DIR/files.json.
# The third, rewrites.txt (bin/export-rewrites.py, friction item 218), takes its input from the
# repository's exporter rather than from the packet, and it is here rather than in the python block for
# the same reason the other two are: a product written by one callable command can be filled in on every
# path that ends a run - reuse included - while a product written inside the build heredoc can only ever
# appear on a full rebuild, which is how friction item 185's missing tests.txt stayed missing on a packet
# everybody called current. All three need no API call and no rebuild.
# The build calls this with FORCE - its files.json is new, so all three answers are new - and a reuse
# calls it without FORCE, which fills only what is missing (friction item 185: the missing
# tests.txt cost every later session the hand-run grep the packet exists to answer, and this is that grep
# as a call). The extraction is also the friction item 12 rule applied to the script: one answer, one
# expression, and no way for the build and the reuse to disagree about how a product is produced.
#
# Neither step may cost the packet it is writing into, exactly as before the extraction. For each one:
# exit 0 is silent; exit 1 is a finding about the content ("a pin disagrees with the registry", "a
# changed code path has no test naming it") and is printed where findings are printed; any other exit is
# "the helper could not answer" (friction item 33), also printed and also not fatal - `report_products`
# is what turns a missing product into a loud result.
write_derived_products() {
    local dir="$1" force="${2:-}" status=0 summary=""

    # Upstream checksums for every lockfile the pull request changes (friction item 9): the one hard check
    # on a version-pin bump, put into the packet so a reviewer neither leaves it to run the query nor
    # rediscovers that crates.io answers HTTP 403 to a request with no User-Agent. The request, the scope
    # (only the pins this diff changes), the exit codes and the wording all live in
    # bin/upstream-checksums.py; a mismatch is a finding and an unreachable registry is an outage, and
    # neither is a reason to lose the products already written.
    if [ -n "$force" ] || [ ! -s "$dir/checksums.txt" ]; then
        status=0
        summary=$(python3 "$REPO/bin/upstream-checksums.py" --packet "$dir" --repo "$REPO" \
                      --out "$dir/checksums.txt" 2>&1) || status=$?
        case "$status" in
            0) : ;;
            1) printf 'review-packet: %s\n' "$summary" >&2 ;;
            *) printf 'review-packet: upstream checksums could not be checked (exit %s): %s\n' \
                  "$status" "${summary:-no output}" >&2 ;;
        esac
    fi

    # The tests this pull request obliges a reviewer to run (friction items 35 and 125): the rule - every
    # test file that names a changed path, looked up by file name and never by path - used to live in two
    # worker prompts, so every session re-derived it by hand and the reviewer it was written for, a stage 1
    # reviewer confined to the packet, ran two of the six files that cover PR #132. A rule a reviewer has
    # to leave the packet to apply is a rule the packet does not have.
    if [ -n "$force" ] || [ ! -s "$dir/tests.txt" ]; then
        status=0
        summary=$(python3 "$REPO/bin/packet-tests.py" --packet "$dir" --repo "$REPO" \
                      --out "$dir/tests.txt" 2>&1) || status=$?
        case "$status" in
            0) : ;;
            1) printf 'review-packet: %s\n' "$summary" >&2 ;;
            *) printf 'review-packet: the test lookup could not answer (exit %s): %s\n' \
                  "$status" "${summary:-no output}" >&2 ;;
        esac
    fi

    # The export's rewrite table (friction item 218): the rules that turn a private file into a published
    # one, so a published digest the reviewer cannot match to a private one is settled from the packet
    # instead of by an offline reconstruction. bin/export-rewrites.py is the one place the table is read
    # from, and the file it writes names which copy of bin/export-public.py it read (the exported commit
    # when one can be named, the working tree otherwise) for the same reason commits.txt names its
    # commit - friction item 102. The script answers 0 or 2 only: a table is a fact, not a finding, so
    # there is no exit 1 branch to write here.
    if [ -n "$force" ] || [ ! -s "$dir/rewrites.txt" ]; then
        status=0
        summary=$(python3 "$REPO/bin/export-rewrites.py" --packet "$dir" --repo "$REPO" \
                      --out "$dir/rewrites.txt" 2>&1) || status=$?
        case "$status" in
            0) : ;;
            *) printf 'review-packet: the export rewrite table could not be written (exit %s): %s\n' \
                  "$status" "${summary:-no output}" >&2 ;;
        esac
    fi
    return 0
}

PR=""
OUT=""
CHECK=0
PULL=""
FETCH=1

die() { echo "review-packet: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --pr) PR=${2:?--pr needs a number}; shift 2 ;;
        --out) OUT=${2:?--out needs a directory}; shift 2 ;;
        --check) CHECK=1; shift ;;
        # The offline answer to the freshness question, passed straight to bin/packet-freshness.py.
        # Without it the question can only be asked of the live API, and nothing outside this script -
        # a test, or a reviewer holding a fetched payload - can check a cached packet at all.
        --pull) PULL=${2:?--pull needs a file}; shift 2 ;;
        # Opt out of the public-clone refresh (friction item 101) for a run that must not touch the clone
        # the publisher keeps; without it a build fetches the head, and only the head, into that clone.
        --no-fetch) FETCH=0; shift ;;
        # The whole comment block, from the title line to the blank line that closes it: a fixed line
        # range (`3,16p`) silently truncated the help the moment the header grew, which is how the
        # header still advertised four files after the packet had grown to eight.
        --help|-h) sed -n '2,/^[[:space:]]*$/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done
# --check answers one question about a packet that already exists and writes nothing, and the build path
# below asks the same question before it decides whether to rebuild (friction item 64). One argv, built
# here, is what keeps the flag and the rule from answering it two different ways - the rule friction
# item 12 recorded after a script printed one value and computed another. The answer comes from
# bin/packet-freshness.py, the module that stamps the packet when it is built and the module the tests
# run. Asking without rebuilding matters on its own too: a build starts with a diff fetch, which fails
# outright on a pull request over 300 files (friction item 60), so the question used to cost a rebuild.
[ -n "$OUT" ] || die "--out is required"
question=(--packet "$OUT")
[ -n "$PR" ] && question+=(--pr "$PR")        # omit it and the packet's own `number` is used
[ -n "$PULL" ] && question+=(--pull "$PULL")  # the saved answer; without it, the live API is asked
ask_freshness() { python3 "$REPO/bin/packet-freshness.py" --repo "$REPO" "${question[@]}"; }

if [ "$CHECK" = "1" ]; then
    status=0
    ask_freshness || status=$?
    exit "$status"
fi

# Only --check can read the number out of the packet, so this sits after it and not before it.
[ -n "$PR" ] || die "--pr is required"

# BASE_REF - the branch whose tip the packet records as `base_tip`, needed by the fetch below and nothing
# else (friction item 181). `main` unless a --pull payload names a different ref, read through
# bin/packet-freshness.py's own base_ref() rather than re-typed here: the rule for a `base` that may be a
# string or an object is the friction item 12 kind of thing that goes wrong when it is written twice, and
# the module is the one implementation. A live build has no payload in hand at this point, and `main` is
# not a guess about this project - bin/recut-pr.py:210 posts `"base": "main"` for every re-cut and
# bin/publish-review.py:506 calls any other base a stale one. The value that goes *into* meta.json is
# fetched from the API by the builder below, so this only decides which branch the *clone* is refreshed
# from, and an unreadable payload falls back to `main` instead of failing the build over a ref name.
BASE_REF="main"
if [ -n "$PULL" ]; then
    BASE_REF=$(python3 -c 'import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("packet_freshness", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
sys.stdout.write(module.base_ref(json.load(open(sys.argv[2]))) or "")' \
        "$REPO/bin/packet-freshness.py" "$PULL" 2>/dev/null) || BASE_REF=""
    [ -n "$BASE_REF" ] || BASE_REF="main"  # a payload that spells `base` as a bare sha names no ref
fi

# Fetch the pull request's own head commit into the persistent public clone (friction item 101), so the
# outline the builder writes below can be cut from the published blob instead of from whatever the
# private checkout happens to hold. Three outcomes, one of which is the only one the script can control:
#
#   * clone present, fetch works   -> the head is an object in the clone; say which sha it now points at;
#   * clone absent                 -> report it and keep going (creating a clone is bin/publish-if-drift.sh's
#                                     job and $FLEET_FILTER_CLONE's documented meaning - turning a packet
#                                     build into a full clone of the public repository is a different
#                                     change, and published.txt already prints the command that makes one);
#   * fetch fails                  -> print git's complaint and keep going.
#
# The second half of friction item 101's cost was that the packet named the raw URL that serves the
# content and then described a different tree, so the rule the fetch replaces is "the packet may only
# claim the published head if it fetched the published head". `--no-fetch` opts out; a failure never
# aborts the build, because a structure.txt labelled `private checkout <sha>` still answers the other
# questions in the packet and an aborting build answers none of them.
#
# The fetch names `origin`, not the https URL published.txt quotes: whatever remote the operator
# configured for that clone is the remote that keeps it current, and the packet reads the clone rather
# than second-guessing which URL it was cloned from. A ref fetch (refs/pull/$PR/head) adds objects and
# FETCH_HEAD; it moves no branch and touches no working tree, so it cannot disturb a publication in
# progress next door.

# fetch_ref REF [DESTINATION] CONSEQUENCE - ask origin for one ref, and report it either way in the one
# shape every fetch here is reported in. Factored out of the head-only fetch friction item 101 added at
# the moment friction item 181 added a second ref to fetch: two copies of "fetch it, flatten git's
# complaint, print one line" is the friction item 12 shape, and two refs reported in two different voices
# leave a caller unable to tell which one failed. `DESTINATION` is where the ref lands - empty means
# FETCH_HEAD only, which is what the head ref wants (friction item 101: the head must not move a branch);
# for the base it is `refs/remotes/origin/<base>`, so the clone's view of the branch is refreshed and its
# checked-out `main` is not. Always returns 0: a failed fetch is reported, it never aborts the build.
fetch_ref() {
    local ref="$1" destination="${2:-}" consequence="$3" spec="$1" status=0 detail=""
    # The `+` the header documents at :47 - and that tests/unit/test_review_packet.py quotes as the
    # call being made - is the half that makes the base fetch a force-update. Without it git refuses a
    # non-fast-forward, so a base branch that was force-pushed left refs/remotes/origin/<base> on the
    # old sha anyway: the symptom friction item 181 was filed over, now pinned (friction item 200).
    [ -n "$destination" ] && spec="+$ref:$destination"
    detail=$(git -C "$CLONE" fetch --quiet origin "$spec" 2>&1) || status=$?
    if [ "$status" != "0" ]; then
        # git answers a failed fetch with several lines; flattening keeps the one-line-per-decision shape
        # the rest of the script's reporting has, instead of dropping a stack of git text mid-log.
        printf 'review-packet: could not fetch %s from origin into %s: %s - %s\n' \
               "$ref" "$CLONE" "$(printf '%s' "${detail:-git fetch exited $status}" | tr -s '[:space:]' ' ')" \
               "$consequence" >&2
        return 0
    fi
    printf 'review-packet: refreshed %s: %s is now an object there (%s)\n' "$CLONE" \
           "$(git -C "$CLONE" rev-parse FETCH_HEAD 2>/dev/null || echo 'unknown sha')" \
           "${destination:-$ref}"
}

refresh_public_clone() {
    # `.git` is the test, not `git rev-parse --git-dir`: git walks *up* from a directory to find the
    # enclosing repository, so any path inside a working tree answers "yes" and the private checkout's own
    # probe (git_probe below) would vouch for a directory that only looks like a clone.
    if [ ! -e "$CLONE/.git" ]; then
        printf 'review-packet: no git repository at %s, nothing to fetch into - structure.txt will fall back to the private checkout\n' "$CLONE" >&2
        return 0
    fi
    # The head the packet describes (friction item 101) and the branch whose tip it records
    # (friction item 181), one fetch each; the header's Refresh: paragraph is why they cannot share one.
    fetch_ref "refs/pull/${PR}/head" "" "structure.txt may fall back to the private checkout"
    fetch_ref "refs/heads/$BASE_REF" "refs/remotes/origin/$BASE_REF" \
              "the clone keeps its old origin/$BASE_REF, the value friction item 181 was filed over"
    return 0
}

# A packet already in --out is a claim, not a fact (friction item 64): reuse it only if it can prove it
# still describes this pull request, and say which half of the rule ran either way. The conservative
# direction is the rebuild - "stale" and "unknown" both rebuild - and a packet is left standing only when
# the freshness module answers FRESH, or answers STALE_BASE, which proves the stamp describes this pull
# request and names bin/recut-pr.py as the fix rather than this build (friction item 166). Rebuilding
# is what this script did unconditionally before the reuse rule existed, so nothing is lost except the
# case the rule was written to save. What would change the call: a --force flag that rebuilds a fresh
# packet anyway, worth adding the first time
# someone needs a packet re-cut for a reason freshness cannot see (a rebuilt clone, a changed exporter).
#
# The fourth answer, MERGED (friction item 207): a pull request that has merged answers 0 with the word
# MERGED, because "it is finished" and "it is current" are both cases in which this build has nothing to
# do - the same shared 0 `bin/publish-review.py` uses to answer "already merged" (friction item 130). The
# status word is read off the line `render()` prints, which tests/unit/test_packet_freshness.py pins for
# every status, so the branch is on a token and not on prose; without it a merged pull request fell into
# the FRESH branch and was reported as "current, reusing it", which is the half of the report the module
# fixed and the half this line exists to say differently.
if [ -f "$OUT/meta.json" ]; then
    status=0
    verdict=$(ask_freshness 2>&1) || status=$?
    answer=$(printf '%s\n' "$verdict" | head -n 1)             # "pull request 83: FRESH", or the error
    reasons=$(printf '%s\n' "$verdict" | tail -n +2 | sed 's/^/  /')   # one line per way it differs
    word=${answer##*: }              # the status token render() puts after "pull request 83: "
    # Merged wins the 0 before FRESH does: rebuilding cannot unfinalise it and bin/recut-pr.py - the fix
    # every earlier answer pointed at - has nothing left to re-cut.
    if [ "$status" = "0" ] && [ "$word" = "MERGED" ] && [ -s "$OUT/diff.patch" ]; then
        printf 'review-packet: %s - %s is left as it is, the pull request has merged and there is nothing to rebuild or re-cut\n' \
               "$answer" "$OUT"
        write_derived_products "$OUT"
        report_products "$OUT" || :
        exit 0
    fi
    # FRESH proves the stamp describes this pull request; it says nothing about whether the packet is
    # still whole. meta.json is the last product written, so a build killed after the stamp - or a
    # directory someone emptied by hand - is stamped, describes the right pull request, and has no
    # diff.patch to review. Reading that as "current" hands a reviewer an empty packet and pins a verdict
    # to it, so the reuse also asks for the file the verdict is about (friction item 35's shape: a check
    # that passes because it looks at one file instead of at everything it claims to cover).
    if [ "$status" = "0" ] && [ -s "$OUT/diff.patch" ]; then
        echo "review-packet: $answer - $OUT is current, reusing it without a rebuild"
        # Friction item 185: the diff.patch test above is the same shape as the defect it was written
        # over - one file vouching for nine. Fill in the two products this directory can answer for
        # itself, then say what it holds, so a reused packet is never silently a partial one.
        write_derived_products "$OUT"
        report_products "$OUT" || :
        exit 0
    fi
    # 3 is `stale_base` (friction item 166): the stamp still describes the pull request's head and only its
    # base moved, or GitHub calls the pull request `behind`/`dirty`. The packet's content is exactly what
    # bin/recut-pr.py will move onto current main, so rebuilding it refreshes nothing - and past 300
    # changed files the rebuild this used to trigger fails outright (friction item 60), which left a
    # session with a packet it could not refresh and no way to tell that refreshing was never the fix.
    # The same non-empty-diff.patch condition as the FRESH branch applies: the stamp says nothing about the
    # rest of the directory (friction item 35).
    if [ "$status" = "3" ] && [ -s "$OUT/diff.patch" ]; then
        printf 'review-packet: %s - %s is reused, the fix is bin/recut-pr.py and not a rebuild\n' \
               "$answer" "$OUT"
        write_derived_products "$OUT"
        report_products "$OUT" || :
        exit 0
    fi
    if [ "$status" = "0" ]; then
        printf 'review-packet: %s - %s/diff.patch is missing or empty, rebuilding %s\n' \
               "$answer" "$OUT" "$OUT" >&2
    elif [ -n "$reasons" ]; then
        printf 'review-packet: %s - rebuilding %s:\n%s\n' "$answer" "$OUT" "$reasons" >&2
    else
        printf 'review-packet: %s - rebuilding %s\n' "$answer" "$OUT" >&2
    fi
elif [ -d "$OUT" ]; then
    # The third answer, and the one friction item 101 could not find in the output: a directory with no
    # stamp was the only case that printed nothing before building, so "built now" and "rebuilt" were
    # only distinguishable by opening meta.json.
    printf 'review-packet: %s holds no meta.json stamp, building it\n' "$OUT"
else
    printf 'review-packet: %s does not exist yet, building it\n' "$OUT"
fi

# The refresh runs here, after the decision above: a packet that was reused has already exited, and
# fetching into the clone for a packet that is about to be rewritten is the cost friction item 101
# agreed to pay.
if [ "$FETCH" = "1" ]; then
    refresh_public_clone
fi

mkdir -p "$OUT"

# The diff goes into a temporary file first, and the packet is what headers it (friction item 80).
#
# Before: `python3 bin/publish-review.py --pr N --show-diff > "$OUT/diff.patch"`, whose output `print`
# had padded with a newline, and whose provenance the file never stated - so a reviewer holding
# tmp/review-101/diff.patch could not reproduce it from the command that produced it (63 lines, 62 in the
# diff) and could not reproduce it from `git diff` either (GitHub's rendering of a hunk heading is not
# git's), and spent the first calls of the review finding that out. The bytes now come from one command,
# are written by that command's own stdout into a file the packet then copies under a header that names
# the command and hashes the bytes below it, and `bin/publish-review.py` no longer adds a newline of its
# own. The header is a comment, so `git apply` and `bin/upstream-checksums.py` read the patch unchanged.
#
# The temporary file is not ceremony: hashing the patch means having the patch before the file that
# contains the hash, and `$(...)` would strip the trailing newline the hash is over. The diff's own
# failure still ends the build with the same message it always did, and leaves no half-written
# diff.patch behind for the next `--check` to mistake for a packet.
patch_body=$(mktemp) || die "could not create a temporary file for the diff"
if ! python3 "$REPO/bin/publish-review.py" --pr "$PR" --show-diff >"$patch_body"; then
    rm -f "$patch_body"
    die "could not fetch the diff"
fi
[ -s "$patch_body" ] || { rm -f "$patch_body"; die "the diff is empty"; }

# ...and the bytes are put through bin/diff-index.py before the header is written (friction item 123).
# GitHub's patch spells `.published-tree` as `index 3cefac4a..7e13bbc6` while `git diff` for the same
# pair spells the same two blobs `index 3cefac4..7e13bbc`: the width git abbreviates to is a function
# of how many objects a repository holds, so GitHub's 8 and this host's 7 were always going to disagree,
# and a reviewer who compared the packet against git - the comparison published.txt invites - got a
# mismatch on every single file line and had to re-read the file to find the content identical. The
# script now expands every name it can resolve in $CLONE to the 40 characters `git diff --full-index`
# prints, and the header line below quotes its answer, so "normalised" and "partially normalised, four
# names the clone could not resolve" are distinguishable without opening git.
#
# The call is not allowed to cost the packet: exit 0 (everything spelled out) and exit 1 (some names
# left as written) are both usable, and any other exit leaves the fetched bytes in place and says the
# helper failed - the same rule the checksum step below follows, and friction item 33's rule that "I
# could not look" is a different answer from "it is fine".
index_status=0
index_note=$(python3 "$REPO/bin/diff-index.py" --patch "$patch_body" --repo "$CLONE" 2>&1) \
    || index_status=$?
case "$index_status" in
    # 0 and 1 are both answers about this patch: "everything expanded" and "expanded what it could". The
    # line it printed says which, so the packet does not have to be rebuilt to find out.
    0|1) index_note=$(printf '%s' "${index_note:-}" | tr -s '[:space:]' ' ') ;;
    # Anything else is "the helper could not answer" (friction item 33), and the patch keeps the bytes the
    # generator printed. Flattened the way `refresh_public_clone` flattens git's complaint, because a
    # multi-line answer would add a line above the hash line and move the hash.
    *) index_note=$(printf 'not normalised, bin/diff-index.py exited %s: %s' "$index_status" \
                           "${index_note:-no output}" | tr -s '[:space:]' ' ') ;;
esac
[ -n "$index_note" ] || index_note="bin/diff-index.py printed nothing"
generator="python3 $REPO/bin/publish-review.py --pr $PR --show-diff"
{
    printf '# review-packet: the diff of pull request %s\n' "$PR"
    printf '# generated by: %s\n' "$generator"
    printf "# GitHub renders this patch, so the heading after \"@@ ... @@\" is GitHub's, not git's "\
"(friction item 80)\n"
    printf '# index lines: %s (friction item 123)\n' "$index_note"
    printf '# sha256 of everything below this line: %s\n' "$(sha256sum <"$patch_body" | cut -d' ' -f1)"
    cat "$patch_body"
} >"$OUT/diff.patch"
rm -f "$patch_body"

TOKEN=$("$REPO/bin/github-token.py") || die "could not mint a GitHub token"
# The token reaches curl through a config file descriptor rather than argv: `ps` is readable by every
# process this account runs, including the agent sessions and the lab.
api() { printf 'header = "Authorization: Bearer %s"\nheader = "Accept: application/vnd.github+json"\n' \
        "${TOKEN}" | curl -sS --config - \
        "https://api.github.com/repos/17-of-12/fleet-filter/$1"; }

api "pulls/${PR}" > "$OUT/meta.json"

TOKEN="$TOKEN" PUBLIC_CLONE="$CLONE" python3 - "$OUT" "$REPO" <<'PY'
"""Write files.txt, commits.txt and the summary meta.json for one pull request.

Two defects this replaces, both of which quietly gutted the git record:

* `files?per_page=100` was a single call, and the API caps a page at 100 entries. PR 13 reports 105
  changed files and the packet listed 100, so the file a reviewer is looking for can be the one that
  is missing from the list they were handed. Every page is fetched now; files.json is the full list.
* commits.txt came from `git log origin/main..HEAD` in the private repository - and
  `bin/release-cve.sh` merges the branch into main *before* the release branch is cut, so that range
  is empty by the time a packet exists. PR 12 and PR 13 both shipped a 0-byte commits.txt, and "does
  each commit message match what it touches" cannot be answered from an empty file. The commits the
  pull request itself contains are the record of what a merge brings in, so they come from the API;
  the private commits behind the export are appended by the shell below through
  bin/private-commits.py, which names them from this very file list instead of naming HEAD and
  leaving seven of eight paths unexplained (friction item 34).
"""
import ast
import importlib.util
import json
import os
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

out, repo, token = Path(sys.argv[1]), Path(sys.argv[2]), os.environ["TOKEN"]
public_clone = os.environ.get("PUBLIC_CLONE", "")
meta = json.loads((out / "meta.json").read_text())


def load_bin_module(filename):
    """Import a sibling script from bin/, which is not a package and whose file names carry hyphens.

    Imported rather than repeated: the age fields below are computed by bin/packet-freshness.py, the
    same module `review-packet.sh --check` runs and the same module the tests run. A second copy of the
    expression in this heredoc is how friction item 12 and friction item 45 both shipped - a value the
    script printed and the value the code computed were different things.
    """
    path = os.path.join(repo, "bin", filename)
    key = "fleet_filter_" + filename.replace(".py", "").replace("-", "_")
    if key in sys.modules:
        return sys.modules[key]
    spec = importlib.util.spec_from_file_location(key, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[key] = module
    spec.loader.exec_module(module)
    return module


freshness = load_bin_module("packet-freshness.py")


def rename_table():
    """{private path: published path} when an exporter is there to be asked; None when it is not.

    Friction item 141. A review of PR 142 took a path out of a commit message, looked for it in the
    published tree, found nothing, and spent a stage-2 pass on it - the export publishes that file
    under a different name, and published.txt had explained every difference between the two trees as
    a body rewrite plus a policy re-render, so a *renamed* path read as a *missing* one.

    The table is read out of bin/export-public.py rather than typed into this heredoc, which is the
    reason `load_bin_module` exists at all (friction item 12): a second copy of an export rule goes
    stale and the copy is what a reader trusts. `bin/private-commits.py:export_rules()` asks the same
    question the same way for exclusions. Three states, three answers, and the line published.txt
    prints beside the rows says which one it was: absent (None - the public tree ships no copy of it,
    and a stub repository may have none), present but unloadable ({}), present with an empty table
    ({}). The first version answered {} for all three and printed "no bin/export-public.py beside
    this script" for all three, so a *present* exporter got reported as a missing one - the same
    mistake friction item 141 filed against PR 142, turned back on its own fix: the file may state
    only what it measured.
    """
    if not os.path.isfile(os.path.join(repo, "bin", "export-public.py")):
        return None  # absent: the one thing the script can say without reading anything else
    try:
        return dict(load_bin_module("export-public.py").RENAMES)
    except Exception:  # noqa - present but unloadable is an answer, not a reason to lose the packet
        return {}


renames = rename_table()


def get(path):
    """One API call, parsed."""
    request = urllib.request.Request(
        "https://api.github.com" + path,
        headers={"Authorization": "Bearer " + token,
                 "Accept": "application/vnd.github+json", "User-Agent": "review-packet"})
    return json.load(urllib.request.urlopen(request, timeout=30))


def get_all(path, per_page=100):
    """Every page of a collection endpoint; one call returns at most per_page entries."""
    found, page = [], 1
    while True:
        sep = "&" if "?" in path else "?"
        chunk = get("%s%sper_page=%d&page=%d" % (path, sep, per_page, page))
        found.extend(chunk)
        if len(chunk) < per_page:
            return found
        page += 1


def branch_position(base_sha, head_sha):
    """(ahead, behind, why_not): how far the head sits ahead of, and behind, the recorded base.

    Friction item 129: the header advertised "ahead/behind counts" in meta.json and the writer emitted
    neither, so PR 137's packet could not answer the question a reviewer always asks second - is this
    head current, or is `mergeable_state: blocked` telling me the branch is behind - and the answer had
    to be measured by hand with `head^ == base` in the clone. `mergeable_state` names a state and never
    a reason; these two numbers are the reason half of the time.

    The pull request payload has no ahead_by/behind_by, so the numbers come from GitHub's compare
    endpoint for the same two commits the packet records. `base...head` is the three-dot form, so
    `ahead` counts what the head has beyond the merge base and `behind` what the base has beyond it -
    which makes "the head sits on current main" exactly `behind == 0` only when the recorded base is
    main, and only as of the moment the packet was built, because main moving on does not move
    `behind`; that is the same thing the reviewer proved with git, for that head at that moment.

    The call never costs the packet: any failure leaves both counts null and returns the reason as
    `why_not`, which the summary writes out as `compare_error`, because "I could not look" and "it is
    zero" are different answers (friction item 33).
    """
    try:
        comparison = get("/repos/17-of-12/fleet-filter/compare/%s...%s" % (base_sha, head_sha))
    except Exception as error:  # noqa - every failure is an answer, not a reason to lose the packet
        return None, None, "compare %s...%s could not be read: %s" % (
            base_sha[:12], head_sha[:12], error)
    ahead, behind = comparison.get("ahead_by"), comparison.get("behind_by")
    if ahead is None or behind is None:
        return None, None, "compare %s...%s answered no ahead_by/behind_by" % (
            base_sha[:12], head_sha[:12])
    return ahead, behind, None


files = get_all("/repos/17-of-12/fleet-filter/pulls/%d/files" % meta["number"])
commits = get_all("/repos/17-of-12/fleet-filter/pulls/%d/commits" % meta["number"])

(out / "files.json").write_text(json.dumps(files, indent=1) + "\n")
(out / "files.txt").write_text("\n".join(
    "%6d %6d  %s" % (f["additions"], f["deletions"], f["filename"]) for f in files) + "\n")
(out / "commits.json").write_text(json.dumps(
    [{"sha": c["sha"], "author": c["commit"]["author"]["name"],
      "message": c["commit"]["message"]} for c in commits], indent=1) + "\n")

lines = ["# commits in 17-of-12/fleet-filter#%d - what the merge brings in" % meta["number"]]
for commit in commits:
    subject = commit["commit"]["message"].splitlines()[0]
    lines.append("%s %s: %s" % (commit["sha"][:8], commit["commit"]["author"]["name"], subject))
    body = "\n".join(commit["commit"]["message"].splitlines()[1:]).strip()
    if body:
        lines.extend("  " + line if line else "" for line in body.splitlines())
(out / "commits.txt").write_text("\n".join(lines) + "\n")

# The head commit and the local copy of the published tree are resolved *before* the outline, not after
# it: which content a changed file has is a question about the pull request's head, and the outline has
# to ask it before it can lay out a single file (friction item 48).
#
# The pull request's head commit does not exist in the private checkout - a release branch is exported,
# not merged - so a reviewer that wants to hash a file "as published" has to fetch it. Say so, with the
# command, instead of leaving the reviewer to discover it (friction item 4).
#
# The *branch name* belongs in this file too, and its absence was a second defect (friction item 28):
# the export is pushed to a `release/...` branch that exists only on the public remote, so the private
# checkout - whose `origin` lists nothing but `refs/heads/main` - cannot name it, and stage 3 needs
# exactly that string for `bin/publish-public.sh --branch` / `bin/publish-open-pr.py --branch`. A
# session reviewing PR 77 had to query the API to learn the head branch was `release/drift-20261204`;
# the packet carried the sha and not the branch, so the git record was only half usable.
head = meta["head"]["sha"]
head_ref = (meta["head"].get("ref") or "").strip()
public_url = "https://github.com/17-of-12/fleet-filter.git"
# Where the head sits relative to the base (friction item 129) - asked here, next to the two commits it
# is measured between, and written into the summary below.
ahead, behind, compare_error = branch_position(meta["base"]["sha"], head)
# The base branch's *current* tip, the other value a freshness check compares (friction item 181): asked
# through bin/packet-freshness.py's own `fetch_base_tip()`, the same call `--check` answers with, so the
# number the reason sentence prints ("the packet was built on X, main is now Y") is the number the packet
# carries instead of one the reviewer has to go and measure again - PR #166's stage 2 re-measured it from
# a clone sitting at neither value and reported 555/556 files where the count was 556/556. "" when the ref
# cannot be read, the way `compare_error` above says why `ahead` and `behind` are null.
base_tip = freshness.fetch_base_tip(meta, token)[0] or ""


def git_probe(cwd, *args):
    """Run git somewhere and return (ok, first line). No repo, no git, no object: one answer.

    The packet's question is always "can I read this here, yes or no", so every failure of the probe is
    reported as "no" rather than raised: a packet that stops because a scratch clone is missing is worse
    than one that says the clone is missing.
    """
    try:
        done = subprocess.run(["git", "-C", cwd, *args], capture_output=True, text=True)
    except OSError:
        return False, ""
    lines = done.stdout.strip().splitlines()
    return done.returncode == 0, (lines[0] if lines else "")


def blob(cwd, revision, name):
    """The content `revision` holds for `name` in the repository at `cwd`; None when git has none.

    A commit's copy and the working file are two different things, and the one under review is the
    commit's (friction item 48) - which is why the outline asks git for the bytes instead of opening
    whichever file happens to be on disk.

    `errors="replace"` is not cosmetic. A blob that is not valid UTF-8 - a vendor tarball, an image -
    makes `text=True` raise UnicodeDecodeError, which `except OSError` does not catch, so a single
    binary path in a release would abort the build after files.txt and before structure.txt; the
    `path.read_text(errors="replace")` this function replaced could not raise (PR 91, finding 1).
    """
    try:
        done = subprocess.run(["git", "-C", cwd, "show", "%s:%s" % (revision, name)],
                              capture_output=True, text=True, errors="replace")
    except OSError:
        return None
    return None if done.returncode != 0 else done.stdout


# The third way to read a published file, and the one friction item 4 actually asked for: the public
# tree is cloned on this host at $FLEET_FILTER_CLONE, so hashing a file "as published" needs no token
# and no network. The first version of this file named the fetch and the raw URL only, which left the
# reviewer who reported it still hunting for `tmp/public-clone`; and the answer is *probed*, not
# asserted - "the clone is older than this head" is a fact about this checkout, and a packet that
# guesses there gets the same wrong answer the guessed branch name got in friction item 28.
clone_ok, clone_head = git_probe(public_clone, "rev-parse", "HEAD")
head_in_clone, head_type = git_probe(public_clone, "cat-file", "-t", head)
if not clone_ok:
    clone_note = "absent - no repository at this path; create it with: git clone --quiet %s %s" % (
        public_url, public_clone)
elif head_in_clone:
    clone_note = "head %s is here (object type: %s); the clone's own head is %s" % (
        head[:12], head_type, clone_head[:12] if clone_head else "?")
else:
    clone_note = ("this head is NOT in the clone (clone head %s): the clone predates this head, refresh "
                  "it with: git -C %s fetch --quiet %s %s"
                  % (clone_head[:12] if clone_head else "?", public_clone, public_url,
                     head_ref or head))

# The private checkout's own commit. The packet named the published head and the public clone and never
# the tree it read its fallbacks from, and that was the second half of friction item 48: PR 81's packet
# was built while the private HEAD was dbfb97d, the pull request's head was an export of an older tree,
# and the private HEAD moved to fa42f2d before that review ended - so the packet described a tree it
# could not name, and nothing in it could be checked against the tree it came from.
private_ok, private_rev = git_probe(repo, "rev-parse", "HEAD")
private_head = private_rev if private_ok else ""


def shell_header_lines(text):
    """The (line, text) pairs of a shell script's header block: the shebang and the comments above it.

    A shell script's header is documentation, not a comment: `bin/publish-public.sh` prints its own block
    with `--help`, and the end of that block is computed the same way - `HELP_LAST_LINE`
    (`bin/publish-public.sh:247`) is an awk that stops at the first line of code, which is where this
    stops too. `tests/unit/test_publish_public_push.py` reads that printed text rather than the file, so
    a header edit changes something the script advertises and its suite pins.

    Friction item 227 is why the outline asks for it. PR #204 changed four header lines of
    `bin/publish-public.sh` - eleven function rows in the entry's record, sixteen in the file as
    published, and no surviving packet to settle which that section showed (friction item 228) - and
    its section answered with `foo() {` rows and nothing else, so
    stage 1 and stage 2 both ran `git show <head>:bin/publish-public.sh` and then the script's `--help`
    - the crawling friction item 2 and friction item 31 say the packet exists to replace, paid for a
    file the packet already held.
    """
    rows = []
    for number, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            rows.append((number, line.rstrip()))  # a comment line, printed by `--help` too
        elif line.strip():
            break  # the first line of code ends the block; a blank line neither ends nor extends it
    return rows


def outline(name, text):
    """Top-level definitions with line numbers for the content `text` of `name`, or a document's headings.

    The content arrives as an argument instead of being read from a path (friction item 48): a release
    pull request's content is the published blob, and `path.read_text()` was the only thing the function
    needed from the path once the bytes could come from somewhere else. The name is still needed, because
    the outline follows the file type.
    """
    suffix = os.path.splitext(name)[1]
    if suffix == ".py":
        try:
            tree = ast.parse(text)
        except SyntaxError as problem:
            return ["(does not parse: %s)" % problem]
        rows = []
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                rows.append("%5d  %s %s" % (node.lineno, type(node).__name__.replace("Def", ""),
                                            node.name))
            elif isinstance(node, ast.If):
                test = ast.get_source_segment(text, node.test) or ""
                rows.append("%5d  if %s:" % (node.lineno, test))
        return rows or ["(no top-level definitions)"]
    if suffix in (".sh", ".bash"):
        # Functions alone answered a shell file until friction item 227; the header block is the other
        # half of what that section is asked about, so both are listed, in line order.
        rows = shell_header_lines(text)
        rows.extend((number, line.strip()) for number, line in enumerate(text.splitlines(), 1)
                    if re.match(r"^[A-Za-z_][\w-]*\s*\(\)\s*\{", line))
        rows.sort()
        return ["%5d  %s" % row for row in rows] or ["(no functions)"]
    if suffix == ".md":
        rows = ["%5d  %s" % (number, line)
                for number, line in enumerate(text.splitlines(), 1)
                if line.startswith("#")]
        return rows or ["(no headings)"]
    if suffix in (".toml", ".yaml", ".yml", ".json"):
        # A dependency bump is a table edit, so "where does this key sit" is answered by the keys - but
        # a key is spelled per format (`k = v` in TOML, `k: v` in YAML, `"k": v` in JSON), so the
        # pattern follows the suffix instead of assuming "=", which found no key in a YAML or JSON file
        # and, on `image: nginx=latest`, reported the bogus key "image: nginx".
        if suffix == ".toml":
            key_re = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*=")
        elif suffix in (".yaml", ".yml"):
            key_re = re.compile(r"^\s*(?:-\s+)?([A-Za-z0-9_.\-]+)\s*:")
        else:
            key_re = re.compile(r'^\s*"([^"]+)"\s*:')
        rows = ["%5d  %s" % (number, key_re.match(line).group(1))
                for number, line in enumerate(text.splitlines(), 1) if key_re.match(line)]
        return rows or ["(no keys)"]
    return ["(no outline for this file type)"]


def content_for(name):
    """(content, source) for one changed path: the published blob first, the private file as fallback.

    The order is the whole of friction item 48. PR 81's packet outlined the private tree, the pull
    request carried the export's copies of those same paths, 14 of its 18 differed, and every placement
    question still needed a hand-written `git show <head>:<path>` - an outline of the wrong tree costs
    the reviewer the thing the outline exists to save.

    The conservative half is that nothing is fetched *here*: the shell above fetched the head into the
    clone before this ran (`--no-fetch` opts out, and friction item 101 is why it exists), so the only
    way this sees a clone that cannot answer is a fetch that was skipped or failed - no clone, no
    network, a pull request with no `refs/pull/N/head`, `--no-fetch`. Then the section falls back to the
    private file and says so in words rather than quietly passing itself off as the published layout.
    That fallback is exactly what PR 121's packet was mistaken for: its clone sat at the pull request's
    base, both sections were labelled `private checkout 056a22ea`, and the pins they stated were the
    ones the reviewed head had already replaced - correct about the wrong tree, which is why the label
    has to stay honest even now that the fetch usually removes the need for it.
    """
    if head_in_clone:
        published_blob = blob(public_clone, head, name)
        if published_blob is not None:
            return published_blob, "published %s" % head[:12]
    path = repo / name
    if path.is_file():
        try:
            return path.read_text(errors="replace"), "private checkout %s" % (private_head[:12] or "?")
        except OSError:
            return None, "unreadable in the private checkout"
    return None, "absent from the published head and from the private checkout"


# A diff shows hunks; a finding about where a definition sits needs the file's shape, and a review filed
# exactly that as friction (item 2): it could see a class in a hunk, not that the class came after the
# `if __name__ == "__main__"` guard. The outline settles that from the packet - provided it outlines the
# content under review. Every section carries the `#   content:` line `content_for()` chose above, and
# `tests/unit/test_review_packet.py` re-derives it from git so a label that lies fails as loudly as a
# missing section.
sections = []
source_counts = {"published": 0, "private_checkout": 0, "unavailable": 0}
exported_only = []
for entry in files:
    name = entry["filename"]
    content, source = content_for(name)
    source_counts["published" if source.startswith("published") else
                  "private_checkout" if source.startswith("private") else "unavailable"] += 1
    sections.append("== %s" % name)
    sections.append("#   content: %s" % source)
    if content is not None and source.startswith("published") and not (repo / name).is_file():
        exported_only.append(name)
        sections.append("#   exported-only: no file at private HEAD; written or renamed by the "
                        "exporter; fix the exporter or its private input, not the published path")
    sections.extend(outline(name, content) if content is not None else ["(no content to outline)"])
    sections.append("")
structure_header = [
    "# outline of every changed file, as published in %s where that content can be read" % head[:12],
    "# a diff shows hunks; this answers \"where does this definition sit\"",
    "# %d section(s) from the published head, %d from the private checkout, %d from neither"
    % (source_counts["published"], source_counts["private_checkout"], source_counts["unavailable"]),
    "",
]
(out / "structure.txt").write_text("\n".join(structure_header + sections) + "\n")

# Everything a reviewer needs to get from "this packet" to "the bytes that are actually public": the
# head sha and its branch (friction items 4 and 28), the three read commands, the local clone that
# answers without a network, and - since friction item 119 - the rule that decides what a hash there
# means. A session reviewing PR 129 hashed the published copy of tests/unit/test_export_policy.py,
# got 1264f6a2d6ad, and could not match it to the private blob at HEAD (c01f7c74a0ec) or to the
# exported commit a437256 (5c1ff9ae0510). Every number was right and the conclusion - that the two
# trees disagreed - was wrong, because bin/export-public.py rewrites file bodies on the way out: the
# exact cost stage 2 exists to remove, paid in a measurement of a file the packet already contained.
# The same invariant is stated over `REWRITES` in the exporter and in the private repository's
# `PUBLISHING.md`; naming it in the packet is the half that was missing, and 510eb2e left it as
# "friction-119 is the published.txt wording, a separate item".
#
# Friction item 121 is why the document is named as `PUBLISHING.md` and not as its private path. The
# export does not ship that checklist, and `bin/check-doc-links.py` - which runs inside the export in
# tests/unit/test_export_policy.py - requires every `docs/*.md` a shipped file names to resolve in the
# tree it is standing in, so a shipped line spelling the private path was a dead reference for every
# reader of the published tree and a red gate for every pull request stacked on the fix.
#
# Friction item 141 is the second half of the same rule, and the half this file still owed. The review
# of PR 142 took a path out of a commit message, looked for it in the public tree, found nothing, and
# spent a full stage-2 pass on a file the export publishes under another name. `REWRITES` was named
# here and `RENAMES` was not, so a renamed path could only read as a missing one. The table now goes
# into the file the way the exporter holds it (`rename_table()` above): naming a table without its rows
# sends the reader to bin/export-public.py to ask the one question this file exists to answer, and a
# copy of the rows here is the friction item 12 shape - a packet that goes stale the day the table moves.
published = [
    "# reading this pull request as published",
    "",
    "head commit: %s" % head,
    "head branch: %s" % head_ref,
    "base commit: %s" % meta["base"]["sha"],
    "",
    "The head commit is not in the private checkout: the export is built from a tree and pushed to the",
    "release branch, so `git cat-file` fails for it here. `origin` is the private bare repository and",
    "carries no refs/pull/*, so the fetch names the public remote explicitly. To read a file as published:",
    "",
    "  git -C %s fetch --quiet %s pull/%d/head" % (repo, public_url, meta["number"]),
    "  git -C %s show FETCH_HEAD:path/to/file" % repo,
    "",
    "or, without a fetch:",
    "",
    "  curl -sS https://raw.githubusercontent.com/17-of-12/fleet-filter/%s/path/to/file" % head,
    "",
    "or, without the network at all - the persistent clone of the public repository, the same one",
    "bin/publish-public.sh publishes from ($FLEET_FILTER_CLONE):",
    "",
    "public clone: %s" % public_clone,
    "state: %s" % clone_note,
    "",
    "  git -C %s show %s:path/to/file" % (public_clone, head),
    "  git -C %s show %s:path/to/file | sha256sum" % (public_clone, head),
    "",
    "Before comparing any of those hashes with one taken in the private checkout: bin/export-public.py",
    "rewrites every file body on the way out. Its table (REWRITES) replaces estate host names, the",
    "organisation's domain, internal addresses, accounts and internal project paths, and it is applied",
    "to the text rather than to the syntax - in a .py file it reaches inside string literals, so the",
    "published module asserts over different values from the private one (friction item 92). So a",
    "published file is byte-identical to its private source only when its bytes match no rule, and",
    "every other mismatch is the expected output of a rewrite, not a finding; the shipped topology",
    "policies differ for a second reason, because they are re-rendered after the rewrite. The",
    "invariant, the classes of identifier and the dry run that prints the table are written up in",
    "the private repository's PUBLISHING.md (\"What a hash mismatch between private and published",
    "means\") - the export ships no copy of that checklist, so it is named without its private path.",
    "",
    "The table itself is in `rewrites.txt` beside this file - every REWRITES row, in the order the",
    "exporter applies them, and the RENAMES rows beside them - read out of bin/export-public.py at the",
    "commit this packet's export was built from (friction item 218: PR #198's stage 1 hashed the",
    "published with/ and without/ policy.toml files, could not match them to the digests the pull",
    "request's own evidence cites, and returned FAIL on a possible post-run alteration the packet could",
    "have answered - the checksums.txt rule of friction item 9, applied to the rewrites instead of to",
    "version pins). Naming the file here rather than repeating its rows is the friction item 12 rule: a",
    "second copy of the table is what goes stale, and the copy is what a reader trusts.",
    "",
    "A path is renamed as well as rewritten, and this file left that half out (friction item 141):",
    "a review of PR 142 looked for a path its own commit message named, found nothing in the public",
    "tree, and spent a stage-2 pass on it. bin/export-public.py keeps a second table, RENAMES, whose",
    "rows are printed below as `private path -> published path`, read out of the exporter rather than",
    "retyped here. A path can be absent from the public tree under the name a commit uses and still be",
    "published under another, so check these rows before you file a missing file as a finding.",
    *(["  %s -> %s" % (old, new) for old, new in sorted(renames.items())] if renames else
      (["  (none: no bin/export-public.py beside this script, so nothing is claimed about renames)"]
       if renames is None else
       ["  (none: bin/export-public.py is beside this script but yields no renames to claim)"])),
    "",
    "A path can also exist in the published head with no file at private HEAD: the exporter writes",
    "or renames it on the way out. These paths in this pull request have no private source - read",
    "the published bytes above, and fix the exporter or its private input, not the published path:",
    *(["  " + name for name in exported_only] or
      ["  (none: every changed path has a file at private HEAD)"]),
    "",
    "Which means a hash comparison between the two trees needs the *exported* private commit, not",
    "HEAD: the sha on the `# exported commit ...` line at the top of commits.txt (the same one the",
    "published tree's own .published-tree names - bin/private-commits.py reads it there for exactly",
    "that reason, friction item 102), because HEAD has usually moved since the export was published.",
    "",
    "The head branch above is also what stage 3 republishes: bin/publish-public.sh and",
    "bin/publish-open-pr.py both take it as --branch, and meta.json carries the same value as",
    "\"head_ref\" so a script can read it without parsing this file.",
    "",
]
(out / "published.txt").write_text("\n".join(published) + "\n")

summary = {
    "number": meta["number"],
    "title": meta.get("title"),
    "base": meta["base"]["sha"][:12],
    # Where the base branch is now, next to the `base` it was cut from (friction item 181) - computed
    # above, where the git record is assembled, and documented in the header entry as `base_tip`.
    "base_tip": base_tip,
    "head": meta["head"]["sha"][:12],
    # The packet's own age, from bin/packet-freshness.py (friction item 41): `generated_at` is when the
    # packet was taken, `head_sha` is the whole head commit - the value `bin/publish-review.py --head`
    # needs to pin a verdict to the commit a review read, where `head` above is only 12 characters - and
    # `pr_updated_at` is GitHub's timestamp for the pull request, so `--check` can tell that the record
    # moved without re-deriving which field changed. A review that finishes after the drift timer
    # republishes the branch used to have no way to notice; PR 80's packet said `a40125c3` (3 paths)
    # while the pull request had become `a854f963` (13 paths), and the packet read as current.
    **freshness.stamp(meta),
    # published.txt names the branch for a human; a caller (stage 3, `--branch`) reads it from here.
    "head_ref": head_ref,
    # Same rule for the local copy of the published tree (friction item 4): the path and whether this
    # head is an object in it, so a caller hashes instead of guessing whether a fetch is needed.
    "public_clone": public_clone,
    "public_clone_has_head": bool(head_in_clone),
    # The private checkout's own commit, and how much of structure.txt came from it rather than from the
    # published head (friction item 48): the packet described a private tree it never named, so a
    # reviewer could not tell a matching tree from a stale one without going and asking git themselves.
    "private_head": private_head,
    "structure_sources": source_counts,
    "commits": meta.get("commits"),
    "changed_files": meta.get("changed_files"),
    "files_listed": len(files),
    "mergeable_state": meta.get("mergeable_state"),
    # How far the head sits ahead of and behind `base`, and why they are null when GitHub's compare
    # endpoint cannot answer (friction item 129: advertised for months, never written).
    "ahead": ahead,
    "behind": behind,
    "compare_error": compare_error,
    # The pull request's own description, whole. This line used to read `(meta.get("body") or
    # "")[:2000]` - a bare slice, no comment, and no cap in the header entry above, so PR 150's body
    # arrived ending mid-word at "Report mis" and a reviewer could not tell a truncated body from a
    # short one (friction item 147). The cap is removed rather than documented: a reader of a capped
    # body still has to count characters to learn whether what they are holding was cut, which needs a
    # second key to answer. GitHub caps a body at 65536 characters, so the whole field costs at most a
    # 64 KiB string in a file whose job is to be read. An empty body stays "", not null - a missing body
    # and an empty one are the same answer here, and `null` would read as "not fetched".
    "body": meta.get("body") or "",
}
(out / "meta.json").write_text(json.dumps(summary, indent=2) + "\n")
PY

# checksums.txt and tests.txt, the two products bin/upstream-checksums.py and bin/packet-tests.py
# assemble from the packet's own files.json - written by `write_derived_products` above, which the reuse
# path calls too so a packet cannot be reported current while it is missing one of them (friction item
# 185). `force` because this build has just replaced files.json, so both answers are new ones.
write_derived_products "$OUT" force

# The private commits the export was built from, appended below the pull request's own commits.
#
# The rule lived here as two git invocations - `origin/main..HEAD` while the branch was ahead of main,
# `HEAD` alone once the release script merged the branch - and `HEAD` alone is not the answer: an export
# is `git archive HEAD`, so its content was authored by every commit since the last publication. PR 79
# published eight paths and named one commit (4ba3536, a one-test fix), so seven of the eight had no
# commit a reviewer could read (friction item 34). bin/private-commits.py is the single place that rule
# is stated, and it works off the files.json written above; the failure is printed instead of swallowed,
# because a silent annotation is how friction item 32's dead guard shipped.
#
# The packet also hands the annotator the pull request's own export record (friction item 102): the
# published commit taken from meta.json, and the clone that holds it, so `.published-tree` - the stamp
# bin/export-public.py writes with the sha it archived - says which private commit was exported instead
# of the annotator assuming the live HEAD still is it. PR 122's packet named 10bed8b9, committed 51
# minutes after the pull request was pushed, as "the exported commit", the reviewer spent its pass on the
# contradiction, and the verifier had to `git cat-file` the private repository to settle it. An empty
# `head_sha` leaves `--published-head` empty, which the annotator reads as "that clone's own head" and
# reports when it cannot answer, so this line cannot lose the annotation it has always produced.
published_head=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["head_sha"])' \
                 "$OUT/meta.json" 2>/dev/null) || :
if ! python3 "$REPO/bin/private-commits.py" --repo "$REPO" --paths-file "$OUT/files.json" \
        --public-clone "$CLONE" --published-head "$published_head" >>"$OUT/commits.txt"; then
    echo "review-packet: could not annotate commits.txt with the private commits" >&2
fi

echo "review-packet: $OUT (diff $(wc -l <"$OUT/diff.patch") lines, $(wc -l <"$OUT/files.txt") files, $(wc -l <"$OUT/commits.txt") commit line(s))"

# The last word is the product list, not the three counts above (friction item 185). A build of PR #169
# printed this line over nine of the ten products and exited 0 - the line describes the diff, the file
# list and the commits, and says nothing about the other seven - so the shape of the defect was "the
# summary and the directory were two different answers". A build that leaves a documented product out now
# exits 1 after printing both lines, which is the same rule bin/check.sh applies to a fix that runs only
# its own new test: a run that cannot hand over everything it promises did not build the packet.
report_products "$OUT" || exit 1
