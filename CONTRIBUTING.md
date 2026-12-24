# Contributing

The most valuable contribution to this project is **evidence**, not code. A new signature is easy to
write and hard to justify; a recorded run showing an attack working without the control and failing
through it is what makes the signature worth shipping.

## The single most useful contribution

A corpus entry: a vulnerability that affects web-facing software, reproduced against a victim you
are authorised to attack, with the request shape extracted and a benign request recorded next to it.
The process is written down in
[`docs/EXPLOIT-CORPUS.md`](docs/EXPLOIT-CORPUS.md#contributing-a-new-exploit-back) and checked by
`bin/exploit-upstream.py`, which refuses an entry whose signature, verdict or evidence is missing.

## How this repository takes contributions

**This public repository is a derived tree.** It is produced by `bin/export-public.py` from the
maintainers' working repository, which also holds estate-specific material that must not be
published: host inventories, harvested configuration, lab addresses. That has one consequence you
should know before you spend an evening on a patch:

- Issues and security reports are read here.
- Pull requests are welcome and are reviewed here, but a merge cannot land directly on `main`:
  the change is applied to the private tree and appears in the next export, with your authorship
  recorded in the commit trailer (`Co-authored-by:`).
- If a PR cannot be carried across (it depends on something only in the private tree), you will be
  told why rather than left waiting.

This is a deliberate trade to keep one source of truth. If it becomes a problem, say so in an issue —
that is exactly the kind of feedback that should change a process.

## What a good change looks like

- **Scoped.** One exploit, one defect, one behaviour. A pull request that adds a signature and also
  refactors the matcher cannot be reviewed for either.
- **Tested where it can be.** Rust changes need a test that fails before the fix; signature entries
  need positive and negative fixtures; scripts need a unit test. `bin/check.sh --all` is the gate,
  and it is what CI runs.
- **Honest about coverage.** If the rule matches a shape but the exploit was never observed working
  on a victim, the entry stays `unverified`. The ledger has a word for every state of knowledge;
  using the wrong one is worse than filing nothing.
- **Explained.** Commit messages say why, not what. The diff already says what.

## Conventions

- **Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/):**
  `type(scope): summary`. Types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `chore`, `security`.
  The rules are enforced by `bin/commit-lint.py`, which runs in the gate over the commits a branch adds.

  ```
  fix(friction): close items on the ledger's status, not the decision column

  The worker grepped the printed decision, which says `accept`, so a session that
  recorded `done` had it overwritten with `attempt` and the item reopened.
  `friction.py status` answers from the folded record; the worker reads that.

  Verified: bin/check.sh --all (gate=0); tests/unit/test_friction_lane.py 9 passed.
  ```

  - **Subject**: imperative mood, no leading capital, no trailing period, 72 characters or fewer,
    `type(scope):` prefix. It states what the commit does, not what was thought about it. A scope may
    be a work item, a path or an issue reference (`fix(review #81):`, `docs(#89):`); anything else
    inside the parentheses is a sentence wearing a prefix.
  - **Printed on demand**: `bin/commit-lint.py --rules` prints the rules the code enforces - the same
    block every refusal prints, there with a `commit-lint: ` prefix on each line - so the two widths are
    readable without opening this file. Friction-65:
    a session following the review recipe's `git commit -m "<what changed>"` learned the subject width
    from one refusal and the body width from the next, because the recipe named neither and the old
    refusal named only the rule it had just hit.
  - **Written by a script**: `bin/commit-lint.py --message-file - --compose [--prefix chore(release)]`
    returns the message these rules want for the text you pipe in - it adds a prefix, folds a subject
    over 72 characters into the body and re-wraps long body lines. `bin/publish-public.sh` uses it so a
    release commit's subject is what the gate reads, instead of whatever one-line `--message` a caller
    passed (friction-49). A message that cannot be repaired without rewording it - a first-person
    subject - exits 1 rather than printing something you should not commit.
  - **Body**: why the change was needed, what it changes, and the command whose output proved it.
    Wrap at 100. Skip the narrative, the metaphor and the adjectives - a reviewer six months from now
    wants the cause and the evidence, and a shorter message is a message that gets read.
  - **Do not** write a subject that is a sentence about the work ("The lane's own close check, tested
    rather than assumed"), a story in the body, or a claim with no command behind it.
  - Reference an issue or a friction item id in the body when one exists; that is the link between the
    change and the report that asked for it.

  Run `bin/install-hooks.sh` once per checkout. It installs a `commit-msg` hook that applies the same
  rules before the commit exists, because finding out at the gate costs a push and an amend.
- **Every function states its purpose** (operating rule 14). Enforced by
  [`tests/unit/test_docstrings.py`](tests/unit/test_docstrings.py), which `bin/check.sh` runs under
  every interpreter it finds. The rule in full, because the parts of its scope are what people get
  caught by:

  - every `def` and `async def` in a checked file needs a docstring, **including functions nested
    inside another function or method** - a test-local `fake_run()` written inside a test method is a
    function and needs one;
  - every file needs a module docstring saying what the file exists to do;
  - a docstring that restates only the function's own name is refused - `def now(): "now"` states
    nothing. The floor is `MIN_CONTENT_BEYOND_NAME = 8`: a docstring must be at least the
    function's name plus eight characters long, so `def now(): "the time"` (8, `now` needs 11) is
    refused too. The check compares the docstring's length against the name rather than
    subtracting the name from it, so a longer name demands a longer docstring and a short name
    repeated enough times can still pass - stated here because the code does not announce it.
  - the checked directories are `controller/`, `tarpit/`, `tests/`, `bin/` and `web/`; `archive/` is
    skipped because archived scripts are frozen history, and `lab/` and `detector/` are outside the
    gate's declared scope;
  - shell scripts are not covered by it: they carry `#` header comments, checked by their own tests.

  One line is enough for a trivial helper; several lines belong where the behaviour has a trap. Say
  why the function exists - the failure it prevents, the invariant it keeps - not what the next line
  of code executes.

- **One logical change per commit.** Squash noise before you open the PR.
- **No generated artifacts in a commit** unless the repository tracks them deliberately
  (the rendered topology policies are tracked; build output is not).
- **Do not reformat unrelated files.** A whitespace-only diff hides the change that matters.
- **Sign-off is not required**, but if your employer claims the work, tell us so it can be licensed
  consistently with the MITNC-1.0 license.

## Reporting a vulnerability

Not here. See [`SECURITY.md`](SECURITY.md) - private reporting only. A public issue describing a
bypass teaches attackers before anyone can patch it.

## Development environment

```bash
git clone https://github.com/17-of-12/fleet-filter.git
cd fleet-filter
python3 -m venv .venv && . .venv/bin/activate
python -m pip install -r requirements-dev.txt
(cd gateway && cargo build --release)
./bin/check.sh --all
```

`bin/check.sh --all` runs rustfmt, clippy, the Rust tests, the Python suites on every available
interpreter, the signature-store checks, the exploit ledger and the upstream-contribution check.
If it passes locally, CI should agree.

## Code of conduct

Participation is covered by [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
