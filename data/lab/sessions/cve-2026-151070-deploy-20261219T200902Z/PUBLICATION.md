# Publication note

Identifiers in this run directory were rewritten by `bin/export-public.py` before publication. A file that carried an estate identifier no longer hashes to the value the private tree recorded; one that carried none is published byte for byte, and that script's table decides which - the rule `docs/PUBLISHING.md` states for reviewers.

Digest audit of `session.json`, counted at export time (friction-135: the sentence this one replaces made the same promise about every rewritten directory without checking). Of the 2 `sha256` values in that file:

* 0 - the digest of the published file the record names
* 0 - the digest of its pre-export bytes, so the difference is the rewrite described above
* 0 - the digest of its Python repr, `sha256(str(...))` - what a harness records when it hashes the `b'...'` form of a payload instead of the payload
* 0 - none of the above: the record describes something this export never had
* 1 - the file it names is not published here, so it cannot be re-checked
* 1 - the record gives a digest and names no file
