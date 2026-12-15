# Publication note

Identifiers in this run directory were rewritten by `bin/export-public.py` before publication. A file that carried an estate identifier no longer hashes to the value the private tree recorded; one that carried none is published byte for byte, and that script's table decides which - the rule `docs/PUBLISHING.md` states for reviewers.

Nothing in this directory records a `sha256` of its own, so there is nothing here to re-hash: the published files differ from the private ones only where an estate identifier (host name, private address, provider name) was mapped to its published equivalent.
