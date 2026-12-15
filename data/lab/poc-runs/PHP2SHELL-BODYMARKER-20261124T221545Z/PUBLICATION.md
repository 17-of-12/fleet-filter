# Publication note

Identifiers in this run directory were rewritten by `bin/export-public.py` before publication. A file that carried an estate identifier no longer hashes to the value the private tree recorded; one that carried none is published byte for byte, and that script's table decides which - the rule `docs/PUBLISHING.md` states for reviewers.

`gateway-with-marker.log` quotes `sha256` values whose files this export does not publish beside them - a deployed policy, a spool, a state db the private tree keeps under `var/` - so they cannot be re-checked from the published tree: each one names the **private** file the run used, and the published copy of this file differs from the private one only in the rewritten identifiers above.
