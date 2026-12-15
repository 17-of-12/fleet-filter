# Publication note

Identifiers in this run directory were rewritten by `bin/export-public.py` before publication. A file here that carried an estate identifier no longer hashes to the value the run recorded; a file that carried none is published byte for byte, so most of the recorded hashes still verify exactly and the ones that differ are the files whose bytes contained a mapped identifier.

Where a summary, manifest or log in this directory names a `sha256` for a policy or store, that value describes the **pre-export** file, which is the file the run actually used. The published file differs only in rewritten estate identifiers (host names, private addresses, provider names).
