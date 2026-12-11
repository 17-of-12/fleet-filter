"""Prove `gen_store_entry.replace_existing` replaces its own block instead of duplicating it.

     $ .venv/bin/python lab/fortinet-147577/_selfcheck.py
     # ids after replace: ['  - id: CVE-2026-000000', '  - id: CVE-2026-147577', '  - id: CVE-2026-999999']

Kept as a file rather than a one-off because the behaviour it checks was broken in the first
version of this generator - see friction 111 - and `--check` cannot catch it (a substring test
passes on a file that contains the entry twice).
     """
import importlib.util
import os

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("gen_store_entry", os.path.join(HERE, "gen_store_entry.py"))
gen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen)

TEXT = gen.render_entry()
FAKE = "\n".join([
    "signatures:",
    "  # ==== CVE-2026-000000 (x) ==== rendered by elsewhere/gen_store_entry.py",
    "  - id: CVE-2026-000000",
    "    cve: CVE-2026-000000",
    "",
    TEXT.rstrip(),
    "  # ==== CVE-2026-999999 (y) ==== rendered by elsewhere/gen_store_entry.py",
    "  - id: CVE-2026-999999",
    "    cve: CVE-2026-999999",
    "",
])

REPLACED = gen.replace_existing(FAKE, TEXT)
AGAIN = gen.replace_existing(REPLACED, TEXT)
IDS = [line for line in REPLACED.split("\n") if line.startswith("  - id:")]
CHECKS = [
    ("one entry per id", IDS == ["  - id: CVE-2026-000000", "  - id: CVE-2026-147577",
                                 "  - id: CVE-2026-999999"]),
    ("second --write changes nothing", REPLACED == AGAIN),
    ("the block before the marker survives", REPLACED.startswith("signatures:\n  # ==== CVE-2026-000000")),
    ("the block after the entry survives", REPLACED.rstrip().endswith("cve: CVE-2026-999999")),
    ("the result is still valid YAML", bool(__import__("yaml").safe_load(REPLACED))),
]
failed = [name for name, ok in CHECKS if not ok]
for name, ok in CHECKS:
    print("%-6s %s" % ("ok" if ok else "FAIL", name))
if failed:
    raise SystemExit("selfcheck failed: %s" % ", ".join(failed))
print("selfcheck OK: %d checks" % len(CHECKS))
