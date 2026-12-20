#!/usr/bin/env python3
"""CVE-2026-150185 - generate the store entry, the app's value table and the A/B fixtures from
the measurements in `probes/`, and check that the store still matches them.

Why the table is a file and not a dict in this script
-----------------------------------------------------
`lab/php-128988/gen_store_entry.py` carries its `MEASURED` dict inline: 19 rows of
`(raw, arg@8.4.26, cmd@8.4.26, arg@8.4.29, cmd@8.4.29)` that a human copied out of probe runs.
This CVE cannot do that, and the reason is the lane's whole story.

The bug is per *thread*: `escapeshellarg()` keeps multibyte conversion state on a ZTS build, so the
answer to "what does `escapeshellarg(chr(0xc1))` return" depends on what that thread escaped
before. Measured, same image, same file:

    container freshly started, its first value request   X-Lab-Cmd-Esc: c1
    the same container after 256 value requests          X-Lab-Cmd-Esc:    <- empty

so a single-row-per-value table cannot describe a ZTS build unless the run says which state it was
taken in. `probes/` holds the two tables that do:

    probes/<arm>.tsv          one **fresh process per value** - `php -r` on the arm's own image, so
                              every value is measured with no prior state, which is the only
                              comparable condition across arms. 255 rows (0x00 has no answer:
                              `escapeshellarg()` raises on a NUL byte), plus
                              `probes/multibyte.tsv` for the multi-byte spellings.
    probes/served/<arm>.tsv   the **running container's** answers, requested in ascending byte order
                              (256 requests, one process) - the table the A/B actually sees, and the
                              one the difference above is visible in.

Everything else in the lane is derived from those two files: the value set the app serves, the
store's `uri_regex`, its fixtures, its `gateway_prefixes`, and `poc.py`'s expected answers. So
`--check-sync` is a real check rather than a string compare - if the entry says `/index.php?arg=%c1`
answers `c1` on the vulnerable arm, the number came from a run, and if the class of matched bytes
changes the regex changes with it.

What the tables say (the finding, in numbers instead of adjectives)
-------------------------------------------------------------------
    vuln 8.4.26-zts  vs nts     8.4.26-cli     115 values differ   <- this CVE: ZTS-specific
    vuln 8.4.26-zts  vs patched 8.4.29-zts     117 values differ   <- everything 8.4.29 changed
    patched 8.4.29-zts vs nts   8.4.26-cli       2 values differ   <- and they are not this CVE's

The 115 ZTS-specific values are 113 single bytes - 0x81-0xA9 and 0xB0-0xF7, *not* the whole
0x81-0xF7 a reader would guess from the advisory (0xAA-0xAF escape identically on both arms) -
plus two multi-byte spellings, `2dc1` and `f09f99`, where the vulnerable build keeps the
dangling trailing byte and the thread-free build drops it.

Every one of those 115 is also inside the 117 that 8.4.29 changed, so the fix covers every
thread-specific difference; the 2 values in the 117 that are not ZTS-specific are `c15c` and
`e3815c` - the two values CVE-2026-128988 declares. That is the two sibling entries separating
themselves on measurement instead of on wording: those two differ between the *versions* but not
between the *thread-safety* arms, so they belong to 128988, and the 115 that differ on both axes
belong here. The last row of the table is the same fact read from the other side: the fixed build
and the thread-free build agree on 265 of 267 values and disagree only on the 128988 pair, which
is what "the same release fixed both" looks like when you have three arms instead of two.

`lab/apps/php.md`'s rule - "a victim outside the range cannot reproduce the bug however the
payload is shaped" - is why the lane measures three arms rather than the usual pair. With the
version pair alone, a difference on 8.4.26 could have been the version *or* the thread safety, and
this CVE's claim ("ZTS builds only") would have been an inference from the advisory. The NTS arm at
the same version is the control that turns it into a measurement - and it happens to be the image
the fleet actually ships (docker.io/library/php:8.4.26-apache is NTS), which is also why this CVE
is a signature and not an incident.

Usage
  ./gen_store_entry.py --dump-arms          # role/image/container/port, for deploy.sh and poc.py
  ./gen_store_entry.py --dump-values        # write src/values.json (the app's route table)
  ./gen_store_entry.py --dump-entry         # print the YAML entry to stdout
  ./gen_store_entry.py --check-sync         # the store's entry vs this derivation (exit 1 on drift)
  ./gen_store_entry.py --summary            # the measured tables as a table, for README/verify text
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
STORE = os.path.join(REPO, "controller", "signatures", "signatures.yaml")
VALUES_JSON = os.path.join(HERE, "src", "values.json")

CVE = "CVE-2026-150185"
GHSA = "GHSA-m3cg-vcm6-v2vc"
ADVISORY_URL = "https://github.com/advisories/" + GHSA
WORKQUEUE = "/var/lib/fleet-filter/workqueue/CVE-2026-150185.json"

# The three arms. `image` is the exact published ref, `container`/`port` what deploy.sh starts, and
# `role` is the sentence the arm exists to prove (the advisory's own words where it has any).
ARMS = {
    "vuln": {
        "image": "docker.io/library/php:8.4.26-zts-bookworm",
        "local_image": "localhost/ff-php-150185-vuln:8.4.26-zts",
        "container": "ff-php-150185-vuln",
        "port": 8142,
        "php": "8.4.26",
        "zts": True,
        "role": ("the affected build: the fleet's own engine version (config/estate.yaml "
                 "engines.php.version 8.4.26) in the thread-safe flavour the advisory names"),
    },
    "patched": {
        "image": "docker.io/library/php:8.4.29-zts-bookworm",
        "local_image": "localhost/ff-php-150185-patched:8.4.29-zts",
        "container": "ff-php-150185-patched",
        "port": 8143,
        "php": "8.4.29",
        "zts": True,
        "role": ("the fixed release the advisory names for the 8.4 branch (8.4.* < 8.4.29), same "
                 "SAPI and same thread-safety as the vulnerable arm, so the only difference is the fix"),
    },
    "nts": {
        "image": "docker.io/library/php:8.4.26-cli-bookworm",
        "local_image": "localhost/ff-php-150185-nts:8.4.26-cli",
        "container": "ff-php-150185-nts",
        "port": 8144,
        "php": "8.4.26",
        "zts": False,
        "role": ("the control the advisory itself names - \"Non-thread-safe builds with glibc are "
                 "not affected\" - which is also the image the fleet actually ships "
                 "(docker.io/library/php:8.4.26-apache): same version as the vulnerable arm with "
                 "threads removed, so a difference that survives onto this arm is not this CVE"),
    },
}

# Paths the victim answers, and so the only paths the entry may claim (lab/php-129496's lesson: a
# store that names routes the image does not serve). `/assets/app.css` is served as a static file,
# so it never runs the escaping and cannot be a positive for an escaping CVE - it is a fixture in the
# entry's `log_positive` only, the way lab/php-128988 lists its css file.
PHP_PATHS = ("/index.php", "/shell.php")
STATIC_PATHS = ("/assets/app.css",)

# Values the entry declares as fixtures: the endpoints of the measured class plus the interior bytes
# the earlier probe runs of this lane measured one by one (see probes/README.md), plus the two
# multi-byte spellings that are ZTS-specific and are not CVE-2026-128988's (`-%c1`, where the
# vulnerable build loses the `-` and keeps the dangling byte, and a truncated 4-byte UTF-8
# character). Everything else in the class is covered by the regex and by probes/, not restated here.
FIXTURE_VALUES = ("81", "9a", "a1", "b5", "c0", "c1", "d5", "e3", "f0", "f7", "2dc1", "f09f99")
# Fixture values the regex must NOT match: measured, the arms agree on all of them, and the reason
# each one agrees is in `probes/README.md` (the last two are CVE-2026-128988's class, where the NTS
# arm behaves like the vulnerable one, so they are not ZTS-specific and cannot be this entry).
NEGATIVE_VALUES = ("41", "5c", "80", "f8", "ff", "6964", "63c1", "41c1", "6964c1", "e381",
                   "e4b8", "f09f", "c1c2", "c15c", "e3815c")


# The locale the store entry is derived from: the fresh-process tables under probes/c-locale/ are
# the measurement, probes/gbk/ is the second one (0 differences) and probes/served/ the answers read
# off the running containers. The Containerfile's `ARG LAB_LOCALE` and this constant are the same
# decision, and probes/README.md says which run produced which file.
PROBE_LOCALE = "c-locale"


def probe_table(kind: str, arm: str) -> dict[str, dict[str, str]]:
    """One measured table as {value_hex: {arg, cmd}}.

    `kind` is `c-locale` or `gbk` for the fresh-process tables - one `php -r` process per value, run
    on the arm's own image, the only condition under which two arms can be compared, because the
    answer depends on what that process escaped before - and `served` / `gbk-served` for the tables
    read off the running containers with sequential HTTP requests. For `c-locale` the multi-byte
    spellings in `multibyte.tsv` are merged into the single-byte rows; the single-byte table wins if
    the two ever disagree, being the bigger and later run.
    """
    rows: dict[str, dict[str, str]] = {}
    path = os.path.join(HERE, "probes", kind, f"{arm}.tsv")
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            parts = line.rstrip("\n").split("\t")
            if len(parts) != 3 or not re.fullmatch(r"[0-9a-f]{2,}", parts[0]):
                continue          # `#` comments, and the 0x00 row: PHP raises on a NUL byte
            rows[parts[0]] = {"arg": parts[1], "cmd": parts[2]}
    multi = os.path.join(HERE, "probes", kind, "multibyte.tsv")
    if os.path.isfile(multi):
        with open(multi, encoding="utf-8") as handle:
            next(handle, None)                        # header: image / value_hex / arg_hex / cmd_hex
            for line in handle:
                parts = line.rstrip("\n").split("\t")
                if len(parts) != 4 or arm_label(parts[0]) != arm:
                    continue
                rows.setdefault(parts[1], {"arg": parts[2], "cmd": parts[3]})
    return rows


def arm_label(image: str) -> str:
    """Which arm an image reference in probes/c-locale/multibyte.tsv belongs to."""
    if "8.4.26-zts" in image:
        return "vuln"
    if "8.4.29-zts" in image:
        return "patched"
    if "8.4.26-cli" in image:
        return "nts"
    raise ValueError(f"unknown arm image {image!r}")


def measured_all() -> dict[str, dict[str, dict[str, str]]]:
    """Every value measured in a fresh process on each arm, in the locale the entry uses."""
    return {arm: probe_table(PROBE_LOCALE, arm) for arm in ARMS}


def measured(arm: str) -> dict[str, dict[str, str]]:
    return measured_all()[arm]


# Row counts of the committed tables, quoted in the entry's prose so the numbers come from the files
# and not from a sentence someone typed once. `SINGLE_BYTE_PROBE` is the script that produced them.
MEASURED_ROWS = (len(probe_table(PROBE_LOCALE, "vuln")), len(probe_table("gbk", "vuln")))
SINGLE_BYTE_PROBE = "probes/probe.php"


# -----------------------------------------------------------------------------------------------
# the two claims the entry makes, derived
# -----------------------------------------------------------------------------------------------

def zts_only_values() -> set[str]:
    """Values whose escaping on the vulnerable arm differs from the NTS arm at the same version.

    This is the ZTS-specific set, i.e. this CVE. The version pair alone cannot separate this CVE from
    CVE-2026-128988 (both were fixed in 8.4.29); the NTS arm can, because 128988's values escape the
    same way on NTS 8.4.26 and ZTS 8.4.26 while 150185's do not.
    """
    table = measured_all()
    return {value for value, answer in table["vuln"].items()
            if value in table["nts"] and answer != table["nts"][value]}


def fix_values() -> set[str]:
    """Values whose escaping differs between 8.4.26-zts and 8.4.29-zts (what the fix changed)."""
    table = measured_all()
    return {value for value, answer in table["vuln"].items()
            if value in table["patched"] and answer != table["patched"][value]}


def class_bytes() -> list[int]:
    """The single-byte values this CVE's class consists of, from the measurement (0x81-0xA9, 0xB0-0xF7)."""
    return sorted(int(value, 16) for value in zts_only_values() if len(value) == 2)


def class_ranges() -> str:
    """`class_bytes()` as a range list, `0x81-0xA9, 0xB0-0xF7` - used verbatim in the entry's prose."""
    return ", ".join(f"0x{run[0]:02X}" if len(run) == 1 else f"0x{run[0]:02X}-0x{run[-1]:02X}"
                     for run in _runs(class_bytes()))


def patched_vs_nts_values() -> set[str]:
    """Values the fixed ZTS build and the NTS build disagree on - everything 8.4.29 changed that is
    not explained by threads, which in this measurement is exactly CVE-2026-128988's set."""
    table = measured_all()
    return {value for value, answer in table["patched"].items()
            if value in table["nts"] and answer != table["nts"][value]}


def sibling_only_values() -> set[str]:
    """Values 8.4.29 changed that are not ZTS-specific, i.e. the sibling entry's, excluded here."""
    return fix_values() - zts_only_values()


def byte_class_regex() -> str:
    """Regex spelling of the measured single-byte class, collapsed as tightly as hex allows.

    The class is generated, not written out: every byte in `class_bytes()` has to be reachable from
    the generated pattern, and the generation returns the byte set it produced so this function fails
    loudly if the pattern and the measurement ever disagree (the reason `lab/php-128988`'s entry has
    a hand-written `%[cC]1%5[cC]` list and this one does not).

    Measured, the class is 0x81-0xF7 minus 0xAA-0xAF, which collapses to eight branches:

        %8[1-9a-fA-F]  %9[0-9a-fA-F]                     0x81-0x8F, 0x90-0x9F
        %a[0-9]                                           0xA0-0xA9 (0xAA-0xAF agree on both arms)
        %[bB][0-9a-fA-F]  %[cC][0-9a-fA-F]                0xB0-0xCF
        %[dD][0-9a-fA-F]  %[eE][0-9a-fA-F]                0xD0-0xEF
        %[fF][0-7]                                        0xF0-0xF7 (0xF8-0xFF agree)

    Lettered nibbles are spelled in both cases (`[bB]`) because the gateway folds case when it
    compiles a pattern but the store's own test suite matches the expression as written - the same
    reason lab/php-128988 writes `%[cC]1`.
    """
    branches: list[tuple[str, set[int]]] = []
    by_nibble: dict[int, set[int]] = {}
    for byte in class_bytes():
        by_nibble.setdefault(byte >> 4, set()).add(byte & 0x0F)
    for nibble in sorted(by_nibble):
        lows = by_nibble[nibble]
        high, high_bytes = _nibble_pattern(nibble)
        for low_text, low_set in _lowNibble_patterns(lows):
            branches.append((f"%{high}{low_text}", {high_byte << 4 | low_byte
                                                   for high_byte in high_bytes
                                                   for low_byte in low_set}))
    generated = set().union(*(bytes_for for _, bytes_for in branches))
    if generated != set(class_bytes()):
        raise SystemExit("generated uri_regex does not reproduce the measured class: "
                         f"{sorted(generated ^ set(class_bytes()))}")
    return "(" + "|".join(pattern for pattern, _ in branches) + ")"


def _nibble_pattern(nibble: int) -> tuple[str, set[int]]:
    """Regex spelling of one hex nibble, and the digits it matches (0-9 literal, a-f both cases)."""
    if nibble < 10:
        return str(nibble), {nibble}
    letter = chr(ord("a") + nibble - 10)
    return f"[{letter}{letter.upper()}]", {nibble}


def _lowNibble_patterns(lows: set[int]) -> list[tuple[str, set[int]]]:
    """Bracket expressions covering a set of low nibbles: ranges where possible, both cases.

    {0x61..0x66} -> `[a-fA-F]`, {0x31..0x39} -> `[1-9]`, and the whole nibble -> `[0-9a-fA-F]`. A
    nibble set that is not one contiguous run (the measured class is not: 0xA0-0xA9 plus the rest of
    the 0xB0-0xCF nibbles) is emitted as one bracket per contiguous run, so every branch of the
    alternation still says exactly what it covers.
    """
    if len(lows) == 16:
        return [("[0-9a-fA-F]", set(range(16)))]
    digits = sorted(n for n in lows if n <= 9)
    letters = sorted(n for n in lows if n >= 10)
    parts: list[tuple[str, set[int]]] = []
    for run in _runs(digits):
        text = f"{run[0]}" if len(run) == 1 else f"{run[0]}-{run[-1]}"
        parts.append((f"[{text}]", set(run)))
    for run in _runs(letters):
        lo, hi = chr(ord("a") + run[0] - 10), chr(ord("a") + run[-1] - 10)
        text = f"{lo}{lo.upper()}" if len(run) == 1 else f"{lo}-{hi}{lo.upper()}-{hi.upper()}"
        parts.append((f"[{text}]", set(run)))
    if len(parts) > 1:                       # merge the runs into one bracket: `[1-9bB]` style
        merged = "".join(text.strip("[]") for text, _ in parts)
        return [(f"[{merged}]", set(lows))]
    return parts


def _runs(values: list[int]) -> list[list[int]]:
    """[1,2,3,7] -> [[1,2,3],[7]]"""
    runs: list[list[int]] = []
    for value in values:
        if runs and value == runs[-1][-1] + 1:
            runs[-1].append(value)
        else:
            runs.append([value])
    return runs


def uri_regex() -> str:
    """The entry's uri_regex: the two PHP entry paths, `arg=`, then a measured value, then nothing."""
    paths = "|".join(p.replace(".", r"\.") for p in PHP_PATHS)
    single = byte_class_regex()
    # The multi-byte spellings the measurement also puts in the class, written out (`-%c1` and the
    # truncated 4-byte character). `2dc1` is `-` followed by a class byte, so it is expressed as the
    # literal `-` plus the class rather than one byte for byte.
    multi = [value for value in FIXTURE_VALUES if len(value) > 2 and value in zts_only_values()]
    values = [single]
    for value in multi:
        if value.startswith("2d"):            # `-%c1`: the literal plus the class, not one byte
            values.append("%2d" + single)
        else:
            values.append("".join(f"%{value[i:i + 2]}" for i in range(0, len(value), 2)))
    return "^(?:%s)\\?arg=(%s)(?:&[^\\s]*)?$" % (paths, "|".join(values))


def percent(value_hex: str) -> str:
    """`c15c` -> `%c1%5c`; the `%` is not escaped because a target is a target."""
    return "".join(f"%{value_hex[i:i + 2]}" for i in range(0, len(value_hex), 2))


def value_label(value_hex: str) -> str:
    """Short name for a value, used as the fixture comment and the app's row id."""
    if len(value_hex) == 2:
        if value_hex in {"81", "f7"}:
            return f"class-{value_hex}-end"
        if value_hex in {"c0", "c1"}:
            return f"gbk-lead-{value_hex}"
        return f"class-{value_hex}"
    if value_hex == "2dc1":
        return "dash-then-lead-byte"
    if value_hex == "f09f99":
        return "utf8-4byte-truncated"
    return f"v{value_hex}"


def targets_for(value_hex: str) -> list[str]:
    """Every target an app serves for one value: the two PHP files (and the asset for the log view)."""
    return [f"{path}?arg={percent(value_hex)}" for path in PHP_PATHS]


def values_json() -> list[dict]:
    """The app's table: one row per declared value, with its targets and both arms' answers."""
    table = measured_all()
    rows = []
    for value in FIXTURE_VALUES:
        rows.append({
            "id": value_label(value),
            "raw": value,
            "encoded": percent(value),
            "serves": [f"{path}?arg={percent(value)}" for path in PHP_PATHS]
                      + [f"{path}?arg={percent(value)}" for path in STATIC_PATHS],
            "answers": {arm: table[arm].get(value, {}) for arm in ARMS},
        })
    return rows


def gateway_prefixes() -> list[str]:
    """Literal prefixes the gateway can enforce, from the declared positives.

    `bin/render-gateway-detection.py` refuses a prefix that no positive fixture of the variant starts
    with, and folds ASCII case before comparing; the sibling entry spells `%C1%5C` and `%c1%5c` both,
    which is how a store records "the vendor wrote it upper case, the engine sees lower". Here the
    spelling is generated, so the set is the lowercase form of every declared positive plus one
    upper-case spelling of `%c1` for the record.
    """
    prefixes = []
    for value in FIXTURE_VALUES:
        for path in PHP_PATHS:
            prefixes.append(f"{path}?arg=" + percent(value))
    prefixes += [f"{path}?arg=%C1" for path in PHP_PATHS]
    seen, out = set(), []
    for prefix in prefixes:
        if prefix.lower() not in seen:
            seen.add(prefix.lower())
            out.append(prefix)
    return out


def entry_yaml() -> str:
    """The YAML block the store gets, rendered from everything above."""
    lines = []
    emit = lines.append
    emit("  # ------------------------------------------------------------------")
    emit("  # CVE-2026-150185 - \"PHP escapeshellarg()/escapeshellcmd() on thread-safe (ZTS)")
    emit("  # builds keep the multibyte conversion state an escaped argument left behind, so a")
    emit("  # value that ends in a truncated character makes the next escaping on that thread")
    emit("  # wrong\". CVSS 8.7 HIGH, availability only, fixed in 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14")
    emit("  # / 8.6.1. The sibling of CVE-2026-128988 in the same release and the same two")
    emit("  # functions; the difference is that this one only happens on thread-safe builds, and")
    emit("  # the fleet's own image (docker.io/library/php:8.4.26-apache) is not thread-safe.")
    emit("  #")
    emit("  # One measurement decides this entry, and lab/php-150185/probes/ is that measurement:")
    emit("  # every escapable byte, plus the multi-byte spellings the entry reasons about, run through")
    emit("  # both functions in a fresh process on each of the three images the Containerfile builds")
    emit(f"  # ({MEASURED_ROWS[0]} values per arm in the C locale, {MEASURED_ROWS[1]} in a GBK locale).")
    emit("  # The three numbers that decide it:")
    emit("  #")
    emit(f"  #   vuln 8.4.26-zts  vs nts     8.4.26-cli : {len(zts_only_values())} values differ   <- this CVE")
    emit(f"  #   vuln 8.4.26-zts  vs patched 8.4.29-zts : {len(fix_values())} values differ   <- what 8.4.29 fixed")
    emit("  #   patched 8.4.29-zts vs nts   8.4.26-cli : "
         f"{len(patched_vs_nts_values())} values differ   <- CVE-2026-128988's two")
    emit("  #")
    emit("  # Row one is the advisory's \"Non-thread-safe builds with glibc are not affected\" measured")
    emit(f"  # instead of quoted, on the fleet's own version: 8.4.26 with threads escapes {len(zts_only_values())}")
    emit("  # values differently from the same 8.4.26 without them. Row three is the same fact from the")
    emit("  # other side - the fixed build and the thread-free build agree everywhere except on")
    emit("  # `c15c` and `e3815c`, which are CVE-2026-128988's two values - and row two being a superset of")
    emit("  # row one is the consistency check: everything this CVE changes, 8.4.29 also changed, so")
    emit("  # the two sibling entries are separated by measurement and not by wording.")
    emit("  #")
    emit(f"  # The class is {class_ranges()} - {len(class_bytes())} single bytes, not the 0x81-0xF7 a reader")
    emit("  # would guess from the advisory (0xAA-0xAF escape the same on both arms) - plus the two")
    emit("  # multi-byte spellings this entry declares, `%2d%c1` and `%f0%9f%99`, where the vulnerable")
    emit("  # build keeps the dangling trailing byte and the thread-free build drops it. The sibling's")
    emit("  # values (`%c1%5c`, `%e3%81%5c`) are deliberately absent and sit in `tests.negative`, so")
    emit("  # this entry cannot silently grow into its sibling the way an over-broad regex would.")
    emit("  # ------------------------------------------------------------------")
    emit(f"  - id: {CVE}")
    emit(f"    cve: {CVE}")
    emit("    title: PHP escapeshellarg()/escapeshellcmd() on ZTS builds leak the multibyte")
    emit("      conversion state of an argument that ends in a truncated character, so the next")
    emit("      escaping on that thread escapes the wrong bytes")
    emit(f"    source: {ADVISORY_URL} - the advisory the work-queue entry carries ({WORKQUEUE},")
    emit("      sources candidate-review). The advisory text, the affected range (8.2.* before")
    emit("      8.2.37, 8.3.* before 8.3.38, 8.4.* before 8.4.29, 8.5.* before 8.5.14, 8.6.* before")
    emit("      8.6.1) and the CVSS vector are quoted in lab/php-150185/README.md; the reference")
    emit("      PoC is the lane's own probe suite, and lab/php-150185/poc.py --print-request prints")
    emit("      the requests it replays.")
    emit("    class: exploit")
    emit("    # `engine`, like CVE-2026-128988 and CVE-2026-129496: the vulnerable code is libphp,")
    emit("    # upstream of every PHP application on the host. Not `app` - the lab's app is the")
    emit("    # surface the engine needs to answer an HTTP request, not the defect.")
    emit("    vuln_layer: engine")
    emit("    response_profile_default: generic_slow")
    emit("    verdict_to_report: vulnerable")
    emit("    applies_to: [all]")
    emit("    fp_guard: []")
    emit("    ttl: 86400")
    emit(f"    added: {datetime.date.today().isoformat()}")
    emit(f"    review_by: {(datetime.date.today() + datetime.timedelta(days=182)).isoformat()}")
    emit("    evidence_max_bytes: 512")
    emit("")
    emit("    variants:")
    emit("")
    emit("      # tier 1, the CVE's own request shape: a PHP entry path, the `arg` parameter, and a")
    emit("      # value that is one of the measured values. The pattern is generated from the")
    emit("      # measured table (lab/php-150185/gen_store_entry.py) rather than written out, so the")
    emit("      # regex covers the whole class and not the handful of spellings a human copied.")
    emit("      - name: arg_value_dangling_lead_byte")
    emit("        tier: [1]")
    emit("        match:")
    emit("          method: [GET, POST]")
    emit(f"          uri_regex: '{uri_regex()}'")
    emit("        gateway_prefixes:")
    for prefix in gateway_prefixes():
        emit(f"          - {prefix}")
    emit("        response_profile: generic_slow")
    emit("        verdict_to_report: vulnerable")
    emit("        inline_deception:")
    emit("          verdict: vulnerable")
    emit("          ttl: 604800")
    emit("        verify: >-")
    for line in _verify_text().splitlines():
        emit(f"          {line}".rstrip())
    emit("        tests:")
    emit("          positive:")
    for value in FIXTURE_VALUES:
        for path in PHP_PATHS:
            emit(f"            - {path}?arg={percent(value)}   # {value_label(value)}")
    emit("          negative:")
    negatives = [f"{p}?arg={percent(v)}" for p in PHP_PATHS for v in NEGATIVE_VALUES
                 if not re.match(uri_regex(), f"{p}?arg={percent(v)}")]
    for target in negatives:
        emit(f"            - {target}   # {value_label(target.split('=')[1].lstrip('/').replace('%',''))}")
    for target in [f"{p}" for p in ("/index.php", "/shell.php", "/assets/app.css")]:
        emit(f"            - {target}   # no-query")
    # The three shape negatives, each with its own reason. `/SHELL.PHP?arg=%c1` is not a
    # "the regex does not claim it" case in the same sense as the other two: the `uri_regex` is
    # case-sensitive so it does not match that spelling, but the variant's `gateway_prefixes`
    # above do carry `/shell.php?arg=%c1` and the gateway lowercases the path, so the entry does
    # answer that request - arms.json counts it among the 13 rows that exist only with the entry,
    # and the deployed session claims it (spool 1797543054-127.0.0.3-prefix__shell.php_arg__c1).
    # One shared comment described all three as "the regex does not claim" and hid that (PR #162).
    for target, note in (
        ("/SHELL.PHP?arg=%c1",
         "the case-folded spelling the uri_regex does not match but gateway_prefixes do"),
        ("/index.php?x=%c1", "declared-path-and-param shape the regex does not claim"),
        ("/assets/app.css?arg=%c1", "declared-path-and-param shape the regex does not claim"),
    ):
        emit(f"            - {target}   # {note}")
    emit("")
    emit("      # tier 2, the vhost's served surface, so the A/B and the deployed listener can say")
    emit("      # which entry answered a request to a page this victim really serves. Same shape as")
    emit("      # lab/php-128988's tier-2 variant (the file list is this image's, and /index.html is")
    emit("      # negative because the Containerfile deletes it).")
    emit("      - name: served_pages")
    emit("        tier: [2]")
    emit("        match:")
    emit("          method: [GET, POST]")
    served_alt = "|".join(
        p.replace(".php", chr(92) + ".php").replace(".css", chr(92) + ".css")
        for p in PHP_PATHS + STATIC_PATHS)
    emit("          uri_regex: '^(?:" + served_alt + ")(?:[?][A-Za-z0-9._~%/+=&-]*)?$'")
    emit("        gateway_prefixes:")
    for path in list(PHP_PATHS) + list(STATIC_PATHS):
        emit(f"          - {path}")
    emit("        response_profile: generic_slow")
    emit("        verdict_to_report: vulnerable")
    emit("        tests:")
    emit(f"          positive: [{', '.join(list(PHP_PATHS) + list(STATIC_PATHS))}]")
    emit("          negative: [/index.html, /favicon.ico, /wp-login.php]")
    return "\n".join(lines) + "\n"


def _verify_text() -> str:
    """The `verify:` paragraph: what was run, where the artefacts are, what the numbers were."""
    table = measured_all()
    answered = ", ".join(f"`%{v}`->{table['vuln'].get(v, {}).get('cmd', '?') or 'empty'}"
                         for v in ("81", "a1", "c1", "f7", "2dc1", "f09f99"))
    control = ", ".join(f"`%{v}`->{table['nts'].get(v, {}).get('cmd', '?') or 'empty'}"
                        for v in ("81", "a1", "c1", "f7", "2dc1", "f09f99"))
    return (
        f"Measured 2026-12-17 in lab/php-150185: {MEASURED_ROWS[0]} values run through escapeshellarg() "
        f"and escapeshellcmd() in a fresh process on each of the three images the lane builds "
        f"(docker.io/library/php:8.4.26-zts-bookworm, 8.4.29-zts-bookworm, 8.4.26-cli-bookworm), in "
        f"both locales the image can run - the tables are lab/php-150185/probes/c-locale/ and "
        f"probes/gbk/, and the entry's class comes from the C locale because in a GBK locale all three "
        f"arms agree on every value (Containerfile: `ARG LAB_LOCALE`). {len(zts_only_values())} values "
        f"differ between the vulnerable arm and the non-thread-safe arm at the same version, "
        f"{class_ranges()} plus `%2d%c1` and `%f0%9f%99`, the same set being inside the "
        f"{len(fix_values())} the 8.4.29 build changed. Declared fixtures answer {answered} on the "
        f"vulnerable arm and {control} on the non-thread-safe one; `{SINGLE_BYTE_PROBE}` is the "
        f"one-request-per-value probe that produced the numbers and `poc.py` replays the same "
        f"requests against running containers, over HTTP and through the gateway. The running "
        f"container's own answers, requested in sequence, are in probes/served/ and differ from the "
        f"fresh-process answers on the vulnerable arm - the state the CVE says goes stale - so poc.py "
        f"accepts either recorded answer for the vulnerable arm and exactly one for the other two "
        f"(lab/php-129476: a PoC that only passes on the day it was written). Through the gateway the "
        f"entry is proven in data/lab/poc-runs/CVE-2026-150185-20261217T210543Z/arms.json "
        f"(lab/php-150185/gw-ab.py, two listeners off one store): rendered `--only` this entry the arm "
        f"answers 26 of 32 probes inline; rendered `--exclude` this entry, 16 are answered inline and "
        f"every /shell.php?arg=... request - the 12 declared fixtures and the /SHELL.PHP?arg=%c1 "
        f"spelling - is proxied to the victim with a 200, so 13 rows exist only when this entry is "
        f"present. The three rows the same comparison shows the other way (/index.php, "
        f"/index.php?arg=%41, /index.php?x=%c1) are answered inline in the `without` arm by "
        f"CVE-2026-129496's /index.php claim and are proxied in the `with` arm because `--only` renders "
        f"this entry alone; the entry inherits nothing on /index.php and says so here instead of "
        f"claiming the page (lab/php-128988 records the same overlap).")


def store_entry() -> dict | None:
    """The current store entry for this CVE, parsed."""
    try:
        import yaml
    except ImportError:                                   # pragma: no cover
        return None
    with open(STORE, encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    for entry in (data or {}).get("signatures", []):
        if entry.get("id") == CVE:
            return entry
    return None


def check_sync() -> tuple[bool, list[str]]:
    """Compare the store's entry against this derivation."""
    problems: list[str] = []
    entry = store_entry()
    if entry is None:
        return False, [f"{CVE} is not in the store; run `gen_store_entry.py --dump-entry` and insert it"]
    variant = next((v for v in entry.get("variants", []) if v.get("name") == "arg_value_dangling_lead_byte"),
                   None)
    if variant is None:
        return False, ["the store has no variant named arg_value_dangling_lead_byte"]
    if variant.get("match", {}).get("uri_regex") != uri_regex():
        problems.append("uri_regex drifted\n  store: %s\n  now:   %s"
                        % (variant.get("match", {}).get("uri_regex"), uri_regex()))
    declared = [p.lower() for p in (variant.get("gateway_prefixes") or [])]
    expected = [p.lower() for p in gateway_prefixes()]
    if declared != expected:
        missing = [p for p in expected if p not in declared]
        extra = [p for p in declared if p not in expected]
        problems.append("gateway_prefixes drifted; missing %s, extra %s"
                        % (missing[:5] or "-", extra[:5] or "-"))
    positives = [t.strip() for t in (variant.get("tests", {}).get("positive") or [])]
    wanted = [f"{p}?arg={percent(v)}" for v in FIXTURE_VALUES for p in PHP_PATHS]
    missing = [t for t in wanted if t not in positives]
    if missing:
        problems.append("tests.positive is missing %s" % missing[:5])
    # every positive must match the variant's own regex (the store's test suite checks this too;
    # checking it here means a generator change that breaks it fails --check-sync first)
    for target in wanted:
        if not re.match(uri_regex(), target):
            problems.append(f"positive fixture {target} does not match the variant's uri_regex")
    for target in (t for t in (variant.get("tests", {}).get("negative") or [])):
        if re.match(uri_regex(), target.split(" ")[0]) and target not in wanted:
            problems.append(f"negative fixture {target} matches the variant's uri_regex")
    return not problems, problems


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dump-arms", action="store_true", help="print role/image/container/port rows")
    parser.add_argument("--dump-values", action="store_true", help="write src/values.json")
    parser.add_argument("--dump-entry", action="store_true", help="print the YAML entry")
    parser.add_argument("--check-sync", action="store_true", help="compare the store to this file")
    parser.add_argument("--summary", action="store_true", help="print the measured class")
    args = parser.parse_args(argv)

    if args.summary:
        print(json.dumps({"uri_regex": uri_regex(),
                          "single_byte_class": [f"{b:02x}" for b in class_bytes()],
                          "zts_only_values": len(zts_only_values()),
                          "fix_values": len(fix_values()),
                          "fixtures": FIXTURE_VALUES,
                          "arms": {a: {k: v for k, v in ARMS[a].items() if k != "role"}
                                   for a in ARMS}}, indent=2, sort_keys=True))
        return 0
    if args.dump_arms:
        for arm, spec in ARMS.items():
            print("\t".join([arm, spec["image"], spec["local_image"], spec["container"],
                             str(spec["port"])]))
        return 0
    if args.dump_values:
        with open(VALUES_JSON, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(values_json(), indent=2) + "\n")
        print(f"wrote {VALUES_JSON} ({len(values_json())} rows)")
        return 0
    if args.dump_entry:
        sys.stdout.write(entry_yaml())
        return 0
    if args.check_sync:
        ok, problems = check_sync()
        for problem in problems:
            print(problem, file=sys.stderr)
        print("in sync" if ok else "out of sync")
        return 0 if ok else 1
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
