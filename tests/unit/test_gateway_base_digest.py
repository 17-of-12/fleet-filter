#!/usr/bin/env python3
"""Tests for base-image digest pinning (M4/FF-05, 2026-12-30).

The gateway Containerfile builds `FROM oraclelinux:8` by tag; the project already records the
digest of that tag in container/config.yaml and scanner/config.yaml (resolved by `podman inspect`
on 2026-11-14). These tests pin the two facts together so the gateway build cannot silently slide
back to a moving tag, and so the three images (gateway, canary, scanner) keep agreeing on one base
digest - which is what lets a host store the 259 MB base layer once.

The recorded-digest values are read as text, not through PyYAML: the suite runs under every
interpreter the gate lists, and the system ones may not carry PyYAML.

Runs under Python 3.6+ and 3.12.
"""

from __future__ import print_function

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))

GATEWAY_CONTAINERFILE = os.path.join(ROOT, "gateway", "Containerfile")
SCANNER_CONTAINERFILE = os.path.join(ROOT, "scanner", "Containerfile")
CONTAINER_CONFIG = os.path.join(ROOT, "container", "config.yaml")
SCANNER_CONFIG = os.path.join(ROOT, "scanner", "config.yaml")

PASS = 0
FAIL = 0

DIGEST_RE = re.compile(r"base_image_digest:\s*(sha256:[0-9a-f]{64})")


def check(condition, label, detail=""):
    """Record one assertion and print it, accumulating instead of raising on the first failure."""
    global PASS, FAIL
    if condition:
        PASS += 1
        print("ok   %s" % label)
    else:
        FAIL += 1
        print("FAIL %s %s" % (label, detail))


def read(path):
    """Return the full text of one file in the tree."""
    with open(path) as handle:
        return handle.read()


def recorded_digest(path):
    """The base_image_digest recorded in a config.yaml, or None."""
    match = DIGEST_RE.search(read(path))
    return match.group(1) if match else None


def test_configs_agree_on_one_base_digest():
    """The two records that predate the gateway pin must agree with each other."""
    canary = recorded_digest(CONTAINER_CONFIG)
    scanner = recorded_digest(SCANNER_CONFIG)
    check(canary is not None, "container/config.yaml records a base_image_digest", str(canary))
    check(scanner is not None, "scanner/config.yaml records a base_image_digest", str(scanner))
    check(canary == scanner,
          "the canary and scanner records name the same base digest",
          "%s vs %s" % (canary, scanner))


def test_gateway_base_is_digest_pinned():
    """Every gateway stage builds from the digest-pinned base, not the moving `oraclelinux:8` tag."""
    text = read(GATEWAY_CONTAINERFILE)
    # No unpinned FROM of the base remains: a `FROM ...oraclelinux:8` not followed by @sha256.
    unpinned = [line.strip() for line in text.splitlines()
                if re.match(r"\s*FROM\s+\S*oraclelinux:8\s*(AS\s+\S+)?\s*$", line)]
    check(not unpinned, "no unpinned oraclelinux:8 FROM line remains", str(unpinned))
    # The pin is a single ARG both stages share, so the two stages cannot drift apart.
    arg_match = re.search(r"^ARG BASE_IMAGE=\S*oraclelinux:8@(sha256:[0-9a-f]{64})\s*$",
                          text, re.MULTILINE)
    check(arg_match is not None, "the base is pinned once, in an ARG BASE_IMAGE")
    froms = [line.strip() for line in text.splitlines() if line.strip().startswith("FROM ")]
    check(len(froms) == 2, "the gateway has exactly two stages", str(froms))
    check(all(line == "FROM ${BASE_IMAGE} AS " + name for line, name in zip(froms, ("builder", "runtime"))),
          "both stages build FROM ${BASE_IMAGE}", str(froms))
    return arg_match.group(1) if arg_match else None


def test_scanner_base_default_matches_record(gateway_digest):
    """The scanner's ARG default and record name the same digest the gateway now builds from."""
    text = read(SCANNER_CONTAINERFILE)
    match = re.search(r"^ARG BASE_IMAGE=\S*oraclelinux:8@(sha256:[0-9a-f]{64})\s*$",
                      text, re.MULTILINE)
    check(match is not None, "scanner/Containerfile pins its base by an ARG default")
    if gateway_digest is None:
        return
    check(match is not None and match.group(1) == gateway_digest,
          "the scanner base digest equals the gateway's", str(match and match.group(1)))
    record = recorded_digest(SCANNER_CONFIG)
    check(record is not None and record == gateway_digest,
          "the scanner config record equals the gateway's", str(record))


def main():
    """Run every pinning test group and exit non-zero if any check regressed."""
    test_configs_agree_on_one_base_digest()
    gateway_digest = test_gateway_base_is_digest_pinned()
    test_scanner_base_default_matches_record(gateway_digest)
    print("test_gateway_base_digest.py: %d passed, %d failed" % (PASS, FAIL))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    sys.exit(main())
