#!/usr/bin/env bash
# Repro for a wall hit while building the CVE-2026-151070 arms, and the reason lab/php-151070/Containerfile
# now keeps every php program in ONE quoted argument.
#
#   php -r '<code>' '<more>'   executes only the first quoted string; everything after it is $argv.
#
# Written the wrong way, a build step that should have written facts.json keys and then died(3) exits 0
# having done nothing - the failure class this project has been bitten by twice (friction-158).
# This script asserts the *right* behaviour (the code must exit 3) and therefore exits 1 while the
# two-chunk form is what is being run.
set -u
host="${FF_HOST:-10.20.0.226}"
image="${FF_PHP_IMAGE:-docker.io/library/php:8.4.26-apache}"

# one quoted chunk: PHP runs `echo 1; die(3);` and exits 3
one=$(ssh -o StrictHostKeyChecking=no "$host" \
  "sudo -n podman run --rm --pull=never $image php -r 'echo 1; die(3);' > /dev/null; echo \$?")
# two quoted chunks: only `echo 1;` runs, so the exit code is 0 even though the text says die(3)
two=$(ssh -o StrictHostKeyChecking=no "$host" \
  "sudo -n podman run --rm --pull=never $image php -r 'echo 1;' 'die(3);' > /dev/null; echo \$?")

echo "one chunk -> exit $one (expected 3)"
echo "two chunks -> exit $two (the second chunk was argv, not code)"
[ "$one" = 3 ] || { echo "php -r did not run the code in its first argument"; exit 1; }
[ "$two" = 3 ] || { echo "REPRODUCED: code in a second quoted chunk never runs (exit $two, not 3)"; exit 1; }
