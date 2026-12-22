#!/usr/bin/env bash
# Measure what `php -r` does with more than one argument - the fact friction-173 is filed against, and
# the fact tests/unit/test_container_php_r_code_args.py turns into a project-wide gate.
#
#   php -r '<code>' '<more>'   executes only the first quoted string; everything after it is $argv.
#
# Written that way, a build step that should have written facts.json keys and then died(3) exits 0
# having done nothing - the failure class this project has been bitten by twice (friction-158). The two
# fact-merge steps of lab/php-151070/Containerfile lost server_version and extensions_loaded that way,
# and so did the key-presence check at its line 114 until friction-173's fix collapsed the three chunks
# into one program.
#
# This script asserts the measured behaviour rather than the wished-for one: the code argument runs
# (exit 3 from die(3)) and a second quoted chunk does not (exit 0). It is the repro the fix cites;
# the check that runs in CI is the Python module named above, which needs no php at all.
#
# How php is reached:
#   FF_PHP='php' or 'docker run --rm php:8.4.26-apache php'  an explicit command prefix; use whichever
#                                                            php you want measured,
#   otherwise plain `php` when it is on PATH, and failing that ssh to FF_HOST (default 10.20.0.226,
#   ff-apache02) and run the image with podman - how this repro was first executed.
set -u

if [ -n "${FF_PHP:-}" ]; then
    php_cmd="$FF_PHP"
elif command -v php >/dev/null 2>&1; then
    php_cmd="php"
else
    host="${FF_HOST:-10.20.0.226}"
    image="${FF_PHP_IMAGE:-docker.io/library/php:8.4.26-apache}"
    php_cmd="ssh -o StrictHostKeyChecking=no \"$host\" \"sudo -n podman run --rm --pull=never $image php\""
fi

one="$(eval "$php_cmd -r 'echo 1; die(3);'"   >/dev/null 2>&1; echo "$?")"
two="$(eval "$php_cmd -r 'echo 1;' 'die(3);'" >/dev/null 2>&1; echo "$?")"

echo "php -r 'echo 1; die(3);'  -> exit $one (the code argument ran)"
echo "php -r 'echo 1;' 'die(3);' -> exit $two (the second chunk is \$argv, so php never ran it)"

[ "$one" = 3 ] || { echo "FAIL: php did not run the code in its own -r argument (exit $one, expected 3)"; exit 1; }
[ "$two" = 0 ] || { echo "FAIL: php -r took a second argument and still exited $two, not the expected 0 -"; \
                    echo "FAIL: if php ever starts executing it, the one-code-argument rule this lane" \
                         "follows changes too (tests/unit/test_container_php_r_code_args.py)."; exit 1; }
echo "ok: one quoted argument is code, every argument after it is \$argv (friction-173)"
