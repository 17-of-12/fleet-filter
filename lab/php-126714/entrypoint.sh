#!/bin/sh
# CVE-2026-126714 lab container entrypoint - the reference lab's supervisor, vendored.
#
# Why a supervisor at all (VABISMO/PHPAfterShell-poc docker-compose.yml, quoted in full there):
# the exploit's interruption is a memcg OOM, and the kernel may select the apache *master*
# instead of a worker. Docker's own restart backoff reaches ~1 minute and starves the exploit of
# its attempt budget, so the reference lab respawns the master itself: while the pidfile's pid is
# alive, sleep; once it is gone, sweep orphaned children (they cannot fork replacements and would
# pin :80 with a backlog nobody drains) and start a fresh master with a full worker pool.
#
# The two `chmod`s are also the reference's: the webroot has to be writable for the gadget's
# webshell drop, and /tmp (the session dir) has to stay world-writable-sticky so mod_php can
# create/replace session files whatever the bind-mount ownership ends up being. They are kept in
# the entrypoint even though the image build sets them, because a volume mount on /tmp replaces
# the image's mode - the same reason the reference keeps them in its command.

set -eu

chmod 777 /var/www/html
chmod 1777 /tmp

while true; do
    p=$(cat /var/run/apache2/apache2.pid 2>/dev/null || true)
    if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then
        sleep 2
    else
        pkill -9 apache2 2>/dev/null || true
        sleep 0.3
        apache2-foreground || sleep 1
    fi
done
