#!/bin/sh
# Start the stand-in for acronis-backup-srv, then Apache.
#
# Order matters and it is not cosmetic: the plugin's lib/Srv/SocketClient.php turns any failure to
# connect into the exception "An error has occurred. Please try again later or contact your
# administrator." and Application::run() then *recursively retries* (up to
# MAX_ATTEMPTS_FOR_JSON_INVALID_RESPONSE) calling scripts/acronis-backup-srv.sh restart. A request
# that arrives before the socket exists is therefore answered with an error page that looks like a
# broken victim, not like a missing service. So the entrypoint waits for the socket.
set -eu

: "${FF_ARM:=vuln}"
: "${FF_SEED:=/opt/ff-acronis-srv/seed.json}"
: "${FF_SOCK:=/run/acronis-backup-srv.sock}"
export FF_ARM FF_SEED FF_SOCK

php /opt/ff-acronis-srv/server.php >> /var/log/ff-acronis-srv.log 2>&1 &
SRV_PID=$!

i=0
while [ ! -S "$FF_SOCK" ]; do
    i=$((i + 1))
    if [ "$i" -gt 100 ]; then
        echo "acronis-backup-srv stub never created $FF_SOCK:" >&2
        cat /var/log/ff-acronis-srv.log >&2 || true
        exit 1
    fi
    sleep 0.1
done

exec "$@"
