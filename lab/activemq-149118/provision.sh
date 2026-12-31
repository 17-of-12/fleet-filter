#!/usr/bin/env bash
# CVE-2026-149118 - Apache ActiveMQ Classic victims, provisioned on ff-apache02 (10.20.0.226).
#
# The two containers this entry's evidence rests on, and the exact commands that created them
# (lab/manifest.json and lab/activemq-149118/arms.tsv carry the same facts in machine form):
#
#   ff-activemq-149118-vuln    docker.io/apache/activemq:6.4.0   :8196 -> 61614  the victim
#   ff-activemq-149118-patched docker.io/apache/activemq:6.4.1   :8197 -> 61614  the fixed twin
#
# Why 6.4.0 / 6.4.1 and not 5.19.5 / 5.19.13.
#
# The advisory gives two fixed releases: 5.19.13 on the 5.19 line and 6.4.1 on the 6.x line.
# Docker Hub offers both pairs, but 5.19.5's fixed twin is eight releases away, while 6.4.0 and
# 6.4.1 are adjacent tags in the same repository whose only difference is the fix. The
# differential this lane records - 101 on 6.4.0 for a subprotocol the 6.4.1 build refuses with
# 400 - is then attributable to the fix and not to eight releases of unrelated change.
# (Measured through the registry API: `docker manifest inspect --verbose` returns no inline
# config for these OCI manifests - the wall lab/apps/apache.md-style "exits 0 with nothing" -
# so the config came from `auth.docker.io` + `registry-1.docker.io/v2/apache/activemq/blobs`;
# both tags expose 61614/tcp, i.e. the Docker images ship the WebSocket connector even where the
# shipped activemq.xml has it commented out. See lab/apps/activemq.md.)
#
# The precondition the advisory names and the image does not enable.
#
# GHSA-f4mg-cf9c-993j: "WebSocket transport is disabled by default in the standard broker
# configuration", and the shipped activemq.xml line 196 really is commented:
#   <!-- <transportConnector name="ws" uri="ws://0.0.0.0:61614?maximumConnections=1000&..."/> -->
# So a stock `podman run docker.io/apache/activemq:6.4.0` answers nothing on 61614 and the
# exploit has no listener to hit. Both arms therefore run with the lane's own copy of that file
# with the ws line uncommented (conf/activemq-vuln.xml, conf/activemq-patched.xml - identical
# except the brokerName, so the pair differs by the broker build and nothing else), mounted over
# the image's conf file. This is the same class of wall as `wp core install` in
# lab/apps/wordpress.md: the vulnerability's own precondition has to be built, not assumed.
set -euo pipefail

IMAGE_VULN=docker.io/apache/activemq:6.4.0
IMAGE_PATCHED=docker.io/apache/activemq:6.4.1
CONTAINER_VULN=ff-activemq-149118-vuln
CONTAINER_PATCHED=ff-activemq-149118-patched
PORT_VULN=8196          # container 61614 (the ws transport connector), published on the host
PORT_PATCHED=8197       # highest port allocated before this lane was 8195 (lab/manifest.json)
STAGE=/tmp/ff-149118-stage
RUNTIME=${RUNTIME:-podman}
SSH_TARGET=${SSH_TARGET:-operator@10.20.0.226}
SSH_KEY=${SSH_KEY:-$HOME/.ssh/fleet_dispatch_key}
LOG=$(dirname "$0")/provision.log

log() { # every command's output and exit status lands in provision.log, as the other lanes do
  local cmd="$1" out rc
  out=$(eval "$cmd" 2>&1); rc=$?
  { printf '\n$ %s\n[exit %s]\n%s\n' "$cmd" "$rc" "$out"; } >> "$LOG"
  return $rc
}

# 1. stage the lane's conf over the ssh key (the ssh behind a tar pipe must not carry -n)
tar -C "$(dirname "$0")" -cf - conf payloads \
  | ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH_TARGET" "mkdir -p $STAGE && tar -C $STAGE -xf -"

# 2. pull both images (pulled once, then `podman images` proves it; the pull itself takes minutes
#    and the log line is the evidence that this session did it)
log "sudo -n $RUNTIME pull $IMAGE_VULN"
log "sudo -n $RUNTIME pull $IMAGE_PATCHED"

# 3. create the pair. The web console (8161) and openwire (61616) are NOT published: the surface
#    this CVE is about is the ws connector, and publishing only 61614 keeps the victim to the
#    port the rule and the PoC both talk to.
log "sudo -n $RUNTIME rm -f $CONTAINER_VULN $CONTAINER_PATCHED" || true
log "sudo -n $RUNTIME run -d --name $CONTAINER_VULN \
        -p $PORT_VULN:61614 \
        -v $STAGE/conf/activemq-vuln.xml:/opt/apache-activemq/conf/activemq.xml:ro \
        $IMAGE_VULN"
log "sudo -n $RUNTIME run -d --name $CONTAINER_PATCHED \
        -p $PORT_PATCHED:61614 \
        -v $STAGE/conf/activemq-patched.xml:/opt/apache-activemq/conf/activemq.xml:ro \
        $IMAGE_PATCHED"

# 4. wait for the broker to answer, and record what it says. The build probe the other lanes
#    re-read (/opt/app/build-probe.txt) is the version string in the broker's own log here,
#    because a real image has no app tree to stamp.
for pair in "$CONTAINER_VULN:$PORT_VULN" "$CONTAINER_PATCHED:$PORT_PATCHED"; do
  name=${pair%%:*}; port=${pair##*:}
  for _ in $(seq 1 60); do
    if curl -s -o /dev/null --max-time 3 "http://127.0.0.1:$port/"; then break; fi
    sleep 2
  done
  log "sudo -n $RUNTIME logs --tail 20 $name"
  log "curl -s -i --max-time 5 http://127.0.0.1:$port/ | head -5"
done

echo "provisioned: $CONTAINER_VULN (:$PORT_VULN), $CONTAINER_PATCHED (:$PORT_PATCHED); log $LOG"
