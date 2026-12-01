#!/usr/bin/env bash
# CVE-2026-129243 - GeoServer victims, and the host swap that this entry's provisioning went through.
#
# The pair this entry's evidence rests on:
#
#   ff-geoserver-129243          docker.io/kartoza/geoserver:2.28.5   the CVE version
#   ff-geoserver-129243-patched  docker.io/kartoza/geoserver:2.28.6   the fix
#
# Both were created on ff-apache02 (10.20.0.226, :8116 / :8117) on 2026-12-01T01:05Z; that host
# stopped answering ~10 minutes later, and the same pair was created a second time on
# ff-apache01 (10.20.0.225, same ports) at 2026-12-01T01:41Z, 26 minutes after the stall.
# Both halves are recorded; the second half is the one the session and the A/B in data/lab/ were
# produced against.
#
# Why these two images (the same reasoning CVE-2026-120705 recorded, applied to this CVE):
# GHSA-rv5g-g2r9-58rj fixes gs-ows in 2.27.7, 2.28.6 and 3.0.2. `docker.io/osgeo/geoserver` - the
# registry namespace the advisory's repo column suggests - does not exist (measured 2026-11-30,
# `{"message":"object not found"}`, see lab/geoserver-120705/provision.sh); kartoza publishes the
# exact advisory versions. 2.28.5 is the last affected 2.28 release and 2.28.6 is the fix, so the
# twins differ by nothing but the fix - which for this CVE is the whole point: the fix is on the
# path every request takes (choosing the service), so the same request answers differently on the
# two builds and the store can state `verdict_to_report: vulnerable` instead of inferring it.
#
# Why a second pair on ff-apache01 instead of reusing the 120705 pair (the first plan, recorded in
# lab/apps/geoserver.md): the entry wants its own victim so its manifest row, its listener backend
# and its PoC runs all name one container per version; and the 120705 pair is cited by a merged
# entry whose A/B must stay reproducible against a listener whose backend is that pair.
#
set -euo pipefail

IMAGE_VULN=docker.io/kartoza/geoserver:2.28.5
IMAGE_PATCHED=docker.io/kartoza/geoserver:2.28.6

# ---------------------------------------------------------------- ff-apache02, 2026-12-01T01:05Z
# As run, root through the fleet key:
#   ssh -i ~/.ssh/fleet_dispatch_key operator@10.20.0.226
#   (the images were already in the host's store from CVE-2026-120705, so no pull was needed)
podman run -d --name ff-geoserver-129243          -p 8116:8080 "$IMAGE_VULN"
podman run -d --name ff-geoserver-129243-patched  -p 8117:8080 "$IMAGE_PATCHED"

# Both answered: :8116 served the 2.28.5 UI, :8117 the 2.28.6 one, and the differential measured on
# them (the bypassed CreateStoredQuery 200 on 2.28.5 / 401 on 2.28.6, recorded in the store comment)
# is real. What happened next is the wall this file records: ~10 minutes later the host stopped
# answering on every port - sshd accepted TCP and then timed out in banner exchange, every HTTP
# listener on the host (8080, 8114-8117, 8090) timed out, ping answered - with four GeoServer JVMs
# running on a machine that also runs the WordPress, PHP and Drupal victims. See
# lab/apps/geoserver.md "Wall: a fourth GeoServer JVM took the host down".
#
# The containers still exist on ff-apache02; they were not recreated or removed, and the manifest
# still declares them there so the host's inventory keeps its record when it comes back.

# ---------------------------------------------------------------- ff-apache01, 2026-12-01T01:41Z
# The pair the recorded run uses. ff-apache01 (10.20.0.225, 7 GiB, running only
# `ff-httpd-2.4.66` and `httpd-poc`) was healthy and idle, and it is the other victim host
# declared in lab/manifest.json, so the entry does not have to invent a host.
#
# The memory cap is not cosmetic and it is the lesson from ff-apache02: an uncapped kartoza
# container lets Tomcat size its heap from the host's whole RAM (2 GiB+ each), which is how a
# fourth JVM on a 7 GiB-class victim host ends in a host that answers nothing. On ff-apache01
# both containers are capped at 2 GiB with an explicit heap so the pair fits beside httpd:
podman pull "$IMAGE_VULN"
podman pull "$IMAGE_PATCHED"
podman run -d --name ff-geoserver-129243         -p 8116:8080 -m 2g \
    -e JAVA_OPTS="-Xms512m -Xmx1g -XX:MaxMetaspaceSize=320m" "$IMAGE_VULN"
podman run -d --name ff-geoserver-129243-patched -p 8117:8080 -m 2g \
    -e JAVA_OPTS="-Xms512m -Xmx1g -XX:MaxMetaspaceSize=320m" "$IMAGE_PATCHED"

# Same boot-time rule as the 120705 runbook (Wall 3): Tomcat + GeoServer needs 60-90 s before the
# listener answers, so probe before believing anything -
#   until curl -sf http://127.0.0.1:8116/geoserver/ -o /dev/null; do sleep 5; done
# and the seed password is per container, in /opt/geoserver/data_dir/security/pass.txt (Wall 2),
# not admin:geoserver. The security/services.properties the kartoza data_dir ships is what makes
# this CVE measurable at all - it is what the bypassed request skips:
#   wfs.CreateStoredQuery=ADMIN,GROUP_ADMIN
#   wfs.DropStoredQuery=ADMIN,GROUP_ADMIN
