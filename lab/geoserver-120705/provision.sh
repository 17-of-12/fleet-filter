#!/usr/bin/env bash
# CVE-2026-120705 - GeoServer victims, provisioned on ff-apache02 (10.20.0.226).
#
# The two containers this entry's evidence rests on, and the exact commands that created them
# (the lab/manifest.json rows for them carry the same facts in machine form).
#
#   ff-geoserver-120705          docker.io/kartoza/geoserver:2.28.5   :8114   the victim
#   ff-geoserver-120705-patched  docker.io/kartoza/geoserver:2.28.6   :8115   the fixed twin
#
# Why these two images.
#
# GHSA-39mw-5chv-jh47 fixes gs-wfs-core in 2.27.7, 2.28.6 and 3.0.2 (gt-metadata in 33.7, 34.6,
# 35.2). The 2.28.x line is the maintenance branch of the release train whose stable is 3.0.x
# (geoserver.org's own November 2026 update says so); 2.28.5 is the last affected 2.28 release
# and 2.28.6 is the fix, so the pair is one minor patch apart and cannot differ by anything but
# the fix itself - the same victim/paired-twin shape as lab/xo-133469/provision.sh and
# lab/drupal-136716/provision.sh.
#
# The image choice itself is forced by the registry (measured 2026-11-30 from ff-apache02):
#   * docker.io/osgeo/geoserver does not exist - the registry answers
#     {"message":"object not found"} for repository osgeo/geoserver, and `podman search
#     docker.io/osgeo/geoserver` only returns osgeo/gdal, osgeo/grass-gis and third-party
#     builds (georchestra/geoserver, geoservercloud/*, vulhub/geoserver).
#   * docker.io/kartoza/geoserver publishes the exact versions the advisory names
#     (GET hub.docker.com/v2/repositories/kartoza/geoserver/tags lists 2.28.5, 2.28.6, 3.0.1,
#     3.0.2 among others), so the pair can be pulled at the CVE's own version numbers instead
#     of approximated.
#
# The images are Tomcat 9-based (Tomcat 9.0.121, JDK 17.0.20, GEOSERVER_DATA_DIR
# /opt/geoserver/data_dir baked into the image); both expose 8080, and the published ports
# follow the lab convention of one host port per victim, next free pair after the last entry
# (ff-php-126714-8427 at 8113).
set -euo pipefail

IMAGE_VULN=docker.io/kartoza/geoserver:2.28.5
IMAGE_PATCHED=docker.io/kartoza/geoserver:2.28.6

# On ff-apache02, as root through the fleet key (`sudo -n`), exactly as run 2026-11-30:
#   ssh -i ~/.ssh/fleet_dispatch_key operator@10.20.0.226
podman pull "$IMAGE_VULN"
podman pull "$IMAGE_PATCHED"

podman run -d --name ff-geoserver-120705 -p 8114:8080 "$IMAGE_VULN"
podman run -d --name ff-geoserver-120705-patched -p 8115:8080 "$IMAGE_PATCHED"

# Tomcat + GeoServer need ~1 minute before the listener answers; wait for both before probing:
#   until curl -sf http://127.0.0.1:8114/geoserver/ -o /dev/null; do sleep 5; done
# (the kartoza entrypoint deploys the webapp at the /geoserver context path; the same probe on
# the patched twin answers on 8115 - see lab/apps/geoserver.md for the redirect shape and the
# seeded demo layers the two data directories ship).
