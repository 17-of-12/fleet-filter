#!/usr/bin/env bash
# CVE-2026-133469 - Xen Orchestra victims, provisioned on ff-apache02 (10.20.0.226).
#
# The two containers this entry's evidence rests on, and the exact commands that created them
# (the lab/manifest.json rows for them carry the same facts in machine form).
#
#   ff-xo-133469          docker.io/ronivay/xen-orchestra:5.211.1   :8108   the victim
#   ff-xo-133469-patched  docker.io/ronivay/xen-orchestra:5.213.0   :8109   the fixed twin
#
# Why these two images and not the two versions the advisory names.
#
# Vates fixes this in xo-server 5.211.2 (stable) and 5.213.1 (latest); Xen Orchestra 6.9.2 and
# 6.10.1 are the product releases of the same two trees, and GitHub's npm advisory for the
# `xo-server` package says `<= 5.7.4, patched: none` because npm publishing stopped at 5.7.4
# (npm's dist-tags.latest is still 5.7.4 - measured 2026-11-29 with
# `curl -s https://registry.npmjs.org/xo-server | jq '.["dist-tags"]'`). The community image
# namespace `ronivay/xen-orchestra` publishes xo-server builds per version, which is the only
# place this project can get a *runnable* xo-server at a pinned version without rebuilding the
# monorepo (`docker.io/xen-orchestra/xen-orchestra-server` has no tags - measured the same day).
#
#   * 5.211.1 is the affected stable release (5.211.2 is the fix), and its shipped source
#     still carries the pre-fix provider:
#       packages/xo-server/src/xo-mixins/authentication.mjs
#         this.registerAuthenticationProvider(async ({ token: tokenId }, { ip } = {}) => {
#           if (!tokenId) { return }
#         ...
#           const token = await app.getAuthenticationToken(tokenId)
#     (measured with
#     `podman run --rm --entrypoint sh ...:5.211.1 -c "sed -n '40,70p' .../authentication.mjs"`).
#   * 5.213.0 - the version GitHub's advisory lists as *affected* - ships the fixed tree:
#         const isNonEmptyString = value => typeof value === 'string' && value.length !== 0
#         this.registerAuthenticationProvider(async ({ token: tokenId }, ...) => {
#           if (!isNonEmptyString(tokenId)) { return }
#     i.e. PR #10748's guard, in an image labelled 5.213.0. So the twin proves "an artifact that
#     carries the fix answers 401", not "the 5.213.0 release answers 401"; lab/apps/xen-orchestra.md
#     records that discrepancy instead of smoothing it over.
#
# Both images run the same stack (redis + xo-server behind the container's own HTTP listener on
# port 80), so the pair differs by the application tree and nothing else - the same
# victim/paired-twin shape as lab/drupal-136716/provision.sh.
set -euo pipefail

IMAGE_VULN=docker.io/ronivay/xen-orchestra:5.211.1
IMAGE_PATCHED=docker.io/ronivay/xen-orchestra:5.213.0

# On ff-apache02, as root through the fleet key (`sudo -n`), on the host network namespace
# published per-port the way the other lab victims are:
#   ssh -i ~/.ssh/fleet_dispatch_key operator@10.20.0.226
podman pull "$IMAGE_VULN"
podman pull "$IMAGE_PATCHED"

# HTTP_PORT=80 because the image's entrypoint renders /etc/xo-server/config.toml from
# /xo-server.toml.j2 with HTTP_PORT (default 80) and starts redis + xo-server under monit; with
# no HTTPS_PORT the listener is plaintext, which is what a behind-lb-plain gateway front needs.
podman run -d --name ff-xo-133469 -p 8108:80 -e HTTP_PORT=80 "$IMAGE_VULN"
podman run -d --name ff-xo-133469-patched -p 8109:80 -e HTTP_PORT=80 "$IMAGE_PATCHED"

# The victim needs a user and one issued authentication token before the bypass means anything:
# `{}` is an *unfiltered* token lookup, so with zero tokens in the database there is no token to
# steal and a null result would prove nothing (the same "the precondition the image does not ship"
# rule as `wp core install` in lab/apps/wordpress.md). The image ships the default admin, and the
# token is issued by the application itself through the route the advisory names:
#   curl -s -u admin@admin.net:admin -XPOST -d '{}' -H 'Content-Type: application/json' \
#        http://127.0.0.1:8108/rest/v0/users/<uuid>/authentication_tokens  # -> 201 {"token":{...}}
# The `/users/me/` spelling of that route answers `307` with an empty body on 5.211.1 (measured,
# lab/apps/xen-orchestra.md) and only the canonical uuid path answers 201, which is why the PoC
# resolves the user id before minting.
# `lab/xo-133469/poc.py` does this itself (it signs in, issues the token, and then probes), so
# provisioning the containers is all this script has to do.
