#!/usr/bin/env bash
# Stage the vendor's plugin tree for the image build, from the vendor's own package.
#
#   url     https://dl.acronis.com/u/ci/cpanel/stable/deb/acronis-backup-cpanel_1.9.3.1031_amd64.deb
#   sha256  32ac7e733dad58f8ecc96cf6827ccfe739abd91993148083eee54cf86e958a07
#           (the SHA256 the repository's own `Packages` index publishes for Version: 1.9.3.1031;
#           the same value `sha256sum` prints for the file that was downloaded on 2026-12-03)
#   size    21787866
#
# Why this is a download and not a vendored copy: the deb is 21 MB, 101 MB unpacked, and the
# repository keeps exactly one build per branch (probed 2026-12-03:
#   acronis-backup-cpanel-1.9.3-1030.el7.x86_64.rpm  404
#   acronis-backup-cpanel-1.9.4-1022.el7.x86_64.rpm  404
#   acronis-backup-cpanel_1.9.4.1022_amd64.deb       not listed in stable/deb/Packages
# so the affected builds cannot be fetched and the fixed build is the only real artifact there is.
# See lab/apps/acronis.md ("Walls") for what that costs the entry.
set -euo pipefail

SRC=$(cd "$(dirname "$0")" && pwd)          # resolved before any cd: the stage lives inside $SRC
URL=${ACRONIS_DEB_URL:-https://dl.acronis.com/u/ci/cpanel/stable/deb/acronis-backup-cpanel_1.9.3.1031_amd64.deb}
SHA=${ACRONIS_DEB_SHA256:-32ac7e733dad58f8ecc96cf6827ccfe739abd91993148083eee54cf86e958a07}
STAGE=${STAGE:-$SRC/tmp}

mkdir -p "$STAGE"
cd "$STAGE"

if [ ! -f acronis-backup-cpanel_1.9.3.1031_amd64.deb ]; then
  echo "downloading $(basename "$URL")"
  # `--network host` matters for the build, not for this download; curl here works through the
  # usual proxy. A partial download is worse than none: the sha256 check below is what makes a
  # truncated file loud instead of silent.
  curl -fL --retry 3 -o acronis-backup-cpanel_1.9.3.1031_amd64.new "$URL"
  echo "$SHA  acronis-backup-cpanel_1.9.3.1031_amd64.new" | sha256sum -c -
  mv acronis-backup-cpanel_1.9.3.1031_amd64.new acronis-backup-cpanel_1.9.3.1031_amd64.deb
fi

echo "extracting"
rm -rf rootfs
dpkg-deb -x acronis-backup-cpanel_1.9.3.1031_amd64.deb rootfs

# python/ is the bundled acronis-backup-srv runtime (101 MB of Python 3.8 site-packages). The
# image replaces that service with app/fake-srv.php, so it is pruned; every PHP file the plugin
# serves is kept, and the pruned tree is what the Containerfile copies.
rm -rf rootfs/usr/local/cpanel/base/3rdparty/acronisbackup/python
rm -rf usr
mv rootfs/usr usr

# The postinst creates `config` by copying `config_original` when config/branding.ini is absent;
# a container never runs the postinst, so the build does its job (see also the Containerfile).
if [ ! -f usr/local/cpanel/base/3rdparty/acronisbackup/config/branding.ini ]; then
  rm -rf usr/local/cpanel/base/3rdparty/acronisbackup/config
  cp -r usr/local/cpanel/base/3rdparty/acronisbackup/config_original \
        usr/local/cpanel/base/3rdparty/acronisbackup/config
fi

# Measured on 2026-12-03 with this script: the deb contains 5,269 entries / 4,614 files; excluding
# the bundled python/ runtime the staged tree is 353 files (1.8 MB) plus the 5 files the postinst's
# `config_original -> config` copy adds = 358, and that is what the image copies.
# The tree is not committed to the repo (Acronis ships it proprietary, and the sha256 above is the
# reviewable identity of it), so `docker build` needs this script to have run first.
echo "staged $(find usr -type f | wc -l) files in $STAGE/usr (python/ pruned)"

# The rest of the build context is the lab's own committed files. The context is this directory and
# nothing else, so the image is exactly "the deb's tree + these files" and the Containerfile cannot
# accidentally copy something that is not accounted for.
for f in Containerfile entrypoint.sh app conf; do
  rm -rf "$STAGE/$f"
  cp -a "$SRC/$f" "$STAGE/$f"
done
