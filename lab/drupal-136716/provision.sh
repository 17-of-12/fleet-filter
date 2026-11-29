#!/usr/bin/env bash
# provision.sh - build the CVE-2026-136716 victim pair on ff-apache02, exactly as run 2026-11-29.
#
# The victims are the official images `drupal:11.4.13` (the 017-patched workhorse inside THIS
# CVE's range 11.4.0..11.4.14 - the release the advisory names as "did not protect your site from
# SA-CORE-2026-019") and `drupal:11.4.14` (the fixed release), provisioned SEPARATELY from the
# 132165 pair so neither CVE's evidence set depends on the other's containers. Same recipe as
# lab/drupal-132165/provision.sh and for the same reasons: an uninstalled image answers the
# installer trivially and would prove nothing, and the settings.php the image ships is a
# placeholder drush refuses to work with until seeded.
#
# The databases (drupal_f, drupal_fp) live on the shared ff-drupal-db MariaDB (max-connections=25,
# the pool size the 017 write-up calls its reliable reproduction config) - one database per site,
# so the two containers are separate installs, not a multisite.
#
# Run from anywhere with ssh access as the sudo-capable user `operator` on 10.20.0.226.
# The conf/ dir next to this script holds the settings.php files drush generated on this host
# (settings-vuln.php for the 11.4.13 site, settings-patched.php for the 11.4.14 one).
set -euo pipefail

HOST=${HOST:-10.20.0.226}
SSH="ssh -o BatchMode=yes operator@$HOST"
P="sudo -n podman"

# 1. databases on the shared MariaDB ---------------------------------------------------
$SSH "$P exec ff-drupal-db mariadb -uroot" <<'SQL'
CREATE DATABASE IF NOT EXISTS drupal_f DEFAULT CHARACTER SET utf8mb4;
CREATE DATABASE IF NOT EXISTS drupal_fp DEFAULT CHARACTER SET utf8mb4;
GRANT ALL PRIVILEGES ON drupal_f.* TO 'drupal'@'%';
GRANT ALL PRIVILEGES ON drupal_fp.* TO 'drupal'@'%';
FLUSH PRIVILEGES;
SQL

# 2. the containers ---------------------------------------------------------------------
# Ports 8106/8107: 8104/8105 belong to the 132165 pair; a container per CVE keeps each
# ledger's victim unambiguous (lab/manifest.json lists all four).
$SSH "$P run -d --name ff-drupal-136716 -p 8106:80 docker.io/library/drupal:11.4.13"
$SSH "$P run -d --name ff-drupal-136716-patched -p 8107:80 docker.io/library/drupal:11.4.14"

# 3. seed settings.php before drush touches the docroot --------------------------------
# The wall, identical to the one the 132165 runbook records: a fresh drupal image's docroot has
# no usable settings.php, `drush` cannot bootstrap ("Drupal core was not installed..."), and
# `dr install` cannot take --db-url. Write the settings file first, then drush site:install
# accepts the existing one. The seeded file must name the database and the site.
seed() {  # $1=container $2=database $3=uri-port
  $SSH "cat > /tmp/seed-settings-$1.php" <<PHP
<?php
\$databases['default']['default'] = [
  'database' => '$2',
  'username' => 'drupal',
  'password' => 'drupal',
  'host' => 'ff-drupal-db',
  'driver' => 'mysql',
  'port' => '3306',
  'prefix' => '',
];
\$settings['hash_salt'] = bin2hex(random_bytes(32));
\$settings['update_free_access'] = FALSE;
\$settings['container_yamls'][] = \$app_root . '/' . \$site_path . '/services.yml';
\$settings['file_scan_ignore_directories'] = ['node_modules', 'bower_components'];
\$settings['entity_update_batch_size'] = 50;
\$settings['entity_update_backup'] = TRUE;
\$settings['install_thread_pool_size'] = 8;
\$config_directories['sync'] = \$admin_root . '/config/sync';
\$settings['config_sync_directory'] = \$admin_root . '/config/sync';
\$settings['trusted_host_patterns'] = ['^127\.0\.0\.1$', '^192\.168\.7\.226$', '^localhost$'];
PHP
  $SSH "$P cp /tmp/seed-settings-$1.php $1:/opt/drupal/web/sites/default/settings.php"
  $SSH "$P exec $1 mkdir -p /opt/drupal/sites/default/files 2>/dev/null || true"
}
# ff-drupal-db is reachable from the default podman network by name on this host (same as the
# 132165 pair's provisioning used); if a fresh network is needed, recreate the container on
# ff-drupal and fix /etc/hosts inside - see lab/apps/drupal.md's DNS wall.

# 4. drush in each container (the image ships composer, not drush) ----------------------
for c in ff-drupal-136716 ff-drupal-136716-patched; do
  $SSH "nohup $P exec -w /opt/drupal $c composer require drush/drush --no-interaction \
        > /tmp/install-${c##ff-drupal-}.log 2>&1 &" || true
done
# (wait for vendor/bin/drush to exist before continuing; this session polled
#  /tmp/install-pair2.done - the command shape here is what was run)

# 5. install each site --------------------------------------------------------------------
$SSH "$P exec -w /opt/drupal ff-drupal-136716 vendor/bin/drush site:install standard \
  --db-url=mysql://drupal:***@ff-drupal-db:3306/drupal_f \
  --site-name=FleetLabF --account-name=admin -y"
$SSH "$P exec -w /opt/drupal ff-drupal-136716-patched vendor/bin/drush site:install standard \
  --db-url=mysql://drupal:***@ff-drupal-db:3306/drupal_fp \
  --site-name=FleetLabFP --account-name=admin -y"

# 6. verify the installed state and capture the generated settings.php --------------------
$SSH "$P exec ff-drupal-136716 vendor/bin/drush --field=drupal-version status"          # 11.4.13
$SSH "$P exec ff-drupal-136716 vendor/bin/drush state:get install_task"                   # done
$SSH "$P exec ff-drupal-136716-patched vendor/bin/drush --field=drupal-version status"    # 11.4.14
$SSH "$P exec ff-drupal-136716-patched vendor/bin/drush state:get install_task"           # done
# (drush status field note: --fields=install-task is not a valid field name; use
#  `drush state:get install_task` - and note drush prints to stderr, redirect 2>&1.)
$SSH "$P cp ff-drupal-136716:/opt/drupal/web/sites/default/settings.php /tmp/s-f.php"
$SSH "$P cp ff-drupal-136716-patched:/opt/drupal/web/sites/default/settings.php /tmp/s-fp.php"
scp -o BatchMode=yes "operator@$HOST:/tmp/s-f.php"    "$(dirname "$0")/conf/settings-vuln.php"
scp -o BatchMode=yes "operator@$HOST:/tmp/s-fp.php"   "$(dirname "$0")/conf/settings-patched.php"

# 7. the measurement matrix (also embedded in every CVE run-direct.sh) -------------------
# curl MUST use --path-as-is here: half the surface this CVE exists on (dot segments, merged
# slashes) is spelling that curl would otherwise normalise away before it ever reaches Apache.
for pair in "8106 vuln" "8107 patched"; do
  set -- $pair
  for p in /core/install.php /core/install.php/foo /core/install%2ephp /core/install%2Ephp \
           /core/../core/install.php /a/b/../../core/install.php /./core/install.php \
           //core/install.php /install.php //install.php /install%2ephp /install%2Ephp \
           /install.php/foo //install.php/foo /update.php /; do
    printf '%-46s %s\n' "$p" "$(curl -s -o /dev/null --path-as-is \
      -w '%{http_code} %{size_download}' "http://$HOST:$1$p" 2>/dev/null || echo 000)"
  done
done
# measured 2026-11-29T00:28Z on :8106, sizes 16474 16468 16476 16476 16452 16488 16477 16455
# 371 371 371 371 371 371 403/157 12323 - and the core-family sizes agree byte-for-byte with the
# 132165 matrix at :8104 wherever the served address has the same length (the page embeds the
# address it was served on, see the runbook's host-reflection wall).
# NOT in this list, measured and rejected: /core/install%2e.php (decodes to install..php, 404)
# and /../install.php (dot-dot above the docroot is an Apache 400 of 347 bytes; it never reaches
# the app, so it is not a route to the installer - dot segments count only while they stay inside).
