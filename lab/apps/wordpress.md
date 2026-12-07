# WordPress runbooks

## Versions

- Core advisories are narrow: CVE-2026-63030 affects 6.9.x < 6.9.5 and 7.0.x < 7.0.2. A 6.8.2 victim
  was built first and could never be vulnerable - check the range before building.
- Plugin and theme CVEs outnumber core ones and name a plugin version, not a WordPress version. The
  plugin must be installed at the affected version; the core version is irrelevant to those.

## Pin the version (learned the hard way, 2026-12-07)

WordPress core auto-updates itself. A container recorded as 6.9.4 was found serving **7.1.5** after two
weeks, which is outside the advisory range it was built for - so every attempt against it was an attempt
against a patched install, and nothing in the tree could see the drift. Every victim container must be
started with core updates disabled and must be checked before a verification run:

```bash
podman run -d --name ff-wp-694 --network ff-wp -p 8094:80 \
  -e WORDPRESS_DB_HOST=ff-wp-db:3306 -e WORDPRESS_DB_USER=wp -e WORDPRESS_DB_PASSWORD=wppass \
  -e WORDPRESS_DB_NAME=wp694pinned \
  -e WORDPRESS_CONFIG_EXTRA="define('AUTOMATIC_UPDATER_DISABLED', true);" \
  docker.io/library/wordpress:6.9.4

bin/lab-version-check.py --only CVE-2026-63030   # recorded version vs the running one
```

The drifted container is kept as `ff-wp-694-drifted-715`. The database needs its own name when the
victim is rebuilt, because the installer refuses to run against a database that already has tables.

## Build

```bash
podman exec ff-wp-db mariadb -uroot -p*** -e \
  "CREATE DATABASE IF NOT EXISTS wp694; GRANT ALL ON wp694.* TO wp@'%'; FLUSH PRIVILEGES;"
podman run -d --name ff-wp-694 --network ff-wp -p 8094:80 \
  -e WORDPRESS_DB_HOST=ff-wp-db:3306 -e WORDPRESS_DB_USER=wp ... \
  -e WORDPRESS_CONFIG_EXTRA="define('AUTOMATIC_UPDATER_DISABLED', true);" \
  docker.io/library/wordpress:6.9.4
```

The pin is not optional here either: a Build command without it recreates the container that drifted
from 6.9.4 to 7.1.5 (see *Pin the version* above).

## Preconditions

- **Permalinks.** A REST route answers 404 until permalinks are set to anything but "plain"; that
  reads exactly like a missing endpoint and cost time on 63030.
- The installer must be completed (`wp core install`) or every admin-ajax and REST call redirects.

## Verification

- The request, then the control with the route disabled.
- Record the plugin/theme version and how it was installed - "from the dashboard" is not reproducible.

## Walls

- A 404 is usually permalinks, not absence.
- A 503 "Briefly unavailable for scheduled maintenance" is `.maintenance` from an interrupted core
  update - and an install that got that far has probably moved to a version outside your advisory.
- WordPress core rotates the REST nonce; a 403 on `/wp-json/` is often that, not the bug.
