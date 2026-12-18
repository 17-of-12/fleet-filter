<?php
/**
 * CVE-2026-150185 lane: the second declared page. It is a real file that includes index.php, the way
 * lab/php-128988/src/shell.php is, so a request to `/shell.php?arg=%c1` reaches the same front
 * controller through a real path instead of relying on a rewrite (the "404 that was a rewrite, not a
 * missing file" wall lab/apps/php.md records).
 */
require __DIR__ . '/index.php';
