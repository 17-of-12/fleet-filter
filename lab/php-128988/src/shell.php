<?php
/**
 * CVE-2026-128988 lab - the second path the store entry declares: /shell.php.
 *
 * The file exists so that `GET /shell.php?cmd=...` is a request Apache answers from disk rather
 * than from a rewrite - the reason lab/php-129496 serves its declared `/check` path as a real file
 * instead of only a FallbackResource target (lab/apps/php.md records a "404 that was a rewrite, not
 * a missing file"). Its whole body is the include below, so the two declared paths answer byte for
 * byte the same and an A/B row that differs is a difference in the rules, not in the app.
 */

declare(strict_types=1);

require __DIR__ . '/index.php';
