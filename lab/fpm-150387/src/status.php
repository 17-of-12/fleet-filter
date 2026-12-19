<?php
/**
 * CVE-2026-150387 - an application page called `status.php`, and the reason the entry's variant 1
 * carries it as a *negative* fixture.
 *
 * `/status.php` is the path an administrator creates first, and it is the path the FPM status
 * endpoint is routinely confused with. It matters to this lane because of what the projection does
 * with it: the declared prefix `/status` matches `/status.php`, while variant 1's regex
 * (`^/status(?:\.json|\.html)?...$`) does not. So the A/B shows the one row where the enforcement
 * is wider than the pattern, and the entry says so instead of letting a reader discover it - the
 * same way CVE-2026-63030 states that declaring `/wp-json/batch/v1` also claims `/wp-json/batch/v1x`.
 *
 * It also has no query parameters of its own, which is why `/status.php?z=...` is a negative for
 * variant 2 as well.
 */

declare(strict_types=1);

require __DIR__ . '/labapp.php';

$fields = lab_respond('status');

echo lab_page($fields, 'Lab app - status.php',
    "<p>The application's own status page. Not the FPM status endpoint, and not the page the CVE is in.</p>\n");
