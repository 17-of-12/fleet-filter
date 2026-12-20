<?php
// CVE-2026-151070 lab route: the second path the signature entry names, and the reference PoC's own
// file name (ref/0xVyper-CVE-2026-151070-PoC/poc/login.php). The implementation is index.php; this
// file exists so a request to this path is answered by the app rather than 404ed by Apache - a 404
// would look like "the gateway passed it through" and prove nothing (lab/php-150739/src/timezone.php
// carries the same rule and the same reason).
require __DIR__ . '/index.php';
