<?php
// CVE-2026-151056 lab route: the second named route of the app (an API-style SOAP front). Same
// one-line require of index.php; the entry declares its prefix because the app answers it.
require __DIR__ . '/index.php';
