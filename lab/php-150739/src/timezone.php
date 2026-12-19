<?php
// CVE-2026-150739 lab route: one of the paths the signature entry names. The implementation is
// index.php; this file exists so a request to this path is answered by the app rather than 404ed
// by Apache - a 404 would look like "the gateway passed it through" and prove nothing.
require __DIR__ . '/index.php';
