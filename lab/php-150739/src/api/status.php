<?php
// CVE-2026-150739 lab route: one of the paths the signature entry names. The implementation is
// the parent index.php; this file exists so a request to this path is answered by the app rather
// than 404ed by Apache - a 404 would look like "it was passed through" and prove nothing.
require __DIR__ . '/../index.php';
