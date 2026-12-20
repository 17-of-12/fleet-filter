<?php
// CVE-2026-151070 lab route: the PDO surface. The reference PoC ships this as its own script
// (ref/0xVyper-CVE-2026-151070-PoC/poc/quote_pdo.php), so the path the signature entry names for the
// PDO half carries the reference's own name. The implementation is index.php, which answers
// X-Lab-Esc-Mode: pdo_quote on this path and mysqli_real_escape_string on the other two.
require __DIR__ . '/index.php';
