'use strict';
// CVE-2026-143945 — minimal vulnerable test server (Node.js 26.0.0 .. 26.15.0).
//
// Mirrors the conditions under which the bug is reachable remotely:
//   * JSON body is passed straight to JSON.parse()  (framework body-parser does the same)
//   * the SAME request data is used again after the parse (echo endpoint)
//
// Run:  node http-target.js
// Then: python3 ../poc/remote_poc.py 127.0.0.1 18080
//
// Educational / authorised-testing use only.

const http = require('http');

const PORT = parseInt(process.env.PORT || '18080', 10);
const HOST = process.env.HOST || '127.0.0.1';

const server = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => {
    body += c;
    if (body.length > 5_000_000) req.destroy();
  });
  req.on('end', () => {
    let reply;
    try {
      const obj = JSON.parse(body); // <-- the vulnerable call
      reply = 'parsed ok: ' + JSON.stringify(obj).length + ' bytes';
    } catch (e) {
      reply = 'parse error: ' + e.name; // caught, but memory may already be corrupted
    }

    // Ordinary post-parse work on the same data. On a vulnerable build the
    // failed parse above leaves the handle-block/heap in a corrupted state and
    // this trips it (String.prototype.split returns a bogus result / faults).
    const lines = body.split('\n');
    reply += `; lines=${Array.isArray(lines) ? lines.length : 'not-array'}`;

    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end(reply + '\n');
  });
});

server.listen(PORT, HOST, () => {
  console.error(`[target] listening on ${HOST}:${PORT} — node ${process.version}`);
  if (!/^v26\.(0|[1-9]|1[0-5])\./.test(process.version) ||
      /^v26\.15\.0/.test(process.version)) {
    // Intentionally simple: just warn, do not refuse.
    console.error('[target] NOTE: this server is only vulnerable on Node 26.0.0 .. 26.15.0');
  }
});
