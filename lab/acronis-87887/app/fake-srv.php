<?php
/**
 * A stand-in for `acronis-backup-srv`, the Python service the Acronis plugin talks to over a
 * unix socket, so that the *PHP plugin* can answer requests in a container without installing
 * Acronis's own 101 MB Python runtime and without a Cyber Protect Cloud tenant.
 *
 * The contract is read off the vendor's client, not guessed:
 *   lib/Srv/SocketClient.php   fsockopen("unix://" . <path>); write pack('L', strlen($json)) . $json;
 *                              read 4 bytes -> unpack('L') length -> that many bytes of JSON.
 *   lib/JsonRpc/Request.php    {"jsonrpc":"2.0","method":M,"params":P,"id":<uuid>}
 *   lib/JsonRpc/Response.php   requires "id", and requires "result" unless "error" is present.
 * srv/config.ini (conf/srv-config.ini) points the client at /run/acronis-backup-srv.sock because
 * the packaged `socket/` directory is root-owned; the real service listens on the path the same
 * file names.
 *
 * Answers come from srv-seed.json: method -> result. A method the seed does not know is answered
 * with a JSON-RPC error and logged to /var/log/ff-acronis-srv-unknown.log, which is how the seed
 * was grown until the plugin rendered real pages (lab/apps/acronis.md, "Walls").
 *
 * What this stub is NOT: it is not the vulnerability. The CVE is in the PHP plugin's
 * authorization (see app/cpanel.php and conf/vuln.conf); this file only supplies the data the
 * plugin serves once it has decided to answer.
 */

$seedFile = getenv('FF_SEED') ?: __DIR__ . '/seed.json';
$sockPath = getenv('FF_SOCK') ?: '/run/acronis-backup-srv.sock';
$unknownLog = getenv('FF_UNKNOWN_LOG') ?: '/var/log/ff-acronis-srv-unknown.log';

$seed = json_decode(file_get_contents($seedFile), true);
if (!is_array($seed)) {
    fwrite(STDERR, "seed file {$seedFile} is not readable JSON\n");
    exit(1);
}

if (file_exists($sockPath)) {
    @unlink($sockPath);
}
$server = @stream_socket_server('unix://' . $sockPath, $errno, $errstr);
if ($server === false) {
    fwrite(STDERR, "cannot listen on unix://{$sockPath}: {$errstr} ({$errno})\n");
    exit(1);
}
// The plugin connects as whatever user PHP runs as (www-data under mod_php).
@chmod($sockPath, 0777);
fwrite(STDOUT, "listening on unix://{$sockPath}\n");

/** Read exactly $length bytes; the client writes the body in one fwrite but read in 8 KiB chunks. */
function read_exact($connection, $length)
{
    $body = '';
    while (strlen($body) < $length) {
        $chunk = fread($connection, min(8192, $length - strlen($body)));
        if ($chunk === false || $chunk === '') {
            break;
        }
        $body .= $chunk;
    }
    return $body;
}

while (($connection = @stream_socket_accept($server, -1)) !== false) {
    stream_set_timeout($connection, 10);
    $header = read_exact($connection, 4);
    if (strlen($header) === 4) {
        $length = unpack('V', $header)[1];          // pack('L') on x86 == pack('V')
        $request = json_decode(read_exact($connection, $length), true);
        $method = is_array($request) && isset($request['method']) ? $request['method'] : null;
        $id = is_array($request) && array_key_exists('id', $request) ? $request['id'] : null;
        if ($method === null) {
            $response = ['jsonrpc' => '2.0', 'error' => ['code' => -32600, 'message' => 'invalid request'], 'id' => $id];
        } elseif (array_key_exists($method, $seed)) {
            $response = ['jsonrpc' => '2.0', 'result' => $seed[$method], 'id' => $id];
        } else {
            file_put_contents(
                $unknownLog,
                sprintf("%s %s %s\n", date('c'), $method, json_encode($request['params'] ?? null)),
                FILE_APPEND
            );
            $response = [
                'jsonrpc' => '2.0',
                'error' => ['code' => -32601, 'message' => "method {$method} is not seeded"],
                'id' => $id,
            ];
        }
        $raw = json_encode($response);
        fwrite($connection, pack('V', strlen($raw)) . $raw);
    }
    fclose($connection);
}
