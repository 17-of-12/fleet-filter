package com.papercut.mf;

/*
 * CVE-2026-160619 lab victim: the PaperCut MF device-integration HTTP surface.
 *
 * What this file is. PaperCut's Application Server is a closed-source Java application that PaperCut
 * ships as an installer (26.0.8 and 26.0.7); no container image exists for either build, so this is
 * the half of a victim that can be built - an HTTP server that answers the routes the signature
 * declares with the answers that surface produces, and that *really deserializes* the request body
 * the way the advisory says the device integration does. lab/apps/papercut.md states which half of
 * the proof this carries and which half the patched twin argues.
 *
 * What the two arms differ by: exactly one thing - whether an ObjectInputFilter is installed on the
 * ObjectInputStream before readObject(). That is the vendor fix for CWE-502 expressed in the only
 * mechanism Java gives for it ("deserialize, but only these classes"):
 *
 *   --arm vuln    no filter. The object graph in the body is reconstructed, so any gadget reachable
 *                 from the classpath runs. With commons-collections 3.2.1 on the classpath and the
 *                 canonical ysoserial CommonsCollections1 payload, the gadget's command runs, and
 *                 the answer names the class that was deserialized.
 *   --arm patched a filter that allows java.* and com.papercut.mf.* and nothing else. The same body
 *                 is refused with java.io.InvalidClassException: ... filter status: REJECTED before
 *                 any constructor runs, which is what "the data is not trusted, so the classes are
 *                 restricted" means in code. The classpath is byte-identical to the vulnerable arm,
 *                 so the 200-vs-400 differential cannot be an artefact of a missing library.
 *
 * The route set comes from routes.txt next to this jar, which lab/papercut-160619/gen_routes.py
 * generates from controller/signatures/signatures.yaml; the Containerfile refuses to build if the
 * committed file and a fresh generation disagree, so the victim cannot serve routes the entry does
 * not claim (the invariant lab/apim-139934 and lab/dotnet-142748 enforce with a generated vhost).
 */

import com.sun.net.httpserver.HttpExchange;
import com.vendor.legacy.SessionState;
import com.sun.net.httpserver.HttpServer;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectStreamClass;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Executors;

public final class DeviceServer {

    /** The Java serialization stream header: STREAM_MAGIC 0xACED, STREAM_VERSION 0x0005. */
    private static final byte[] SERIAL_MAGIC = {(byte) 0xAC, (byte) 0xED, 0x00, 0x05};

    /** The classes the 26.0.8-style filter lets through: the app's own DTOs and the JDK's. */
    private static final List<String> PATCHED_ALLOW = List.of(
            "com.papercut.mf.",   // the application's own serializable classes
            "java.",              // String, collections, dates: the values a device response carries
            "[B",                 // byte[] - a scan job or a print file arrives as bytes
            "[C", "[I", "[J", "[S", "[Z", "[F", "[D");

    private final String arm;
    private final String version;
    private final List<String> routes;
    private final Path payload;
    private final Path marker;

    private DeviceServer(String arm, String version, List<String> routes, Path payload, Path marker) {
        this.arm = arm;
        this.version = version;
        this.routes = routes;
        this.payload = payload;
        this.marker = marker;
    }

    public static void main(String[] args) throws Exception {
        Args a = Args.parse(args);
        for (String required : new String[] {"arm", "version"}) {
            if (a.get(required) == null) {
                System.err.println("--" + required + " is required (the arm the image was built for)");
                System.exit(2);
            }
        }

        if (a.get("expected-sha") != null) {
            // The build's assertion that this jar is the file the build compiled and staged, the way
            // lab/vnu-161211's Containerfile refuses an app file that disagrees with the shipped one.
            String jar = a.get("jar");
            if (jar == null) {
                System.err.println("--expected-sha needs --jar");
                System.exit(2);
            }
            String got = sha256(Path.of(jar));
            if (!got.equals(a.get("expected-sha"))) {
                System.err.println("app jar sha256 " + got + " != expected " + a.get("expected-sha"));
                System.exit(1);
            }
        }

        List<String> routes = readRoutes(a.get("routes"));
        Path payload = Path.of(a.get("payload") == null ? "/opt/app/payloads/legacy-session.bin"
                                                        : a.get("payload"));
        Path marker = Path.of(a.get("marker") == null ? "/tmp/ff-160619-rce" : a.get("marker"));
        DeviceServer server = new DeviceServer(a.get("arm"), a.get("version"), routes, payload, marker);

        if (a.has("self-test")) {
            // `--self-test FILE` writes the probe where the caller asks (the image uses
            // /opt/app/build-probe.txt); `--self-test` alone keeps that default.
            String probe = a.get("self-test") == null ? "/opt/app/build-probe.txt" : a.get("self-test");
            System.exit(server.selfTest(Path.of(probe)));
        }
        if (a.get("port") == null) {
            System.err.println("serve needs --port (or --self-test FILE)");
            System.exit(2);
        }

        HttpServer http = HttpServer.create(new InetSocketAddress("0.0.0.0", Integer.parseInt(a.get("port"))), 0);
        server.register(http);
        http.setExecutor(Executors.newFixedThreadPool(4));
        http.start();
        System.out.println("PaperCut MF " + server.version + " (" + server.arm
                + " arm) listening on 0.0.0.0:" + a.get("port") + "; routes="
                + String.join(",", server.routes));
    }

    // ---- routing ---------------------------------------------------------------------------

    private void register(HttpServer http) {
        for (String route : routes) {
            http.createContext(route, this::handle);
        }
    }

    /**
     * True for a device/API xmlrpc route, with or without a legacy servlet suffix. PaperCut's own
     * endpoints are extension-less; the .app/.jsp/.exe forms are the ones a servlet container
     * historically answered, and a gateway rule that only matches the extension-less path lets the
     * suffixed form through (the lesson lab/apps/movable-type.md records), so the victim answers
     * both and the store entry declares both as fixtures.
     */
    private static boolean isXmlRpcPath(String path) {
        for (String suffix : new String[] {"", ".app", ".jsp", ".exe"}) {
            if (path.endsWith("/xmlrpc" + suffix)) {
                return true;
            }
        }
        return false;
    }

    /** Longest match wins in com.sun.net.httpserver, so /app and /app/rpc/... cannot shadow each other. */
    private static List<String> readRoutes(String path) throws Exception {
        List<String> routes = new ArrayList<>();
        if (path != null && Files.isRegularFile(Path.of(path))) {
            for (String line : Files.readAllLines(Path.of(path), StandardCharsets.UTF_8)) {
                String trimmed = line.trim();
                if (!trimmed.isEmpty() && !trimmed.startsWith("#")) {
                    routes.add(trimmed);
                }
            }
        }
        if (routes.isEmpty()) {
            // A jar run outside its image (unit tests on a workstation) still has to answer the routes
            // the entry declares; the image always ships routes.txt, so this is a fallback, not the norm.
            routes = List.of("/", "/app", "/rpc/api/xmlrpc", "/rpc/extdevice/xmlrpc",
                    "/app/rpc/extdevice/xmlrpc");
        }
        return routes;
    }

    private void handle(HttpExchange exchange) throws java.io.IOException {
        String method = exchange.getRequestMethod().toUpperCase(Locale.ROOT);
        String path = exchange.getRequestURI().getPath();
        byte[] body = readAll(exchange);
        String response;
        int status;
        String contentType = "text/html; charset=UTF-8";
        String descriptor = null;

        if (path.equals("/") || path.equals("/app") || path.equals("/index.html")) {
            status = 200;
            response = landingPage();
        } else if (isXmlRpcPath(path)) {
            // Java's HttpServer matches the longest context, so a request for /app/rpc/extdevice/
            // xmlrpc.app is delivered to the /app/rpc/extdevice/xmlrpc context; the handler then
            // accepts the extension-less path or the legacy servlet suffixes, which is also why the
            // store entry declares that suffix pair as fixtures (the lesson lab/apps/movable-type.md
            // records: a reference URL carrying a suffix the rule did not cover gets proxied instead
            // of deceived).
            if (!method.equals("POST")) {
                // An XML-RPC endpoint answers GET the way Apache's servlet does, and PaperCut's own
                // device endpoint is POST-only; the wording is quoted from Apache XML-RPC's
                // XmlRpcServlet because PaperCut's exact body is not public (lab/apps/papercut.md).
                status = 405;
                contentType = "text/plain; charset=UTF-8";
                response = "Only POST Method allowed, you sent: " + method + "\n";
                exchange.getResponseHeaders().add("Allow", "POST");
            } else {
                String[] answered = answerXmlRpc(method, body);
                status = Integer.parseInt(answered[0]);
                response = answered[1];
                contentType = "text/xml; charset=UTF-8";
                descriptor = answered[2];
            }
        } else {
            status = 404;
            contentType = "text/html; charset=UTF-8";
            response = "<html><head><title>PaperCut MF " + version
                    + "</title></head><body><p>Not found: " + path + "</p></body></html>\n";
        }

        byte[] bytes = response.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", contentType);
        exchange.getResponseHeaders().add("Server", "Papercut");
        exchange.getResponseHeaders().add("X-PaperCut-Version", version);
        exchange.getResponseHeaders().add("X-PaperCut-Arm", arm);
        if (descriptor != null) {
            exchange.getResponseHeaders().add("X-PaperCut-Result", descriptor);
        }
        // HEAD carries no body; sending the length anyway is what Tomcat does for the app page.
        exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    private String landingPage() {
        return "<!DOCTYPE html>\n<html><head><meta http-equiv=\"Content-Type\" content=\"text/html;"
                + "charset=UTF-8\">\n<meta name=\"generator\" content=\"PaperCut MF " + version
                + "\">\n<title>PaperCut MF</title>\n</head>\n<body>\n"
                + "<h1>PaperCut MF</h1>\n<p>Version " + version + "</p>\n<p>Device interface: "
                + "rpc/extdevice/xmlrpc</p>\n</body></html>\n";
    }

    // ---- the device XML-RPC endpoint --------------------------------------------------------

    /**
     * Answer one POST to an xmlrpc route. Returns [status, body, descriptor]:
     *
     *  - a body that begins with the Java serialization magic goes through the sink the CVE is about
     *    (this is the request the exploit is);
     *  - a body that is an XML-RPC methodCall is answered the way the endpoint answers its device
     *    methods (the benign control an installed printer sends);
     *  - anything else is a fault.
     */
    private String[] answerXmlRpc(String method, byte[] body) {
        if (startsWith(body, SERIAL_MAGIC)) {
            return deserializeBody(body);
        }
        String text = new String(body, StandardCharsets.UTF_8);
        String methodCall = between(text, "<methodName>", "</methodName>");
        if (methodCall == null && !text.contains("<methodCall")) {
            return new String[]{"400",
                    "<?xml version=\"1.0\"?>\n<methodResponse><fault><value><string>PaperCut: "
                            + "unrecognised request body</string></value></fault></methodResponse>\n",
                    "unrecognised-body"};
        }
        String name = methodCall == null ? "" : methodCall;
        if (name.equals("getVersion") || name.equals("api.getVersion")) {
            return new String[]{"200", xmlRpcString(version), "getVersion"};
        }
        if (name.isEmpty()) {
            return new String[]{"200", xmlRpcString("ok"), "empty-method-name"};
        }
        return new String[]{"200", xmlRpcString("ok"), name};
    }

    /** The sink: read an object out of the body, the way the device integration did before 26.0.8. */
    private String[] deserializeBody(byte[] body) {
        try {
            ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(body));
            if (arm.equals("patched")) {
                // The 26.0.8 fix, as Java expresses it: name the classes the endpoint accepts, so
                // anything else is refused before a single constructor runs.
                in.setObjectInputFilter(PIPED_FILTER);
            }
            Object read = in.readObject();
            // The answer names what was reconstructed, so the response itself carries the evidence
            // that *this* request's body was executed and not a previous one's.
            String descriptor = describe(read);
            return new String[]{"200", xmlRpcString("deserialized:" + descriptor), descriptor};
        } catch (java.io.InvalidClassException rejected) {
            // Filter rejects, or the class is simply not on this classpath: both end up here, and the
            // arm decides which one it is - see the arm's own --self-test output.
            return new String[]{"400",
                    "<?xml version=\"1.0\"?>\n<methodResponse><fault><value><string>" + escapeXml(
                            rejected.toString()) + "</string></value></fault></methodResponse>\n",
                    rejected.getClass().getSimpleName() + ":" + shortName(rejected)};
        } catch (Exception failure) {
            return new String[]{"500",
                    "<?xml version=\"1.0\"?>\n<methodResponse><fault><value><string>" + escapeXml(
                            failure.toString()) + "</string></value></fault></methodResponse>\n",
                    failure.getClass().getSimpleName()};
        }
    }

    /** The shared filter, built once; `name == null` is the per-stream header (always allowed). */
    private static final ObjectInputFilter PIPED_FILTER = info -> {
        if (info.serialClass() == null) {
            return ObjectInputFilter.Status.ALLOWED;   // the stream header itself
        }
        String name = info.serialClass().getName();
        for (String allowed : PATCHED_ALLOW) {
            if (name.equals(allowed) || name.startsWith(allowed)) {
                return ObjectInputFilter.Status.ALLOWED;
            }
        }
        return ObjectInputFilter.Status.REJECTED;
    };

    private static String shortName(java.io.InvalidClassException rejected) {
        String message = rejected.getMessage() == null ? "" : rejected.getMessage();
        int semi = message.indexOf(';');
        return semi < 0 ? message : message.substring(0, semi);
    }

    // ---- self test --------------------------------------------------------------------------

    /**
     * Produce the arm's evidence inside the image: the same sink the server uses, run against the
     * payload the image ships, with the answer recorded to a file the lab quotes. `--self-test` is
     * also what the Containerfile runs at build time, so the record's quoted bytes come from the
     * container itself rather than from a transcription (lab/vnu-161211's rule).
     */
    private int selfTest(Path out) throws Exception {
        List<String> lines = new ArrayList<>();
        boolean ok = true;
        lines.add("product=PaperCut MF");
        lines.add("arm=" + arm);
        lines.add("version=" + version);
        lines.add("routes=" + String.join(",", routes));
        lines.add("marker=" + marker);
        if (!Files.isRegularFile(payload)) {
            lines.add("payload=missing:" + payload);
            ok = false;
        } else {
            lines.add("payload=" + payload);
            lines.add("payload_sha256=" + sha256(payload));
            // The sidecar Mint writes next to the stream; the vulnerable arm's own answer repeats the
            // command from the deserialised object, so a mismatch between the two is visible here.
            lines.add("payload_command_sidecar=" + readSidecar(payload));
            Files.deleteIfExists(marker);
            String[] answered = deserializeBody(Files.readAllBytes(payload));
            lines.add("response_status=" + answered[0]);
            lines.add("response_descriptor=" + answered[2]);
            boolean exists = Files.exists(marker);
            lines.add("marker_exists=" + exists);
            if (arm.equals("vuln")) {
                // The vulnerable arm must run the payload's command; the marker is that command's only
                // output, so its existence is the proof that readObject() executed the gadget.
                ok = answered[0].equals("200") && exists;
            } else {
                // The patched arm must refuse the same bytes and must not have run anything.
                ok = answered[0].equals("400") && !exists;
            }
        }
        Files.writeString(out, String.join("\n", lines) + "\n", StandardCharsets.UTF_8);
        System.out.println(String.join("\n", lines));
        System.out.println("self_test=" + (ok ? "ok" : "failed") + " arm=" + arm);
        return ok ? 0 : 1;
    }

    /** The command the payload was minted with, as recorded by the minting step. */
    private static String readSidecar(Path payload) {
        try {
            return Files.readString(Path.of(payload + ".cmd"), StandardCharsets.UTF_8).trim();
        } catch (Exception missing) {
            return "unavailable(" + missing.getClass().getSimpleName() + ")";
        }
    }

    /**
     * Name a deserialised object the way the endpoint would report it. For the lab payload that
     * means quoting the command the stream carried, so the response is evidence of the command that
     * ran rather than a claim about it (the file it touches is the second half of the proof).
     */
    private static String describe(Object read) {
        if (read == null) {
            return "null";
        }
        if (read instanceof SessionState state) {
            return read.getClass().getName() + "(command=" + state.getCommand() + ")";
        }
        return read.getClass().getName();
    }

    // ---- helpers ----------------------------------------------------------------------------

    private static String xmlRpcString(String value) {
        return "<?xml version=\"1.0\"?>\n<methodResponse><params><param><value><string>"
                + escapeXml(value) + "</string></value></param></params></methodResponse>\n";
    }

    private static String escapeXml(String value) {
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    private static String between(String text, String open, String close) {
        int from = text.indexOf(open);
        if (from < 0) {
            return null;
        }
        int start = from + open.length();
        int end = text.indexOf(close, start);
        return end < 0 ? null : text.substring(start, end).trim();
    }

    private static boolean startsWith(byte[] body, byte[] prefix) {
        if (body.length < prefix.length) {
            return false;
        }
        for (int i = 0; i < prefix.length; i++) {
            if (body[i] != prefix[i]) {
                return false;
            }
        }
        return true;
    }

    private static int indexOf(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= haystack.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    private static byte[] readAll(HttpExchange exchange) throws java.io.IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        exchange.getRequestBody().transferTo(buffer);
        return buffer.toByteArray();
    }

    static String sha256(Path path) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (var in = Files.newInputStream(path)) {
            byte[] chunk = new byte[1 << 16];
            int read;
            while ((read = in.read(chunk)) > 0) {
                digest.update(chunk, 0, read);
            }
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    /** Minimal `--key value` / `--flag` parser, so one class serves serve, self-test and CI. */
    private static final class Args {
        private final java.util.Map<String, String> values = new java.util.LinkedHashMap<>();
        private final java.util.Set<String> flags = new java.util.HashSet<>();

        static Args parse(String[] argv) {
            Args parsed = new Args();
            for (int i = 0; i < argv.length; i++) {
                if (!argv[i].startsWith("--")) {
                    throw new IllegalArgumentException("unexpected argument: " + argv[i]);
                }
                String key = argv[i].substring(2);
                if (i + 1 < argv.length && !argv[i + 1].startsWith("--")) {
                    parsed.values.put(key, argv[i + 1]);
                    i++;
                } else {
                    parsed.flags.add(key);
                }
            }
            return parsed;
        }

        String get(String key) {
            return values.get(key);
        }

        boolean has(String key) {
            // A key given a value and a bare flag are both "present": `--self-test FILE` and
            // `--self-test` must both be seen, which an earlier version answered from one set only.
            return flags.contains(key) || values.containsKey(key);
        }
    }
}
