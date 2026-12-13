package com.mojahid.routercontrol;

import java.io.*;
import java.net.*;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.zip.GZIPInputStream;
import java.util.zip.InflaterInputStream;

/**
 * Minimal HTTP/1.1 client for talking to a router on the local network.
 * Pure Java (no Android APIs) so it can be unit-tested on a desktop JVM.
 *
 * Why not HttpURLConnection? Huawei ONT login tokens can be bound to the
 * exact TCP connection that fetched them, so token fetch + login must reuse
 * one socket. This client keeps a single keep-alive socket per router and
 * reuses it until framing becomes ambiguous or the router closes it.
 *
 * v1.1 robustness (real-device ZTE failure: first goform GET returned a body
 * JSON.parse rejected): browser-like headers, GET redirect following
 * (same host only), correct body reading when the router sends neither
 * Content-Length nor chunked encoding (body delimited by close, with a
 * short-timeout fallback so a keep-alive socket cannot hang us), gzip /
 * deflate decoding if the router sends it anyway, and charset handling.
 * We never advertise gzip, so well-behaved routers reply in plain text.
 *
 * Only plain http:// to the user-entered router IP is supported. No other
 * hosts are ever contacted. Request/response bodies are never logged.
 */
public class RouterHttp {
    public static class Response {
        public int status;
        public Map<String, List<String>> headers = new LinkedHashMap<>();
        public String body = "";
        /** Raw (decoded) body length in bytes, for safe diagnostics. */
        public int bodyBytes = 0;
        /** How the body was framed: chunked|length|close|ambiguous|none. */
        public String framing = "";
        /** Paths (no query) of redirects followed to reach this response. */
        public List<String> redirectPaths = new ArrayList<>();
        public String header(String name) {
            for (Map.Entry<String, List<String>> e : headers.entrySet())
                if (e.getKey().equalsIgnoreCase(name) && !e.getValue().isEmpty())
                    return e.getValue().get(0);
            return null;
        }
        public List<String> headerAll(String name) {
            for (Map.Entry<String, List<String>> e : headers.entrySet())
                if (e.getKey().equalsIgnoreCase(name)) return e.getValue();
            return Collections.emptyList();
        }
        public String contentType() {
            String ct = header("Content-Type");
            return ct == null ? "" : ct.split(";", 2)[0].trim();
        }
        /** Location path only (query stripped — may carry tokens). */
        public String locationPath() {
            String loc = header("Location");
            return loc == null ? "" : pathOnly(loc);
        }
    }

    static String pathOnly(String url) {
        String s = url.trim();
        int scheme = s.indexOf("://");
        if (scheme >= 0) {
            int slash = s.indexOf('/', scheme + 3);
            s = slash >= 0 ? s.substring(slash) : "/";
        }
        int q = s.indexOf('?');
        if (q >= 0) s = s.substring(0, q);
        int h = s.indexOf('#');
        if (h >= 0) s = s.substring(0, h);
        return s.isEmpty() ? "/" : s;
    }

    private final String host;
    private final int port;
    private Socket socket;
    private BufferedInputStream in;
    private OutputStream out;
    /** Cookie jar: name -> value, sent on every request to this router. */
    public final LinkedHashMap<String, String> cookies = new LinkedHashMap<>();
    public int connectTimeoutMs = 6000;
    public int readTimeoutMs = 10000;
    /** For bodies with no length/chunking on a socket the router keeps open. */
    public int ambiguousBodyTimeoutMs = 1500;

    public RouterHttp(String host, int port) {
        this.host = host;
        this.port = port;
    }

    public synchronized void close() {
        try { if (socket != null) socket.close(); } catch (IOException ignored) {}
        socket = null; in = null; out = null;
    }

    private void ensureConnected() throws IOException {
        if (socket != null && socket.isConnected() && !socket.isClosed()) return;
        close();
        socket = new Socket();
        socket.connect(new InetSocketAddress(host, port), connectTimeoutMs);
        socket.setSoTimeout(readTimeoutMs);
        socket.setTcpNoDelay(true);
        in = new BufferedInputStream(socket.getInputStream());
        out = socket.getOutputStream();
    }

    /**
     * One request on the shared socket. GETs follow same-host redirects
     * (max 2 hops) and retry once on a stale keep-alive socket. POSTs are
     * never retried or redirected — login attempts must stay exactly as
     * many as the caller asked for (lockout safety).
     */
    public synchronized Response request(String method, String path, String body,
                                         Map<String, String> extraHeaders) throws IOException {
        boolean isGet = "GET".equalsIgnoreCase(method);
        try {
            return doRequestFollowing(method, path, body, extraHeaders, isGet);
        } catch (IOException e) {
            close();
            if (isGet) return doRequestFollowing(method, path, body, extraHeaders, true);
            throw e;
        }
    }

    private Response doRequestFollowing(String method, String path, String body,
            Map<String, String> extraHeaders, boolean followRedirects) throws IOException {
        List<String> redirects = new ArrayList<>();
        String currentPath = path;
        for (int hop = 0; ; hop++) {
            Response r = doRequest(method, currentPath, body, extraHeaders);
            r.redirectPaths = redirects;
            if (!followRedirects || hop >= 2 || !isRedirect(r.status)) return r;
            String next = resolveRedirect(r.header("Location"), host, port);
            if (next == null) return r;
            redirects.add(pathOnly(next));
            currentPath = next;
        }
    }

    static boolean isRedirect(int status) {
        return status == 301 || status == 302 || status == 303
            || status == 307 || status == 308;
    }

    /**
     * Resolve a Location header to a same-host path, or null if it points
     * anywhere else (we only ever talk to the user-entered router IP).
     */
    public static String resolveRedirect(String location, String host, int port) {
        if (location == null || location.trim().isEmpty()) return null;
        String loc = location.trim();
        if (loc.startsWith("//")) return null; // protocol-relative: refuse
        int scheme = loc.indexOf("://");
        if (scheme >= 0) {
            if (!loc.substring(0, scheme).equalsIgnoreCase("http")) return null;
            String rest = loc.substring(scheme + 3);
            int slash = rest.indexOf('/');
            String authority = slash >= 0 ? rest.substring(0, slash) : rest;
            String path = slash >= 0 ? rest.substring(slash) : "/";
            String want = host + (port == 80 ? "" : ":" + port);
            if (!authority.equalsIgnoreCase(want) && !authority.equalsIgnoreCase(host + ":80"))
                return null;
            return path.isEmpty() ? "/" : path;
        }
        if (loc.startsWith("/")) return loc;
        return "/" + loc; // relative to root; routers use absolute paths
    }

    public static final String BROWSER_UA =
        "Mozilla/5.0 (Linux; Android 13; Mobile) AppleWebKit/537.36 "
        + "(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36";

    /**
     * Build the request head. Any extra header overrides the default of the
     * same name (case-insensitive) so callers can set ZTE AJAX headers or
     * Huawei's exact Cookie header without duplicates. No Accept-Encoding
     * is advertised: routers then reply uncompressed.
     */
    public static String buildRequestHead(String method, String path, String host, int port,
            LinkedHashMap<String, String> cookies, Map<String, String> extraHeaders,
            Integer bodyLength) {
        Set<String> overridden = new HashSet<>();
        if (extraHeaders != null)
            for (String k : extraHeaders.keySet()) overridden.add(k.toLowerCase(Locale.US));
        StringBuilder sb = new StringBuilder();
        sb.append(method).append(' ').append(path).append(" HTTP/1.1\r\n");
        sb.append("Host: ").append(host).append(port == 80 ? "" : ":" + port).append("\r\n");
        if (!overridden.contains("user-agent"))
            sb.append("User-Agent: ").append(BROWSER_UA).append("\r\n");
        if (!overridden.contains("referer"))
            sb.append("Referer: http://").append(host).append("/\r\n");
        if (!overridden.contains("accept"))
            sb.append("Accept: text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8\r\n");
        if (!overridden.contains("connection"))
            sb.append("Connection: keep-alive\r\n");
        if (!cookies.isEmpty() && !overridden.contains("cookie")) {
            sb.append("Cookie: ");
            boolean first = true;
            for (Map.Entry<String, String> c : cookies.entrySet()) {
                if (!first) sb.append("; ");
                sb.append(c.getKey()).append('=').append(c.getValue());
                first = false;
            }
            sb.append("\r\n");
        }
        if (bodyLength != null) {
            if (!overridden.contains("content-type"))
                sb.append("Content-Type: application/x-www-form-urlencoded\r\n");
            sb.append("Content-Length: ").append(bodyLength).append("\r\n");
        }
        if (extraHeaders != null) {
            for (Map.Entry<String, String> h : extraHeaders.entrySet())
                sb.append(h.getKey()).append(": ").append(h.getValue()).append("\r\n");
        }
        sb.append("\r\n");
        return sb.toString();
    }

    private Response doRequest(String method, String path, String body,
                               Map<String, String> extraHeaders) throws IOException {
        ensureConnected();
        byte[] bodyBytes = body == null ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
        String head = buildRequestHead(method, path, host, port, cookies, extraHeaders,
                body == null ? null : bodyBytes.length);
        out.write(head.getBytes(StandardCharsets.UTF_8));
        if (bodyBytes.length > 0) out.write(bodyBytes);
        out.flush();
        return readResponse(method);
    }

    private String readLine() throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int prev = -1, c;
        while ((c = in.read()) != -1) {
            if (prev == '\r' && c == '\n') {
                byte[] b = buf.toByteArray();
                return new String(b, 0, Math.max(0, b.length - 1), StandardCharsets.UTF_8);
            }
            buf.write(c);
            prev = c;
            if (buf.size() > 65536) throw new IOException("header too long");
        }
        if (buf.size() == 0) throw new EOFException("connection closed");
        return new String(buf.toByteArray(), StandardCharsets.UTF_8);
    }

    /** Test hook: parse a raw HTTP response from a stream (no socket). */
    public static Response parseResponseForTest(InputStream raw,
            LinkedHashMap<String, String> cookieJar) throws IOException {
        return parseResponseForTest(raw, cookieJar, "GET");
    }

    public static Response parseResponseForTest(InputStream raw,
            LinkedHashMap<String, String> cookieJar, String method) throws IOException {
        RouterHttp h = new RouterHttp("127.0.0.1", 80);
        h.in = new BufferedInputStream(raw);
        h.cookies.putAll(cookieJar);
        Response r = h.readResponse(method);
        cookieJar.clear();
        cookieJar.putAll(h.cookies);
        return r;
    }

    private Response readResponse(String method) throws IOException {
        Response r = new Response();
        String statusLine = readLine();
        // Skip any 100-continue style interim responses.
        while (statusLine.startsWith("HTTP/") && statusLine.contains(" 100")) {
            String l;
            while (!(l = readLine()).isEmpty()) { /* discard */ }
            statusLine = readLine();
        }
        String[] parts = statusLine.split(" ", 3);
        if (parts.length < 2 || !parts[0].startsWith("HTTP/"))
            throw new IOException("bad status line");
        boolean http10 = parts[0].equalsIgnoreCase("HTTP/1.0");
        r.status = Integer.parseInt(parts[1]);
        String line;
        while (!(line = readLine()).isEmpty()) {
            int i = line.indexOf(':');
            if (i <= 0) continue;
            String name = line.substring(0, i).trim();
            String value = line.substring(i + 1).trim();
            r.headers.computeIfAbsent(name, k -> new ArrayList<>()).add(value);
        }
        for (String sc : r.headerAll("Set-Cookie")) storeCookie(sc);

        String te = r.header("Transfer-Encoding");
        String cl = r.header("Content-Length");
        String conn = r.header("Connection");
        boolean connClose = conn != null && conn.toLowerCase(Locale.US).contains("close");
        boolean keepAlive10 = conn != null
            && conn.toLowerCase(Locale.US).contains("keep-alive");
        boolean noBody = "HEAD".equalsIgnoreCase(method)
            || r.status == 204 || r.status == 304
            || (r.status >= 100 && r.status < 200);

        byte[] data;
        boolean socketDead = false;
        if (noBody) {
            data = new byte[0];
            r.framing = "none";
        } else if (te != null && te.toLowerCase(Locale.US).contains("chunked")) {
            data = readChunked();
            r.framing = "chunked";
        } else if (cl != null && parseLength(cl) >= 0) {
            data = readN(parseLength(cl));
            r.framing = "length";
        } else if (connClose || (http10 && !keepAlive10)) {
            // Body delimited by the router closing the connection.
            data = readToEnd();
            r.framing = "close";
            socketDead = true;
        } else {
            // No length, no chunking, socket supposedly kept alive: this is
            // the framing that produced an empty body (badjson) in v1.0.
            // Read what arrives with a short timeout, then drop the socket
            // so the next request starts clean (cookies are kept).
            data = readAmbiguous();
            r.framing = "ambiguous";
            socketDead = true;
        }
        data = decodeContentEncoding(data, r.header("Content-Encoding"));
        r.bodyBytes = data.length;
        r.body = new String(data, charsetOf(r.header("Content-Type")));
        if (socketDead || connClose) close();
        return r;
    }

    private static int parseLength(String cl) {
        try {
            // Some firmwares send "Content-Length: 123, 123".
            return Integer.parseInt(cl.trim().split(",")[0].trim());
        } catch (Exception e) {
            return -1;
        }
    }

    static byte[] decodeContentEncoding(byte[] data, String encoding) {
        if (data.length == 0 || encoding == null) return data;
        String enc = encoding.toLowerCase(Locale.US);
        try {
            InputStream decoded = null;
            if (enc.contains("gzip")) decoded = new GZIPInputStream(new ByteArrayInputStream(data));
            else if (enc.contains("deflate")) decoded = new InflaterInputStream(new ByteArrayInputStream(data));
            if (decoded == null) return data;
            ByteArrayOutputStream all = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = decoded.read(buf)) != -1) all.write(buf, 0, n);
            return all.toByteArray();
        } catch (IOException e) {
            return data; // fall through with raw bytes; JSON tolerance may cope
        }
    }

    static Charset charsetOf(String contentType) {
        if (contentType != null) {
            for (String part : contentType.split(";")) {
                String p = part.trim();
                if (p.toLowerCase(Locale.US).startsWith("charset=")) {
                    try {
                        return Charset.forName(p.substring(8).trim().replace("\"", ""));
                    } catch (Exception ignored) { /* fall back below */ }
                }
            }
        }
        return StandardCharsets.UTF_8;
    }

    private void storeCookie(String setCookie) {
        String first = setCookie.split(";", 2)[0].trim();
        int i = first.indexOf('=');
        if (i > 0) cookies.put(first.substring(0, i).trim(), first.substring(i + 1).trim());
    }

    private byte[] readN(int n) throws IOException {
        byte[] buf = new byte[n];
        int off = 0;
        while (off < n) {
            int read = in.read(buf, off, n - off);
            if (read == -1) throw new EOFException("body truncated");
            off += read;
        }
        return buf;
    }

    private byte[] readChunked() throws IOException {
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        while (true) {
            String sizeLine = readLine().trim();
            int semi = sizeLine.indexOf(';');
            if (semi >= 0) sizeLine = sizeLine.substring(0, semi);
            int size = Integer.parseInt(sizeLine, 16);
            if (size == 0) {
                String l;
                while (!(l = readLine()).isEmpty()) { /* trailers */ }
                break;
            }
            all.write(readN(size));
            readLine(); // trailing CRLF
        }
        return all.toByteArray();
    }

    private byte[] readToEnd() throws IOException {
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) all.write(buf, 0, n);
        return all.toByteArray();
    }

    /** Read an unframed body until EOF or a short idle timeout. */
    private byte[] readAmbiguous() throws IOException {
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        boolean timed = false;
        try {
            if (socket != null) { socket.setSoTimeout(ambiguousBodyTimeoutMs); timed = true; }
            int n;
            while ((n = in.read(buf)) != -1) all.write(buf, 0, n);
        } catch (SocketTimeoutException e) {
            // Router kept the socket open with no framing: keep what arrived.
        } finally {
            if (timed) {
                try { socket.setSoTimeout(readTimeoutMs); } catch (Exception ignored) {}
            }
        }
        return all.toByteArray();
    }
}
