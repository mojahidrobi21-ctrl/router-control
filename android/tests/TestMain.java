import com.mojahid.routercontrol.Crypto;
import com.mojahid.routercontrol.RouterHttp;
import com.mojahid.routercontrol.UpnpClient;
import com.mojahid.routercontrol.SpeedHttp;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Desktop-JVM tests for the native HTTP layer.
 * NOTE: this sandbox blocks raw TCP sockets, so instead of a live mock
 * server these tests feed fixture HTTP responses through the real parser
 * and check the real request-head builder. The socket path itself is the
 * same code; it still needs an on-device test against the real routers.
 * Run via tests/run-tests.sh
 */
public class TestMain {
    static int passed = 0;
    static void check(boolean cond, String name) {
        if (!cond) throw new AssertionError("FAIL: " + name);
        passed++;
        System.out.println("ok - " + name);
    }
    static RouterHttp.Response parse(String raw, LinkedHashMap<String, String> jar)
            throws IOException {
        return RouterHttp.parseResponseForTest(
            new ByteArrayInputStream(raw.getBytes(StandardCharsets.UTF_8)), jar);
    }

    public static void main(String[] args) throws Exception {
        check(Crypto.sha256Upper("abc").equals(
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"),
            "sha256 uppercase vector");
        check(Crypto.md5Lower("abc").equals("900150983cd24fb0d6963f7d28e17f72"),
            "md5 lowercase vector");

        // Huawei token response (Content-Length)
        LinkedHashMap<String, String> jar = new LinkedHashMap<>();
        RouterHttp.Response tok = parse(
            "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nTOKEN123", jar);
        check(tok.status == 200 && tok.body.equals("TOKEN123"), "huawei token response parsed");

        // Huawei login request head: override Cookie exactly once, no jar cookie
        jar.put("old", "stale");
        Map<String, String> hdr = new HashMap<>();
        hdr.put("Cookie", "Cookie=body:Language:english:id=-1");
        String body = "UserName=admin&PassWord="
            + Base64.getEncoder().encodeToString("secret".getBytes(StandardCharsets.UTF_8))
            + "&Language=english&x.X_HW_Token=TOKEN123";
        String head = RouterHttp.buildRequestHead("POST", "/login.cgi",
            "192.168.1.1", 80, jar, hdr, body.length());
        check(head.startsWith("POST /login.cgi HTTP/1.1"), "huawei login request line");
        check(head.contains("Cookie: Cookie=body:Language:english:id=-1"), "huawei cookie header");
        check(!head.contains("old=stale"), "jar cookie suppressed on override");
        check(head.indexOf("Cookie:") == head.lastIndexOf("Cookie:"), "exactly one Cookie header");
        check(!body.contains("secret"), "huawei body has no plaintext password");

        // Huawei login success response stores session cookie
        RouterHttp.Response login = parse(
            "HTTP/1.1 200 OK\r\nSet-Cookie: Cookie=sid=abc123:Language:english:id=1; path=/\r\n" +
            "Content-Length: 18\r\n\r\n<html>frame</html>", jar);
        check(login.status == 200, "huawei login status");
        check(jar.containsKey("Cookie"), "session cookie stored in jar");

        // ZTE chunked JSON response + cookie
        String json = "{\"LD\":\"LDTOKEN\",\"WEB_ATTR_IF_SUPPORT_SHA256\":\"2\"}";
        String chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n" +
            "Set-Cookie: zte_cookie=xyz; path=/\r\n\r\n" +
            Integer.toHexString(json.length()) + "\r\n" + json + "\r\n0\r\n\r\n";
        RouterHttp.Response ld = parse(chunked, jar);
        check(ld.body.equals(json), "zte chunked JSON parsed");
        check("xyz".equals(jar.get("zte_cookie")), "zte cookie stored");

        // ZTE request head carries jar cookies + Referer (goform needs it)
        String zhead = RouterHttp.buildRequestHead("GET",
            "/goform/goform_get_cmd_process?isTest=false&multi_data=1&cmd=LD",
            "192.168.0.1", 80, jar, null, null);
        check(zhead.contains("Referer: http://192.168.0.1/"), "zte referer header");
        check(zhead.contains("zte_cookie=xyz"), "zte jar cookie sent");
        check(!zhead.contains("Content-Length"), "GET has no content-length");

        // Connection: close with body-to-EOF
        RouterHttp.Response closed = parse(
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello", jar);
        check(closed.body.equals("hello"), "close-delimited body parsed");


        // ---- v1.1 framing robustness (the v1.0 "badjson" suspects) ----
        // No Content-Length, no chunked, no Connection: close -> body must
        // still be read (v1.0 returned empty here -> JSON.parse failed).
        String ldJson = "{\"LD\":\"tok\"}";
        RouterHttp.Response unframed = parse(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + ldJson, jar);
        check(unframed.body.equals(ldJson), "unframed body read to EOF");
        check("ambiguous".equals(unframed.framing), "unframed framing labelled");
        check(unframed.bodyBytes == ldJson.length(), "body byte length recorded");
        check("application/json".equals(unframed.contentType()), "content-type parsed");

        // HTTP/1.0 without keep-alive: body delimited by close.
        RouterHttp.Response http10 = parse(
            "HTTP/1.0 200 OK\r\n\r\n" + ldJson, jar);
        check(http10.body.equals(ldJson), "HTTP/1.0 close-delimited body");
        check("close".equals(http10.framing), "HTTP/1.0 framing labelled close");

        // Gzip body decoded even though we never advertise it.
        java.io.ByteArrayOutputStream gzBuf = new java.io.ByteArrayOutputStream();
        try (java.util.zip.GZIPOutputStream gz = new java.util.zip.GZIPOutputStream(gzBuf)) {
            gz.write(ldJson.getBytes(StandardCharsets.UTF_8));
        }
        byte[] gzBytes = gzBuf.toByteArray();
        java.io.ByteArrayOutputStream rawGz = new java.io.ByteArrayOutputStream();
        rawGz.write(("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: "
            + gzBytes.length + "\r\n\r\n").getBytes(StandardCharsets.UTF_8));
        rawGz.write(gzBytes);
        RouterHttp.Response gzResp = RouterHttp.parseResponseForTest(
            new java.io.ByteArrayInputStream(rawGz.toByteArray()), jar);
        check(gzResp.body.equals(ldJson), "gzip body decoded");

        // Redirect response: location path only, query (tokens) stripped.
        RouterHttp.Response redir = parse(
            "HTTP/1.1 302 Found\r\nLocation: /index.html?tok=SECRET\r\nContent-Length: 0\r\n\r\n", jar);
        check(redir.status == 302, "redirect status parsed");
        check("/index.html".equals(redir.locationPath()), "location query stripped");

        // Redirect resolution: same-host only, never other hosts.
        check("/index.html".equals(RouterHttp.resolveRedirect("/index.html", "192.168.0.1", 80)),
            "relative redirect resolved");
        check("/home".equals(RouterHttp.resolveRedirect(
            "http://192.168.0.1/home", "192.168.0.1", 80)), "same-host absolute redirect");
        check(RouterHttp.resolveRedirect("http://evil.example/home", "192.168.0.1", 80) == null,
            "cross-host redirect refused");
        check(RouterHttp.resolveRedirect("//evil.example/home", "192.168.0.1", 80) == null,
            "protocol-relative redirect refused");
        check(RouterHttp.resolveRedirect("https://192.168.0.1/home", "192.168.0.1", 80) == null,
            "https redirect refused (plain-http client)");

        // Browser-like default headers; no gzip advertised.
        String bhead = RouterHttp.buildRequestHead("GET", "/", "192.168.0.1", 80,
            new LinkedHashMap<>(), null, null);
        check(bhead.contains("User-Agent: Mozilla/5.0"), "browser user-agent");
        check(!bhead.contains("Accept-Encoding"), "gzip not advertised");

        // ZTE AJAX header overrides replace defaults exactly once.
        Map<String, String> ajax = new HashMap<>();
        ajax.put("Referer", "http://192.168.0.1/index.html");
        ajax.put("X-Requested-With", "XMLHttpRequest");
        ajax.put("Accept", "application/json, text/javascript, */*; q=0.01");
        String ahead = RouterHttp.buildRequestHead("GET",
            "/goform/goform_get_cmd_process?isTest=false&cmd=LD",
            "192.168.0.1", 80, jar, ajax, null);
        check(ahead.contains("Referer: http://192.168.0.1/index.html"), "zte ajax referer");
        check(ahead.indexOf("Referer:") == ahead.lastIndexOf("Referer:"), "one referer only");
        check(ahead.contains("X-Requested-With: XMLHttpRequest"), "x-requested-with sent");
        check(ahead.indexOf("Accept:") == ahead.lastIndexOf("Accept:"), "one accept only");

        // 204 / HEAD have no body even with a Content-Length present.
        RouterHttp.Response noContent = parse(
            "HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n", jar);
        check(noContent.body.isEmpty(), "204 body empty");

        // ---- v1.8 UPnP + Speed Test native helpers ----
        String ssdp = "HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:1900/rootDesc.xml\r\nST: upnp:rootdevice\r\n\r\n";
        check("http://192.168.1.1:1900/rootDesc.xml".equals(
            UpnpClient.locationForHost(ssdp, "192.168.1.1")), "upnp location on router host");
        check(UpnpClient.locationForHost(ssdp, "192.168.0.1") == null,
            "upnp location on other host refused");
        String desc = "<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>"
            + "<controlURL>/upnp/ip</controlURL></service>"
            + "<service><serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>"
            + "<controlURL>/upnp/common</controlURL></service>";
        check("/upnp/common".equals(UpnpClient.parseControlUrl(desc)),
            "upnp common-interface control URL");
        check(UpnpClient.parseCounter(
            "<NewTotalBytesReceived>4294967000</NewTotalBytesReceived>",
            "NewTotalBytesReceived") == 4294967000L, "upnp counter parsed");
        check(UpnpClient.soapBody("GetTotalBytesSent")
            .contains("WANCommonInterfaceConfig:1"), "upnp soap body");
        check(SpeedHttp.isAllowedSpeedUrl("https://speed.cloudflare.com/__down?bytes=1000"),
            "speed cloudflare down allowed");
        check(SpeedHttp.isAllowedSpeedUrl("https://speed.cloudflare.com/__up"),
            "speed cloudflare up allowed");
        check(SpeedHttp.isAllowedSpeedUrl("https://fra.speedtest.clouvider.net/backend/garbage.php?ckSize=5"),
            "speed librespeed frankfurt allowed");
        check(!SpeedHttp.isAllowedSpeedUrl("https://evil.example/__down"),
            "speed unknown host refused");
        check(!SpeedHttp.isAllowedSpeedUrl("http://speed.cloudflare.com/__down"),
            "speed plain http refused");
        check(!SpeedHttp.isAllowedSpeedUrl("https://speed.cloudflare.com/other"),
            "speed unknown path refused");

        System.out.println("TestMain: ALL " + passed + " TESTS PASSED");
    }
}
