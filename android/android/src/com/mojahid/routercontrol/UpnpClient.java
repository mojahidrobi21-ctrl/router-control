package com.mojahid.routercontrol;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.regex.*;

/**
 * UPnP WANCommonInterfaceConfig byte counters — backup live-speed
 * source for Huawei when its web pages give no counters (v1.8).
 * SSDP discovery on the LAN, then SOAP GetTotalBytesReceived/Sent.
 * Safety: only the user-entered router host is ever contacted
 * (discovery replies and description/control URLs pointing anywhere
 * else are refused). No password is involved or sent.
 * Pure Java (no Android APIs) so parsers are desktop-unit-testable.
 */
public class UpnpClient {
    private final String host;
    private String controlUrl; // cached absolute URL on the router host
    private String serviceType =
        "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1";

    public UpnpClient(String host) { this.host = host; }

    public static class Counters {
        public long rxBytes = -1;
        public long txBytes = -1;
    }

    public static String headerValue(String packet, String name) {
        Matcher m = Pattern.compile("(?im)^" + Pattern.quote(name) +
            "\\s*:\\s*(.+?)\\s*$").matcher(packet);
        return m.find() ? m.group(1).trim() : null;
    }

    /** LOCATION from an SSDP reply, only if it is on the router host. */
    public static String locationForHost(String packet, String host) {
        String loc = headerValue(packet, "LOCATION");
        if (loc == null) return null;
        try {
            URL u = new URL(loc);
            if (!"http".equalsIgnoreCase(u.getProtocol())) return null;
            if (!host.equalsIgnoreCase(u.getHost())) return null;
            return loc;
        } catch (Exception e) {
            return null;
        }
    }

    /** controlURL of WANCommonInterfaceConfig from a device description. */
    public static String parseControlUrl(String xml) {
        Matcher blocks = Pattern.compile(
            "(?is)<service>.*?</service>").matcher(xml);
        while (blocks.find()) {
            String b = blocks.group();
            if (b.contains("WANCommonInterfaceConfig")) {
                Matcher m = Pattern.compile(
                    "(?is)<controlURL>\\s*([^<]+?)\\s*</controlURL>").matcher(b);
                if (m.find()) return m.group(1).trim();
            }
        }
        return null;
    }

    public static long parseCounter(String xml, String tag) {
        Matcher m = Pattern.compile(tag + ">\\s*(\\d+)").matcher(xml);
        if (!m.find()) return -1;
        try { return Long.parseLong(m.group(1)); }
        catch (NumberFormatException e) { return -1; }
    }

    public static String soapBody(String action) {
        return "<?xml version=\"1.0\" encoding=\"utf-8\"?>" +
            "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" " +
            "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">" +
            "<s:Body><u:" + action + " xmlns:u=\"" +
            "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1\">" +
            "</u:" + action + "></s:Body></s:Envelope>";
    }

    private String discoverDescriptionUrl() throws IOException {
        String[] targets = {
            "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1",
            "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
            "upnp:rootdevice"
        };
        DatagramSocket sock = new DatagramSocket();
        try {
            sock.setSoTimeout(900);
            InetAddress group = InetAddress.getByName("239.255.255.250");
            for (String st : targets) {
                String msg = "M-SEARCH * HTTP/1.1\r\n" +
                    "HOST: 239.255.255.250:1900\r\n" +
                    "MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: " + st + "\r\n\r\n";
                byte[] data = msg.getBytes(StandardCharsets.UTF_8);
                sock.send(new DatagramPacket(data, data.length, group, 1900));
            }
            long deadline = System.currentTimeMillis() + 2200;
            byte[] buf = new byte[4096];
            while (System.currentTimeMillis() < deadline) {
                DatagramPacket reply = new DatagramPacket(buf, buf.length);
                try {
                    sock.receive(reply);
                } catch (SocketTimeoutException e) {
                    continue;
                }
                if (!host.equals(reply.getAddress().getHostAddress()) &&
                    !host.equalsIgnoreCase(reply.getAddress().getHostName()))
                    continue; // only our router
                String packet = new String(reply.getData(), 0,
                    reply.getLength(), StandardCharsets.UTF_8);
                String loc = locationForHost(packet, host);
                if (loc != null) return loc;
            }
            return null;
        } finally {
            sock.close();
        }
    }

    private String httpText(String url, String postBody,
                            String soapAction) throws IOException {
        URL u = new URL(url);
        if (!host.equalsIgnoreCase(u.getHost()))
            throw new IOException("host refused");
        HttpURLConnection c = (HttpURLConnection) u.openConnection();
        c.setConnectTimeout(2500);
        c.setReadTimeout(3500);
        c.setRequestProperty("User-Agent", "RouterControl-UPnP");
        if (postBody != null) {
            byte[] data = postBody.getBytes(StandardCharsets.UTF_8);
            c.setRequestMethod("POST");
            c.setDoOutput(true);
            c.setRequestProperty("Content-Type", "text/xml; charset=\"utf-8\"");
            c.setRequestProperty("SOAPAction", "\"" + serviceType + "#" +
                soapAction + "\"");
            c.setFixedLengthStreamingMode(data.length);
            OutputStream out = c.getOutputStream();
            out.write(data);
            out.close();
        }
        try {
            InputStream in = c.getResponseCode() >= 400
                ? c.getErrorStream() : c.getInputStream();
            if (in == null) return "";
            ByteArrayOutputStream all = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) {
                all.write(buf, 0, n);
                if (all.size() > 512 * 1024) break;
            }
            return new String(all.toByteArray(), StandardCharsets.UTF_8);
        } finally {
            c.disconnect();
        }
    }

    private synchronized String ensureControlUrl() throws IOException {
        if (controlUrl != null) return controlUrl;
        String descUrl = discoverDescriptionUrl();
        if (descUrl == null) return null;
        String xml = httpText(descUrl, null, null);
        String rel = parseControlUrl(xml);
        if (rel == null) return null;
        URL resolved = new URL(new URL(descUrl), rel);
        if (!host.equalsIgnoreCase(resolved.getHost())) return null;
        controlUrl = resolved.toString();
        return controlUrl;
    }

    /** Both counters, or null when UPnP is unavailable on this router. */
    public synchronized Counters fetchCounters() {
        try {
            String url = ensureControlUrl();
            if (url == null) return null;
            String rxXml = httpText(url, soapBody("GetTotalBytesReceived"),
                "GetTotalBytesReceived");
            String txXml = httpText(url, soapBody("GetTotalBytesSent"),
                "GetTotalBytesSent");
            Counters c = new Counters();
            c.rxBytes = parseCounter(rxXml, "NewTotalBytesReceived");
            c.txBytes = parseCounter(txXml, "NewTotalBytesSent");
            if (c.rxBytes < 0 && c.txBytes < 0) {
                controlUrl = null; // stale; rediscover next time
                return null;
            }
            return c;
        } catch (Exception e) {
            controlUrl = null;
            return null;
        }
    }
}
