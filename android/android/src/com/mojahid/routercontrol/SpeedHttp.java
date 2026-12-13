package com.mojahid.routercontrol;

import java.io.*;
import java.net.*;
import java.util.*;

/**
 * Native fallback transport for the in-app Speed Test (v1.8), used
 * when WebView fetch streaming/CORS fails (e.g. LibreSpeed backends
 * without CORS headers). Only fixed public speed-test endpoints are
 * allowed — exact host + path allowlist, HTTPS only. No router
 * password or personal data is ever sent; upload payload is zeros.
 * Pure Java so the allowlist is desktop-unit-testable.
 */
public class SpeedHttp {
    public interface Progress {
        void onProgress(long bytes, long elapsedMs);
    }

    private static final Map<String, String[]> ALLOWED = new HashMap<>();
    static {
        ALLOWED.put("speed.cloudflare.com",
            new String[]{"/__down", "/__up"});
        ALLOWED.put("in1.backend.librespeed.org",
            new String[]{"/garbage.php", "/empty.php"});
        ALLOWED.put("speedtest.dsgroupmedia.com",
            new String[]{"/backend/garbage.php", "/backend/empty.php"});
        ALLOWED.put("fra.speedtest.clouvider.net",
            new String[]{"/backend/garbage.php", "/backend/empty.php"});
    }

    public static boolean isAllowedSpeedUrl(String url) {
        try {
            URL u = new URL(url);
            if (!"https".equalsIgnoreCase(u.getProtocol())) return false;
            String[] paths = ALLOWED.get(u.getHost().toLowerCase(Locale.US));
            if (paths == null) return false;
            for (String p : paths) if (p.equals(u.getPath())) return true;
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * One transfer. GET reads up to maxBytes; POST writes byteCount
     * zero bytes. Returns bytes actually moved, or -1 on failure.
     * Progress fires at most every ~120 ms.
     */
    public static long transfer(String method, String url, long byteCount,
                                Progress progress) {
        if (!isAllowedSpeedUrl(url)) return -1;
        HttpURLConnection c = null;
        long start = System.currentTimeMillis();
        long moved = 0, lastReport = 0;
        try {
            c = (HttpURLConnection) new URL(url).openConnection();
            c.setConnectTimeout(8000);
            c.setReadTimeout(20000);
            c.setRequestProperty("User-Agent", "RouterControl-SpeedTest");
            c.setRequestProperty("Cache-Control", "no-store");
            if ("POST".equalsIgnoreCase(method)) {
                c.setRequestMethod("POST");
                c.setDoOutput(true);
                c.setRequestProperty("Content-Type", "application/octet-stream");
                c.setFixedLengthStreamingMode(byteCount);
                OutputStream out = c.getOutputStream();
                byte[] zeros = new byte[65536];
                long remaining = byteCount;
                while (remaining > 0) {
                    int n = (int) Math.min(zeros.length, remaining);
                    out.write(zeros, 0, n);
                    moved += n;
                    remaining -= n;
                    long now = System.currentTimeMillis();
                    if (progress != null && now - lastReport >= 120) {
                        lastReport = now;
                        progress.onProgress(moved, now - start);
                    }
                }
                out.close();
                if (c.getResponseCode() >= 400) return -1;
                InputStream in = c.getInputStream();
                byte[] buf = new byte[8192];
                while (in.read(buf) > 0) { /* drain tiny reply */ }
            } else {
                if (c.getResponseCode() >= 400) return -1;
                InputStream in = c.getInputStream();
                byte[] buf = new byte[65536];
                int n;
                while (moved < byteCount && (n = in.read(buf, 0,
                        (int) Math.min(buf.length, byteCount - moved))) > 0) {
                    moved += n;
                    long now = System.currentTimeMillis();
                    if (progress != null && now - lastReport >= 120) {
                        lastReport = now;
                        progress.onProgress(moved, now - start);
                    }
                }
            }
            if (progress != null)
                progress.onProgress(moved, System.currentTimeMillis() - start);
            return moved;
        } catch (Exception e) {
            return moved > 0 ? moved : -1;
        } finally {
            if (c != null) c.disconnect();
        }
    }
}
