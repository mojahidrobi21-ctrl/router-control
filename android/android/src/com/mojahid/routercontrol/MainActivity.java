package com.mojahid.routercontrol;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.provider.Settings;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.webkit.JavascriptInterface;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.ConnectException;
import java.net.NoRouteToHostException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Router Control — WebView UI (assets/index.html) + native HTTP bridge.
 * The bridge talks to the router IP the user typed in, plus (v1.6)
 * Mojahid's own GitHub repo for update checks/downloads only.
 * No user data or password is ever sent to GitHub.
 * Passwords are never logged and never leave the phone except to that router.
 */
public class MainActivity extends Activity {
    private WebView web;
    private final ExecutorService pool = Executors.newFixedThreadPool(10);
    private RouterHttp client;
    private String clientHost;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        web = new WebView(this);
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setAllowFileAccess(true);
        s.setAllowContentAccess(false);
        // UI is bundled locally; router traffic goes through the native
        // bridge, so the WebView itself needs no network access at all.
        web.setWebViewClient(new WebViewClient());
        web.addJavascriptInterface(new Bridge(), "Android");
        setContentView(web);
        web.loadUrl("file:///android_asset/index.html");
    }

    @Override
    public void onBackPressed() {
        web.evaluateJavascript(
            "(window.__back && window.__back()) ? '1' : '0'",
            value -> {
                if (!"\"1\"".equals(value)) finish();
            });
    }

    @Override
    protected void onDestroy() {
        if (client != null) client.close();
        pool.shutdownNow();
        super.onDestroy();
    }

    private synchronized RouterHttp clientFor(String host) {
        if (client == null || !host.equals(clientHost)) {
            if (client != null) client.close();
            client = new RouterHttp(host, 80);
            clientHost = host;
        }
        return client;
    }

    public class Bridge {
        /**
         * Async HTTP to the router. Result delivered to
         * window.__httpCb(id, status, body, errorKind, cookieNamesJson, metaJson).
         * errorKind: "" | "timeout" | "unreachable" | "error".
         * metaJson is diagnostics-safe: content-type, body byte length,
         * framing, redirect paths (query stripped). Never body/tokens.
         */
        @JavascriptInterface
        public void http(final String id, final String method, final String host,
                         final String path, final String body, final String headersJson) {
            pool.execute(() -> {
                int status = 0;
                String respBody = "";
                String errorKind = "";
                String cookieNames = "[]";
                String metaJson = "{}";
                try {
                    Map<String, String> headers = new HashMap<>();
                    if (headersJson != null && !headersJson.isEmpty()) {
                        JSONObject o = new JSONObject(headersJson);
                        Iterator<String> it = o.keys();
                        while (it.hasNext()) {
                            String k = it.next();
                            headers.put(k, o.optString(k));
                        }
                    }
                    RouterHttp c = clientFor(host);
                    RouterHttp.Response r = c.request(method, path,
                            "__NONE__".equals(body) ? null : (body == null ? "" : body), headers);
                    status = r.status;
                    respBody = r.body == null ? "" : r.body;
                    StringBuilder names = new StringBuilder("[");
                    boolean first = true;
                    for (String name : c.cookies.keySet()) {
                        if (!first) names.append(',');
                        names.append(JSONObject.quote(name));
                        first = false;
                    }
                    cookieNames = names.append(']').toString();
                    JSONObject meta = new JSONObject();
                    meta.put("contentType", r.contentType());
                    meta.put("bodyBytes", r.bodyBytes);
                    meta.put("framing", r.framing);
                    meta.put("locationPath", r.locationPath());
                    org.json.JSONArray redirs = new org.json.JSONArray();
                    for (String rp : r.redirectPaths) redirs.put(rp);
                    meta.put("redirects", redirs);
                    metaJson = meta.toString();
                } catch (SocketTimeoutException e) {
                    errorKind = "timeout";
                } catch (ConnectException | NoRouteToHostException | UnknownHostException e) {
                    errorKind = "unreachable";
                } catch (IOException e) {
                    errorKind = "error";
                } catch (Exception e) {
                    errorKind = "error";
                }
                final String js = "window.__httpCb(" + JSONObject.quote(id) + "," + status + ","
                        + JSONObject.quote(respBody) + "," + JSONObject.quote(errorKind) + ","
                        + JSONObject.quote(cookieNames) + ","
                        + JSONObject.quote(metaJson) + ")";
                runOnUiThread(() -> web.evaluateJavascript(js, null));
            });
        }

        // ---- GitHub update system (v1.6). Only Mojahid's public repo,
        // ---- HTTPS, no user data sent. APK travels as base64 text
        // ---- because the repo push path is text-only.
        private static final String UPDATE_PREFIX =
                "https://raw.githubusercontent.com/mojahidrobi21-ctrl/router-control/";

        private boolean allowedUpdateUrl(String url) {
            return url != null && url.startsWith(UPDATE_PREFIX)
                    && !url.contains("..")
                    && url.substring(UPDATE_PREFIX.length())
                          .matches("[A-Za-z0-9_\\-\\.\\/]+");
        }

        private void updateCb(String id, boolean ok, String body, String error) {
            final String js = "window.__updateCb(" + JSONObject.quote(id) + ","
                    + ok + "," + JSONObject.quote(body == null ? "" : body) + ","
                    + JSONObject.quote(error == null ? "" : error) + ")";
            runOnUiThread(() -> web.evaluateJavascript(js, null));
        }

        private byte[] httpsGet(String url, int maxBytes, boolean progress)
                throws IOException {
            HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
            c.setConnectTimeout(15000);
            c.setReadTimeout(60000);
            c.setRequestProperty("User-Agent", "RouterControl-Update");
            try {
                if (c.getResponseCode() != 200) throw new IOException("http");
                int total = c.getContentLength();
                InputStream in = c.getInputStream();
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buf = new byte[16384];
                int n, done = 0, lastPct = -1;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                    done += n;
                    if (done > maxBytes) throw new IOException("toobig");
                    if (progress && total > 0) {
                        final int pct = (int) (done * 100L / total);
                        if (pct != lastPct) {
                            lastPct = pct;
                            runOnUiThread(() -> web.evaluateJavascript(
                                    "window.__updateProgress(" + pct + ")", null));
                        }
                    }
                }
                return out.toByteArray();
            } finally {
                c.disconnect();
            }
        }

        @JavascriptInterface
        public void fetchUpdateText(final String id, final String url) {
            pool.execute(() -> {
                if (!allowedUpdateUrl(url)) { updateCb(id, false, "", "blocked"); return; }
                try {
                    byte[] data = httpsGet(url, 65536, false);
                    updateCb(id, true, new String(data, StandardCharsets.UTF_8), "");
                } catch (Exception e) {
                    updateCb(id, false, "", "error");
                }
            });
        }

        @JavascriptInterface
        public void downloadUpdateApk(final String id, final String url) {
            pool.execute(() -> {
                if (!allowedUpdateUrl(url)) { updateCb(id, false, "", "blocked"); return; }
                if (Build.VERSION.SDK_INT >= 26
                        && !getPackageManager().canRequestPackageInstalls()) {
                    runOnUiThread(() -> {
                        try {
                            Intent i = new Intent(
                                    Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                                    Uri.parse("package:" + getPackageName()));
                            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                            startActivity(i);
                        } catch (Exception ignored) { }
                    });
                    updateCb(id, false, "", "permission");
                    return;
                }
                try {
                    byte[] b64 = httpsGet(url, 8 * 1024 * 1024, true);
                    byte[] apk = Base64.decode(
                            new String(b64, StandardCharsets.UTF_8).trim(),
                            Base64.DEFAULT);
                    if (apk.length < 4 || apk[0] != 'P' || apk[1] != 'K') {
                        updateCb(id, false, "", "badfile");
                        return;
                    }
                    File f = new File(getCacheDir(), ApkProvider.FILE_NAME);
                    try (FileOutputStream fos = new FileOutputStream(f)) {
                        fos.write(apk);
                    }
                    runOnUiThread(() -> {
                        Intent i = new Intent(Intent.ACTION_VIEW);
                        i.setDataAndType(Uri.parse(
                                "content://com.mojahid.routercontrol.fileprovider/"
                                        + ApkProvider.FILE_NAME),
                                "application/vnd.android.package-archive");
                        i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION
                                | Intent.FLAG_ACTIVITY_NEW_TASK);
                        startActivity(i);
                    });
                    updateCb(id, true, "", "");
                } catch (Exception e) {
                    updateCb(id, false, "", "error");
                }
            });
        }

        // ---- v1.8 UPnP counters (Huawei backup speed, LAN only) ----
        private UpnpClient upnp;
        private String upnpHost;

        @JavascriptInterface
        public void upnpCounters(final String id, final String host) {
            pool.execute(() -> {
                long rx = -1, tx = -1;
                try {
                    synchronized (MainActivity.this) {
                        if (upnp == null || !host.equals(upnpHost)) {
                            upnp = new UpnpClient(host);
                            upnpHost = host;
                        }
                    }
                    UpnpClient.Counters c = upnp.fetchCounters();
                    if (c != null) { rx = c.rxBytes; tx = c.txBytes; }
                } catch (Exception ignored) { }
                final String js = "window.__upnpCb(" + JSONObject.quote(id)
                        + "," + rx + "," + tx + ")";
                runOnUiThread(() -> web.evaluateJavascript(js, null));
            });
        }

        // ---- v1.8 Speed Test native fallback (allowlisted hosts) ----
        @JavascriptInterface
        public void speedTransfer(final String id, final String method,
                                  final String url, final long byteCount) {
            pool.execute(() -> {
                long moved = SpeedHttp.transfer(method, url, byteCount,
                    (bytes, elapsedMs) -> {
                        final String js = "window.__speedCb("
                                + JSONObject.quote(id) + ",'progress',"
                                + bytes + "," + elapsedMs + ")";
                        runOnUiThread(() -> web.evaluateJavascript(js, null));
                    });
                final String js = "window.__speedCb(" + JSONObject.quote(id)
                        + ",'done'," + moved + ",0)";
                runOnUiThread(() -> web.evaluateJavascript(js, null));
            });
        }

        /** Drop cookies/socket (logout, or switching router). */
        @JavascriptInterface
        public void resetSession() {
            synchronized (MainActivity.this) {
                if (client != null) client.close();
                client = null;
                clientHost = null;
            }
        }

        @JavascriptInterface
        public String sha256(String text) { return Crypto.sha256Upper(text == null ? "" : text); }

        @JavascriptInterface
        public String md5(String text) { return Crypto.md5Lower(text == null ? "" : text); }

        @JavascriptInterface
        public void copyText(final String text) {
            runOnUiThread(new Runnable() {
                @Override public void run() {
                    ClipboardManager cm = (ClipboardManager)
                            getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) cm.setPrimaryClip(
                            ClipData.newPlainText("Router Control", text == null ? "" : text));
                }
            });
        }

        @JavascriptInterface
        public String prefGet(String key) {
            return getSharedPreferences("rc", MODE_PRIVATE).getString(key, "");
        }

        @JavascriptInterface
        public void prefSet(String key, String value) {
            getSharedPreferences("rc", MODE_PRIVATE).edit().putString(key, value).apply();
        }

        // ---- Optional "remember password": AES-GCM with Android Keystore key.
        // The plaintext password is stored nowhere; only ciphertext in prefs.

        @JavascriptInterface
        public boolean savePassword(String model, String password) {
            try {
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, keystoreKey());
                byte[] iv = cipher.getIV();
                byte[] ct = cipher.doFinal(password.getBytes(StandardCharsets.UTF_8));
                SharedPreferences p = getSharedPreferences("rc", MODE_PRIVATE);
                p.edit()
                        .putString("pw_iv_" + model, Base64.encodeToString(iv, Base64.NO_WRAP))
                        .putString("pw_ct_" + model, Base64.encodeToString(ct, Base64.NO_WRAP))
                        .apply();
                return true;
            } catch (Exception e) {
                return false;
            }
        }

        @JavascriptInterface
        public String loadPassword(String model) {
            try {
                SharedPreferences p = getSharedPreferences("rc", MODE_PRIVATE);
                String ivB64 = p.getString("pw_iv_" + model, "");
                String ctB64 = p.getString("pw_ct_" + model, "");
                if (ivB64.isEmpty() || ctB64.isEmpty()) return "";
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, keystoreKey(),
                        new GCMParameterSpec(128, Base64.decode(ivB64, Base64.NO_WRAP)));
                byte[] pt = cipher.doFinal(Base64.decode(ctB64, Base64.NO_WRAP));
                return new String(pt, StandardCharsets.UTF_8);
            } catch (Exception e) {
                return "";
            }
        }

        @JavascriptInterface
        public void clearPassword(String model) {
            getSharedPreferences("rc", MODE_PRIVATE).edit()
                    .remove("pw_iv_" + model).remove("pw_ct_" + model).apply();
        }

        private SecretKey keystoreKey() throws Exception {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (ks.containsAlias("rc_pw_key")) {
                return ((KeyStore.SecretKeyEntry) ks.getEntry("rc_pw_key", null)).getSecretKey();
            }
            KeyGenerator kg = KeyGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            kg.init(new KeyGenParameterSpec.Builder("rc_pw_key",
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build());
            return kg.generateKey();
        }
    }
}
