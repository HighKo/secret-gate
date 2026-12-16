package io.github.highko.secretgate;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Proxy;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Locale;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

final class Gate {
    final String host, pin, bssid;
    private final String token;

    private Gate(String host, String pin, String bssid, String token) {
        this.host = host;
        this.pin = pin;
        this.bssid = bssid;
        this.token = token;
    }

    static Gate load(SharedPreferences prefs) {
        if (!prefs.contains("token")) return null;
        return new Gate(prefs.getString("host", ""), prefs.getString("pin", ""),
                prefs.getString("bssid", ""), prefs.getString("token", ""));
    }

    static Gate create(Context context, String host, String pin) throws Exception {
        if (!pin.matches("[0-9a-f]{32}")) throw new IllegalArgumentException();
        HomeWifi home = HomeWifi.check(context, host, null);
        byte[] random = new byte[32];
        new SecureRandom().nextBytes(random);
        return new Gate(host, pin, home.bssid, hex(random));
    }

    static String fingerprint(String publicKey, Gate gate) throws Exception {
        String enrollment = "pair/v1\n" + publicKey + "\n" + gate.token;
        return sha256(enrollment.getBytes(StandardCharsets.UTF_8)).substring(0, 12);
    }

    void pair(Context context, SharedPreferences prefs, String publicKey) throws Exception {
        call(context, "pair", new JSONObject().put("public", publicKey).put("token", token));
        if (!prefs.edit().putString("host", host).putString("pin", pin)
                .putString("bssid", bssid).putString("token", token).commit()) {
            throw new IllegalStateException();
        }
    }

    Challenge pending(Context context) throws Exception {
        JSONObject data = call(context, "pending", null);
        return data == null ? null : new Challenge(data);
    }

    void decide(Context context, Challenge c, Signature signer) throws Exception {
        JSONObject payload = new JSONObject().put("id", c.id);
        if (signer == null) {
            payload.put("action", "deny");
        } else {
            // A network change during the biometric prompt must cancel approval.
            HomeWifi.check(context, host, bssid);
            c.checkTime();
            signer.update(c.message(pin));
            payload.put("signature", Base64.getEncoder().encodeToString(signer.sign()));
            payload.put("action", "approve");
        }
        call(context, "decision", payload);
    }

    static final class Challenge {
        final String id, alias, vault, item, field, reason;
        final long expires;

        Challenge(JSONObject data) throws Exception {
            id = data.getString("id");
            expires = data.getLong("expires");
            alias = data.getString("alias");
            vault = data.getString("vault");
            item = data.getString("item");
            field = data.getString("field");
            reason = data.getString("reason");
            if (!id.matches("[0-9a-f]{64}") || !alias.matches("[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
                    || !vault.matches("[A-Za-z0-9_-]{1,64}") || !item.matches("[A-Za-z0-9_-]{1,64}")
                    || !field.matches("[A-Za-z0-9_-]{1,64}") || !reason.matches("[ -~]{1,160}")) {
                throw new SecurityException();
            }
            checkTime();
        }

        long seconds() {
            return expires - System.currentTimeMillis() / 1000;
        }

        void checkTime() {
            if (seconds() <= 0 || seconds() > 90) throw new IllegalStateException();
        }

        byte[] message(String pin) {
            return String.join("\n", "secret-gate/approve/v1", pin, id, Long.toString(expires),
                    alias, vault, item, field, reason).getBytes(StandardCharsets.UTF_8);
        }
    }

    private static String hex(byte[] input) {
        StringBuilder text = new StringBuilder();
        for (byte b : input) text.append(String.format(Locale.ROOT, "%02x", b & 255));
        return text.toString();
    }

    private static String sha256(byte[] input) throws Exception {
        return hex(MessageDigest.getInstance("SHA-256").digest(input));
    }

    // Only the leaf certificate fingerprint supplied out of band is trusted.
    // The usual HTTPS IP-address verification is also left enabled.
    private SSLContext tls() throws Exception {
        X509TrustManager pinned = new X509TrustManager() {
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }

            public void checkClientTrusted(X509Certificate[] chain, String authType)
                    throws CertificateException {
                throw new CertificateException();
            }

            public void checkServerTrusted(X509Certificate[] chain, String authType)
                    throws CertificateException {
                try {
                    chain[0].checkValidity();
                    if (pin.length() != 32 || !sha256(chain[0].getEncoded()).startsWith(pin)) {
                        throw new CertificateException();
                    }
                } catch (Exception e) {
                    throw new CertificateException("Untrusted gate.", e);
                }
            }
        };
        SSLContext ssl = SSLContext.getInstance("TLSv1.3");
        ssl.init(null, new TrustManager[]{pinned}, null);
        return ssl;
    }

    private JSONObject call(Context context, String path, JSONObject body) throws Exception {
        HomeWifi home = HomeWifi.check(context, host, bssid);
        URL url = new URL("https://" + host + ":9443/v1/" + path);
        HttpsURLConnection conn = (HttpsURLConnection) home.network.openConnection(url, Proxy.NO_PROXY);
        try {
            conn.setSSLSocketFactory(tls().getSocketFactory());
            conn.setInstanceFollowRedirects(false);
            conn.setUseCaches(false);
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(path.equals("pair") ? 125000 : 5000);
            if (!path.equals("pair")) conn.setRequestProperty("Authorization", "Bearer " + token);
            if (body != null) {
                byte[] bytes = body.toString().getBytes(StandardCharsets.UTF_8);
                conn.setRequestMethod("POST");
                conn.setDoOutput(true);
                conn.setFixedLengthStreamingMode(bytes.length);
                conn.setRequestProperty("Content-Type", "application/json");
                try (OutputStream out = conn.getOutputStream()) {
                    out.write(bytes);
                }
            }
            int code = conn.getResponseCode();
            if (code == 204) return null;
            if (body != null || code != 200) throw new IllegalStateException();
            try (InputStream in = conn.getInputStream()) {
                ByteArrayOutputStream data = new ByteArrayOutputStream();
                byte[] buffer = new byte[1024];
                int n;
                while ((n = in.read(buffer)) != -1) {
                    if (data.size() + n > 4096) throw new SecurityException();
                    data.write(buffer, 0, n);
                }
                return new JSONObject(data.toString("UTF-8"));
            }
        } finally {
            conn.disconnect();
        }
    }
}
