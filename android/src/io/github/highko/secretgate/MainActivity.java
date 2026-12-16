package io.github.highko.secretgate;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Insets;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.security.Signature;
import java.util.Base64;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class MainActivity extends Activity {
    private static final int INK = 0xff102326, PAPER = 0xfff0f8f6, MINT = 0xff80ebc4;
    private static final int MUTED = 0xffb7cfca, PANEL = 0xff20383b, RED = 0xffffb9ad;
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private SharedPreferences prefs;
    private Gate gate;
    private LinearLayout page;
    private CancellationSignal auth;
    private boolean foreground;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        getWindow().setHideOverlayWindows(true);
        getWindow().setDecorFitsSystemWindows(false);
        prefs = getSharedPreferences("paired", MODE_PRIVATE);
        gate = Gate.load(prefs);
        if (!permitted()) permission();
        else if (gate == null) setup("");
        else refresh();
    }

    @Override protected void onStart() {
        super.onStart();
        foreground = true;
    }

    @Override protected void onStop() {
        foreground = false;
        if (auth != null) auth.cancel();
        super.onStop();
    }

    @Override protected void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }

    private boolean permitted() {
        return checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION)
                == PackageManager.PERMISSION_GRANTED;
    }

    private void permission() {
        screen("Recognise home Wi-Fi");
        text("Android needs precise location while you use the app to identify your Wi-Fi access point. "
                + "Turn on Location and connect to home Wi-Fi. Its identifier stays on this phone.", 17, MUTED);
        button("Allow while using the app", true, v -> requestPermissions(new String[]{
                Manifest.permission.ACCESS_COARSE_LOCATION, Manifest.permission.ACCESS_FINE_LOCATION}, 1));
    }

    @Override public void onRequestPermissionsResult(int code, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(code, permissions, results);
        if (!permitted()) {
            permission();
            text("If prompted, choose Precise. You can also enable this in Settings → Apps → Secret Gate.", 15, RED);
        } else if (gate == null) setup("");
        else refresh();
    }

    private void setup(String error) {
        screen("Pair your Mac");
        text("Run phone-gate pair on your Mac at home. Enter the address and certificate pin it displays.", 17, MUTED);
        if (!error.isEmpty()) text(error, 16, RED);
        EditText host = input("Mac IPv4 address");
        EditText pin = input("32-character certificate pin");
        button("Pair on this Wi-Fi", true, v -> pair(host.getText().toString().trim(),
                pin.getText().toString().replace(" ", "").toLowerCase(Locale.ROOT)));
        text("Only this access point will work. The signing key stays in this phone’s secure hardware.", 15, MUTED);
    }

    private void pair(String host, String pin) {
        if (getSystemService(BiometricManager.class).canAuthenticate(
                BiometricManager.Authenticators.BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            setup("Enrol a strong biometric, such as a fingerprint, before pairing.");
            return;
        }
        screen("Checking device…");
        worker.execute(() -> {
            String error = "Check your home Wi-Fi, Location, Mac address and 32-character pin.";
            try {
                Gate candidate = Gate.create(this, host, pin);
                error = "Could not create a hardware-backed biometric key on this device.";
                String key = Base64.getEncoder().encodeToString(Keys.enroll());
                String code = Gate.fingerprint(key, candidate);
                ui(() -> {
                    screen("Confirm your phone");
                    text("When prompted on your Mac, type this code to confirm the phone’s key.", 17, MUTED);
                    mono(code, 29);
                    text("Keep Secret Gate open until the Mac confirms pairing.", 15, MUTED);
                });
                error = "Pairing failed. Check the home Wi-Fi and pin, then restart pairing on the Mac.";
                candidate.pair(this, prefs, key);
                ui(() -> {
                    gate = candidate;
                    idle("Phone paired", "Start phone-gate serve on the Mac, then check for a request.");
                });
            } catch (Exception e) {
                String message = error;
                ui(() -> setup(message));
            }
        });
    }

    private void idle(String title, String detail) {
        screen(title);
        text(detail, 17, MUTED);
        button("Check requests", true, v -> refresh());
        text("PAIRED MAC", 12, MINT);
        mono(gate.host, 18);
        text("Home access point  ·  " + gate.bssid, 14, MUTED);
        button("Forget this Mac", false, v -> new AlertDialog.Builder(this)
                .setTitle("Delete the signing key?")
                .setMessage("You’ll need to pair again using fresh gate state.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Delete key", (dialog, which) -> {
                    try {
                        Keys.forget();
                        prefs.edit().clear().apply();
                        gate = null;
                        setup("");
                    } catch (Exception e) {
                        idle("Could not delete key", "Try again or clear the app’s storage.");
                    }
                }).show());
    }

    private void refresh() {
        if (!permitted()) { permission(); return; }
        screen("Checking requests…");
        worker.execute(() -> {
            try {
                Gate.Challenge pending = gate.pending(this);
                ui(() -> {
                    if (pending == null) idle("No open requests", "Nothing needs your approval right now.");
                    else review(pending);
                });
            } catch (Exception e) {
                ui(() -> idle("Couldn’t check requests", "Use the paired access point, turn on Location "
                        + "and check that the Mac is running the gate. Both clocks must agree."));
            }
        });
    }

    private void review(Gate.Challenge c) {
        screen("Release one field?");
        text("MATCH ON MAC", 12, MINT);
        mono(c.id.substring(0, 12), 24);
        text("ITEM ALIAS", 12, MINT);
        mono(c.alias, 20);
        text("FIELD ID", 12, MINT);
        mono(c.field, 20);
        text("REQUESTER’S REASON", 12, MINT);
        text(c.reason, 17, PAPER);
        text("VAULT ID", 12, MINT);
        mono(c.vault, 15);
        text("ITEM ID", 12, MINT);
        mono(c.item, 15);
        text("The Mac at " + gate.host + " can copy or keep this value once released.", 15, MUTED);
        TextView clock = text("", 15, MINT);
        button("Approve once", true, v -> authenticate(c));
        button("Deny", false, v -> send(c, null));
        clock.post(new Runnable() {
            @Override public void run() {
                if (!clock.isAttachedToWindow()) return;
                if (c.seconds() <= 0 || c.seconds() > 90) {
                    idle("Request expired", "No approval sent.");
                    return;
                }
                clock.setText("Expires in " + c.seconds() + " seconds");
                clock.postDelayed(this, 1000);
            }
        });
    }

    private void authenticate(Gate.Challenge c) {
        screen("Confirm approval");
        text("One field  ·  " + c.alias + " / " + c.field, 18, MUTED);
        try {
            c.checkTime();
            Signature op = Keys.begin();
            auth = new CancellationSignal();
            new BiometricPrompt.Builder(this)
                    .setTitle("Approve once")
                    .setSubtitle(c.alias + " / " + c.field)
                    .setDescription("Request " + c.id.substring(0, 12) + " on " + gate.host)
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .setConfirmationRequired(true)
                    .setNegativeButton("Cancel", getMainExecutor(), (d, w) -> cancelled())
                    .build().authenticate(new BiometricPrompt.CryptoObject(op), auth, getMainExecutor(),
                            new BiometricPrompt.AuthenticationCallback() {
                                @Override public void onAuthenticationSucceeded(
                                        BiometricPrompt.AuthenticationResult result) {
                                    if (!foreground || auth == null || auth.isCanceled()
                                            || result.getCryptoObject() == null
                                            || result.getCryptoObject().getSignature() != op) {
                                        cancelled();
                                        return;
                                    }
                                    auth = null;
                                    send(c, op);
                                }

                                @Override public void onAuthenticationError(int code, CharSequence error) {
                                    cancelled();
                                }
                            });
        } catch (Exception e) {
            auth = null;
            idle("Couldn’t authenticate", "Check the expiry and your biometrics. A change to enrolled "
                    + "biometrics may require a new pairing.");
        }
    }

    private void cancelled() {
        auth = null;
        idle("Approval cancelled", "The Mac can wait until the request expires.");
    }

    private void send(Gate.Challenge c, Signature signer) {
        screen("Sending decision…");
        worker.execute(() -> {
            try {
                gate.decide(this, c, signer);
                ui(() -> idle(signer == null ? "Request denied" : "Approval sent",
                        "Check the Mac for the result. Another field requires a new request."));
            } catch (Exception e) {
                ui(() -> idle("Decision unconfirmed", "Check the Mac for the result. The request "
                        + "may have expired or your home Wi-Fi may have changed."));
            }
        });
    }

    private void ui(Runnable action) {
        runOnUiThread(() -> { if (!isDestroyed() && !isFinishing()) action.run(); });
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private void screen(String title) {
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(INK);
        scroll.setOnApplyWindowInsetsListener((v, insets) -> {
            Insets safe = insets.getInsets(WindowInsets.Type.systemBars()
                    | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
            v.setPadding(safe.left, safe.top, safe.right, safe.bottom);
            return insets;
        });
        page = new LinearLayout(this);
        page.setPadding(dp(24), dp(28), dp(24), dp(32));
        page.setOrientation(LinearLayout.VERTICAL);
        scroll.addView(page);
        setContentView(scroll);
        text("SECRET GATE    /    HOME", 12, MINT).setLetterSpacing(0.13f);
        TextView heading = text(title, 30, PAPER);
        heading.setPadding(0, dp(18), 0, dp(10));
        heading.setTypeface(Typeface.DEFAULT_BOLD);
    }

    private TextView text(String content, int size, int color) {
        TextView view = new TextView(this);
        view.setText(content);
        view.setTextSize(size);
        view.setTextColor(color);
        view.setPadding(0, dp(9), 0, dp(5));
        view.setLineSpacing(dp(2), 1f);
        page.addView(view);
        return view;
    }

    private void mono(String value, int size) {
        text(value, size, PAPER).setTypeface(Typeface.MONOSPACE);
    }

    private EditText input(String description) {
        EditText field = new EditText(this);
        field.setTextSize(17);
        field.setTextColor(PAPER);
        field.setHintTextColor(MUTED);
        field.setHint(description);
        field.setSingleLine(true);
        field.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        field.setMinHeight(dp(64));
        page.addView(field);
        return field;
    }

    private void button(String label, boolean primary, View.OnClickListener action) {
        Button view = new Button(this);
        view.setText(label);
        view.setAllCaps(false);
        view.setTextColor(primary ? INK : PAPER);
        view.setTextSize(17);
        view.setGravity(Gravity.CENTER);
        view.setMinimumHeight(dp(54));
        GradientDrawable background = new GradientDrawable();
        background.setCornerRadius(dp(14));
        background.setColor(primary ? MINT : PANEL);
        view.setBackground(background);
        view.setFilterTouchesWhenObscured(true);
        view.setOnClickListener(action);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.topMargin = dp(15);
        page.addView(view, params);
    }
}
