package v.antiwall;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Insets;
import android.graphics.Typeface;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.text.method.ScrollingMovementMethod;
import android.view.Gravity;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import mobile.Mobile;

public class MainActivity extends Activity {
    private static final int NOTIF_REQ = 1;
    private static final int VPN_REQ = 2;
    private static final String PREFS = "antiwall_prefs";
    private static final String KEY_POLICY = "policy";
    private static final String KEY_SS = "ss";
    private static final String KEY_ALLOW_LAN = "allow_lan";

    private Button toggleBtn;
    private Button openWebBtn;
    private TextView statusText;
    private TextView logsText;
    private CheckBox allowLanCheck;
    private RadioButton policyWorkBtn;
    private RadioButton policyNoneBtn;
    private EditText ssInput;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable poll = new Runnable() {
        @Override
        public void run() {
            refresh();
            handler.postDelayed(this, 1000);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        String savedPolicy = prefs.getString(KEY_POLICY, "work");
        String savedSS = prefs.getString(KEY_SS, "");
        boolean savedAllowLan = prefs.getBoolean(KEY_ALLOW_LAN, false);

        float density = getResources().getDisplayMetrics().density;
        int pad = (int) (14 * density);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, pad);
        if (Build.VERSION.SDK_INT >= 30) {
            root.setOnApplyWindowInsetsListener((v, insets) -> {
                Insets bars = insets.getInsets(
                        WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                v.setPadding(pad + bars.left, pad + bars.top, pad + bars.right, pad + bars.bottom);
                return insets;
            });
        }

        String ver = "";
        try {
            ver = " v" + getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
        } catch (Exception ignored) {
        }

        TextView title = new TextView(this);
        title.setText("antiwall VPN" + ver);
        title.setTextSize(26);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        root.addView(title);

        TextView sub = new TextView(this);
        sub.setTextSize(12);
        sub.setPadding(0, pad / 4, 0, pad / 2);
        sub.setText("System-wide Android VPN via tun2socks + CircumVolve TLS/DNS evasion + Shadowsocks fallback.");
        root.addView(sub);

        // Start/Stop + Open Web Stats row
        LinearLayout topBtns = new LinearLayout(this);
        topBtns.setOrientation(LinearLayout.HORIZONTAL);
        toggleBtn = new Button(this);
        toggleBtn.setText("Start VPN");
        toggleBtn.setOnClickListener(v -> {
            if (Mobile.vpnRunning() || Mobile.running()) {
                stopVpn();
            } else {
                requestStartVpn();
            }
            refresh();
        });
        topBtns.addView(toggleBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        openWebBtn = new Button(this);
        openWebBtn.setText("Stats & Test UI");
        openWebBtn.setOnClickListener(v -> {
            String addr = Mobile.localAddr();
            if (addr == null || addr.isEmpty()) {
                addr = "127.0.0.1:1080";
            }
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("http://" + addr + "/")));
        });
        topBtns.addView(openWebBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        root.addView(topBtns);

        statusText = new TextView(this);
        statusText.setTextSize(13);
        statusText.setPadding(0, pad / 2, 0, pad / 2);
        statusText.setGravity(Gravity.START);
        root.addView(statusText);

        allowLanCheck = new CheckBox(this);
        allowLanCheck.setText("Share proxy on Wi-Fi (listen 0.0.0.0:1080)");
        allowLanCheck.setChecked(savedAllowLan);
        allowLanCheck.setOnCheckedChangeListener((btn, isChecked) -> {
            prefs.edit().putBoolean(KEY_ALLOW_LAN, isChecked).apply();
            if (Mobile.running()) {
                String listen = isChecked ? "0.0.0.0:1080" : "127.0.0.1:1080";
                try {
                    Mobile.setListenAddr(listen);
                    String lan = Mobile.lanProxyAddrs();
                    String msg = (isChecked && lan != null && !lan.isEmpty())
                            ? "Wi-Fi proxy: " + lan
                            : "Listen -> " + listen;
                    Toast.makeText(this, msg, Toast.LENGTH_SHORT).show();
                } catch (Exception e) {
                    Toast.makeText(this, "Listen error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                }
            }
            refresh();
        });
        root.addView(allowLanCheck);

        // Policy selector (applies immediately)
        TextView policyLabel = new TextView(this);
        policyLabel.setText("Policy (applies immediately):");
        policyLabel.setTypeface(Typeface.DEFAULT_BOLD);
        root.addView(policyLabel);

        RadioGroup policyGroup = new RadioGroup(this);
        policyGroup.setOrientation(LinearLayout.HORIZONTAL);
        policyWorkBtn = new RadioButton(this);
        policyWorkBtn.setText("1: work (forced-fallback)");
        policyNoneBtn = new RadioButton(this);
        policyNoneBtn.setText("2: none");
        policyGroup.addView(policyWorkBtn);
        policyGroup.addView(policyNoneBtn);
        if ("none".equals(savedPolicy)) {
            policyNoneBtn.setChecked(true);
        } else {
            policyWorkBtn.setChecked(true);
        }
        policyGroup.setOnCheckedChangeListener((g, checkedId) -> {
            String mode = (checkedId == policyNoneBtn.getId()) ? "none" : "work";
            prefs.edit().putString(KEY_POLICY, mode).apply();
            if (Mobile.running()) {
                try {
                    Mobile.setPolicy(mode);
                    Toast.makeText(this, "Policy -> " + mode, Toast.LENGTH_SHORT).show();
                } catch (Exception e) {
                    Toast.makeText(this, "Policy error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                }
            }
            refresh();
        });
        root.addView(policyGroup);

        // Dynamic Shadowsocks controls
        TextView ssLabel = new TextView(this);
        ssLabel.setText("Shadowsocks fallback (ss://..., dynamic start/stop):");
        ssLabel.setTypeface(Typeface.DEFAULT_BOLD);
        ssLabel.setPadding(0, pad / 2, 0, 0);
        root.addView(ssLabel);

        ssInput = new EditText(this);
        ssInput.setHint("ss://method:pass@host:port");
        ssInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        ssInput.setSingleLine(true);
        ssInput.setText(savedSS);
        root.addView(ssInput);

        LinearLayout ssBtns = new LinearLayout(this);
        ssBtns.setOrientation(LinearLayout.HORIZONTAL);
        Button applySSBtn = new Button(this);
        applySSBtn.setText("Apply / Start SS");
        applySSBtn.setOnClickListener(v -> {
            String link = ssInput.getText().toString().trim();
            prefs.edit().putString(KEY_SS, link).apply();
            if (Mobile.running()) {
                try {
                    Mobile.setSS(link);
                    Toast.makeText(this, "SS: " + Mobile.upstream(), Toast.LENGTH_SHORT).show();
                } catch (Exception e) {
                    Toast.makeText(this, "SS error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                }
            } else {
                Toast.makeText(this, "Saved SS link", Toast.LENGTH_SHORT).show();
            }
            refresh();
        });
        ssBtns.addView(applySSBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        Button stopSSBtn = new Button(this);
        stopSSBtn.setText("Stop SS");
        stopSSBtn.setOnClickListener(v -> {
            ssInput.setText("");
            prefs.edit().putString(KEY_SS, "").apply();
            if (Mobile.running()) {
                try {
                    Mobile.setSS("");
                    Toast.makeText(this, "SS stopped (direct)", Toast.LENGTH_SHORT).show();
                } catch (Exception e) {
                    Toast.makeText(this, "Stop SS error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                }
            }
            refresh();
        });
        ssBtns.addView(stopSSBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        Button clearLogsBtn = new Button(this);
        clearLogsBtn.setText("Clear Logs");
        clearLogsBtn.setOnClickListener(v -> {
            Mobile.clearLogs();
            refresh();
        });
        ssBtns.addView(clearLogsBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        root.addView(ssBtns);

        logsText = new TextView(this);
        logsText.setTextSize(10);
        logsText.setTypeface(Typeface.MONOSPACE);
        logsText.setTextIsSelectable(true);
        logsText.setMovementMethod(new ScrollingMovementMethod());
        ScrollView scroll = new ScrollView(this);
        scroll.addView(logsText);
        root.addView(scroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        setContentView(root);

        if (getIntent() != null && getIntent().getBooleanExtra("start", false)) {
            requestStartVpn();
        }
    }

    private void requestStartVpn() {
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, NOTIF_REQ);
        }
        Intent prep = VpnService.prepare(this);
        if (prep != null) {
            startActivityForResult(prep, VPN_REQ);
            return;
        }
        launchVpnService();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == VPN_REQ) {
            if (resultCode == RESULT_OK) {
                launchVpnService();
            } else {
                Toast.makeText(this, "VPN permission denied", Toast.LENGTH_SHORT).show();
            }
        }
    }

    private void launchVpnService() {
        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        String policy = policyNoneBtn.isChecked() ? "none" : "work";
        String ss = ssInput.getText().toString().trim();
        boolean allowLan = allowLanCheck.isChecked();
        String listen = allowLan ? "0.0.0.0:1080" : "127.0.0.1:1080";
        prefs.edit()
                .putString(KEY_POLICY, policy)
                .putString(KEY_SS, ss)
                .putBoolean(KEY_ALLOW_LAN, allowLan)
                .apply();

        Intent intent = new Intent(this, AntiwallVpnService.class);
        intent.setAction(AntiwallVpnService.ACTION_START);
        intent.putExtra(AntiwallVpnService.EXTRA_POLICY, policy);
        intent.putExtra(AntiwallVpnService.EXTRA_SS, ss);
        intent.putExtra(AntiwallVpnService.EXTRA_LISTEN, listen);
        if (Build.VERSION.SDK_INT >= 26) {
            startForegroundService(intent);
        } else {
            startService(intent);
        }
    }

    private void stopVpn() {
        Intent intent = new Intent(this, AntiwallVpnService.class);
        intent.setAction(AntiwallVpnService.ACTION_STOP);
        startService(intent);
    }

    private void refresh() {
        boolean vpn = Mobile.vpnRunning();
        boolean running = Mobile.running();
        toggleBtn.setText((vpn || running) ? "Stop VPN" : "Start VPN");
        openWebBtn.setEnabled(running);
        if (vpn) {
            String lan = Mobile.lanProxyAddrs();
            String extra = (lan != null && !lan.isEmpty()) ? "\nWi-Fi proxy: " + lan : "";
            statusText.setText("VPN active · listen " + Mobile.addr()
                    + "\npolicy=" + Mobile.policy() + " · fallback=" + Mobile.upstream() + extra);
        } else if (running) {
            statusText.setText("Proxy running · listen " + Mobile.addr());
        } else {
            statusText.setText("VPN stopped");
        }
        String text = Mobile.logs();
        if (!text.equals(logsText.getText().toString())) {
            logsText.setText(text);
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        handler.post(poll);
    }

    @Override
    protected void onPause() {
        super.onPause();
        handler.removeCallbacks(poll);
    }
}
