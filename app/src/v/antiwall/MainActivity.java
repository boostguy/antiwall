package v.antiwall;

import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.graphics.Color;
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
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import mobile.Mobile;

public class MainActivity extends Activity {
    private static final int VPN_REQ = 2;
    private static final String PREFS = "antiwall_prefs";
    private static final String LEGACY_KEY_SS = "ss";
    private static final String KEY_ALLOW_LAN = "allow_lan";

    private Button toggleBtn;
    private Button openWebBtn;
    private Button ssToggleBtn;
    private Button emptySSBtn;
    private Button fbEdgeBtn;
    private TextView statusText;
    private TextView ssStatusText;
    private TextView logsText;
    private CheckBox allowLanCheck;
    private EditText ssInput;
    private EditText forcedDomainInput;

    private boolean cachedHasLink;
    private boolean cachedSSOn;
    private String cachedSSDisplay = "";
    private boolean ssCacheLoaded;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable poll = new Runnable() {
        @Override
        public void run() {
            refresh();
            handler.postDelayed(this, 1000);
        }
    };

    private String statePath() {
        return getFilesDir().getAbsolutePath() + "/state.json";
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        boolean savedAllowLan = prefs.getBoolean(KEY_ALLOW_LAN, false);

        // One-time migration of legacy SharedPreferences SS link into unified state.json.
        String legacySS = prefs.getString(LEGACY_KEY_SS, "");
        if (legacySS != null && !legacySS.trim().isEmpty()) {
            if (!Mobile.hasSSLink(statePath())) {
                try {
                    Mobile.setSSLink(statePath(), legacySS.trim());
                } catch (Exception ignored) {
                }
            }
            prefs.edit().remove(LEGACY_KEY_SS).apply();
        }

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
        sub.setText("System-wide Android VPN via tun2socks + TLS/DNS evasion + Shadowsocks fallback.");
        root.addView(sub);

        // Start/Stop VPN + Open Web Stats row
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

        // SS Link section (input + Save + Empty)
        TextView ssLabel = new TextView(this);
        ssLabel.setText("SS Link:");
        ssLabel.setTypeface(Typeface.DEFAULT_BOLD);
        ssLabel.setPadding(0, pad / 2, 0, 0);
        root.addView(ssLabel);

        ssStatusText = new TextView(this);
        ssStatusText.setTextSize(12);
        root.addView(ssStatusText);

        LinearLayout ssInputRow = new LinearLayout(this);
        ssInputRow.setOrientation(LinearLayout.HORIZONTAL);
        ssInput = new EditText(this);
        ssInput.setHint("ss://method:pass@host:port");
        ssInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        ssInput.setSingleLine(true);
        ssInputRow.addView(ssInput, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        Button saveSSBtn = new Button(this);
        saveSSBtn.setText("Save");
        saveSSBtn.setOnClickListener(v -> {
            String link = ssInput.getText().toString().trim();
            if (link.isEmpty()) {
                Toast.makeText(this, "Enter an ss:// link (or tap Empty)", Toast.LENGTH_SHORT).show();
                return;
            }
            try {
                String sp = statePath();
                String label = Mobile.setSSLink(sp, link);
                ssInput.setText("");
                Toast.makeText(this, Mobile.ssRunning(sp)
                        ? "SS saved & running: " + label
                        : "SS saved (stopped): " + label, Toast.LENGTH_SHORT).show();
            } catch (Exception e) {
                Toast.makeText(this, "Invalid SS link: " + e.getMessage(), Toast.LENGTH_LONG).show();
            }
            ssCacheLoaded = false;
            refresh();
        });
        ssInputRow.addView(saveSSBtn);

        emptySSBtn = new Button(this);
        emptySSBtn.setText("Empty");
        emptySSBtn.setOnClickListener(v -> {
            ssInput.setText("");
            try {
                Mobile.clearSS(statePath());
                Toast.makeText(this, "SS link cleared", Toast.LENGTH_SHORT).show();
            } catch (Exception e) {
                Toast.makeText(this, "Empty SS error: " + e.getMessage(), Toast.LENGTH_LONG).show();
            }
            ssCacheLoaded = false;
            refresh();
        });
        ssInputRow.addView(emptySSBtn);
        root.addView(ssInputRow);

        // 3-state Start/Stop Shadowsocks button + Clear Logs
        LinearLayout ssActionRow = new LinearLayout(this);
        ssActionRow.setOrientation(LinearLayout.HORIZONTAL);
        ssToggleBtn = new Button(this);
        ssToggleBtn.setText("Start Shadowsocks");
        ssToggleBtn.setOnClickListener(v -> {
            String sp = statePath();
            if (!Mobile.hasSSLink(sp)) {
                return;
            }
            try {
                if (Mobile.ssRunning(sp)) {
                    Mobile.stopSS(sp);
                    Toast.makeText(this, "Shadowsocks stopped (link kept)", Toast.LENGTH_SHORT).show();
                } else {
                    Mobile.startSS(sp);
                    Toast.makeText(this, "Shadowsocks started: " + Mobile.ssLabel(sp), Toast.LENGTH_SHORT).show();
                }
            } catch (Exception e) {
                Toast.makeText(this, "Shadowsocks error: " + e.getMessage(), Toast.LENGTH_LONG).show();
            }
            ssCacheLoaded = false;
            refresh();
        });
        ssActionRow.addView(ssToggleBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 2f));

        Button clearLogsBtn = new Button(this);
        clearLogsBtn.setText("Clear Logs");
        clearLogsBtn.setOnClickListener(v -> {
            Mobile.clearLogs();
            refresh();
        });
        ssActionRow.addView(clearLogsBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        root.addView(ssActionRow);

        // Fetch Facebook Edge IPs button (runs direct probe in background thread)
        fbEdgeBtn = new Button(this);
        fbEdgeBtn.setText("Fetch Facebook Edge IPs");
        fbEdgeBtn.setOnClickListener(v -> {
            fbEdgeBtn.setEnabled(false);
            fbEdgeBtn.setText("Scanning Facebook edges...");
            final String sp = statePath();
            new Thread(() -> {
                String summary;
                try {
                    summary = Mobile.fetchFacebookEdges(sp);
                } catch (Exception e) {
                    summary = "FB edge scan error: " + e.getMessage();
                }
                final String msg = summary;
                handler.post(() -> {
                    fbEdgeBtn.setEnabled(true);
                    fbEdgeBtn.setText("Fetch Facebook Edge IPs");
                    Toast.makeText(MainActivity.this, msg, Toast.LENGTH_LONG).show();
                    refresh();
                });
            }).start();
        });
        root.addView(fbEdgeBtn);

        // Forced-fallback quick-add row
        LinearLayout forcedRow = new LinearLayout(this);
        forcedRow.setOrientation(LinearLayout.HORIZONTAL);
        forcedDomainInput = new EditText(this);
        forcedDomainInput.setHint("Forced-fallback domain (e.g. example.com)");
        forcedDomainInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        forcedDomainInput.setSingleLine(true);
        forcedRow.addView(forcedDomainInput, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        Button addForcedBtn = new Button(this);
        addForcedBtn.setText("Add");
        addForcedBtn.setOnClickListener(v -> {
            String domain = forcedDomainInput.getText().toString().trim();
            if (domain.isEmpty()) {
                Toast.makeText(this, "Enter a domain (e.g. example.com)", Toast.LENGTH_SHORT).show();
                return;
            }
            try {
                String added = Mobile.addForcedFallback(statePath(), domain);
                forcedDomainInput.setText("");
                Toast.makeText(this, "Added forced-fallback: " + added, Toast.LENGTH_SHORT).show();
            } catch (Exception e) {
                Toast.makeText(this, e.getMessage(), Toast.LENGTH_LONG).show();
            }
            refresh();
        });
        forcedRow.addView(addForcedBtn);
        root.addView(forcedRow);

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
        boolean allowLan = allowLanCheck.isChecked();
        String listen = allowLan ? "0.0.0.0:1080" : "127.0.0.1:1080";
        prefs.edit().putBoolean(KEY_ALLOW_LAN, allowLan).apply();

        Intent intent = new Intent(this, AntiwallVpnService.class);
        intent.setAction(AntiwallVpnService.ACTION_START);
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

        String sp = statePath();
        if (running || !ssCacheLoaded) {
            cachedHasLink = Mobile.hasSSLink(sp);
            cachedSSOn = Mobile.ssRunning(sp);
            cachedSSDisplay = Mobile.ssLabel(sp);
            ssCacheLoaded = true;
        }
        boolean hasLink = cachedHasLink;
        boolean ssOn = cachedSSOn;
        String ssDisplay = cachedSSDisplay;

        if (!hasLink) {
            ssStatusText.setText("Not configured (direct 2-tier)");
            ssToggleBtn.setText("Start Shadowsocks");
            ssToggleBtn.setEnabled(false);
            ssToggleBtn.setBackgroundTintList(ColorStateList.valueOf(Color.parseColor("#6E7681")));
            ssToggleBtn.setTextColor(Color.parseColor("#C9D1D9"));
            emptySSBtn.setEnabled(false);
        } else if (ssOn) {
            ssStatusText.setText("Saved: " + ssDisplay + " (running)");
            ssToggleBtn.setText("Stop Shadowsocks");
            ssToggleBtn.setEnabled(true);
            ssToggleBtn.setBackgroundTintList(ColorStateList.valueOf(Color.parseColor("#DA3633")));
            ssToggleBtn.setTextColor(Color.WHITE);
            emptySSBtn.setEnabled(true);
        } else {
            ssStatusText.setText("Saved: " + ssDisplay + " (stopped)");
            ssToggleBtn.setText("Start Shadowsocks");
            ssToggleBtn.setEnabled(true);
            ssToggleBtn.setBackgroundTintList(ColorStateList.valueOf(Color.parseColor("#1F6FEB")));
            ssToggleBtn.setTextColor(Color.WHITE);
            emptySSBtn.setEnabled(true);
        }

        if (vpn) {
            String lan = Mobile.lanProxyAddrs();
            String extra = (lan != null && !lan.isEmpty()) ? "\nWi-Fi proxy: " + lan : "";
            String ssState = !hasLink ? "none" : (ssOn ? Mobile.upstream() : "stopped");
            statusText.setText("VPN active · listen " + Mobile.addr()
                    + "\nSS: " + ssState + extra);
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
        ssCacheLoaded = false;
        handler.post(poll);
    }

    @Override
    protected void onPause() {
        super.onPause();
        handler.removeCallbacks(poll);
    }
}
