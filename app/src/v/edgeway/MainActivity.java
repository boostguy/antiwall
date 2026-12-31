package v.edgeway;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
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
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.text.method.ScrollingMovementMethod;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import mobile.Mobile;

public class MainActivity extends Activity {
    private static final int VPN_REQ = 2;
    private static final String PREFS = EdgewayVpnService.PREFS;
    private static final String KEY_ALLOW_LAN = "allow_lan";
    private static final String KEY_EXCLUDED_APPS = EdgewayVpnService.KEY_EXCLUDED_APPS;

    // Common Chinese banking, payment, and domestic apps for one-tap split-tunnel exclusion.
    private static final Set<String> PRESET_DOMESTIC_BANKING_PKGS = new HashSet<>(Arrays.asList(
            "com.eg.android.AlipayGphone",   // Alipay
            "com.tencent.mm",                // WeChat
            "com.tencent.mobileqq",          // QQ
            "com.tencent.wework",            // WeCom
            "com.alibaba.android.rimet",     // DingTalk
            "com.ss.android.lark",           // Feishu
            "com.unionpay",                  // UnionPay / Cloud QuickPass
            "com.icbc",                      // ICBC
            "com.icbc.im",                   // ICBC
            "cmb.pb",                        // China Merchants Bank
            "com.cmbchina.ccd.pluto.cmbActivity", // CMB Life
            "com.chinamworld.main",          // CCB
            "com.android.bankabc",           // ABC
            "com.chinamworld.bocmbci",       // BOC
            "com.bankcomm.Bankcomm",         // Bank of Communications
            "com.yitong.mbank.psbc",         // PSBC
            "com.pingan.paces.ccms",         // Ping An Pocket Bank
            "com.ecitic.bank.mobile",        // CITIC Bank
            "com.cib.cibmb",                 // Industrial Bank (CIB)
            "com.spdbccc.app",               // SPDB
            "com.cebbank.mobile.cemb",       // CEB Bank
            "cn.com.cmbc.newmbank",          // Minsheng Bank
            "com.taobao.taobao",             // Taobao
            "com.tmall.wireless",            // Tmall
            "com.jingdong.app.mall",         // JD
            "com.xunmeng.pinduoduo",         // Pinduoduo
            "com.sankuai.meituan",           // Meituan
            "me.ele",                        // Ele.me
            "com.sdu.didi.psnger",           // Didi
            "com.ss.android.ugc.aweme",      // Douyin
            "com.smile.gifmaker",            // Kuaishou
            "com.xingin.xhs",                // Xiaohongshu
            "com.sina.weibo",                // Weibo
            "tv.danmaku.bili",               // Bilibili
            "com.autonavi.minimap",          // Amap (Gaode)
            "com.baidu.BaiduMap",            // Baidu Maps
            "com.MobileTicket",              // Railway 12306
            "ctrip.android.view",            // Ctrip
            "com.netease.cloudmusic",        // NetEase Cloud Music
            "com.tencent.qqmusic",           // QQ Music
            "com.zhihu.android",             // Zhihu
            "com.baidu.searchbox",           // Baidu App
            "com.sf.activity",               // SF Express
            "com.cainiao.wireless"           // Cainiao
    ));

    private static final String[] PRESET_BANKING_PREFIXES = new String[] {
            "com.icbc.",
            "com.chinamworld.",
            "com.bankcomm.",
            "com.cmbchina.",
            "com.pingan.paces",
            "com.cebbank.",
            "com.ecitic.",
            "com.unionpay."
    };

    private Button toggleBtn;
    private Button openWebBtn;
    private Button ssToggleBtn;
    private Button emptySSBtn;
    private Button edgeIPBtn;
    private Button excludedAppsBtn;
    private TextView statusText;
    private TextView ssStatusText;
    private TextView logsText;
    private CheckBox allowLanCheck;
    private Spinner regionSpinner;
    private EditText ssInput;
    private EditText forcedDomainInput;

    private boolean cachedHasLink;
    private boolean cachedSSOn;
    private String cachedSSDisplay = "";
    private String cachedRegion = "china";
    private boolean updatingRegionUI;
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

    private Set<String> loadExcludedApps() {
        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        return new HashSet<>(prefs.getStringSet(KEY_EXCLUDED_APPS, Collections.emptySet()));
    }

    private void saveExcludedApps(Set<String> pkgs) {
        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        prefs.edit().putStringSet(KEY_EXCLUDED_APPS, new HashSet<>(pkgs)).apply();
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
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
        title.setText("edgeway VPN" + ver);
        title.setTextSize(26);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        root.addView(title);

        TextView sub = new TextView(this);
        sub.setTextSize(12);
        sub.setPadding(0, pad / 4, 0, pad / 2);
        sub.setText("System-wide Android VPN via tun2socks + DoH/DoQ + ECH/TLS evasion + Shadowsocks fallback.");
        root.addView(sub);

        // Start/Stop VPN + Open Web UI row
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
        openWebBtn.setText("Stats & Web UI");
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

        // Region selector (china vs overseas)
        LinearLayout regionRow = new LinearLayout(this);
        regionRow.setOrientation(LinearLayout.HORIZONTAL);
        regionRow.setGravity(Gravity.CENTER_VERTICAL);
        regionRow.setPadding(0, pad / 4, 0, pad / 4);

        TextView regionLabel = new TextView(this);
        regionLabel.setText("Region: ");
        regionLabel.setTypeface(Typeface.DEFAULT_BOLD);
        regionRow.addView(regionLabel);

        regionSpinner = new Spinner(this);
        ArrayAdapter<String> regionAdapter = new ArrayAdapter<>(
                this,
                android.R.layout.simple_spinner_item,
                new String[] {
                        "Inside China (break GFW)",
                        "Overseas (speed up China sites)"
                });
        regionAdapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        regionSpinner.setAdapter(regionAdapter);
        regionSpinner.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                if (updatingRegionUI) {
                    return;
                }
                String chosen = (position == 1) ? "overseas" : "china";
                if (chosen.equals(cachedRegion)) {
                    return;
                }
                try {
                    String saved = Mobile.setRegion(statePath(), chosen);
                    cachedRegion = saved;
                    Toast.makeText(MainActivity.this,
                            "overseas".equals(saved)
                                    ? "Region: Overseas (accelerating China sites)"
                                    : "Region: Inside China (DPI evasion)",
                            Toast.LENGTH_SHORT).show();
                } catch (Exception e) {
                    Toast.makeText(MainActivity.this, "Region error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                }
                ssCacheLoaded = false;
                refresh();
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {}
        });
        regionRow.addView(regionSpinner, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        root.addView(regionRow);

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
        ssInput.setHint("ss://BASE64@host:port#tag or ss://method:pass@host:port");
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

        // Tools row: Update Edge IPs + Excluded Apps (per-app split tunneling)
        LinearLayout toolsRow = new LinearLayout(this);
        toolsRow.setOrientation(LinearLayout.HORIZONTAL);

        edgeIPBtn = new Button(this);
        edgeIPBtn.setText("Update Edge IPs");
        edgeIPBtn.setOnClickListener(v -> {
            edgeIPBtn.setEnabled(false);
            edgeIPBtn.setText("Updating...");
            final String sp = statePath();
            new Thread(() -> {
                String summary;
                try {
                    summary = Mobile.updateEdgeIPs(sp);
                } catch (Exception e) {
                    summary = "Update Edge IPs error: " + e.getMessage();
                }
                final String msg = summary;
                handler.post(() -> {
                    edgeIPBtn.setEnabled(true);
                    edgeIPBtn.setText("Update Edge IPs");
                    Toast.makeText(MainActivity.this, msg, Toast.LENGTH_LONG).show();
                    refresh();
                });
            }).start();
        });
        toolsRow.addView(edgeIPBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        excludedAppsBtn = new Button(this);
        excludedAppsBtn.setOnClickListener(v -> openExcludedAppsDialog());
        toolsRow.addView(excludedAppsBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        root.addView(toolsRow);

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
        updateExcludedAppsButton();

        if (getIntent() != null && getIntent().getBooleanExtra("start", false)) {
            requestStartVpn();
        }
    }

    private void updateExcludedAppsButton() {
        int count = loadExcludedApps().size();
        excludedAppsBtn.setText(count > 0 ? "Excluded Apps (" + count + ")" : "Excluded Apps");
    }

    private static class AppEntry {
        final String pkg;
        final String label;

        AppEntry(String pkg, String label) {
            this.pkg = pkg;
            this.label = label;
        }
    }

    private static boolean isDomesticOrBankingPkg(String pkg) {
        if (PRESET_DOMESTIC_BANKING_PKGS.contains(pkg)) {
            return true;
        }
        for (String pfx : PRESET_BANKING_PREFIXES) {
            if (pkg.startsWith(pfx)) {
                return true;
            }
        }
        return false;
    }

    private void openExcludedAppsDialog() {
        excludedAppsBtn.setEnabled(false);
        final Set<String> selected = loadExcludedApps();
        final String selfPkg = getPackageName();

        new Thread(() -> {
            PackageManager pm = getPackageManager();
            Map<String, AppEntry> byPkg = new HashMap<>();

            // Collect all launchable apps (includes banking/domestic user apps cleanly).
            Intent launcher = new Intent(Intent.ACTION_MAIN, null);
            launcher.addCategory(Intent.CATEGORY_LAUNCHER);
            List<ResolveInfo> resolved = pm.queryIntentActivities(launcher, 0);
            for (ResolveInfo ri : resolved) {
                if (ri.activityInfo == null || ri.activityInfo.packageName == null) {
                    continue;
                }
                String pkg = ri.activityInfo.packageName;
                if (pkg.equals(selfPkg) || byPkg.containsKey(pkg)) {
                    continue;
                }
                CharSequence lbl = ri.loadLabel(pm);
                String name = (lbl != null && lbl.length() > 0) ? lbl.toString() : pkg;
                byPkg.put(pkg, new AppEntry(pkg, name));
            }

            // Ensure any already-excluded packages remain visible so they can be unchecked.
            for (String pkg : selected) {
                if (pkg == null || pkg.isEmpty() || pkg.equals(selfPkg) || byPkg.containsKey(pkg)) {
                    continue;
                }
                String name = pkg;
                try {
                    ApplicationInfo ai = pm.getApplicationInfo(pkg, 0);
                    CharSequence lbl = pm.getApplicationLabel(ai);
                    if (lbl != null && lbl.length() > 0) {
                        name = lbl.toString();
                    }
                } catch (PackageManager.NameNotFoundException ignored) {
                }
                byPkg.put(pkg, new AppEntry(pkg, name));
            }

            List<AppEntry> entries = new ArrayList<>(byPkg.values());
            Collections.sort(entries, (a, b) -> {
                boolean ac = selected.contains(a.pkg);
                boolean bc = selected.contains(b.pkg);
                if (ac != bc) {
                    return ac ? -1 : 1;
                }
                int cmp = a.label.compareToIgnoreCase(b.label);
                return cmp != 0 ? cmp : a.pkg.compareTo(b.pkg);
            });

            handler.post(() -> {
                excludedAppsBtn.setEnabled(true);
                showExcludedAppsPicker(entries, selected);
            });
        }).start();
    }

    private void showExcludedAppsPicker(List<AppEntry> entries, Set<String> selected) {
        float density = getResources().getDisplayMetrics().density;
        int pad = (int) (12 * density);

        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);
        container.setPadding(pad, pad / 2, pad, 0);

        TextView hint = new TextView(this);
        hint.setText("Checked apps bypass edgeway VPN directly (useful for banking & domestic apps).");
        hint.setTextSize(12);
        container.addView(hint);

        EditText searchInput = new EditText(this);
        searchInput.setHint("Search app name or package...");
        searchInput.setSingleLine(true);
        container.addView(searchInput);

        LinearLayout quickRow = new LinearLayout(this);
        quickRow.setOrientation(LinearLayout.HORIZONTAL);
        Button presetBtn = new Button(this);
        presetBtn.setText("China & Banking");
        Button clearBtn = new Button(this);
        clearBtn.setText("Clear All");
        quickRow.addView(presetBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        quickRow.addView(clearBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        container.addView(quickRow);

        ScrollView listScroll = new ScrollView(this);
        LinearLayout listLayout = new LinearLayout(this);
        listLayout.setOrientation(LinearLayout.VERTICAL);
        listScroll.addView(listLayout);
        container.addView(listScroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, (int) (320 * density)));

        final Runnable rebuildList = () -> {
            String q = searchInput.getText().toString().trim().toLowerCase(Locale.ROOT);
            listLayout.removeAllViews();
            int shown = 0;
            for (AppEntry e : entries) {
                if (!q.isEmpty()
                        && !e.label.toLowerCase(Locale.ROOT).contains(q)
                        && !e.pkg.toLowerCase(Locale.ROOT).contains(q)) {
                    continue;
                }
                CheckBox cb = new CheckBox(this);
                cb.setText(e.label + "\n" + e.pkg);
                cb.setTextSize(13);
                cb.setChecked(selected.contains(e.pkg));
                cb.setOnCheckedChangeListener((btn, checked) -> {
                    if (checked) {
                        selected.add(e.pkg);
                    } else {
                        selected.remove(e.pkg);
                    }
                });
                listLayout.addView(cb);
                shown++;
            }
            if (shown == 0) {
                TextView empty = new TextView(this);
                empty.setText("No matching apps found.");
                empty.setPadding(pad / 2, pad, pad / 2, pad);
                listLayout.addView(empty);
            }
        };

        searchInput.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {}

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {}

            @Override
            public void afterTextChanged(Editable s) {
                rebuildList.run();
            }
        });

        presetBtn.setOnClickListener(v -> {
            int added = 0;
            for (AppEntry e : entries) {
                if (isDomesticOrBankingPkg(e.pkg) && selected.add(e.pkg)) {
                    added++;
                }
            }
            rebuildList.run();
            Toast.makeText(this, added > 0
                    ? "Selected " + added + " China/banking app(s)"
                    : "All installed China/banking preset apps already selected", Toast.LENGTH_SHORT).show();
        });

        clearBtn.setOnClickListener(v -> {
            selected.clear();
            rebuildList.run();
        });

        rebuildList.run();

        new AlertDialog.Builder(this)
                .setTitle("Excluded Apps (Split Tunnel)")
                .setView(container)
                .setPositiveButton("Save", (dlg, which) -> {
                    saveExcludedApps(selected);
                    updateExcludedAppsButton();
                    if (Mobile.vpnRunning()) {
                        restartVpnService();
                        Toast.makeText(this, "Excluded " + selected.size() + " app(s) · VPN reloaded", Toast.LENGTH_SHORT).show();
                    } else {
                        Toast.makeText(this, "Saved " + selected.size() + " excluded app(s)", Toast.LENGTH_SHORT).show();
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void requestStartVpn() {
        Intent prep = VpnService.prepare(this);
        if (prep != null) {
            startActivityForResult(prep, VPN_REQ);
            return;
        }
        launchVpnService(EdgewayVpnService.ACTION_START);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == VPN_REQ) {
            if (resultCode == RESULT_OK) {
                launchVpnService(EdgewayVpnService.ACTION_START);
            } else {
                Toast.makeText(this, "VPN permission denied", Toast.LENGTH_SHORT).show();
            }
        }
    }

    private void restartVpnService() {
        launchVpnService(EdgewayVpnService.ACTION_RESTART);
    }

    private void launchVpnService(String action) {
        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        boolean allowLan = allowLanCheck.isChecked();
        String listen = allowLan ? "0.0.0.0:1080" : "127.0.0.1:1080";
        prefs.edit().putBoolean(KEY_ALLOW_LAN, allowLan).apply();

        Intent intent = new Intent(this, EdgewayVpnService.class);
        intent.setAction(action);
        intent.putExtra(EdgewayVpnService.EXTRA_LISTEN, listen);
        if (Build.VERSION.SDK_INT >= 26) {
            startForegroundService(intent);
        } else {
            startService(intent);
        }
    }

    private void stopVpn() {
        Intent intent = new Intent(this, EdgewayVpnService.class);
        intent.setAction(EdgewayVpnService.ACTION_STOP);
        startService(intent);
    }

    private void refresh() {
        boolean vpn = Mobile.vpnRunning();
        boolean running = Mobile.running();
        toggleBtn.setText((vpn || running) ? "Stop VPN" : "Start VPN");
        openWebBtn.setEnabled(running);
        updateExcludedAppsButton();

        String sp = statePath();
        if (running || !ssCacheLoaded) {
            cachedHasLink = Mobile.hasSSLink(sp);
            cachedSSOn = Mobile.ssRunning(sp);
            cachedSSDisplay = Mobile.ssLabel(sp);
            String r = Mobile.region(sp);
            cachedRegion = (r != null && !r.isEmpty()) ? r : "china";
            ssCacheLoaded = true;
        }
        int wantRegionIdx = "overseas".equals(cachedRegion) ? 1 : 0;
        if (regionSpinner.getSelectedItemPosition() != wantRegionIdx) {
            updatingRegionUI = true;
            regionSpinner.setSelection(wantRegionIdx);
            updatingRegionUI = false;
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
            int excludedCount = loadExcludedApps().size();
            String splitInfo = excludedCount > 0 ? " · excluded: " + excludedCount : "";
            statusText.setText("VPN active · " + cachedRegion + " · listen " + Mobile.addr()
                    + "\nSS: " + ssState + splitInfo + extra);
        } else if (running) {
            statusText.setText("Proxy running · " + cachedRegion + " · listen " + Mobile.addr());
        } else {
            statusText.setText("VPN stopped · region: " + cachedRegion);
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
