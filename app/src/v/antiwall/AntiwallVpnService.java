package v.antiwall;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.ProxyInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import mobile.Mobile;

public class AntiwallVpnService extends VpnService {
    public static final String ACTION_START = "v.antiwall.VPN_START";
    public static final String ACTION_STOP = "v.antiwall.VPN_STOP";
    public static final String EXTRA_POLICY = "policy";
    public static final String EXTRA_SS = "ss";
    public static final String EXTRA_LISTEN = "listen";

    private static final String TAG = "antiwall";
    private static final String CHANNEL = "vpn";
    private static final int NOTIF_ID = 1;
    private static final int MTU = 8500;
    private static final String DEFAULT_LISTEN_ADDR = "127.0.0.1:1080";

    private final ExecutorService executor = Executors.newSingleThreadExecutor();

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START;
        if (ACTION_STOP.equals(action)) {
            stopVpn();
            return START_NOT_STICKY;
        }

        final String policy = intent != null && intent.hasExtra(EXTRA_POLICY)
                ? intent.getStringExtra(EXTRA_POLICY)
                : "work";
        final String ss = intent != null && intent.hasExtra(EXTRA_SS)
                ? intent.getStringExtra(EXTRA_SS)
                : "";
        final String listenAddr = intent != null && intent.hasExtra(EXTRA_LISTEN)
                ? intent.getStringExtra(EXTRA_LISTEN)
                : DEFAULT_LISTEN_ADDR;

        Notification startNotif = buildNotification("Starting VPN...");
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, startNotif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIF_ID, startNotif);
        }
        executor.execute(() -> startVpn(listenAddr, policy, ss));
        return START_STICKY;
    }

    private void startVpn(String listenAddr, String policy, String ss) {
        if (Mobile.vpnRunning()) {
            return;
        }
        try {
            String bindAddr = (listenAddr != null && !listenAddr.isEmpty()) ? listenAddr : DEFAULT_LISTEN_ADDR;
            int proxyPort = parsePort(bindAddr, 1080);

            Builder builder = new Builder()
                    .setSession("antiwall")
                    .setMtu(MTU)
                    .addAddress("10.233.233.1", 30)
                    .addRoute("0.0.0.0", 0)
                    .addAddress("fd00:233::1", 126)
                    .addRoute("::", 0)
                    .addDnsServer("10.233.233.2");
            if (Build.VERSION.SDK_INT >= 29) {
                // Mark VPN unmetered and advertise antiwall's loopback HTTP CONNECT proxy
                // so Cronet-based apps (YouTube, Chrome) send hostnames straight to antiwall
                // over loopback TCP instead of stalling on local-VPN DNS or QUIC UDP.
                builder.setMetered(false);
                builder.setHttpProxy(ProxyInfo.buildDirectProxy(
                        "127.0.0.1", proxyPort, Arrays.asList("localhost", "127.0.0.1", "::1")));
            }

            // Exclude our own app so outbound evasion sockets, DNS queries, and
            // Shadowsocks tunnels bypass the TUN interface (no routing loop).
            try {
                builder.addDisallowedApplication(getPackageName());
            } catch (PackageManager.NameNotFoundException e) {
                Log.w(TAG, "addDisallowedApplication failed", e);
            }

            ParcelFileDescriptor pfd = builder.establish();
            if (pfd == null) {
                Log.e(TAG, "VpnService.Builder.establish() returned null");
                stopSelf();
                return;
            }

            // Detach ownership of the TUN fd so tun2socks/fdbased closes it on Stop.
            int tunFd = pfd.detachFd();
            String statePath = getFilesDir().getAbsolutePath() + "/state.json";
            Mobile.startVPN(tunFd, MTU, bindAddr, statePath, policy, ss);

            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null) {
                String lan = Mobile.lanProxyAddrs();
                String msg = (lan != null && !lan.isEmpty())
                        ? "VPN active · Wi-Fi proxy " + lan
                        : "VPN active · Web UI http://" + Mobile.localAddr() + "/";
                nm.notify(NOTIF_ID, buildNotification(msg));
            }
        } catch (Exception e) {
            Log.e(TAG, "startVpn failed", e);
            Mobile.stop();
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
        }
    }

    private void stopVpn() {
        executor.execute(() -> {
            Mobile.stop();
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
        });
    }

    @Override
    public void onRevoke() {
        stopVpn();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        Mobile.stop();
        executor.shutdownNow();
        super.onDestroy();
    }

    private static int parsePort(String addr, int fallback) {
        if (addr == null) {
            return fallback;
        }
        int idx = addr.lastIndexOf(':');
        if (idx < 0 || idx + 1 >= addr.length()) {
            return fallback;
        }
        try {
            int p = Integer.parseInt(addr.substring(idx + 1).trim());
            return (p > 0 && p <= 65535) ? p : fallback;
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private Notification buildNotification(String text) {
        Intent openIntent = new Intent(this, MainActivity.class);
        int piFlags = Build.VERSION.SDK_INT >= 23
                ? PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT
                : PendingIntent.FLAG_UPDATE_CURRENT;
        PendingIntent pi = PendingIntent.getActivity(this, 0, openIntent, piFlags);

        Notification.Builder builder;
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationManager manager = getSystemService(NotificationManager.class);
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL, "antiwall VPN", NotificationManager.IMPORTANCE_LOW);
            manager.createNotificationChannel(channel);
            builder = new Notification.Builder(this, CHANNEL);
        } else {
            builder = new Notification.Builder(this);
        }
        return builder
                .setContentTitle("antiwall VPN")
                .setContentText(text)
                .setContentIntent(pi)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setOngoing(true)
                .build();
    }
}
