package io.github.highko.secretgate;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.InetAddresses;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import android.net.wifi.WifiInfo;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

// Use a fresh, location-aware callback for each operation. Without it Android
// may supply the same redacted BSSID for every access point.
final class HomeWifi {
    final Network network;
    final String bssid;

    private HomeWifi(Network network, String bssid) {
        this.network = network;
        this.bssid = bssid;
    }

    static HomeWifi check(Context context, String host, String expected) throws Exception {
        InetAddress ip = InetAddresses.parseNumericAddress(host);
        if (!(ip instanceof Inet4Address) || !ip.isSiteLocalAddress()
                || !ip.getHostAddress().equals(host)) {
            throw new IllegalArgumentException("Enter a private IPv4 address.");
        }
        ConnectivityManager cm = context.getSystemService(ConnectivityManager.class);
        Network active = cm.getActiveNetwork();
        if (active == null) throw new SecurityException();
        CountDownLatch ready = new CountDownLatch(1);
        HomeWifi[] result = new HomeWifi[1];
        ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback(
                ConnectivityManager.NetworkCallback.FLAG_INCLUDE_LOCATION_INFO) {
            @Override
            public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
                if (active.equals(network) && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                        && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                        && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                        && caps.getTransportInfo() instanceof WifiInfo) {
                    WifiInfo info = (WifiInfo) caps.getTransportInfo();
                    String id = info.getBSSID();
                    if (id != null && id.matches("(?i)[0-9a-f]{2}(:[0-9a-f]{2}){5}")
                            && !id.equals("02:00:00:00:00:00") && !id.equals("00:00:00:00:00:00")
                            && (expected == null || expected.equalsIgnoreCase(id))) {
                        result[0] = new HomeWifi(network, id);
                    }
                }
                ready.countDown();
            }
        };
        cm.registerDefaultNetworkCallback(callback);
        try {
            if (!ready.await(3, TimeUnit.SECONDS)) throw new SecurityException();
        } finally {
            cm.unregisterNetworkCallback(callback);
        }
        LinkProperties link = cm.getLinkProperties(active);
        if (result[0] != null && active.equals(cm.getActiveNetwork()) && link != null) {
            for (RouteInfo route : link.getRoutes()) {
                if (!route.hasGateway() && !route.isDefaultRoute() && route.matches(ip)) {
                    return result[0];
                }
            }
        }
        throw new SecurityException();
    }
}
