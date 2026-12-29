// The Java half of the Android network monitor (docs/design/android.md,
// "Android monitor"). `mise run android:dex` compiles it into monitor.dex,
// which the native library embeds and loads with an InMemoryDexClassLoader,
// so the app ships no Java of euripos's own. Edit this file, then regenerate
// the dex; CI fails when the two differ.

package org.getkono.euripos;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.Proxy;
import android.net.ProxyInfo;
import android.net.RouteInfo;
import android.net.Uri;
import android.os.Build;
import java.math.BigInteger;
import java.net.Inet4Address;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Follows the default network and reports it to native code on every change.
 *
 * <p>All state is guarded by the instance's lock: network callbacks arrive on
 * the connectivity thread, broadcasts on the main thread.
 */
final class NetworkMonitor extends ConnectivityManager.NetworkCallback {
    // The bits of `flags` in `changed`; android.rs reads the same values.
    static final int CAPABILITIES = 1;
    static final int NOT_METERED = 1 << 1;
    static final int TEMPORARILY_NOT_METERED = 1 << 2;
    static final int LINK = 1 << 3;
    static final int IPV4 = 1 << 4;
    static final int IPV6 = 1 << 5;
    static final int BLOCKED = 1 << 6;
    static final int DATA_SAVER_KNOWN = 1 << 7;
    static final int DATA_SAVER = 1 << 8;
    static final int BANDWIDTH_KNOWN = 1 << 9;
    static final int NOT_BANDWIDTH_CONSTRAINED = 1 << 10;
    static final int IPV4_UNREACHABLE = 1 << 11;
    static final int IPV6_UNREACHABLE = 1 << 12;
    static final int NAT64 = 1 << 13;

    // NetworkCapabilities.NET_CAPABILITY_TEMPORARILY_NOT_METERED, from API 30;
    // below that no network has it.
    private static final int TEMPORARILY_NOT_METERED_CAPABILITY = 25;

    // NetworkCapabilities.NET_CAPABILITY_NOT_BANDWIDTH_CONSTRAINED. From API 36
    // a network without it is constrained; below that it may be missing because
    // the release does not know it.
    private static final int NOT_BANDWIDTH_CONSTRAINED_CAPABILITY = 37;
    private static final int NOT_BANDWIDTH_CONSTRAINED_SINCE = 36;

    // LinkProperties.getNat64Prefix.
    private static final int NAT64_PREFIX_SINCE = 30;

    // RouteInfo.getType, and with it VpnService.Builder.excludeRoute, whose
    // routes are of another type. Below it only a default route can be.
    private static final int ROUTE_TYPE_SINCE = 33;

    private final ConnectivityManager connectivity;
    private Network network;
    private NetworkCapabilities capabilities;
    private LinkProperties link;
    private boolean blocked;

    private final BroadcastReceiver receiver =
            new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    synchronized (NetworkMonitor.this) {
                        report();
                    }
                }
            };

    private NetworkMonitor(ConnectivityManager connectivity) {
        this.connectivity = connectivity;
    }

    /**
     * Starts following the default network. Throws where the app may not:
     * registering the callback needs ACCESS_NETWORK_STATE.
     */
    static void start(Context context) {
        ConnectivityManager connectivity = context.getSystemService(ConnectivityManager.class);
        if (connectivity == null) {
            throw new IllegalStateException("no connectivity service");
        }
        NetworkMonitor monitor = new NetworkMonitor(connectivity);
        // Data Saver and a global proxy change without the network changing.
        IntentFilter filter = new IntentFilter(ConnectivityManager.ACTION_RESTRICT_BACKGROUND_CHANGED);
        filter.addAction(Proxy.PROXY_CHANGE_ACTION);
        // The application's context, so the receiver outlives an activity;
        // it is null only while the application itself is being created.
        Context application = context.getApplicationContext();
        (application != null ? application : context).registerReceiver(monitor.receiver, filter);
        connectivity.registerDefaultNetworkCallback(monitor);
    }

    @Override
    public synchronized void onAvailable(Network network) {
        follow(network);
        report();
    }

    @Override
    public synchronized void onCapabilitiesChanged(Network network, NetworkCapabilities capabilities) {
        follow(network);
        this.capabilities = capabilities;
        report();
    }

    @Override
    public synchronized void onLinkPropertiesChanged(Network network, LinkProperties link) {
        follow(network);
        this.link = link;
        report();
    }

    @Override
    public synchronized void onBlockedStatusChanged(Network network, boolean blocked) {
        follow(network);
        this.blocked = blocked;
        report();
    }

    @Override
    public synchronized void onLost(Network network) {
        if (network.equals(this.network)) {
            follow(null);
        }
        report();
    }

    /** Makes `network` the one followed, forgetting what was known of another. */
    private void follow(Network network) {
        if (network == null ? this.network != null : !network.equals(this.network)) {
            this.network = network;
            capabilities = null;
            link = null;
            blocked = false;
        }
    }

    private void report() {
        long handle = 0;
        int transports = 0;
        int flags = 0;
        String host = null;
        int port = -1;
        String exclusions = null;
        String pac = null;
        if (network != null) {
            handle = network.getNetworkHandle();
            if (capabilities != null) {
                flags |= CAPABILITIES;
                for (int transport = 0; transport < 31; transport++) {
                    if (capabilities.hasTransport(transport)) {
                        transports |= 1 << transport;
                    }
                }
                if (capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)) {
                    flags |= NOT_METERED;
                }
                if (capabilities.hasCapability(TEMPORARILY_NOT_METERED_CAPABILITY)) {
                    flags |= TEMPORARILY_NOT_METERED;
                }
                if (Build.VERSION.SDK_INT >= NOT_BANDWIDTH_CONSTRAINED_SINCE) {
                    flags |= BANDWIDTH_KNOWN;
                }
                if (capabilities.hasCapability(NOT_BANDWIDTH_CONSTRAINED_CAPABILITY)) {
                    flags |= NOT_BANDWIDTH_CONSTRAINED;
                }
            }
            if (link != null) {
                flags |= LINK;
                List<RouteInfo> routes = link.getRoutes();
                if (reach(routes, 32, BigInteger.ZERO, BigInteger.ONE.shiftLeft(32))) {
                    flags |= IPV4;
                }
                // 2000::/3, all of IPv6 that is given out for the internet.
                // VPNs route it in place of ::/0.
                if (reach(routes, 128, BigInteger.ONE.shiftLeft(125), BigInteger.ONE.shiftLeft(126))) {
                    flags |= IPV6;
                }
                for (RouteInfo route : routes) {
                    if (route.getDestination().getPrefixLength() == 0 && unreachable(route)) {
                        boolean ipv4 = route.getDestination().getAddress() instanceof Inet4Address;
                        flags |= ipv4 ? IPV4_UNREACHABLE : IPV6_UNREACHABLE;
                    }
                }
                if (Build.VERSION.SDK_INT < NAT64_PREFIX_SINCE || link.getNat64Prefix() != null) {
                    flags |= NAT64;
                }
            }
            if (blocked) {
                flags |= BLOCKED;
            }
            // The global proxy where one is set, else the default network's
            // LinkProperties proxy: what the platform's own HTTP stack uses.
            ProxyInfo proxy = connectivity.getDefaultProxy();
            if (proxy != null) {
                host = proxy.getHost();
                port = proxy.getPort();
                exclusions = String.join(",", proxy.getExclusionList());
                Uri script = proxy.getPacFileUrl();
                if (script != null && !Uri.EMPTY.equals(script)) {
                    pac = script.toString();
                }
            }
        }
        switch (connectivity.getRestrictBackgroundStatus()) {
            case ConnectivityManager.RESTRICT_BACKGROUND_STATUS_ENABLED:
                flags |= DATA_SAVER_KNOWN | DATA_SAVER;
                break;
            case ConnectivityManager.RESTRICT_BACKGROUND_STATUS_DISABLED:
            case ConnectivityManager.RESTRICT_BACKGROUND_STATUS_WHITELISTED:
                flags |= DATA_SAVER_KNOWN;
                break;
            default:
                break;
        }
        changed(handle, transports, flags, host, port, exclusions, pac);
    }

    /** Whether `route` carries traffic, rather than refusing it or passing it on. */
    private static boolean unicast(RouteInfo route) {
        if (route.getDestination().getPrefixLength() == 0) {
            return route.isDefaultRoute();
        }
        return Build.VERSION.SDK_INT < ROUTE_TYPE_SINCE || route.getType() == RouteInfo.RTN_UNICAST;
    }

    /**
     * Whether `route` refuses its traffic. One that a VPN excluded does not: it
     * passes the traffic to the network under the VPN.
     */
    private static boolean unreachable(RouteInfo route) {
        if (Build.VERSION.SDK_INT < ROUTE_TYPE_SINCE) {
            return !unicast(route);
        }
        return route.getType() == RouteInfo.RTN_UNREACHABLE;
    }

    /**
     * Whether `routes` together reach every address from `start` up to `end`,
     * of the IP version whose addresses have `bits` bits. A VPN may route a
     * whole version as two halves, or as many more prefixes. What it excludes
     * from such a route is not subtracted: see docs/design/android.md.
     */
    private static boolean reach(List<RouteInfo> routes, int bits, BigInteger start, BigInteger end) {
        // The end of the longest range from each address a route starts at.
        TreeMap<BigInteger, BigInteger> ranges = new TreeMap<>();
        for (RouteInfo route : routes) {
            byte[] address = route.getDestination().getRawAddress();
            if (address.length * 8 == bits && unicast(route)) {
                BigInteger from = new BigInteger(1, address);
                int length = route.getDestination().getPrefixLength();
                BigInteger to = from.add(BigInteger.ONE.shiftLeft(bits - length));
                BigInteger known = ranges.get(from);
                ranges.put(from, known == null ? to : known.max(to));
            }
        }
        BigInteger reached = start;
        for (Map.Entry<BigInteger, BigInteger> range : ranges.entrySet()) {
            if (range.getKey().compareTo(reached) > 0) {
                break;
            }
            reached = reached.max(range.getValue());
        }
        return reached.compareTo(end) >= 0;
    }

    /** Implemented in android.rs and registered before `start`. */
    private static native void changed(
            long handle,
            int transports,
            int flags,
            String proxyHost,
            int proxyPort,
            String proxyExclusions,
            String pacUrl);
}
