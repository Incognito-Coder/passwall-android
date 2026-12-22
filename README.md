# Passwall Android (Magisk / KernelSU Transparent Proxy)

[English](README.md) | [فارسی](README_FA.md)

<p align="left">
  <a href="https://github.com/Incognito-Coder/passwall-android/releases/latest"><img src="https://img.shields.io/github/v/release/Incognito-Coder/passwall-android?style=for-the-badge&logo=github&label=Release&color=1f6feb" alt="Latest Release"></a>
  <a href="https://github.com/Incognito-Coder/passwall-android/releases"><img src="https://img.shields.io/github/downloads/Incognito-Coder/passwall-android/total?style=for-the-badge&logo=icloud&label=Downloads&color=2ea043" alt="Total Downloads"></a>
  <a href="https://github.com/Incognito-Coder/passwall-android/actions/workflows/release.yml"><img src="https://img.shields.io/github/actions/workflow/status/Incognito-Coder/passwall-android/release.yml?style=for-the-badge&logo=githubactions&label=Build" alt="Build Status"></a>
  <a href="https://github.com/Incognito-Coder/passwall-android/stargazers"><img src="https://img.shields.io/github/stars/Incognito-Coder/passwall-android?style=for-the-badge&logo=github&label=Stars&color=d29922" alt="GitHub Stars"></a>
  <img src="https://img.shields.io/badge/Android-6.0--17-3ddc84?style=for-the-badge&logo=android&logoColor=white" alt="Android 6.0 to 17">
  <img src="https://img.shields.io/badge/Arch-arm64--v8a%20%7C%20armeabi--v7a-6e7681?style=for-the-badge" alt="Architectures">
  <img src="https://img.shields.io/badge/Core-Xray--core%20v26.12.22%20%2B%20Go%201.23-00add8?style=for-the-badge&logo=go&logoColor=white" alt="Xray-core v26.12.22 + Go 1.23">
  <img src="https://img.shields.io/badge/Magisk%20%7C%20KernelSU%20%7C%20APatch-Supported-8957e5?style=for-the-badge" alt="Magisk, KernelSU, APatch">
  <a href="#donations--support"><img src="https://img.shields.io/badge/Donate-TON%20%7C%20GRAM%20%7C%20USDT(TON)-0098ea?style=for-the-badge&logo=ton&logoColor=white" alt="Donate TON, GRAM, or USDT"></a>
</p>

OpenWrt Passwall-style transparent proxy module for Android 6.0 through Android 17 (`armeabi-v7a` and `arm64-v8a`), powered by `xray-core v26.12.22+` and an embedded ES5 web dashboard.

> **Project Origin & Disclaimer:**  
> The name and concept of this project were inspired by OpenWrt's **Passwall** transparent proxy tool. However, this project is completely separate and independent from OpenWrt Passwall's source code—it was designed, engineered, and written from scratch in Go specifically for Android, Magisk, and KernelSU environments.

## Screenshots

<table>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>Status &amp; Live Telemetry (Dark)</strong><br>
      <img src="docs/screenshots/dashboard-status-dark.png" alt="Passwall Android Status Tab Dark Theme">
    </td>
    <td align="center" width="50%" valign="top">
      <strong>DNS &amp; Query Strategy (Light Theme)</strong><br>
      <img src="docs/screenshots/dashboard-dns-light.png" alt="Passwall Android DNS Tab Light Theme">
    </td>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>Tethered Clients (Hotspot &amp; USB)</strong><br>
      <img src="docs/screenshots/dashboard-clients-dark.png" alt="Passwall Android Tethered Clients Tab">
    </td>
    <td align="center" width="50%" valign="top">
      <strong>DNS Configuration (Dark)</strong><br>
      <img src="docs/screenshots/dashboard-dns-dark.png" alt="Passwall Android DNS Tab Dark Theme">
    </td>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>Per-App Split Tunneling (Apps)</strong><br>
      <img src="docs/screenshots/dashboard-apps-dark.png" alt="Passwall Android Apps Tab">
    </td>
    <td align="center" width="50%" valign="top">
      <strong>Backup &amp; Base Config (Config)</strong><br>
      <img src="docs/screenshots/dashboard-config-dark.png" alt="Passwall Android Config Tab">
    </td>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>Runtime Logs</strong><br>
      <img src="docs/screenshots/dashboard-logs-dark.png" alt="Passwall Android Logs Tab">
    </td>
    <td align="center" width="50%" valign="top">
      <strong>Mobile Browser View (390px)</strong><br>
      <img src="docs/screenshots/dashboard-mobile-dark.png" alt="Passwall Android Mobile View" width="160">
    </td>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>Nodes &amp; Multi-Subscription Manager</strong><br>
      <img src="docs/screenshots/dashboard-nodes-dark.png" alt="Passwall Android Nodes and Subscriptions Tab">
    </td>
    <td align="center" width="50%" valign="top">
      <strong>Geo Rules &amp; Routing Policy</strong><br>
      <img src="docs/screenshots/dashboard-geo-dark.png" alt="Passwall Android Geo Rules Tab">
    </td>
  </tr>
</table>

## Features

- **System-Wide & Hotspot/NAT Transparent Proxy:** Captures local apps (`OUTPUT`) and Wi-Fi hotspot / USB tethering clients (`PREROUTING`) across all interfaces (`wlan0`, `ap0`, `swlan0`, `rndis0`). Features multi-interface `rp_filter=0` mitigation, `route_localnet=1`, tethering NAT masquerading, and forward chain acceptance so connected devices never get "no internet".
- **Android 6.0+ & ARMv7 Compatibility:** Automatically detects kernel `xt_TPROXY` support at startup and falls back to `nat REDIRECT` on legacy Android 6 vendor kernels, with `GOGC=80` and `GOMEMLIMIT=128MiB` Xray memory tuning.
- **Xray-core `v26.12.22+` & Automatic Legacy Outbound Migration:** Uses native flat outbound `settings` across `vless`, `vmess`, `trojan`, and `shadowsocks` alongside a `freedom` firewall `block` outbound, while automatically normalizing legacy `settings.vnext` / `settings.servers` outbounds (and `pinnedPeerCertificateSha256` -> `pinnedPeerCertSha256`) from saved `state.json`, `config.json`, backups, or imported JSON feeds at runtime.
- **Android 12+ eBPF & Hardware Tethering Offload Bypass & Netd Watchdog:** Disables tether hardware offload (`settings put global tether_offload_disabled 1`, `cmd connectivity tether offload set false`, and `ndc`) so hotspot traffic traverses Netfilter, and dynamically restores routing rules and sysctls if Android resets tables during network switches.
- **Zero-Loss Config, Boot Stop Persistence & Factory Reset:** Automatically preserves base Xray configuration (`config.json`) and UI state (`state.json` — saved nodes, subscriptions, active node, DNS/Geo/Settings/Notification preferences, and per-app split tunnel UIDs) across Magisk, KernelSU, and APatch module ZIP updates via `/data/adb/passwall/`. Includes KernelSU Repository metadata (`module.yaml`). Stopping the service (`Stop` button or `passwall stop`) persists across reboots so `passwall-droid boot` skips autostart until you start it again. Includes one-click **Reset to Default** in the Web UI and CLI (`passwall reset-config`).
- **Passwall Helper Companion APK & Native Notifications:** Automatically bundles and installs the lightweight companion app (`com.incognito.notificationhelper` / `PasswallHelper.apk`) alongside `/system/bin/notify`. Opens the Web Dashboard cleanly in full-screen native WebView (with file chooser for backups) and pushes heads-up Android alerts for connection changes, crashes/restarts, geo/sub updates, skipped boot autostart, and active **Hotspot / USB Tethering IPs & WebUI URLs**.
- **Built-in Geoview (`.dat` Browser & Lookup):** Inspect categories and attributes directly inside `geosite.dat` and `geoip.dat`, test domain/IP/CIDR matches cleanly without external tools, and add matching tags to Direct, Proxy, or Block rules in one click.
- **PWA & Home Screen App Support:** Includes Web App Manifest (`manifest.webmanifest`), adaptive icons, and SVG/PNG favicons so you can install the dashboard to your Android home screen directly from the browser.
- **Domain-Aware Routing & Leak Prevention:** Bridges Layer 3/4 Netfilter IP packets to Layer 7 domain routing using UDP/TCP port 53 DNS interception and TLS/HTTP/QUIC SNI sniffing (`sniffing.destOverride = ["http", "tls", "quic"]`). Rejects Android Private DNS (DoT port 853) to prevent leaks, blocks IPv6 via kernel sysctls and `ip6tables` drop rules, blocks QUIC (UDP 443) to force standard TLS SNI sniffing, and preserves custom user routing rules.
- **Embedded Web Control Panel (`http://127.0.0.1:9090` or `http://<phone-ip>:9090` on LAN):**
  - Switch routing modes (`Rule`, `Global`, `Direct`) with deadlock-free domain resolution for proxy nodes.
  - Dedicated **DNS Settings** tab: toggle **DNS Redirect (Port 53)** and configure Remote DNS (`tcp://1.1.1.1`, `https://dns.google/dns-query`, etc.), Direct DNS (`1.1.1.1`, `localhost`, `10.202.10.202`, etc.), plus independent Direct and Remote Query Strategies (`UseIPv4`, `UseIP`, `UseIPv6`).
  - Dedicated **Tethered Clients** tab (`Clients`): live discovery of connected Wi-Fi Hotspot (`ap*`, `swlan*`, AP `wlan*`) and USB Tethering (`rndis*`, `usb*`, `ncm*`) devices across Android 6–17+ showing IPv4/IPv6, MAC, hostname, interface, and neighbor/DHCP/hostapd state, plus one-tap **Flush Not Connected**.
  - **Status & Resource Monitor:** Dedicated **Status Tab** and live resource pills displaying real-time battery percentage & charging status, daemon & Xray-core CPU/RAM usage, active node indicator, and **Live Network Speed (In / Out)** download/upload counters.
  - **Full Node Creator & Visual/Raw Editor:** Create nodes from scratch (`+ New Node`), duplicate, or edit existing nodes across Visual Editor (VLESS/VMess/Trojan/Shadowsocks/Hysteria2/WireGuard, XHTTP/WS/gRPC/HTTPUpgrade/mKCP transports, TLS/REALITY/PIN/uTLS, `sockopt.domainStrategy`), Raw Outbound JSON, and Share URI export with automatic hot-reload.
  - **Full Runtime Logs & Backup/Restore:** View untruncated system and Xray logs with line count and one-click `.log` download, plus full `.json` backup/restore in the **Config** tab.
  - **Battery & CPU Optimizations:** Tuned specifically for mobile endurance: 30s watchdog interval, sysctl write deduplication, in-memory state caching, Go GC tuning (`GOGC=80`, `GOMEMLIMIT=128MiB`), and Page Visibility API smart polling.
  - Dedicated **Geo Rules Settings** tab: toggle domestic bypass (Iran / China), ad-blocking (`geosite:category-ads-all`), configure custom Direct, Proxy, and Block domain & IP lists, inspect `geoip.dat` and `geosite.dat` status, and update geo assets on-the-fly over direct WAN.
  - Import `vless://` (including `xhttp`, `ws`, `grpc`, `tls`, `reality`), `trojan://`, `vmess://`, `ss://`, `hysteria2://` / `hy2://`, and `wireguard://` / `wg://` links, standard WireGuard `.conf` (`[Interface]` / `[Peer]`) profiles, or Xray JSON configs.
  - Manage **multiple subscriptions** (plain/Base64/WireGuard/JSON feeds) with per-subscription enable toggles, direct WAN (`SO_MARK 0x02000000`) fetching, optional SSL/TLS bypass, scheduled auto-updates, and active node preservation on update (updating subscriptions never jumps back to the first node).
  - Concurrent TCP/TLS latency tester with one-tap **Fastest** node selection.
  - Per-app UID split tunneling (`Bypass Selected` or `Proxy Only Selected`) while keeping hotspot clients proxied.

## Configuration & Usage Tutorial

<details>
<summary><b>📖 Full Configuration Tutorial (Click to Expand)</b></summary>

### 1. Accessing the Web Dashboard
After flashing the module in **Magisk**, **KernelSU**, or **APatch** and rebooting your device, the transparent proxy service starts automatically in the background (unless previously stopped). The installer also installs the **Passwall Helper** companion app (`open it once on Android 13+` to grant notification permission and launch the built-in full-screen dashboard viewer).

- **Via Passwall Helper App or Mobile Browser (on your phone):** Open **Passwall Helper** from your launcher, tap **Add to Home Screen** (PWA), or visit:
  ```text
  http://127.0.0.1:9090
  ```
- **From another device on the same Wi-Fi / Hotspot / USB Tethering (PC, tablet, laptop):**
  ```text
  http://<phone-ip>:9090
  ```
  *(When Hotspot or USB Tethering starts with Passwall Helper installed, a notification automatically displays your phone's tether IP and WebUI URL. On Wi-Fi/Hotspot you can also check **Settings -> About Phone -> Status Information -> IP address** or run `ip addr show wlan0`; for **USB Tethering**, check the USB adapter's **Default Gateway** via `ipconfig` on Windows / `ip route show default` on Linux, check the **Clients** tab on the phone at `http://127.0.0.1:9090`, or run `su -c passwall clients`).*

---

### 2. Header & Status Controls
The top card displays real-time daemon information and connectivity:
- **Status Badge:** Displays `RUNNING` (green) when both `xray-core` and Netfilter interception rules are active, or `STOPPED` (red).
- **Service Info:** Shows running Xray core version, Netfilter interception mode (`TPROXY (mangle)` on modern kernels or `REDIRECT (nat)` on legacy kernels), and the process PID.
- **Resource Pills & Status Tab:** Real-time battery percentage (`🔋 85% Charging`), Passwall module CPU & RAM (RSS), Xray-core CPU & RAM usage, and a **Live Network Speed (In / Out)** card showing download/upload rates, active WAN interface(s), and resettable session totals.
- **Connectivity Monitor:** Tap **Check** to test live round-trip latency to **Google** (proxied WAN) and **GitHub** (direct/CDN).
- **Service Controls:**
  - `Start`: Launches Xray-core, sets up transparent Netfilter routing, and enables autostart on reboot.
  - `Restart`: Reloads runtime configurations and restarts networking rules without dropping system sockets.
  - `Stop`: Stops Xray-core, flushes all Netfilter chains (`PASSWALL_PRE`, `PASSWALL_OUT`, etc.), and persists the stopped state so rebooting (`passwall boot`) will not autostart until you press `Start` again.

---

### 3. Routing Modes & Localhost Proxy
Select your preferred traffic routing strategy:
- **Rule Mode (Bypass IR / CN):** Domestic services, local banking apps, and non-blocked websites route direct through WAN without consuming proxy bandwidth. Censored/foreign websites route through the active proxy node.
- **Global Mode:** All outgoing traffic (except private RFC 1918 LAN ranges) is forwarded through the active proxy node.
- **Direct Mode:** Netfilter rules remain active, but all outbound traffic is routed direct via WAN.
- **Proxy Local Device (Localhost) Checkbox:**
  - **Enabled (Default):** Both local Android apps on your phone and tethered clients (Wi-Fi Hotspot / USB Tethering) are transparently proxied.
  - **Disabled:** Only Wi-Fi Hotspot and USB Tethering clients are proxied through the node; apps running locally on your phone route direct WAN. *(Ideal for using an Android device as a dedicated, low-power transparent VPN gateway).*

---

### 4. Nodes & Multiple Subscriptions (`Nodes & Sub` Tab)
- **Managing Multiple Subscriptions:**
  1. Enter an optional **Name** and paste your subscription URL (Base64, plaintext URIs, WireGuard `.conf`, or Xray JSON) into the **Subscription URL** field.
  2. Choose an **Auto-Update** interval (`Every 6 Hours`, `Every 12 Hours`, `Every 24 Hours`, or `Off`) and optionally check **Ignore SSL / TLS certificate errors**.
  3. Click **Add / Save Sub** (or **Update Now**) to store or fetch immediately over direct WAN (`SO_MARK 0x02000000`). All enabled subscription hostnames/IPs are automatically bypassed by Xray's direct routing rules.
  4. Use the subscription list to **Update** individual feeds, click **Update All** for all enabled subscriptions, **Enable / Disable**, **Edit**, or **Delete** feeds independently.
  5. **Active Node Preservation:** Updating any subscription matches nodes by ID/credentials to retain latencies and keeps your currently selected active node (never jumping to node #1 unless that node was deleted from the feed).
- **Manual Node Import:**
  - Paste any supported sharing URI, WireGuard `.conf` (`[Interface]`/`[Peer]`), or Xray JSON outbound/config into **Manual URI / Config Import** and tap **Import & Connect**:
    - `vless://` (supports `reality`, `ws`, `xhttp`, `splithttp`, `grpc`, `tls`)
    - `trojan://`
    - `vmess://`
    - `ss://` (standard and legacy base64 formats)
    - `hysteria2://` / `hy2://`
    - `wireguard://` / `wg://`, WireGuard `.conf` INI, and Xray JSON (`wireguard` with userspace `noKernelTun` enabled by default for Android compatibility, local addresses, peer public key, PSK, `reserved` bytes, MTU, and keepalive)
- **Testing, Editing & Node Creation/Switching:**
  - Tap **+ New Node** to create a node from scratch, or **Edit** / **Duplicate** on any saved node to customize via **Visual Editor** (protocol auth, VLESS flow/encryption, Hysteria2 bandwidth & `salamander` obfs, WireGuard keys/CIDRs/`reserved`/MTU/`noKernelTun`, TCP/WS/XHTTP/HTTPUpgrade/gRPC/mKCP transport, TLS/REALITY/uTLS/ALPN/`pinnedPeerCertSha256`, `sockopt.domainStrategy`), **Raw Outbound JSON**, or **Share URI** import/export.
  - Toggle **Ignore VLESS Without TLS / Encryption Error** if you need to connect to an unencrypted public VLESS node through Passwall's local loopback bridge.
  - Tap **Ping** next to any node to measure real-world round-trip time (ms).
  - Tap **Ping All** to test all imported nodes sequentially.
  - Tap **Fastest** to automatically test and switch to the lowest-latency reachable node.
  - Tap **Use** to make a specific node active immediately.

---

### 4b. Tethered Client Discovery (`Clients` Tab)
Inspect devices connected via your phone's **Wi-Fi Hotspot** and **USB Tethering** in real time (Android 6–17+):
- **Summary & Interface Pills:** Displays total connected clients, Wi-Fi Hotspot count, USB Tethering count, and active local tethering interfaces (`ap0`, `swlan0`, `rndis0`, `ncm0`, `wlan*`, etc.) while excluding upstream WAN interfaces.
- **Multi-Source Discovery:** Fuses `/proc/net/arp`, `ip neigh`, legacy and Android 11+ APEX DHCP leases (`dnsmasq.leases`), `iw dev`, and `hostapd_cli` where available to report hostname, IPv4/IPv6 address, MAC address, interface, neighbor state (`REACHABLE` / `STALE` / `LEASE`), and discovery sources.
- **Filter & Copy:** Filter by **All**, **Hotspot**, or **USB**, search by hostname/IP/MAC/interface, copy any client IP in one tap, or tap **Flush Not Connected** to clear disconnected/stale neighbors and cached DHCP lease entries while keeping active devices intact.

---

### 5. DNS Configuration (`DNS` Tab)
Passwall features an internal dokodemo-door DNS interception server running on port `1053` with TCP and UDP support:
- **DNS Redirect:** Toggle port `53` DNS hijacking (and DoT port `853` blocking) for phone & tethered devices to Xray internal DNS. Disable to let system/client DNS bypass interception.
- **Remote DNS (Proxied / Foreign):**
  The DNS resolver used for blocked and foreign domains through the proxy tunnel.
  - Presets: `tcp://1.1.1.1`, `1.1.1.1` (UDP), `tcp://8.8.8.8`, `https://1.1.1.1/dns-query` (Cloudflare DoH), `https://dns.google/dns-query` (Google DoH).
  - **Remote Query Strategy:** `UseIPv4` *(Recommended)*, `UseIP`, or `UseIPv6`.
- **Direct DNS (Domestic / Node Resolution):**
  The DNS resolver used over direct WAN for domestic domains, active proxy node hostnames, and subscription links.
  - Presets: `1.1.1.1` (Cloudflare UDP), `localhost` (System DNS), `10.202.10.202` (Shecan), `77.88.8.8` (Yandex), `223.5.5.5` (AliDNS).
  - **Direct Query Strategy:** `UseIPv4` *(Recommended)*, `UseIP`, or `UseIPv6`.
- Tap **Save & Apply DNS** to apply resolver changes and restart the engine.

---

### 6. Geo Rules & Routing Policy (`Geo Rules` Tab)
Fine-tune Layer 7 routing policies and geosite/geoip database rulesets:
- **Routing Strategy & Matcher:** Configure Xray `routing.domainStrategy` (`AsIs`, `IPIfNonMatch`, `IPOnDemand`) and `routing.domainMatcher` (`hybrid` or `linear`).
- **Built-in Policy Toggles (Rule Mode):**
  - **Bypass Iran Domestic Traffic:** Routes `domain:ir`, `geosite:ir`, `geosite:category-ir`, and `geoip:ir` direct via WAN.
  - **Bypass China Traffic:** Routes `geosite:cn` and `geoip:cn` direct via WAN.
  - **Block Ads & Tracking:** Routes `geosite:category-ads-all` to the `block` outbound (`freedom` blocking firewall rule).
- **Custom Routing Lists:**
  Add custom rules (one entry per line). Supports domains (`example.com`), domain tags (`domain:bank.ir`), geosite tags (`geosite:google`), IP addresses (`1.2.3.4`), CIDR blocks (`10.0.0.0/8`), and geoip tags (`geoip:telegram`):
  - **Direct / Bypass Domains & IPs:** Always routed directly over WAN.
  - **Force Proxy Domains & IPs:** Always routed through the proxy tunnel.
  - **Block Domains & IPs:** Always dropped/blackholed.
  Tap **Save & Apply Geo Rules** to update routing rules.
- **Geo Database Files (`geoip.dat` & `geosite.dat`) & Geoview Browser:**
  - View live file existence, size (MB), installed ruleset provider, and last modified timestamp for both databases.
  - Switch seamlessly between **Iran Rules (Chocolate4U)** (`Chocolate4U/Iran-v2ray-rules`), **Iran Rules (FDeghy)** (`FDeghy/Iran-v2ray-rules`), and **Global Rules (Loyalsoldier)** (`Loyalsoldier/v2ray-rules-dat`) presets, or specify custom download URLs.
  - Check **Ignore SSL / TLS certificate errors** if downloading Geo files from custom mirrors or endpoints with TLS certificate issues.
  - Tap **Switch & Update Geo Files** (or **Update Geo Files**) to download the latest dat files directly over WAN without disconnecting your existing proxy session.
  - Tap **Browse** (or use **Geoview (.dat Browser & Lookup)**) to inspect categories inside `geosite.dat` / `geoip.dat`, filter attributes (such as `@cn`, `@ads`), test which rule category matches a domain, IP, or CIDR, and add tags directly with **+ Direct**, **+ Proxy**, or **+ Block**.

---

### 7. Per-App Split Tunneling (`Apps` Tab)
Control which Android applications route through Passwall:
- **Filter Modes:**
  - **Bypass Selected Apps:** Proxies all apps except the checked applications (useful for bypassing banking and local streaming apps).
  - **Proxy Only Selected Apps:** Routes all apps direct WAN except the checked applications (useful for tunneling only browsers and messaging apps).
- **Search & Selection:** Filter installed packages by name or UID in real-time and toggle checkboxes.
- Tap **Save & Apply App Rules** to configure iptables UID match chains (`--uid-owner`).
- *Note:* Tethered Wi-Fi Hotspot and USB clients are always proxied regardless of per-app rules.

---

### 8. Backup & Base Config Editor (`Config` Tab)
- **Backup & Restore:** Click **Download Backup (.json)** or **View / Copy JSON** to export all nodes, subscriptions, DNS, geo rules, per-app split tunneling, VLESS switcher, Delay/Forwarding/Xray/Notification preferences, and base `config.json`. Restore from a `.json` file (supported natively inside **Passwall Helper** too) or via **Paste / Edit Backup JSON**.
- **Config Editor:** Directly inspect or modify Xray's `config.json` base template (e.g. adding custom inbounds, socks ports, or custom stream settings). Click **Save & Apply** to validate JSON and restart Xray.
- **Factory Reset:** If a custom configuration causes a crash or failure, tap **Reset to Default** (or run `su -c passwall reset-config` in shell) to restore factory defaults while preserving your saved nodes and subscriptions.

---

### 9. Delay, Forwarding & Xray Settings (`Settings` Tab)
Configure OpenWrt Passwall-style daemon, Netfilter, and Xray core settings under the **Settings** tab:
- **Delay Settings:**
  - **Open and close Daemon:** Enable or disable background watchdog rule/sysctl monitoring and automatic Xray restart on unexpected exits.
  - **Delay Start:** Specify a boot startup delay in seconds (`0` disables extra boot delay) before Passwall automatically launches Xray while keeping the Web UI accessible immediately.
  - **Automatic Stop / Start / Restart Schedules:** Configure daily or weekday schedules (`Every day`, `Every Monday`–`Every Sunday`, plus `Loop Mode` every `1`–`24` hours for automatic restarts) with specific `HH:MM` trigger times.
- **Forwarding Settings:**
  - **Proxy Method:** Select `Auto` (prefer TPROXY), force `TPROXY (mangle)`, or force `REDIRECT (nat)`.
  - **No Redir & Proxy Drop Ports:** Bypass specific TCP/UDP ports/ranges (`TCP No Redir Ports`, `UDP No Redir Ports`, e.g. `22`, `500,4500`, or `1:65535`) and drop ports (`UDP Proxy Drop Ports` defaults to QUIC `443`; `TCP Proxy Drop Ports`).
  - **Leak & Offload Toggles:** Toggle **Block IPv6 Traffic**, **Reject Private DNS (DoT Port 853)**, and **Disable Hardware Tether Offload**.
- **Xray Settings:**
  - Configure Xray **Log Level** and per-connection **Buffer Size (KiB)** (`policy.levels.0.bufferSize`).
  - Toggle **Enable Traffic Sniffing**, **Override Destination Address** (`routeOnly=false` + **Excluded Domains**), and **Fragment** (`finalmask` TLS ClientHello / TCP segmentation with packet mode, lengths, delays, and maxSplit).
- **Passwall Helper & Notifications:**
  - Toggle **Enable Android Notifications** for lifecycle alerts (connected, stopped, watchdog restarts, geo/subscription updates, boot autostart skipped, and Hotspot/USB Tether IP alerts).
  - Verify companion APK installation status via **Check Helper App** or trigger a test alert with **Send Test Notification**.

---

### 10. Runtime Logs (`Logs` Tab)
- Real-time output from `xray-core` and the `passwall-droid` background daemon with live line count badge and full untruncated scrolling output.
- Useful for diagnosing TLS handshake issues, routing decisions, and DNS interception.
- Tap **Download** to save full runtime logs as timestamped `.log` files to your device.
- Tap **Clear** to wipe the log buffer.

---

### 11. System & Resource Status (`Status` Tab)
Real-time telemetry for the device and proxy processes:
- **Active Proxy Node Connection:** Highlights the currently selected proxy server name, host, and port.
- **Live Network Speed (In / Out):** Displays real-time download/upload rates, active WAN interface(s), and resettable session transfer totals.
- **Device Battery:** Live battery percentage and charging status from the Android kernel.
- **Passwall Module & Xray Core:** CPU utilization, physical memory usage (RSS), active PIDs, and interception mode (`TPROXY` or `REDIRECT`).
</details>

## Build & Versioning

```bash
chmod +x build.sh

# Default build (uses module.prop version, auto versionCode, auto APK build if Android SDK present):
./build.sh

# Pass custom version, versionCode, Xray version, target, geo source, and APK build mode:
# ./build.sh [MOD_VERSION] [MOD_VERSION_CODE] [XRAY_VER] [BUILD_TARGET] [GEO_SOURCE] [BUILD_APK]
./build.sh v1.3.0 130

# Or via environment variables (bundling FDeghy rules and skipping companion APK build):
MOD_VERSION=v1.3.0 MOD_VERSION_CODE=130 GEO_SOURCE=fdeghy BUILD_APK=false ./build.sh
```

When pushing a Git tag (e.g. `git tag v1.3.0 && git push origin v1.3.0`), the GitHub Actions release workflow automatically derives `version` and `versionCode` (e.g. `130`), builds universal / ARM64 / ARMv7 Magisk/KernelSU ZIPs along with `XTLS/Xray-core`, `Chocolate4U/Iran-v2ray-rules` (or `FDeghy/Iran-v2ray-rules` / `Loyalsoldier/v2ray-rules-dat` via `workflow_dispatch`), and the `PasswallHelper.apk` companion app (`passwall-helper-<ver>.apk`), then publishes a GitHub Release with commit notes.

## CLI Usage (ADB / Termux)

```bash
su -c passwall status
su -c passwall start
su -c passwall stop                        # Stops engine and disables boot autostart until started again
su -c passwall boot                        # Boot entrypoint (respects persisted stopped state)
su -c passwall clients                     # Inspect connected hotspot & USB tethering clients
su -c passwall clients flush               # Flush not-connected hotspot & USB tethering clients
su -c passwall geoview list [geosite|geoip] [filter]
su -c passwall geoview view <geosite:tag|geoip:tag> [filter]
su -c passwall geoview lookup <domain|ip|cidr> [all|geosite|geoip]
su -c passwall notify <title> <msg> [info|success|warning|error] [tag]
su -c passwall reset-config
su -c passwall geo-source                  # Inspect configured & installed geo source
su -c passwall update-geo                  # Update geoip.dat & geosite.dat from configured source
su -c passwall update-geo fdeghy           # Switch to FDeghy/Iran-v2ray-rules and update
su -c passwall update-geo chocolate4u      # Switch to Chocolate4U/Iran-v2ray-rules and update
su -c passwall backup [file.json]          # Export backup bundle (stdout or file)
su -c passwall restore <backup.json>       # Restore backup bundle
```

## Donations & Support

If Passwall Android is helpful to you, donations in **GRAM**, **USDT (TON)**, or **TON** via the **TON Network** are gratefully appreciated:

- **Network:** TON (`The Open Network`) — **GRAM**, **USDT (TON)**, **TON**
- **TON Wallet Address:**
  ```text
  UQD6dwK0jcZuJfH-xMPu4HcnXru9xMKVIzTy_2oZZm-HZzCl
  ```
- **Quick Links:** [Send via Tonkeeper](https://app.tonkeeper.com/transfer/UQD6dwK0jcZuJfH-xMPu4HcnXru9xMKVIzTy_2oZZm-HZzCl) | [View on Tonviewer](https://tonviewer.com/UQD6dwK0jcZuJfH-xMPu4HcnXru9xMKVIzTy_2oZZm-HZzCl)

## Author

- **Author:** [Incognito-Coder](https://github.com/Incognito-Coder)
