# Passwall Android (Magisk / KernelSU Transparent Proxy)

[English](README.md) | [فارسی](README_FA.md)

<p align="left">
  <a href="https://github.com/Incognito-Coder/passwall-android/releases/latest"><img src="https://img.shields.io/github/v/release/Incognito-Coder/passwall-android?style=for-the-badge&logo=github&label=Release&color=1f6feb" alt="Latest Release"></a>
  <a href="https://github.com/Incognito-Coder/passwall-android/releases"><img src="https://img.shields.io/github/downloads/Incognito-Coder/passwall-android/total?style=for-the-badge&logo=icloud&label=Downloads&color=2ea043" alt="Total Downloads"></a>
  <a href="https://github.com/Incognito-Coder/passwall-android/actions/workflows/release.yml"><img src="https://img.shields.io/github/actions/workflow/status/Incognito-Coder/passwall-android/release.yml?style=for-the-badge&logo=githubactions&label=Build" alt="Build Status"></a>
  <a href="https://github.com/Incognito-Coder/passwall-android/stargazers"><img src="https://img.shields.io/github/stars/Incognito-Coder/passwall-android?style=for-the-badge&logo=github&label=Stars&color=d29922" alt="GitHub Stars"></a>
  <img src="https://img.shields.io/badge/Android-6.0--17-3ddc84?style=for-the-badge&logo=android&logoColor=white" alt="Android 6.0 to 17">
  <img src="https://img.shields.io/badge/Arch-arm64--v8a%20%7C%20armeabi--v7a-6e7681?style=for-the-badge" alt="Architectures">
  <img src="https://img.shields.io/badge/Core-Xray--core%20v26.12.31%20%2B%20Go%201.23-00add8?style=for-the-badge&logo=go&logoColor=white" alt="Xray-core v26.12.31 + Go 1.23">
  <img src="https://img.shields.io/badge/Magisk%20%7C%20KernelSU%20%7C%20APatch-Supported-8957e5?style=for-the-badge" alt="Magisk, KernelSU, APatch">
  <a href="#donations--support"><img src="https://img.shields.io/badge/Donate-TON%20%7C%20GRAM%20%7C%20USDT(TON)-0098ea?style=for-the-badge&logo=ton&logoColor=white" alt="Donate TON, GRAM, or USDT"></a>
</p>

OpenWrt Passwall-style transparent proxy module for Android 6.0 through Android 17 (`armeabi-v7a` and `arm64-v8a`), powered by `xray-core v26.12.31+` and an embedded ES5 web dashboard.

> Independent Go implementation for Android (Magisk / KernelSU / APatch), inspired by OpenWrt Passwall.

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

- **Transparent Proxy (Local & Hotspot/USB):** Proxies local apps (`OUTPUT`) and tethered clients (`PREROUTING`) across `wlan*`, `ap*`, `swlan*`, `rndis*`, `ncm*` with automatic `rp_filter=0`, `route_localnet=1`, and NAT masquerading.
- **Android 6.0+ & ARMv7 Support:** Auto-detects `xt_TPROXY` and falls back to `nat REDIRECT` on legacy kernels, tuned with `GOGC=80` and `GOMEMLIMIT=128MiB`.
- **Xray-core `v26.12.31+`:** Uses flat outbound `settings` and `freedom` `block` outbound, with automatic migration of legacy `settings.vnext` / `settings.servers` and `pinnedPeerCertificateSha256` configs.
- **Android 12+ Offload Bypass & Watchdog:** Disables hardware tether offload and restores Netfilter rules/sysctls when Android resets tables.
- **Persistent Config & Reset:** Preserves `config.json` and `state.json` under `/data/adb/passwall/` across updates, includes KernelSU `module.yaml`, persists stopped state across reboots, and supports one-click `Reset to Default`.
- **Passwall Helper APK & Notifications:** Bundles `com.incognito.notificationhelper` (`PasswallHelper.apk`) with `/system/bin/notify` for full-screen WebView access and lifecycle/tether IP alerts.
- **Geoview (`.dat` Browser & Lookup):** Inspects `geosite.dat` / `geoip.dat` tags, tests domain/IP/CIDR matches, and adds rules directly.
- **PWA Support:** Includes `manifest.webmanifest` and icons for home screen installation.
- **Domain-Aware Routing & Leak Prevention:** Port 53 DNS interception, HTTP/TLS/QUIC SNI sniffing, DoT (`853`) rejection, IPv6 blocking, and QUIC (UDP `443`) dropping.
- **Web Dashboard (`http://127.0.0.1:9090`):**
  - `Rule`, `Global`, and `Direct` routing modes.
  - **Status:** Active node, live In/Out network speed, battery, and CPU/RAM telemetry.
  - **Nodes & Sub:** Multi-subscription manager (Base64/plain/WireGuard/JSON, direct WAN `SO_MARK 0x02000000`, optional TLS bypass, auto-update, active node preservation), manual import (`vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, `wireguard://`, `.conf`, JSON), Visual/JSON/URI editor, ping & **Fastest** switcher.
  - **Clients:** Live Hotspot & USB client discovery with filter, search, and **Flush Not Connected**.
  - **DNS:** DNS Redirect toggle, Remote/Direct DNS presets, and independent query strategies (`UseIPv4`, `UseIP`, `UseIPv6`).
  - **Geo Rules:** `domainStrategy`/`domainMatcher`, Iran/China bypass, AdBlock, custom lists, `Chocolate4U` / `FDeghy` / `Loyalsoldier` presets, and Geoview.
  - **Apps:** Per-app UID split tunneling (`Bypass Selected` / `Proxy Only Selected`).
  - **Config:** Full `.json` backup/restore and base `config.json` editor.
  - **Settings:** Daemon watchdog, boot delay, stop/start/restart schedules, forwarding ports/method, IPv6/DoT/offload toggles, Xray log level/buffer/sniffing/fragment, notifications, and GitHub update check.
  - **Logs:** Live scrollable logs, line count, `.log` download, and clear.

## Usage Guide

<details>
<summary><b>Full Usage Guide</b></summary>

### 1. Access the Dashboard
Flash in **Magisk**, **KernelSU**, or **APatch** and reboot. Open **Passwall Helper** (grant notification permission on Android 13+) or visit:
```text
http://127.0.0.1:9090
```
From another device on Wi-Fi, Hotspot, or USB tethering:
```text
http://<phone-ip>:9090
```
For USB tethering, check the USB adapter's **Default Gateway** (`ipconfig` on Windows, `ip route show default` on Linux), the **Clients** tab, or `su -c passwall clients`.

### 2. Service Controls & Routing
- **Top card:** `RUNNING`/`STOPPED` status, Xray version, Netfilter mode (`TPROXY`/`REDIRECT`), PID, battery/CPU/RAM pills, Google/GitHub probe (**Check**), and `Start` / `Restart` / `Stop` (`Stop` persists across reboots until started again).
- **Routing Policy:** `Rule` (bypass configured domestic/direct rules), `Global` (proxy all non-LAN traffic), or `Direct` (all traffic direct WAN).
- **Proxy Local Device (Localhost):** When off, only Hotspot and USB clients are proxied.

### 3. Nodes & Subscriptions (`Nodes & Sub`)
- Add multiple subscriptions with optional name, auto-update (`6`/`12`/`24` hours), and **Ignore SSL / TLS certificate errors**. Updates run over direct WAN and keep your active node.
- Import URIs (`vless://`, `trojan://`, `vmess://`, `ss://`, `hysteria2://`/`hy2://`, `wireguard://`/`wg://`), WireGuard `.conf`, or Xray JSON.
- Create (`+ New Node`), edit, or duplicate nodes using **Visual Editor**, **Raw Outbound JSON**, or **Share URI**.
- Use **Ignore VLESS Without TLS / Encryption Error** for plain public VLESS nodes via the local bridge.
- Test nodes with **Ping**, **Ping All**, or **Fastest**.

### 4. Tethered Clients (`Clients`)
- Live Hotspot and USB client list from `/proc/net/arp`, `ip neigh`, DHCP leases, `iw dev`, and `hostapd_cli`.
- Filter by `All` / `Hotspot` / `USB`, search, copy IP, or tap **Flush Not Connected**.

### 5. DNS (`DNS`)
- Toggle **DNS Redirect** (port 53 interception and DoT 853 blocking).
- Set **Remote DNS**, **Direct DNS**, and query strategies (`UseIPv4`, `UseIP`, `UseIPv6`).

### 6. Geo Rules & Geoview (`Geo Rules`)
- Configure `domainStrategy`, `domainMatcher`, Iran/China bypass, AdBlock, and custom Direct/Proxy/Block lists (one entry per line).
- Switch between `Chocolate4U/Iran-v2ray-rules`, `FDeghy/Iran-v2ray-rules`, `Loyalsoldier/v2ray-rules-dat`, or custom URLs (with optional TLS error bypass).
- Use **Geoview** to browse `geosite.dat` / `geoip.dat`, test domain/IP/CIDR matches, and add tags to Direct, Proxy, or Block.

### 7. Per-App Split Tunneling (`Apps`)
- Choose **Bypass Selected Apps** or **Proxy Only Selected Apps**. Tethered Hotspot/USB clients are always proxied.

### 8. Config & Backup (`Config`)
- Export/import `.json` backups (file or paste) covering state and base `config.json`.
- Edit base `config.json` directly or tap **Reset to Default** (`su -c passwall reset-config`) while keeping saved nodes/subscriptions.

### 9. Settings (`Settings`)
- **Delay Settings:** Watchdog toggle, boot delay (`seconds`), and stop/start/restart schedules (`Loop Mode` supported for restart).
- **Forwarding Settings:** Proxy method (`Auto`/`TPROXY`/`REDIRECT`), No Redir / Proxy Drop ports, IPv6 block, DoT 853 block, and hardware tether offload toggle.
- **Xray Settings:** Log level, buffer size (`KiB`), traffic sniffing, destination override + excluded domains, and TCP/TLS `finalmask` fragmentation.
- **Passwall Helper & Notifications:** Toggle alerts, check helper APK status, or send a test notification.
- **Software Update (GitHub):** Check latest release from `Incognito-Coder/passwall-android`.

### 10. Logs & Status (`Logs`, `Status`)
- **Logs:** Full scrollable runtime logs with line count, `.log` download, and clear.
- **Status:** Active node, live In/Out speed & resettable session totals, battery, CPU/RAM, PIDs, and interception mode.
</details>

## Build & Versioning

```bash
chmod +x build.sh
./build.sh

# ./build.sh [MOD_VERSION] [MOD_VERSION_CODE] [XRAY_VER] [BUILD_TARGET] [GEO_SOURCE] [BUILD_APK]
./build.sh v1.3.3 133
MOD_VERSION=v1.3.3 MOD_VERSION_CODE=133 GEO_SOURCE=chocolate4u BUILD_APK=false ./build.sh
```

Pushing a tag (e.g. `v1.3.3`) triggers GitHub Actions to build universal, ARM64, and ARMv7 ZIPs with `XTLS/Xray-core`, geo rules (`FDeghy` by default, or `Chocolate4U`/`Loyalsoldier` via `workflow_dispatch`), and `PasswallHelper.apk`.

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

TON (`GRAM`, `USDT (TON)`, `TON`):

```text
UQD6dwK0jcZuJfH-xMPu4HcnXru9xMKVIzTy_2oZZm-HZzCl
```

[Send via Tonkeeper](https://app.tonkeeper.com/transfer/UQD6dwK0jcZuJfH-xMPu4HcnXru9xMKVIzTy_2oZZm-HZzCl) | [View on Tonviewer](https://tonviewer.com/UQD6dwK0jcZuJfH-xMPu4HcnXru9xMKVIzTy_2oZZm-HZzCl)

## Author

- **Author:** [Incognito-Coder](https://github.com/Incognito-Coder)
