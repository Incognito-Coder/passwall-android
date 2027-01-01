<div dir="rtl" align="right">

# پس‌وال اندروید (پروکسی شفاف Magisk / KernelSU)

[English](README.md) | [فارسی](README_FA.md)

<div dir="ltr" align="right">
  <a href="https://github.com/Incognito-Coder/passwall-android/releases/latest"><img src="https://img.shields.io/github/v/release/Incognito-Coder/passwall-android?style=for-the-badge&logo=github&label=Release&color=1f6feb" alt="Latest Release"></a>
  <a href="https://github.com/Incognito-Coder/passwall-android/releases"><img src="https://img.shields.io/github/downloads/Incognito-Coder/passwall-android/total?style=for-the-badge&logo=icloud&label=Downloads&color=2ea043" alt="Total Downloads"></a>
  <a href="https://github.com/Incognito-Coder/passwall-android/actions/workflows/release.yml"><img src="https://img.shields.io/github/actions/workflow/status/Incognito-Coder/passwall-android/release.yml?style=for-the-badge&logo=githubactions&label=Build" alt="Build Status"></a>
  <a href="https://github.com/Incognito-Coder/passwall-android/stargazers"><img src="https://img.shields.io/github/stars/Incognito-Coder/passwall-android?style=for-the-badge&logo=github&label=Stars&color=d29922" alt="GitHub Stars"></a>
  <img src="https://img.shields.io/badge/Android-6.0--17-3ddc84?style=for-the-badge&logo=android&logoColor=white" alt="Android 6.0 to 17">
  <img src="https://img.shields.io/badge/Arch-arm64--v8a%20%7C%20armeabi--v7a-6e7681?style=for-the-badge" alt="Architectures">
  <img src="https://img.shields.io/badge/Core-Xray--core%20v26.12.31%20%2B%20Go%201.23-00add8?style=for-the-badge&logo=go&logoColor=white" alt="Xray-core v26.12.31 + Go 1.23">
  <img src="https://img.shields.io/badge/Magisk%20%7C%20KernelSU%20%7C%20APatch-Supported-8957e5?style=for-the-badge" alt="Magisk, KernelSU, APatch">
  <a href="#حمایت-مالی-ton-network"><img src="https://img.shields.io/badge/Donate-TON%20%7C%20GRAM%20%7C%20USDT(TON)-0098ea?style=for-the-badge&logo=ton&logoColor=white" alt="Donate TON, GRAM, or USDT"></a>
</div>

ماژول پروکسی شفاف مشابه Passwall لینوکس/OpenWrt برای سیستم‌عامل اندروید ۶.۰ تا ۱۷ (معماری‌های `armeabi-v7a` و `arm64-v8a`) بر پایه هسته قدرتمند `xray-core v26.12.31+` به همراه پنل کاربری وب (داشبورد ES5).

> پیاده‌سازی مستقل با زبان Go برای اندروید (Magisk / KernelSU / APatch)، با الهام از OpenWrt Passwall.

---

## تصاویر محیط پنل وب (دمو)

<div dir="ltr" align="center">
<table>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>وضعیت سرویس و ترافیک زنده (تم تیره)</strong><br>
      <img src="docs/screenshots/dashboard-status-dark.png" alt="Passwall Android Status Tab Dark Theme">
    </td>
    <td align="center" width="50%" valign="top">
      <strong>تنظیمات DNS و استراتژی استعلام (تم روشن)</strong><br>
      <img src="docs/screenshots/dashboard-dns-light.png" alt="Passwall Android DNS Tab Light Theme">
    </td>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>دستگاه‌های متصل به هات‌اسپات و تتر USB (Clients)</strong><br>
      <img src="docs/screenshots/dashboard-clients-dark.png" alt="Passwall Android Tethered Clients Tab">
    </td>
    <td align="center" width="50%" valign="top">
      <strong>تنظیمات DNS (تم تیره)</strong><br>
      <img src="docs/screenshots/dashboard-dns-dark.png" alt="Passwall Android DNS Tab Dark Theme">
    </td>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>تفکیک و تونلینگ برنامه‌ها (Apps)</strong><br>
      <img src="docs/screenshots/dashboard-apps-dark.png" alt="Passwall Android Apps Tab">
    </td>
    <td align="center" width="50%" valign="top">
      <strong>پشتیبان‌گیری و ویرایش کانفیگ (Config)</strong><br>
      <img src="docs/screenshots/dashboard-config-dark.png" alt="Passwall Android Config Tab">
    </td>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>لاگ‌های زمان اجرا (Logs)</strong><br>
      <img src="docs/screenshots/dashboard-logs-dark.png" alt="Passwall Android Logs Tab">
    </td>
    <td align="center" width="50%" valign="top">
      <strong>نمای موبایل در مرورگر اندروید</strong><br>
      <img src="docs/screenshots/dashboard-mobile-dark.png" alt="Passwall Android Mobile View" width="160">
    </td>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>مدیریت سرورها و چندین سابسکریپشن</strong><br>
      <img src="docs/screenshots/dashboard-nodes-dark.png" alt="Passwall Android Nodes and Subscriptions Tab">
    </td>
    <td align="center" width="50%" valign="top">
      <strong>قوانین مکانی و مسیریابی ژئو (Geo Rules)</strong><br>
      <img src="docs/screenshots/dashboard-geo-dark.png" alt="Passwall Android Geo Rules Tab">
    </td>
  </tr>
</table>
</div>

---

## قابلیت‌های کلیدی

- **پروکسی شفاف (محلی و هات‌اسپات/USB):** هدایت ترافیک اپ‌های گوشی (`OUTPUT`) و دستگاه‌های متصل (`PREROUTING`) روی رابط‌های `wlan*`، `ap*`، `swlan*`، `rndis*` و `ncm*` با تنظیم خودکار `rp_filter=0`، `route_localnet=1` و NAT masquerading.
- **پشتیبانی از اندروید ۶.۰+ و ARMv7:** تشخیص خودکار `xt_TPROXY` و بازگشت به `nat REDIRECT` روی کرنل‌های قدیمی، همراه با `GOGC=80` و `GOMEMLIMIT=128MiB`.
- **هسته `Xray-core v26.12.31+`:** ساختار جدید `settings` مسطح و خروجی `freedom` `block` با مهاجرت خودکار کانفیگ‌های قدیمی `settings.vnext` / `settings.servers` و `pinnedPeerCertificateSha256`.
- **دور زدن Offload در اندروید ۱۲+ و واچ‌داگ:** غیرفعال‌سازی Hardware Tether Offload و بازگردانی خودکار رول‌های Netfilter و sysctl.
- **حفظ تنظیمات و بازنشانی:** نگهداری `config.json` و `state.json` در `/data/adb/passwall/` هنگام آپدیت، فراداده `module.yaml` برای KernelSU، حفظ وضعیت خاموش در ریبوت و بازنشانی با یک کلیک (`Reset to Default`).
- **اپلیکیشن Passwall Helper و اعلان‌ها:** باندل خودکار `com.incognito.notificationhelper` (`PasswallHelper.apk`) به همراه `/system/bin/notify` برای نمایش داشبورد تمام‌صفحه و اعلان‌های وضعیت و آی‌پی تترینگ.
- **مرورگر Geoview (`.dat`):** مشاهده دسته‌بندی‌های `geosite.dat` و `geoip.dat`، تست تطبیق دامنه/IP/CIDR و افزودن مستقیم قوانین.
- **پشتیبانی از PWA:** دارای `manifest.webmanifest` و آیکون‌ها برای نصب روی صفحه اصلی.
- **مسیریابی آگاه از دامنه و جلوگیری از نشت:** رهگیری DNS پورت ۵۳، اسنیف HTTP/TLS/QUIC SNI، مسدودسازی DoT (`853`)، IPv6 و QUIC (UDP `443`).
- **پنل وب (`http://127.0.0.1:9090`):**
  - حالت‌های مسیریابی `Rule`، `Global` و `Direct`.
  - **Status:** نود فعال، سرعت زنده In/Out، باتری و مصرف CPU/RAM.
  - **Nodes & Sub:** مدیریت چندین سابسکریپشن (Base64/متنی/WireGuard/JSON، دریافت مستقیم `SO_MARK 0x02000000`، دور زدن TLS، آپدیت خودکار و حفظ نود فعال)، ایمپورت دستی (`vless://`، `vmess://`، `trojan://`، `ss://`، `hy2://`، `wireguard://`، `.conf`، JSON)، ویرایشگر بصری/JSON/URI، پینگ و **Fastest**.
  - **Clients:** شناسایی زنده دستگاه‌های هات‌اسپات و USB با فیلتر، جستجو و **Flush Not Connected**.
  - **DNS:** کلید **DNS Redirect**، پریست‌های Remote/Direct DNS و استراتژی مجزا (`UseIPv4`، `UseIP`، `UseIPv6`).
  - **Geo Rules:** `domainStrategy`/`domainMatcher`، بای‌پس ایران/چین، مسدودسازی تبلیغات، لیست‌های شخصی، پریست‌های `Chocolate4U` / `FDeghy` / `Loyalsoldier` و Geoview.
  - **Apps:** تفکیک برنامه‌ها بر اساس UID (`Bypass Selected` / `Proxy Only Selected`).
  - **Config:** بکاپ/بازیابی `.json` و ویرایشگر `config.json`.
  - **Settings:** واچ‌داگ، تاخیر بوت، زمان‌بندی stop/start/restart، پورت‌ها و روش فورواردینگ، IPv6/DoT/offload، تنظیمات Xray (لاگ، بافر، اسنیف، فرگمنت)، اعلان‌ها و بررسی آپدیت گیت‌هاب.
  - **Logs:** لاگ زنده با اسکرول، شمارنده خط، دانلود `.log` و پاکسازی.

---

## راهنمای استفاده

<details>
<summary><b>راهنمای کامل</b></summary>

### ۱. دسترسی به داشبورد
پس از نصب در **Magisk**، **KernelSU** یا **APatch** و ریبوت، اپلیکیشن **Passwall Helper** را باز کنید (در اندروید ۱۳+ مجوز اعلان را بدهید) یا به آدرس زیر بروید:
<div dir="ltr" align="left">

```text
http://127.0.0.1:9090
```

</div>
از سایر دستگاه‌های متصل به وای‌فای، هات‌اسپات یا USB:
<div dir="ltr" align="left">

```text
http://<phone-ip>:9090
```

</div>
در تترینگ USB می‌توانید آی‌پی را از **Default Gateway** (`ipconfig` در ویندوز یا `ip route show default` در لینوکس)، تب **Clients** یا `su -c passwall clients` پیدا کنید.

### ۲. کنترل سرویس و مسیریابی
- **کارت بالا:** وضعیت `RUNNING`/`STOPPED`، نسخه Xray، حالت Netfilter (`TPROXY`/`REDIRECT`)، PID، باتری/CPU/RAM، تست اتصال Google/GitHub (**Check**) و دکمه‌های `Start` / `Restart` / `Stop` (وضعیت `Stop` در ریبوت حفظ می‌شود).
- **Routing Policy:** حالت `Rule`، `Global` یا `Direct`.
- **Proxy Local Device (Localhost):** در حالت خاموش، فقط دستگاه‌های هات‌اسپات و USB پروکسی می‌شوند.

### ۳. نودها و سابسکریپشن (`Nodes & Sub`)
- افزودن چندین سابسکریپشن با نام دلخواه، آپدیت خودکار (`6`/`12`/`24` ساعت) و گزینه **Ignore SSL / TLS certificate errors**. آپدیت‌ها از WAN مستقیم انجام می‌شوند و نود فعال حفظ می‌شود.
- ایمپورت لینک‌های `vless://`، `trojan://`، `vmess://`، `ss://`، `hysteria2://`/`hy2://`، `wireguard://`/`wg://`، فایل `.conf` و Xray JSON.
- ساخت (`+ New Node`)، ویرایش یا کپی نود با **Visual Editor**، **Raw Outbound JSON** یا **Share URI**.
- گزینه **Ignore VLESS Without TLS / Encryption Error** برای نودهای VLESS بدون رمزگذاری از طریق بریج محلی.
- تست سرور با **Ping**، **Ping All** یا **Fastest**.

### ۴. دستگاه‌های متصل (`Clients`)
- لیست زنده هات‌اسپات و USB از `/proc/net/arp`، `ip neigh`، فایل‌های DHCP، `iw dev` و `hostapd_cli`.
- فیلتر `All` / `Hotspot` / `USB`، جستجو، کپی آی‌پی و **Flush Not Connected**.

### ۵. دی‌ان‌اس (`DNS`)
- کلید **DNS Redirect** (پورت ۵۳ و مسدودسازی DoT 853).
- تنظیم **Remote DNS**، **Direct DNS** و استراتژی استعلام (`UseIPv4`، `UseIP`، `UseIPv6`).

### ۶. قوانین ژئو و Geoview (`Geo Rules`)
- تنظیم `domainStrategy`، `domainMatcher`، بای‌پس ایران/چین، مسدودسازی تبلیغات و لیست‌های شخصی Direct/Proxy/Block (یک مورد در هر خط).
- جابه‌جایی بین `Chocolate4U/Iran-v2ray-rules`، `FDeghy/Iran-v2ray-rules`، `Loyalsoldier/v2ray-rules-dat` یا لینک دلخواه (با گزینه دور زدن خطای TLS).
- مرور `geosite.dat` و `geoip.dat`، تست تطبیق دامنه/IP/CIDR و افزودن مستقیم تگ‌ها به Direct، Proxy یا Block.

### ۷. تفکیک برنامه‌ها (`Apps`)
- انتخاب حالت **Bypass Selected Apps** یا **Proxy Only Selected Apps**. دستگاه‌های هات‌اسپات و USB همیشه پروکسی می‌شوند.

### ۸. کانفیگ و بکاپ (`Config`)
- خروجی/بازیابی `.json` (فایل یا متن) شامل کل تنظیمات و `config.json`.
- ویرایش مستقیم `config.json` یا بازنشانی با **Reset to Default** (`su -c passwall reset-config`) بدون حذف نودها و اشتراک‌ها.

### ۹. تنظیمات (`Settings`)
- **Delay Settings:** واچ‌داگ، تاخیر بوت (ثانیه) و زمان‌بندی stop/start/restart (`Loop Mode` برای ری‌استارت).
- **Forwarding Settings:** روش پروکسی (`Auto`/`TPROXY`/`REDIRECT`)، پورت‌های معاف/بلاک، مسدودسازی IPv6 و DoT 853 و غیرفعال‌سازی Hardware Tether Offload.
- **Xray Settings:** سطح لاگ، بافر (`KiB`)، اسنیف ترافیک، بازنویسی مقصد + دامنه‌های مستثنی و فرگمنت `finalmask`.
- **Passwall Helper & Notifications:** کنترل اعلان‌ها، بررسی وضعیت APK و ارسال اعلان آزمایشی.
- **Software Update (GitHub):** بررسی آخرین نسخه از `Incognito-Coder/passwall-android`.

### ۱۰. لاگ‌ها و وضعیت (`Logs`، `Status`)
- **Logs:** لاگ کامل قابل اسکرول با شمارنده خط، دانلود `.log` و پاکسازی.
- **Status:** نود فعال، سرعت لحظه‌ای In/Out و حجم نشست، باتری، CPU/RAM، PID و حالت رهگیری.
</details>

---

## بیلد و کامپایل نسخه جدید

<div dir="ltr" align="left">

```bash
chmod +x build.sh
./build.sh

# ./build.sh [MOD_VERSION] [MOD_VERSION_CODE] [XRAY_VER] [BUILD_TARGET] [GEO_SOURCE] [BUILD_APK]
./build.sh v1.3.3 133
MOD_VERSION=v1.3.3 MOD_VERSION_CODE=133 GEO_SOURCE=chocolate4u BUILD_APK=false ./build.sh
```

</div>

ارسال تگ (مثلاً `v1.3.3`) باعث اجرای خودکار GitHub Actions و انتشار فایل‌های Universal / ARMv7 / ARM64 به همراه Xray، دیتابیس‌های ژئو (به طور پیش‌فرض `FDeghy` یا انتخاب `Chocolate4U`/`Loyalsoldier` در `workflow_dispatch`) و `PasswallHelper.apk` می‌شود.

---

## دستورات خط فرمان (ADB / Termux)

<div dir="ltr" align="left">

```bash
su -c passwall status        # مشاهده وضعیت سرویس و پورت‌ها
su -c passwall start         # اجرای سرویس پروکسی و فعال‌سازی استارت در بوت
su -c passwall stop          # توقف سرویس، پاکسازی فایروال و ذخیره حالت توقف برای بوت بعدی
su -c passwall boot          # اجرای حالت بوت (با احترام به وضعیت توقف ذخیره‌شده)
su -c passwall clients       # مشاهده دستگاه‌های متصل به هات‌اسپات و تتر USB
su -c passwall clients flush # پاکسازی کلاینت‌های قطع‌شده هات‌اسپات و تتر USB
su -c passwall geoview list [geosite|geoip] [filter]
su -c passwall geoview view <geosite:tag|geoip:tag> [filter]
su -c passwall geoview lookup <domain|ip|cidr> [all|geosite|geoip]
su -c passwall notify <title> <msg> [info|success|warning|error] [tag]
su -c passwall reset-config            # بازنشانی کانفیگ پایه به حالت پیش‌فرض
su -c passwall geo-source              # مشاهده منبع فعلی دیتابیس‌های ژئو
su -c passwall update-geo              # آپدیت پایگاه‌های داده geoip و geosite از منبع فعلی
su -c passwall update-geo fdeghy       # تغییر منبع به FDeghy/Iran-v2ray-rules و آپدیت
su -c passwall update-geo chocolate4u  # تغییر منبع به Chocolate4U/Iran-v2ray-rules و آپدیت
su -c passwall backup [file.json]      # خروجی بکاپ کامل
su -c passwall restore <backup.json>   # بازیابی بکاپ کامل
```

</div>

مسیر لاگ‌ها: `/data/adb/passwall-android.log`  
مسیر ذخیره‌سازی دائمی تنظیمات: `/data/adb/passwall/`

---

## حمایت مالی (TON Network)

TON (`GRAM`، `USDT (TON)`، `TON`):

<div dir="ltr" align="left">

```text
UQD6dwK0jcZuJfH-xMPu4HcnXru9xMKVIzTy_2oZZm-HZzCl
```

</div>

[ارسال با Tonkeeper](https://app.tonkeeper.com/transfer/UQD6dwK0jcZuJfH-xMPu4HcnXru9xMKVIzTy_2oZZm-HZzCl) | [مشاهده در Tonviewer](https://tonviewer.com/UQD6dwK0jcZuJfH-xMPu4HcnXru9xMKVIzTy_2oZZm-HZzCl)

---

## نویسنده و توسعه‌دهنده

- **توسعه‌دهنده:** [Incognito-Coder](https://github.com/Incognito-Coder)

</div>
