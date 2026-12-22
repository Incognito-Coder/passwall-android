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
  <img src="https://img.shields.io/badge/Core-Xray--core%20%2B%20Go%201.23-00add8?style=for-the-badge&logo=go&logoColor=white" alt="Xray-core + Go 1.23">
  <a href="#حمایت-مالی-ton-network"><img src="https://img.shields.io/badge/Donate-TON%20%7C%20GRAM%20%7C%20USDT(TON)-0098ea?style=for-the-badge&logo=ton&logoColor=white" alt="Donate TON, GRAM, or USDT"></a>
</div>

ماژول پروکسی شفاف مشابه Passwall لینوکس/OpenWrt برای سیستم‌عامل اندروید ۶.۰ تا ۱۷ (معماری‌های `armeabi-v7a` و `arm64-v8a`) بر پایه هسته قدرتمند `xray-core` به همراه پنل کاربری وب (داشبورد ES5).

> **درباره پروژه و سلب مسئولیت:**  
> نام و ایده کلی این پروژه از ابزار پروکسی شفاف **Passwall** در سیستم‌عامل OpenWrt الهام گرفته شده است. با این حال، این پروژه کاملاً مستقل بوده و هیچ وابستگی کدی به OpenWrt Passwall ندارد؛ بلکه به طور اختصاصی از پایه با زبان Go برای اندروید و محیط‌های روت Magisk و KernelSU طراحی و پیاده‌سازی شده است.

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

- **پروکسی شفاف کل سیستم و هات‌اسپات (NAT):** هدایت ترافیک تمامی اپلیکیشن‌های محلی دستگاه (`OUTPUT`) و کاربران متصل به هات‌اسپات و تتر USB (`PREROUTING`) روی تمامی رابط‌های شبکه (`wlan0`, `ap0`, `swlan0`, `rndis0`). مجهز به تنظیم خودکار `rp_filter=0` چند رابطی، `route_localnet=1`، مسکرید NAT و رفع مشکل خطای "No Internet" در دستگاه‌های متصل.
- **سازگاری کامل با اندروید ۶.۰ به بالا و ARMv7:** تشخیص خودکار ماژول کرنل `xt_TPROXY` در زمان اجرا و جابه‌جایی هوشمند به حالت `nat REDIRECT` در کرنل‌های قدیمی به همراه بهینه‌سازی حافظه و ران‌تایم Go با `GOGC=80` و `GOMEMLIMIT=128MiB`.
- **بهینه‌سازی مصرف باتری و پردازنده برای گوشی‌های موبایل:** افزایش فاصله زمانی بررسی سلامت رول‌های فایروال (Watchdog) به ۳۰ ثانیه، جلوگیری از بازنویسی تکراری مقادیر sysctl برای پیشگیری از نامعتبر شدن کش روتینگ لینوکس، کش حافظه‌ای خواندن فایل‌های کانفیگ، و کاهش خودکار فرکانس پولینگ پنل به ۳۰ ثانیه هنگام خاموش بودن صفحه نمایش یا رفتن تب مرورگر به پس‌زمینه (Page Visibility API).
- **مانیتورینگ زنده منابع سیستم و وضعیت باتری:** تب اختصاصی **Status** و نشانگرهای بالای صفحه برای نمایش درصد باتری و حالت شارژ (`Charging`/`Discharging`)، میزان مصرف CPU و حافظه رم (RSS) دیمن پس‌وال و هسته Xray، به همراه شناسه پروسه (PID).
- **ویرایش نودها و سرورها:** امکان ویرایش نام نمایشی، آدرس سرور، پورت، SNI (TLS/Reality) یا جایگزینی کامل با لینک اشتراک جدید بدون نیاز به حذف و اضافه کردن مجدد.
- **دانلود لاگ‌های زمان اجرا با یک کلیک:** امکان دریافت کامل لاگ‌های سیستمی و هسته Xray در قالب فایل متنی `.log` تاریخ‌دار مستقیماً از داخل پنل کاربری.
- **دور زدن شتاب‌دهنده سخت‌افزاری تترینگ و eBPF در اندروید ۱۲ به بالا:** غیرفعال‌سازی هوشمند Tether Hardware Offload (`settings put global tether_offload_disabled 1` و `cmd connectivity tether offload set false`) جهت عبور کامل داده‌های هات‌اسپات از لایه Netfilter به همراه دیده‌بان دائمی Netd در تغییر شبکه‌ها.
- **حفظ دائمی تنظیمات، وضعیت توقف در بوت و بازنشانی به کارخانه:** پشتیبان‌گیری خودکار از فایل کانفیگ اصلی هسته (`config.json`) و تنظیمات پنل کاربری (`state.json` شامل سرورها، اشتراک‌ها، DNS، Geo، Settings و اپلیکیشن‌ها) در مسیر `/data/adb/passwall/`. با توقف سرویس (`Stop` یا `passwall stop`)، وضعیت خاموشی ذخیره می‌شود و پس از ریبوت (`passwall boot`) به‌صورت خودکار روشن نخواهد شد تا زمانی که دوباره آن را استارت کنید. دارای دکمه یک‌کلیکی **Reset to Default** و دستور `passwall reset-config`.
- **اپلیکیشن همراه Passwall Helper و اعلان‌های بومی اندروید:** باندل و نصب خودکار اپلیکیشن همراه (`com.incognito.notificationhelper` / `PasswallHelper.apk`) به همراه دستور `/system/bin/notify` برای باز کردن پنل وب در WebView تمام‌صفحه (با انتخابگر فایل برای بازیابی بکاپ) و ارسال اعلان‌های آنی (Heads-up) هنگام اتصال/توقف، ری‌استارت واچ‌داگ، آپدیت ژئو/سابسکریپشن، رد شدن استارت در بوت و نمایش آی‌پی و لینک پنل در **هات‌اسپات و تترینگ USB**.
- **مرورگر و جستجوگر داخلی Geoview (`.dat`):** مشاهده دسته‌بندی‌ها و صفت‌های فایل‌های `geosite.dat` و `geoip.dat`، بررسی تطبیق دامنه/IP/CIDR با قوانین و افزودن مستقیم تگ‌ها به لیست Direct، Proxy یا Block.
- **پشتیبانی از PWA و افزودن به صفحه اصلی:** دارای `manifest.webmanifest` و آیکون‌های استاندارد جهت نصب سریع داشبورد وب به عنوان میان‌بر اپلیکیشن روی گوشی.
- **مسیریابی آگاه از دامنه و جلوگیری از نشت ترافیک:** تبدیل بسته‌های IP لایه ۳ و ۴ به دامنه‌های لایه ۷ با رهگیری DNS روی پورت ۵۳ (UDP و TCP) و اسنیف TLS/HTTP/QUIC SNI. مسدودسازی Private DNS اندروید (پورت ۸۵۳ DoT) برای حذف نشت DNS، رد کامل IPv6 برای جلوگیری از قطعی، و مسدودسازی ترافیک QUIC (پورت ۴۴۳ UDP) برای پایدار ماندن اتصال.
- **پنل کنترل تحت وب سبک و پرسرعت (`http://127.0.0.1:9090` یا آی‌پی دستگاه در شبکه محلی):**
  - تغییر حالت‌های مسیریابی (`Rule`، `Global`، `Direct`) بدون ایجاد بن‌بست در اتصال به نودها.
  - تب اختصاصی **تنظیمات DNS**: امکان انتخاب Remote DNS (نظیر `tcp://1.1.1.1` و DoH گوگل)، Direct DNS (نظیر `223.5.5.5`، شکن `10.202.10.202` و لوکال‌هاست) و استراتژی `UseIPv4`.
  - تب اختصاصی **دستگاه‌های متصل (Clients)**: شناسایی لحظه‌ای کلاینت‌های متصل به **هات‌اسپات وای‌فای** و **تترینگ USB** در اندروید ۶ تا ۱۷+ همراه با نمایش نام دستگاه، آدرس IPv4/IPv6، آدرس MAC، نام اینترفیس و وضعیت اتصال.
  - تب اختصاصی **قوانین مکانی (Geo Rules)**: تغییر وضعیت عبور مستقیم ایران و چین، مسدودسازی تبلیغات (`geosite:category-ads-all`)، افزودن لیست‌های شخصی دامنه‌ها و آی‌پی‌های بای‌پس/پروکسی/بلاک، و آپدیت پایگاه داده `geoip.dat` و `geosite.dat` با یک کلیک.
  - پشتیبانی از پروتکل‌های اشتراک‌گذاری `vless://` (شامل `reality`, `ws`, `xhttp`, `grpc`, `tls`)، `trojan://`، `vmess://`، `ss://`، `hysteria2://` / `hy2://` و کانفیگ‌های **WireGuard** (`wireguard://`، `wg://`، فایل `.conf` و Xray JSON).
  - پشتیبانی از **چندین سابسکریپشن هم‌زمان** (متنی، Base64، WireGuard یا Xray JSON) با فعال/غیرفعال‌سازی مجزا، دریافت مستقیم از WAN (`SO_MARK 0x02000000`)، آپدیت خودکار و حفظ نود فعال پس از آپدیت سابسکریپشن (بدون پرش خودکار به نود اول).
  - تست پینگ زنده با قابلیت انتخاب خودکار سریع‌ترین سرور (**Fastest**).
  - تفکیک و انتخاب برنامه‌ها بر اساس UID (پروکسی یا بای‌پس کردن اپ‌های انتخابی) در حالی که هات‌اسپات همواره تحت پروکسی می‌ماند.

---

## راهنمای جامع پیکربندی و استفاده

<details>
<summary><b>📖 راهنمای گام‌به‌گام و کامل پیکربندی (برای مشاهده کلیک کنید)</b></summary>

### ۱. دسترسی به داشبورد و پنل وب
پس از نصب ماژول در **Magisk**، **KernelSU** یا **APatch** و راه‌اندازی مجدد گوشی، سرویس پروکسی به طور خودکار در پس‌زمینه فعال می‌شود (مگر اینکه پیش از ریبوت متوقف شده باشد). در حین نصب، اپلیکیشن همراه **Passwall Helper** نیز نصب می‌شود (در اندروید ۱۳+ یک‌بار آن را باز کنید تا مجوز اعلان صادر شود و پنل وب را مستقیماً مشاهده کنید).

- **از طریق اپلیکیشن Passwall Helper یا مرورگر گوشی:** اپلیکیشن **Passwall Helper** را باز کنید، گزینه **Add to Home Screen (PWA)** را بزنید یا آدرس زیر را وارد نمایید:
  <div dir="ltr" align="left">

  ```text
  http://127.0.0.1:9090
  ```

  </div>
- **از سایر دستگاه‌های متصل به وای‌فای، هات‌اسپات یا USB Tethering (کامپیوتر، لپ‌تاپ، تبلت):**
  <div dir="ltr" align="left">

  ```text
  http://<phone-ip>:9090
  ```

  </div>
  *(در صورت نصب بودن Passwall Helper، هنگام فعال شدن هات‌اسپات یا تتر USB یک اعلان حاوی آی‌پی گوشی و لینک داشبورد نمایش داده می‌شود. همچنین در اتصال وای‌فای/هات‌اسپات می‌توانید آی‌پی را از **Settings -> About Phone -> Status Information -> IP address** یا دستور `ip addr show wlan0` ببینید؛ و در **USB Tethering** آدرس **Default Gateway** کارت شبکه USB را در کامپیوتر چک کنید (`ipconfig` در ویندوز یا `ip route show default` در لینوکس)، تب **Clients** را باز کنید یا `su -c passwall clients` را اجرا نمایید).*

---

### ۲. نوار وضعیت و کلیدهای کنترل
کارت بالای داشبورد اطلاعات وضعیت زنده سرویس را نمایش می‌دهد:
- **نشانگر وضعیت (Status):** عبارت `RUNNING` (سبز) نشان‌دهنده اجرای موفق هسته و اعمال قوانین فایروال است؛ و `STOPPED` (قرمز) یعنی سرویس متوقف است.
- **اطلاعات ماژول:** نسخه فعال `xray-core`، حالت رهگیری فایروال (`TPROXY` یا `REDIRECT`) و شناسه پروسه (PID).
- **نشانگرهای زنده مصرف منابع، باتری و سرعت اینترنت:** نمایش درصد باتری و وضعیت شارژ (`🔋 85% Charging`)، مصرف CPU و رم (RSS) پس‌وال و هسته Xray، و بخش **سرعت لحظه‌ای شبکه (In / Out)** شامل سرعت دانلود و آپلود، نام اینترفیس فعال و حجم مصرفی نشست (با دکمه Reset).
- **بررسی اتصال (Connectivity):** با زدن دکمه **Check** اتصال زنده و زمان پینگ به **گوگل** (ترافیک عبوری از پروکسی) و **گیت‌هاب** سنجیده می‌شود.
- **دکمه‌های کنترل:**
  - `Start`: اجرای هسته، اعمال رول‌های فایروال و فعال‌سازی استارت خودکار پس از ریبوت.
  - `Restart`: بارگذاری مجدد کانفیگ و ری‌استارت سرویس بدون قطع اتصال برنامه‌ها.
  - `Stop`: توقف هسته، پاکسازی زنجیره‌های iptables و ذخیره وضعیت خاموش جهت جلوگیری از استارت خودکار در بوت بعدی تا زمان استارت مجدد.

---

### ۳. حالت‌های مسیریابی و تنظیم پروکسی محلی (Localhost)
استراتژی هدایت ترافیک را متناسب با نیاز خود تعیین کنید:
- **حالت Rule:** سایت‌ها و سرویس‌های داخلی ایران (دامنه‌های `ir.`، درگاه‌های پرداخت، اپلیکیشن‌های بانکی و ...) مستقیماً از اینترنت آزاد سیم‌کارت عبور می‌کنند تا حجم بسته مصرف نشود؛ و سایت‌های فیلترشده از نود پروکسی عبور داده می‌شوند.
- **حالت Global:** تمام ترافیک اینترنت دستگاه (به جز آی‌پی‌های محلی شبکه) از پروکسی رد می‌شود.
- **حالت Direct:** ترافیک به صورت مستقیم و بدون پروکسی ارسال می‌شود.
- **گزینه Proxy Local Device (Localhost):**
  - **فعال (پیش‌فرض):** ترافیک خود گوشی و همچنین دستگاه‌های متصل به هات‌اسپات و تتر از پروکسی عبور داده می‌شود.
  - **غیرفعال:** تنها دستگاه‌های متصل به هات‌اسپات و تتر USB از پروکسی عبور می‌کنند و اپلیکیشن‌های داخل خود گوشی بدون پروکسی کار می‌کنند *(عالی برای تبدیل یک گوشی روت‌شده به مودم/روتر فیلترشکن اختصاصی خانگی)*.

---

### ۴. مدیریت نودها و چندین لینک اشتراک (تب `Nodes & Sub`)
- **مدیریت چندین سابسکریپشن:**
  ۱. یک **نام دلخواه** و لینک سابسکریپشن (فرمت Base64، لینک‌های متنی، WireGuard یا Xray JSON) را در کادر **Subscription URL** قرار دهید.
  ۲. بازه زمانی **Auto-Update** را روی ۶، ۱۲ یا ۲۴ ساعت (یا Off) قرار دهید و در صورت نیاز تیک **Ignore SSL / TLS certificate errors** را بزنید.
  ۳. با زدن **Add / Save Sub** یا **Update Now** اشتراک ذخیره و مستقیماً با بای‌پس فایروال دریافت می‌شود. دامنه/IP همه اشتراک‌ها به‌صورت خودکار در لیست بای‌پس مستقیم قرار می‌گیرد.
  ۴. از لیست اشتراک‌ها می‌توانید هر سابسکریپشن را جداگانه **Update**، **Enable/Disable**، **Edit** یا **Delete** کنید و یا با دکمه **Update All** همه سابسکریپشن‌های فعال را هم‌زمان بروزرسانی کنید.
  ۵. **عدم پرش به نود اول پس از آپدیت:** در زمان بروزرسانی سابسکریپشن، نود فعلی شما (چه دستی، چه از همین سابسکریپشن یا اشتراک دیگر) حفظ می‌شود و مقدار پینگ نودهای موجود نیز نگه داشته می‌شود.
- **وارد کردن دستی کانفیگ:**
  - لینک اشتراک‌گذاری، کانفیگ `.conf` وایرگارد (`[Interface]`/`[Peer]`) یا JSON اکس‌ری را در کادر **Manual URI / Config Import** وارد کرده و **Import & Connect** را بزنید:
    - `vless://` (شامل پروتکل‌های Reality، WS، xHTTP، gRPC و TLS)
    - `trojan://`
    - `vmess://`
    - `ss://`
    - `hysteria2://` / `hy2://`
    - `wireguard://` / `wg://`، فایل `.conf` وایرگارد و Xray JSON (با پشتیبانی از `noKernelTun` پیش‌فرض برای اندروید، آدرس محلی، کلید عمومی، PSK، `reserved`، MTU و KeepAlive)
- **تست پینگ، ویرایش و تغییر سرور:**
  - دکمه **Ping** روبروی هر کانفیگ پینگ واقعی آن را اندازه می‌گیرد.
  - دکمه **Edit** امکان ویرایش پارامترهای نود (نام مستعار، آدرس سرور/IP، پورت، SNI سرور یا الصاق یک لینک کانفیگ جدید) را فراهم می‌کند.
  - دکمه **Ping All** همه سرورها را تست می‌کند.
  - دکمه **Fastest** سریع‌ترین سرور سالم را یافته و فوراً به آن متصل می‌شود.
  - دکمه **Use** کانفیگ دلخواه را به سرور پیش‌فرض فعال تبدیل می‌کند.

---

### ۴ب. مشاهده دستگاه‌های متصل به هات‌اسپات و USB (تب `Clients`)
مشاهده زنده تمامی دستگاه‌های متصل به **هات‌اسپات وای‌فای** و **تترینگ USB** در اندروید ۶ تا ۱۷+:
- **آمار کلی و اینترفیس‌های فعال:** نمایش تعداد کل کلاینت‌ها، تعداد کاربران هات‌اسپات و تتر USB به همراه تگ اینترفیس‌های فعال (`ap0`، `swlan0`، `rndis0`، `ncm0`، `wlan*` و غیره) بدون نمایش اینترفیس شبکه بالادستی (WAN).
- **تشخیص چندلایه:** ترکیب هم‌زمان `/proc/net/arp`، `ip neigh`، دیتابیس‌های DHCP (هم‌زمان نسخه‌های قدیمی و APEX اندروید ۱۱+)، `iw dev` و `hostapd_cli` جهت نمایش نام هاست، آدرس IPv4/IPv6، آدرس MAC، وضعیت همسایه و منبع کشف.
- **فیلتر و جستجو:** فیلتر سریع بر اساس `All`، `Hotspot` یا `USB`، جستجو بر اساس نام دستگاه، IP یا MAC، کپی سریع آدرس IP و دکمه **Flush Not Connected** برای پاکسازی کلاینت‌های قطع‌شده و کش‌های قدیمی بدون اختلال در دستگاه‌های فعال.

---

### ۵. تنظیمات دی‌ان‌اس (تب `DNS`)
پس‌وال دارای یک DNS اختصاصی داخلی روی پورت `1053` است:
- **Remote DNS (خارجی / عبوری از پروکسی):** دی‌ان‌اسی که برای دامنه‌های خارجی و فیلترشده از داخل تانل پروکسی استعلام می‌شود (پیش‌فرض‌های آماده: `tcp://1.1.1.1`، `1.1.1.1` UDP، `tcp://8.8.8.8` و DoH کلودفلر/گوگل).
- **Direct DNS (داخلی / استعلام مستقیم):** دی‌ان‌اسی که مستقیماً از شبکه محلی برای دامنه‌های ایرانی، آی‌پی سرور نود و لینک سابسکریپشن پرسیده می‌شود (پیش‌فرض‌های آماده: `1.1.1.1`، `localhost` سیستم، شکن `10.202.10.202` و یاندکس).
- **استراتژی Query Strategy:** گزینه `UseIPv4` توصیه می‌شود تا از تأخیرهای ناشی از IPv6 جلوگیری کند.
- پس از اعمال تغییرات، دکمه **Save & Apply DNS** را فشار دهید.

---

### ۶. قوانین مکانی و مسیریابی ژئو (تب `Geo Rules`)
مدیریت پیشرفته قوانین لایه ۷ و پایگاه‌های داده Geosite و GeoIP:
- **کلیدهای پیش‌فرض:**
  - **Bypass Iran:** عبور مستقیم دامنه‌ها و آی‌پی‌های ایران (`domain:ir`، `geosite:ir`، `geosite:category-ir`، `geoip:ir`).
  - **Bypass China:** عبور مستقیم ترافیک چین (`geosite:cn` و `geoip:cn`).
  - **Block Advertisements:** مسدودسازی تبلیغات و دامنه‌های ردیابی (`geosite:category-ads-all`).
- **لیست‌های سفارشی (یک مورد در هر خط):**
  - **Direct / Bypass:** دامنه‌ها یا آی‌پی‌هایی که باید همیشه بدون فیلترشکن باز شوند.
  - **Force Proxy:** دامنه‌ها یا رنج‌های آی‌پی که حتماً باید از پروکسی رد شوند (مثلاً `geosite:google` یا `geoip:telegram`).
  - **Block:** دامنه‌ها و آی‌پی‌هایی که باید کاملاً مسدود شوند.
  با زدن دکمه **Save & Apply Geo Rules** تنظیمات بلافاصله ذخیره و اعمال می‌شوند.
- **فایل‌های دیتابیس (`geoip.dat` و `geosite.dat`) و مرورگر Geoview:**
  - مشاهده حجم، منبع نصب‌شده و آخرین زمان تغییر فایل‌ها.
  - جابه‌جایی سریع بین پریست‌های **ایران (Chocolate4U)** (`Chocolate4U/Iran-v2ray-rules`)، **ایران (FDeghy)** (`FDeghy/Iran-v2ray-rules`) و **بین‌المللی (Loyalsoldier)** یا وارد کردن لینک دانلود دلخواه.
  - در صورت خطای گواهی SSL/TLS هنگام دانلود فایل‌های ژئو از آینه‌ها یا سرورهای سفارشی، تیک گزینه **Ignore SSL / TLS certificate errors** را فعال کنید.
  - کلیک روی **Switch & Update Geo Files** / **Update Geo Files** برای دانلود مستقیم آخرین نسخه رول‌ها از گیت‌هاب از طریق اینترنت آزاد دستگاه بدون قطعی پروکسی.
  - با دکمه **Browse** (یا بخش **Geoview (.dat Browser & Lookup)**) دسته‌های داخل `geosite.dat` و `geoip.dat` را مرور کنید، بر اساس صفت‌ها (مثل `@cn` یا `@ads`) فیلتر کنید، تطبیق دامنه/IP/CIDR را آزمایش کنید و با یک کلیک تگ را به لیست‌های Direct، Proxy یا Block اضافه نمایید.

---

### ۷. تفکیک و تونلینگ برنامه‌ها (تب `Apps`)
کنترل اینکه کدام برنامه‌های گوشی از فیلترشکن رد شوند:
- **حالت‌های فیلتر:**
  - **Bypass Selected Apps:** تمام اپ‌ها از پروکسی رد می‌شوند، به جز برنامه‌های انتخاب‌شده (مناسب برای مستثنی کردن همراه بانک‌ها و برنامه‌های ایرانی).
  - **Proxy Only Selected Apps:** هیچ اپلیکیشنی از پروکسی عبور نمی‌کند، مگر برنامه‌های تیک‌خورده (مناسب برای فعال‌سازی فقط روی مرورگر و تلگرام).
- جستجوی سریع نام پکیج و علامت‌گذاری تیک اپ‌ها.
- فشردن دکمه **Save & Apply App Rules** برای اعمال مستقیم در iptables.
- *توجه:* ترافیک کاربران متصل به هات‌اسپات همیشه پروکسی می‌شود و تحت تأثیر لیست اپ‌های گوشی قرار نمی‌گیرد.

---

### ۸. ویرایشگر کانفیگ و بازنشانی کارخانه (تب `Config`)
- مشاهده و ویرایش متن خام `config.json` پایه Xray برای اضافه کردن کانفیگ‌ها و پورت‌های دلخواه.
- در صورت بروز هرگونه مشکل در تنظیمات، دکمه **Reset to Default** (یا دستور ترمینال `passwall reset-config`) کانفیگ هسته را بدون پاک شدن سرورها و تنظیمات به حالت کارخانه برمی‌گرداند.

---

### ۹. تنظیمات پیشرفته (تب `Settings` — `Delay` / `Forwarding` / `Xray`)
مدیریت تنظیمات دیمن، فایروال و هسته Xray مشابه OpenWrt Passwall در تب **Settings**:
- **Delay Settings (تاخیر و زمان‌بندی):**
  - **Open and close Daemon:** فعال/غیرفعال‌سازی دیمن ناظر جهت بازگردانی خودکار قوانین فایروال و ری‌استارت هسته Xray در صورت کرش.
  - **Delay Start:** تنظیم تاخیر شروع (بر حسب ثانیه؛ مقدار `0` بدون تاخیر اضافه) هنگام بوت دستگاه قبل از استارت خودکار هسته پروکسی، در حالی که داشبورد وب فوراً در دسترس است.
  - **زمان‌بندی Stop / Start / Restart خودکار:** تنظیم توقف، شروع یا ری‌استارت خودکار به صورت روزانه، هفتگی (روزهای هفته) یا حالت چرخه‌ای (**Loop Mode** هر ۱ تا ۲۴ ساعت برای ری‌استارت خودکار).
- **Forwarding Settings (تنظیمات فایروال و فورواردینگ):**
  - انتخاب روش رهگیری **Proxy Method** (`Auto`، `TPROXY` یا `REDIRECT`).
  - تعیین پورت‌های معاف از پروکسی (**TCP / UDP No Redir Ports** مثل `22` یا `500,4500`) و پورت‌های مسدودشده (**TCP / UDP Proxy Drop Ports** مانند مسدودسازی `443` QUIC).
  - کنترل کلیدهای **Block IPv6 Traffic**، مسدودسازی Private DNS (**DoT Port 853**) و **Disable Hardware Tether Offload**.
- **Xray Settings (تنظیمات هسته Xray):**
  - تنظیم **Log Level** و **Buffer Size (KiB)** برای اتصالات.
  - کنترل **Traffic Sniffing**، بازنویسی آدرس مقصد (**Override Destination Address** به همراه **Excluded Domains**) و فعال‌سازی **Fragment** (`finalmask` شکستن بسته‌های TLS ClientHello / TCP برای دور زدن محدودیت‌های SNI).
- **Passwall Helper و اعلان‌ها (Notifications):**
  - کنترل کلید **Enable Android Notifications** برای دریافت اعلان وضعیت اتصال، کرش/واچ‌داگ، آپدیت ژئو/سابسکریپشن، عدم استارت در بوت و آی‌پی‌های هات‌اسپات و تترینگ USB.
  - بررسی وضعیت نصب اپلیکیشن همراه (**Check Helper App**) و ارسال اعلان آزمایشی (**Send Test Notification**).

---

### ۱۰. لاگ‌های زنده (تب `Logs`)
- مشاهده لاگ‌های آنی هسته Xray و دیمن سیستم جهت عیب‌یابی اتصال، نشست‌ها و استعلام‌های DNS.
- دکمه **Download** فایل کامل لاگ‌های زمان اجرا را به همراه برچسب زمانی به صورت فایل `.log` روی گوشی ذخیره می‌کند.
- دکمه **Clear** لاگ‌های قبلی را پاک می‌کند.

---

### ۱۱. مانیتورینگ وضعیت و سلامت سیستم (تب `Status`)
- نمایش جامع و تفکیک‌شده منابع مصرفی دستگاه و پروسه‌ها:
  - **باتری دستگاه:** درصد شارژ باتری و وضعیت لحظه‌ای شارژ شدن/خالی شدن به صورت هوشمند از کرنل اندروید.
  - **دیمن پس‌وال (Module):** درصد استفاده از پردازنده (CPU) و میزان حافظه رم فیزیکی اشغال‌شده (RSS) به همراه شناسه پروسه (PID).
  - **هسته Xray-Core:** درصد لحظه‌ای CPU هسته پروکسی و میزان رم مصرفی بر اساس داده‌های دقیق `/proc/<pid>/statm`.
  - **نود فعال:** نمایش نام سرور متصل فعلی، آدرس هاست و پورت فعال.
</details>

---

## بیلد و کامپایل نسخه جدید

<div dir="ltr" align="left">

```bash
chmod +x build.sh

# بیلد خودکار با نسخه فعلی:
./build.sh

# یا بیلد با مشخص کردن نسخه و versionCode دلخواه (و کنترل ساخت APK همراه با BUILD_APK):
# ./build.sh [MOD_VERSION] [MOD_VERSION_CODE] [XRAY_VER] [BUILD_TARGET] [GEO_SOURCE] [BUILD_APK]
./build.sh v1.3.0 130

# یا با متغیرهای محیطی (از جمله انتخاب منبع FDeghy به جای Chocolate4U و غیرفعال کردن بیلد APK):
MOD_VERSION=v1.3.0 MOD_VERSION_CODE=130 GEO_SOURCE=fdeghy BUILD_APK=false ./build.sh
```

</div>

در هنگام ارسال تگ جدید به ریپازیتوری (مانند `git tag v1.3.0 && git push origin v1.3.0`)، اکشن گیت‌هاب به طور خودکار بیلدهای Universal / ARMv7 / ARM64 را به همراه هسته Xray، دیتابیس‌های ژئو و اپلیکیشن همراه `PasswallHelper.apk` (`passwall-helper-<ver>.apk`) ساخته و در Release منتشر می‌کند.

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

اگر این پروژه برای شما مفید بوده است، می‌توانید از طریق **شبکه TON** با ارزهای **GRAM**، **USDT (TON)** یا **TON** از توسعه آن حمایت کنید:

- **شبکه انتقال:** TON (`The Open Network`) — پشتیبانی از **GRAM**، **USDT (TON)** و **TON**
- **آدرس کیف پول TON:**

<div dir="ltr" align="left">

```text
UQD6dwK0jcZuJfH-xMPu4HcnXru9xMKVIzTy_2oZZm-HZzCl
```

</div>

- **لینک‌های سریع:** [ارسال با Tonkeeper](https://app.tonkeeper.com/transfer/UQD6dwK0jcZuJfH-xMPu4HcnXru9xMKVIzTy_2oZZm-HZzCl) | [مشاهده در Tonviewer](https://tonviewer.com/UQD6dwK0jcZuJfH-xMPu4HcnXru9xMKVIzTy_2oZZm-HZzCl)

---

## نویسنده و توسعه‌دهنده

- **توسعه‌دهنده:** [Incognito-Coder](https://github.com/Incognito-Coder)

</div>
