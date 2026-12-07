<div dir="rtl" align="center">

# MControl — ام‌کنترل

**پنل یکپارچه مدیریت سرورها، تانل‌های چندموتوره، DNS کلودفلر/آروان و ترمینال**  
*بک‌اند تک‌فایل Go • وب‌اپلیکیشن و PWA با طراحی MDesign • اپلیکیشن بومی اندروید*

[![Version](https://img.shields.io/badge/version-v1.0.6_Stable-10b981?style=for-the-badge)](./VERSION)
[![Go](https://img.shields.io/badge/Go-1.22+-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev)
[![PWA](https://img.shields.io/badge/PWA-Standalone_Ready-10b981?style=for-the-badge)](./web/manifest.json)
[![Android](https://img.shields.io/badge/Android-APK-3DDC84?style=for-the-badge&logo=android&logoColor=white)](./app)

[🇺🇸 English README](./README.md) • [مستندات جامع فارسی](./docs/DOCS.fa.md) • [Full Docs (EN)](./docs/DOCS.md) • [مرجع API](./docs/API-REFERENCE.md) • [تغییرات نسخه‌ها](./CHANGELOG.md)

</div>

---

<div dir="rtl">

## نصب سریع روی سرور مستر

دستور مورد نظر را با دسترسی `root` روی **سرور مستر** اجرا کنید (Ubuntu 20.04+ / Debian 11+ / AlmaLinux / Rocky — پشتیبانی از `amd64` و `arm64`).  
روی سرورهای زیرمجموعه (ایران و خارج) هیچ پنل وبی نصب نمی‌شود.

### نصب از منبع اصلی (گیت‌هاب — مناسب سرور خارج یا دارای دسترسی به GitHub)

**نسخه پایدار (Stable — پیشنهادی برای محیط عملیاتی)**
</div>

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh) --direct --stable
```

<div dir="rtl">

**نسخه پایدار + کش کامل موتورهای تانل (Stable Full)**
</div>

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh) --direct --full
```

<div dir="rtl">

**نسخه بتا (Beta — جدیدترین قابلیت‌ها و آپدیت‌های لحظه‌ای)**
</div>

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh) --direct --beta
```

<div dir="rtl">

**نسخه بتا + کش کامل موتورهای تانل (Beta Full)**
</div>

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh) --direct --full-beta
```

---

<div dir="rtl">

### نصب از میرور ایران (پارس‌پک — سریع، بدون تحریم و بدون نیاز به فیلترشکن)

**نسخه پایدار از میرور ایران (Stable Mirror)**
</div>

```bash
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --mirror --stable
```

<div dir="rtl">

**نسخه پایدار + کش کامل موتورهای تانل از میرور ایران (Stable Full Mirror)**
</div>

```bash
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --mirror --full
```

<div dir="rtl">

**نسخه بتا از میرور ایران (Beta Mirror)**
</div>

```bash
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/beta-latest/install.sh) --mirror --beta
```

<div dir="rtl">

**نسخه بتا + کش کامل موتورهای تانل از میرور ایران (Beta Full Mirror)**
</div>

```bash
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/beta-latest/install.sh) --mirror --full-beta
```

---

<div dir="rtl">

### منوی تعاملی و سوئیچ‌های کاربردی نصب‌کننده

</div>

```bash
# اجرای منوی تعاملی نصب (منبع اصلی گیت‌هاب)
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh)

# اجرای منوی تعاملی نصب (میرور ایران پارس‌پک)
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh)

# نصب روی پورت دلخواه (مثال: پورت 2053)
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --mirror --stable 2053

# پاک‌سازی کامل و نصب مجدد از صفر (حذف دیتابیس و تنظیمات قبلی)
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --wipe --mirror --stable

# دانلود/آپدیت فقط باندل استاتیک موتورهای تانل روی کش مستر
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --mirror --bundle
```

<div dir="rtl">

> پس از اتمام نصب، آدرس پنل و اطلاعات ورود در ترمینال نمایش داده می‌شود. هر زمان دستور `mcontrol` را در SSH اجرا کنید، منوی مدیریت پنل (مشاهده وضعیت، ریستارت، ریست رمز/پورت، آپدیت و حذف کامل) باز می‌شود.

---

## معماری سیستم

**MControl** یک کنترل‌پلین تک‌فایل (Single-Binary) نوشته‌شده با زبان **Go** است که تنها روی یک سرور مرکزی (**Master Server**) نصب می‌شود و سرورهای ایران و خارج را از طریق **SSH** یا ایجنت رمزنگاری‌شده **Peer Agent v4.1** مدیریت می‌کند.

* **تحویل ۴ لایه و ضدقطعی باینری‌ها:** `میرور پارس‌پک ایران` ➔ `گیت‌هاب ریلیز` ➔ `کش محلی سرور مستر` ➔ `ارسال مستقیم روی کانال Peer/SSH`.
* **نصب دو مرحله‌ای هوشمند:**
  * **مرحله ۱ (اولویت فوری):** نصب موتورهای تانل (`Backhaul`، `Rathole`، `GOST v3`، `Paqet`، `Xray Core`، `Realm`) و فعال‌سازی ماژول‌های کرنل.
  * **مرحله ۲ (پس‌زمینه):** نصب پیش‌نیازها و ابزارها (`curl`، `unzip`، `jq`، `iperf3`، `speedtest` و `APT` هوشمند بدون معطلی اضافی).

---

## موتورهای تانل پشتیبانی‌شده (رتبه‌بندی مخصوص شبکه ایران)

تمامی موتورها به‌صورت خودکار با **تیونینگ گیگابیتی ۳۲ مگابایتی BBR + `fq`**، رول‌های دقیق `iptables`/`ip6tables` (بدون تداخل بین تانل‌ها) و شمارنده زنده ترافیک `IPAccounting=yes` تنظیم می‌شوند:

| رتبه | موتور تانل | پروتکل‌ها / ترنسپورت‌ها | کاربرد و مزیت کلیدی |
| :---: | :--- | :--- | :--- |
| **#۱** | **Backhaul MUX** | `REALITYMUX`، `XHTTPSMUX`، `TLSMUX`، `TCPMUX`، `WSSMUX`، `OBFSMUX`، `WSMUX`، `XHTTPMUX` | بهترین تعادل ضد-DPI و سرعت گیگابیتی (`16MB` stream / `32MB` recv) |
| **#۲** | **Rathole (Rust)** | `TCP`، `WebSocket`، `Noise`، `TLS` | کمترین مصرف CPU و بیشترین سرعت خام (~۱ گیگابیت+) روی مسیرهای تمیز |
| **#۳** | **Backhaul Direct** | `Failover`، `REALITY`، `XHTTPS`، `TLS`، `TCP`، `gRPC`، `OBFS`، `WSS`، `WS`، `XHTTP` | اتصال مستقیم بدون سربار smux + سوییچ خودکار چندپروتکله (`Failover`) |
| **#۴** | **GOST v3** | `TLS` ★، `WSS` ★، `mTLS`، `mWSS`، `gRPC`، `QUIC` | تانل مستقیم رمزنگاری‌شده ایران ➔ خارج با **معماری Virtual IP** (`mcvip<id>`، `Port Split`، لودبالانسر) + محافظ رم `GOMEMLIMIT` |
| **#۵** | **IP6GRE** | کرنل بومی IPv6 (`raw`) | تانل لایه ۳ روی IPv6 (بسیار سریع‌تر و کمتر فیلترشده نسبت به GRE4) + Virtual IP |
| **#۶** | **GRE** | کرنل IPv4 و `6to4` (`raw`) | تانل لایه ۳ بدون سربار یوزراسپیس + لودبالانسینگ روی آی‌پی‌های مجازی |
| **#۷** | **پروتکل‌های UDP** | `Paqet` ★ (Raw TCP-Flag KCP)، `KCPMUX`، `WireGuard`، `KCP`، `QUICMUX`، `QUIC`، `VXLAN`، `UDP` | مخصوص مسیرهایی که UDP باز است؛ `Paqet` از بلاک استاندارد UDP عبور می‌کند |

---

## قابلیت‌های کلیدی پنل

| ماژول | امکانات |
| :--- | :--- |
| **اسمارت تانل (`✦ SMART`)** | تست دوطرفه IPv4/IPv6 و بنچمارک خودکار پروتکل‌ها، ساخت بهترین تانل و فعال‌سازی سوییچ خودکار هنگام قطعی همراه با نشانگر قابل‌کلیک **`✦ SMART`** روی کارت تانل. |
| **هیلر اتوماتیک هوشمند تانل** | دکمه و مودال اختصاصی **`Healer`** در تب تانل‌ها + سپر **`🛡️`** روی هر کارت. شناسایی قطعی واقعی (`DISCONNECTED`) و ریستارت دوطرفه هوشمند (با اولویت سرور خارج در تانل‌های مستقیم)، کول‌داون، ریستارت دوره‌ای (`3h`/`6h`/`12h`/`24h`) و گزارش تلگرام. |
| **تست ۲ مرحله‌ای و بنچمارک MSmart** | تست ایزوله **پینگ ➔ سرعت** داخل مودال ساخت و ادیت زنده تانل (با قابلیت بازگشت خودکار `Commit-Confirmed` ۶۰ ثانیه‌ای) و بنچمارک هم‌زمان پروتکل‌ها با **MSmart**. |
| **ادیت و جایگزینی فوق‌سریع سرور** | ثبت سریع با کلید **`Enter`** و استفاده خودکار از پسورد قبلی سرور، تشخیص موتور در حال استفاده و نصب فقط همان موتور در مرحله ۱، بازسازی فوری تانل‌ها، و دانلود بقیه موتورها/پیش‌نیازها در پس‌زمینه همراه با داک مینیمایز چندسروره سمت چپ. |
| **مدیریت دامنه‌های Cloudflare و ArvanCloud** | مدیریت کامل رکوردها، جایگزینی آی‌پی محدود به رکوردهای اصلی **`A`** با انتخابگر **`همه / کاستوم`** (حفظ سایر IPها در رکوردهای چندآی‌پی)، Failover هوشمند DNS و پایش تاریخ انقضای دامنه (RDAP/WHOIS). |
| **استوریج باکس سرور مستر (فایل و پوشه)** | آپلود فایل و **پوشه کامل** (دکمه مجزا یا Drag & Drop بازگشتی)، دانلود پوشه به‌صورت `.tar.gz` و کپی کامل ساختار پوشه‌ها به مسیر `/root` هر تعداد سرور با یک کلیک. |
| **ترمینال سبک Termius و SFTP** | ترمینال چندتبه WebSocket PTY، نمای دوقسمتی (Split)، ذخیره دائمی **تاریخچه آی‌پی‌ها و یوزر/پسوردهای Custom IP**، اسنیپت‌ها، Keychain و فایل‌منیجر SFTP با مسیر پیش‌فرض روت **`/`** و پشتیبانی کامل از Symlinkها. |
| **بکاپ و ریستور رمزنگاری‌شده + سرتیفیکیت** | بکاپ و ریستور کامل یا انتخابی با بازرمزنگاری خودکار `SHA-256 AES-GCM` بین سرورهای مختلف، شامل **گواهی SSL پنل (`tls.crt` / `tls.key`)** و تمام سرتیفیکیت‌ها/فایل‌های **Storage Box** + بکاپ و ریستور خودکار تلگرام. |
| **Outbound اختصاصی مستر (Xray Core)** | سرویس ایزوله `mcontrol-outbound` روی `127.0.0.1:10808` با سابسکریپشن و لودبالانسینگ `leastPing` تا سرور مستر ایران بدون محدودیت به سرورهای خارج، گیت‌هاب، کلودفلر و تلگرام وصل شود. |
| **رابط کاربری MDesign، PWA و اپ اندروید** | رنگ‌بندی متمایز هر موتور تانل (تم تیره و روشن)، پالت دستورات `Ctrl+K`، پاپ‌آپ‌های سریع و یکپارچه سمت چپ، PWA آفلاین و اپلیکیشن اندروید Kotlin/Compose. |

---

## مستندات تکمیلی

- [مستندات جامع فنی و کاربری (فارسی)](./docs/DOCS.fa.md)
- [Full Technical & Operational Guide (English)](./docs/DOCS.md)
- [مرجع کامل اندپوینت‌های API](./docs/API-REFERENCE.md)
- [وب‌سایت تعاملی مستندات](./docs-site/index.html)
- [تاریخچه تغییرات نسخه‌ها (Changelog)](./CHANGELOG.md)

</div>
