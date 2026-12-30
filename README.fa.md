<div align="center">

<p>
  <a href="README.md">🇺🇸 English</a> &nbsp;•&nbsp;
  <b>🇮🇷 فارسی</b>
</p>

<p>
  <a href="https://htzserv.github.io/MControl/fa/">
    <img src="docs/favicon.svg" width="112" height="112" alt="لوگوی MControl" />
  </a>
</p>

<h1>MControl v1.2.0 — First Public Release</h1>

<p dir="rtl">
  <b>کنترل‌پلین یکپارچه مدیریت سرورها، تانل‌های چندموتوره، Cloud DNS، گواهی SSL و مانیتورینگ آپتایم</b><br/>
  <sub>تک‌فایل با زبان Go برای Ubuntu، Debian و RHEL · معماری <code>amd64</code> و <code>arm64</code> · بدون نیاز به نصب پنل روی نودهای تانل</sub>
</p>

<p dir="ltr" align="center">
  <a href="https://github.com/htzserv/MControl/releases/latest"><img src="https://img.shields.io/github/v/release/htzserv/MControl?style=for-the-badge&label=RELEASE&color=007ec6" alt="Release" /></a>
  <a href="https://github.com/htzserv/MControl/releases"><img src="https://img.shields.io/github/downloads/htzserv/MControl/total?style=for-the-badge&logo=github&label=DOWNLOADS&color=0ea5e9" alt="Downloads" /></a>
  <img src="https://img.shields.io/badge/GO-1.23%2B-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go 1.23+" />
  <img src="https://img.shields.io/badge/ARCH-AMD64_%7C_ARM64-334155?style=for-the-badge&logo=linux&logoColor=white" alt="Linux amd64 & arm64" />
</p>

<p dir="ltr" align="center">
  <a href="#لینکهای-رسمی-میرور-ایران-parspack-s3"><img src="https://img.shields.io/badge/IRAN_MIRROR-PARSPACK_S3-10b981?style=for-the-badge&logo=cloudflare&logoColor=white" alt="Iran Mirror ParsPack S3" /></a>
  <a href="https://t.me/mcontrolchannel"><img src="https://img.shields.io/badge/TELEGRAM-%40MCONTROLCHANNEL-26A5E4?style=for-the-badge&logo=telegram&logoColor=white" alt="Telegram @mcontrolchannel" /></a>
  <a href="https://htzserv.github.io/MControl/fa/"><img src="https://img.shields.io/badge/DOCS-FA_%7C_EN-6366f1?style=for-the-badge&logo=readthedocs&logoColor=white" alt="مستندات فارسی و انگلیسی" /></a>
  <img src="https://img.shields.io/badge/ENCRYPTION-AES--256--GCM-22c55e?style=for-the-badge&logo=letsencrypt&logoColor=white" alt="AES-256-GCM Encrypted" />
</p>

<p dir="rtl">
  <a href="#نصب-سریع">نصب سریع</a> &nbsp;·&nbsp;
  <a href="#موتورهای-تانل-پشتیبانی‌شده">موتورهای تانل</a> &nbsp;·&nbsp;
  <a href="https://htzserv.github.io/MControl/fa/">مستندات فارسی (FA)</a> &nbsp;·&nbsp;
  <a href="https://htzserv.github.io/MControl/">مستندات انگلیسی (EN)</a> &nbsp;·&nbsp;
  <a href="https://github.com/htzserv/MControl/wiki">ویکی (Wiki)</a> &nbsp;·&nbsp;
  <a href="CHANGELOG.md">تغییرات نسخه‌ها</a>
</p>

</div>

---

<div dir="rtl">

## معرفی کلی

**MControl** یک کنترل‌پلین سبک و تک‌فایل (نوشته‌شده با Go و دیتابیس داخلی SQLite رمزنگاری‌شده با `AES-256-GCM`) است که فقط روی یک **سرور مستر** نصب می‌شود و تمام ناوگان سرورهای **ایران (ورودی)** و **خارج (خروجی)** را به‌صورت متمرکز مدیریت می‌کند — بدون اینکه روی نودهای تانل نیازی به نصب پنل وب، دیتابیس یا ابزار سنگین باشد.

**مسیر مستقیم ترافیک:** ترافیک کاربران به‌طور مستقیم بین سرور ایران و سرور خارج عبور می‌کند؛ بنابراین ریستارت، آپدیت یا جابه‌جایی سرور مستر هیچ قطعی روی تانل‌های فعال ایجاد نمی‌کند.

---

## موتورهای تانل پشتیبانی‌شده

تمام هسته‌های استاتیک به‌صورت خودکار با بررسی امضای `SHA-256` روی هر دو معماری `amd64` و `arm64` کش، ارسال، پیکربندی و پایش می‌شوند:

| موتور | ترنسپورت‌ها و قابلیت‌های کلیدی |
| --- | --- |
| **MPulse v2.0** *(موتور بومی)* | `hybrid`، `udp-game`، `tcp-direct`، `tcp-mux`، `tls-mux`، `pulse-l3` (۸ آی‌پی مجازی GRE)، `pulse-mesh` (۸ آی‌پی مجازی VXLAN)، `pulse-ipip` (IPv4/IPv6 XFRM)، `pulse-grpc`، `pulse-ws`، `pulse-stealth` (X25519) و حالت‌های نجات `pulse-dns` و `pulse-icmp` همراه با uTLS Fingerprint، Multi-Chunk SNI Fragment، PROXY Protocol v2 و کنترل Pacing |
| **WatTunnel v4.7** | ۱۵ ترنسپورت ضد-DPI (`tcp`، `tls`، `wss`، `h2`، `grpc`، `ws`، `udp`، `udp-hop`، `udp-dns`، `icmp`، حالت‌های معکوس `tcp-rev` / `tls-rev` / `wss-rev` و Bonding چندمسیره `tcp+udp` / `tls+udp`) همراه با تله‌متری زنده `/stats` |
| **Backhaul** | `tcpmux`، `tlsmux`، `tls`، `tcp`، `wsmux`، `wssmux`، `xhttpmux`، `xhttpsmux`، `realitymux`، `grpcmux`، `kcpmux`، `quicmux`، `obfsmux`، `failover` و `udp` |
| **Rathole** | بیلدهای استاتیک `musl` با پشتیبانی از `Noise`، `TLS (rustls)` و `WebSocket` |
| **Paqet و GOST** | تانل خام `KCP` با `Paqet` و فورواردینگ انعطاف‌پذیر TCP/UDP/TLS/WS با `GOST` |
| **WireGuard و Multi-Hop** | لینک‌های بومی WireGuard و مسیرهای سه‌سروره (`Multi-Hop`) همراه با پشتیبانی از PROXY Protocol |

---

## قابلیت‌های کلیدی

### مسیریابی هوشمند، بنچمارک و خودترمیمی
- **Ping & Test (پروفایلر سریع مسیر و DPI):** یکپارچه‌شده در مودال‌های ساخت و ویرایش تانل؛ در ۵ تا ۸ ثانیه پینگ دوطرفه IPv4/IPv6، دسترسی Direct/Reverse TCP و UDP، فیلترینگ TLS/SNI و ماژول IPsec کرنل را می‌سنجد و ۳ پروتکل برتر را با اعمال تک‌کلیکی پیشنهاد می‌دهد.
- **تانل هوشمند (Smart Tunnel) و بنچمارکر MSmart:** سنجش واقعی پینگ، جیتر، پکت‌لاس و سرعت بین کاندیداهای پروتکل در کمتر از ۶۰ ثانیه و ساخت خودکار بهترین تانل همراه با **Auto-Switch Failover**.
- **Auto-Healer و System Doctor:** بررسی مداوم سلامت تانل و پورت‌های فوروارد با ریستارت اصولی سرور-ابتدا (Server-First)، همراه با **System Doctor** برای تشخیص و اصلاح تک‌کلیکی (IPv4 forwarding، BBR و تانل‌های خطادار).

### مدیریت ناوگان و پایداری اتصال
- **Hybrid SSH و Peer Agent v4.1 (Veil):** ترکیب SSH سریع مستقیم (با سوییچ خودکار به اجرای Detached روی لینک‌های ناپایدار) و **Peer Agent** رمزنگاری‌شده با پین گواهی TLS (با پاک‌سازی خودکار پسورد SSH پس از جفت‌سازی و تشخیص دقیق IP عمومی روی سرورهای NAT/VPC).
- **جایگزینی فوری IP و Adopt تانل‌ها:** شناسایی و ایمپورت خودکار سرویس‌های `mcontrol-tun-*` و **جایگزینی آنی IP فیلترشده** در چند ثانیه (بازسازی تانل‌ها، آپدیت رکوردهای `A` در DNS و همگام‌سازی فایل‌های Storage Box).
- **فایروال Guard و اوتباند داخلی مستر:** قوانین `nftables` همراه با تایمر بازگشت ایمن در صورت قطعی، و **اوتباند داخلی Xray Core** با همگام‌سازی خودکار سابسکریپشن برای عبور از محدودیت‌های شبکه.

### Cloud DNS، گواهی SSL و مانیتورینگ آپتایم
- **کلادفلر، آروان‌کلاد و SSL تک‌کلیکی:** مدیریت رکوردهای DNS، سوییچ خودکار DNS در زمان قطعی (**Smart Failover**)، پیگیری انقضای دامنه (RDAP/WHOIS) و صدور گواهی **Let's Encrypt** (`DNS-01` / `HTTP-01`) با دانلود فایل `.zip`.
- **مانیتورینگ چندنقطه‌ای و هشدارهای ضدنوسان:** پایش `HTTP/HTTPS` (+ انقضای SSL)، `TCP`، پینگ سه‌بسته‌ای (`ICMP`)، `DNS` و سلامت زنده تانل‌ها از مستر، اوتباند یا هر سرور دلخواه؛ مجهز به فیلتر ضدآلرت کاذب، اعلان تلگرام و صفحه عمومی `/status` با ۶ تم.

### امنیت، چندمستاجری (SaaS) و رابط‌های کاربری مدرن
- **امنیت در سطح پروداکشن:** بررسی اجباری `SHA-256`، توکن نصب اولیه، `2FA (TOTP)`، نقش‌های `Viewer / Operator`، محافظت ضد-SSRF در لایه سوکت، بکاپ رمزنگاری‌شده `.mcbak` (`scrypt` + `AES-256-GCM`) و فضای ایزوله **Multi-Tenant SaaS**.
- **۳ رابط کاربری آماده در یک پنل:**
  - **پنل دسکتاپ** با **Theme Studio** (۶ استایل: `Apple Glass`، `Material`، `Neon`، `Graphite`، `Ceramic` و `Obsidian` · حالت Dark / Light / AMOLED · رنگ‌بندی دوتایی)، ترمینال وب چندتب، مدیریت SFTP و Storage Box.
  - **کنسول NOC (حالت Test)** با سایدبار سریع و جستجوی فوری `Ctrl+K`.
  - **وب‌اپ موبایل بدون ایموجی (`PWA`) و ربات / مینی‌اپ تلگرام** برای مدیریت کامل از گوشی.

---

## نصب سریع

به‌عنوان `root` وارد SSH **سرور مستر** شوید و یکی از دستورهای زیر را اجرا کنید. اگر پورت را در انتهای دستور وارد نکنید، MControl به‌طور خودکار یک پورت تصادفی بین `20000` تا `55000` انتخاب کرده، توکن راه‌اندازی اولیه را تولید و لینک دقیق ورود را نمایش می‌دهد.

### الف) سرور مستر داخل ایران (میرور ParsPack S3)

</div>

```bash
# پیشنهادی: نسخه پایدار v1.2.0 + باندل آماده تمام هسته‌های استاتیک
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --mirror --full

# سبک: فقط خود پنل پایدار v1.2.0
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --mirror --stable

# نسخه آزمایشی (Beta) + باندل آماده هسته‌ها
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/beta-latest/install.sh) --mirror --full-beta
```

<div dir="rtl">

### ب) سرور مستر خارج (مستقیم از GitHub)

</div>

```bash
# نسخه پایدار v1.2.0 (پیشنهادی برای سرورهای خارج)
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh) --direct --stable

# نسخه پایدار v1.2.0 + باندل آماده هسته‌های استاتیک
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh) --direct --full

# اجرای منوی تعاملی نصب
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh)
```

<div dir="rtl">

> **نکته:** می‌توانید شماره پورت دلخواه (مثلاً `2053`) یا فلگ `--wipe` (برای پاک‌کردن دیتابیس قبلی و نصب کاملاً تازه) را در انتهای دستور اضافه کنید.

---

## لینک‌های رسمی میرور ایران (`ParsPack S3`)

تمام نسخه‌های پایدار، بیلدهای Beta و باندل ۶ ساعته هسته‌های استاتیک (`MPulse`، `WatTunnel`، `Backhaul`، `Xray Core`، `Rathole`، `Paqet`، `GOST`، `jq`، `iperf3`، `Speedtest`، `socat`، `curl` و `unzip`) همراه با فایل چک‌سام `.sha256` به‌صورت خودکار روی میرور ParsPack S3 قرار می‌گیرند:

| فایل یا بخش | لینک مستقیم میرور ایران |
| --- | --- |
| **آدرس پایه میرور پایدار** | `https://c107328.parspack.net/c107328/MControl` |
| **آدرس پایه میرور بتا** | `https://c107328.parspack.net/c107328/MControl/beta-latest` |
| **اسکریپت نصب (`install.sh`)** | `https://c107328.parspack.net/c107328/MControl/install.sh` |
| **باندل کامل هسته‌ها (`amd64`)** | `https://c107328.parspack.net/c107328/MControl/mcontrol-bundle-linux-amd64.tar.gz` |
| **فایل اجرایی پنل مستر (`amd64`)** | `https://c107328.parspack.net/c107328/MControl/mcontrol-linux-amd64` |
| **فایل اجرایی Peer Agent (`amd64`)** | `https://c107328.parspack.net/c107328/MControl/mcontrol-agent-linux-amd64` |
| **فایل مانیفست باندل (`JSON`)** | `https://c107328.parspack.net/c107328/MControl/bundle-manifest.json` |

برای استفاده از میرور اختصاصی خودتان، پیش از اجرای دستور نصب متغیر `MCONTROL_MIRROR_BASE="https://mirror.example.com/MControl"` را ست کنید یا از بخش **Settings ➔ Panel & Updates** آدرس میرور را تغییر دهید.

---

## پیش‌نیازها و منوی خط فرمان (CLI)

- **سیستم‌عامل:** Ubuntu `20.04+`، Debian `11+`، AlmaLinux / Rocky / RHEL `9+` (`systemd`، `iptables`، `iproute2`)
- **سخت‌افزار:** حداقل `1 vCPU` و `512 MB RAM` برای مستر و نودها (`amd64` و `arm64`، بهینه‌شده با `GOGC=50` و `GOMEMLIMIT=128MiB`)
- **منوی مدیریتی در SSH:** با اجرای دستور `sudo mcontrol` روی سرور مستر در هر زمان به منوی مدیریت سرویس، تغییر پورت، مسیر مخفی وب، ریست اضطراری HTTPS و `2FA`، تغییر رمز عبور، سوییچ کانال و آپدیت با تایید `SHA-256` دسترسی دارید.

---

## راهنمای جامع مستندات

- [معرفی کلی، قابلیت‌ها و لینک‌های میرور](https://htzserv.github.io/MControl/fa/) ([EN](https://htzserv.github.io/MControl/))
- [سرورها و افزودن نودها](https://htzserv.github.io/MControl/fa/servers.html) ([EN](https://htzserv.github.io/MControl/servers.html))
- [تانل‌ها، Smart Tunnel و Auto-Healer](https://htzserv.github.io/MControl/fa/tunnels.html) ([EN](https://htzserv.github.io/MControl/tunnels.html))
- [مانیتورینگ و هشدارهای آپتایم](https://htzserv.github.io/MControl/fa/monitoring.html) ([EN](https://htzserv.github.io/MControl/monitoring.html))
- [دامنه‌ها، DNS و گواهی SSL](https://htzserv.github.io/MControl/fa/domains.html) ([EN](https://htzserv.github.io/MControl/domains.html))
- [اوتباند، ترمینال، SFTP، Storage Box و بکاپ](https://htzserv.github.io/MControl/fa/operations.html) ([EN](https://htzserv.github.io/MControl/operations.html))
- [امنیت، منوی CLI و عیب‌یابی](https://htzserv.github.io/MControl/fa/troubleshooting.html) ([EN](https://htzserv.github.io/MControl/troubleshooting.html))

---

## کانال تلگرام و نسخه‌ها

- **کانال تلگرام:** [https://t.me/mcontrolchannel](https://t.me/mcontrolchannel) (`@mcontrolchannel` — اطلاع‌رسانی آپدیت‌ها و انتشار نسخه‌های جدید)
- **ویکی گیتهاب (GitHub Wiki):** [https://github.com/htzserv/MControl/wiki](https://github.com/htzserv/MControl/wiki)
- **نسخه‌ها و فایل‌های انتشار (Releases):** [https://github.com/htzserv/MControl/releases](https://github.com/htzserv/MControl/releases)
- **تاریخچه کامل تغییرات:** [CHANGELOG.md](CHANGELOG.md)

</div>
