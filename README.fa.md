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

<h1>MControl (v1.1.3.1)</h1>

<p dir="rtl">
  <b>کنترل‌پلین متمرکز مدیریت سرورها، تانل‌های چندموتوره، Cloud DNS، گواهی SSL و مانیتورینگ آپتایم<br/>
  (لینوکس Ubuntu / Debian / RHEL · معماری amd64 و arm64)</b>
</p>

<p dir="ltr" align="center">
  <a href="https://github.com/htzserv/MControl/releases/latest"><img src="https://img.shields.io/github/v/release/htzserv/MControl?style=for-the-badge&label=RELEASE&color=007ec6" alt="Release" /></a>
  <a href="https://github.com/htzserv/MControl/releases"><img src="https://img.shields.io/github/downloads/htzserv/MControl/total?style=for-the-badge&logo=github&label=DOWNLOADS&color=0ea5e9" alt="Downloads" /></a>
  <img src="https://img.shields.io/badge/GO-1.22%2B-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go 1.22+" />
  <a href="#لینکهای-رسمی-میرور-ایران-parspack-s3"><img src="https://img.shields.io/badge/IRAN_MIRROR-PARSPACK_S3-10b981?style=for-the-badge&logo=cloudflare&logoColor=white" alt="Iran Mirror ParsPack S3" /></a>
</p>

<p dir="ltr" align="center">
  <a href="https://t.me/mcontrolchannel"><img src="https://img.shields.io/badge/TELEGRAM-%40MCONTROLCHANNEL-26A5E4?style=for-the-badge&logo=telegram&logoColor=white" alt="Telegram @mcontrolchannel" /></a>
  <a href="https://htzserv.github.io/MControl/fa/"><img src="https://img.shields.io/badge/DOCS-FA_%7C_EN-6366f1?style=for-the-badge&logo=readthedocs&logoColor=white" alt="مستندات فارسی و انگلیسی" /></a>
  <a href="https://github.com/htzserv/MControl/wiki"><img src="https://img.shields.io/badge/WIKI-GUIDES-8b5cf6?style=for-the-badge&logo=bookstack&logoColor=white" alt="GitHub Wiki" /></a>
  <img src="https://img.shields.io/badge/ENCRYPTION-AES--256--GCM-22c55e?style=for-the-badge&logo=letsencrypt&logoColor=white" alt="AES-256-GCM Encrypted" />
</p>

<p dir="rtl">
  <a href="https://htzserv.github.io/MControl/fa/">مستندات فارسی (FA)</a> &nbsp;·&nbsp;
  <a href="https://htzserv.github.io/MControl/">مستندات انگلیسی (EN)</a> &nbsp;·&nbsp;
  <a href="https://github.com/htzserv/MControl/wiki">ویکی گیتهاب (Wiki)</a> &nbsp;·&nbsp;
  <a href="https://t.me/mcontrolchannel">تلگرام (@mcontrolchannel)</a> &nbsp;·&nbsp;
  <a href="CHANGELOG.md">تغییرات نسخه‌ها</a>
</p>

</div>

---

<div dir="rtl">

## معرفی کلی

**MControl** یک کنترل‌پلین تک‌فایل (نوشته‌شده با Go و دیتابیس رمزنگاری‌شده SQLite با `AES-256-GCM`) است که روی یک **سرور مستر** نصب می‌شود و تمام سرورهای **ایران (ورودی)** و **خارج (خروجی)** را از یک جا مدیریت می‌کند؛ بدون اینکه روی نودهای تانل نیازی به نصب پنل وب یا دیتابیس باشد.

ترافیک کاربران به‌صورت مستقیم بین سرور ایران و سرور خارج جابه‌جا می‌شود؛ یعنی حتی اگر سرور مستر را ریستارت یا آپدیت کنید، تانل‌های فعال بدون قطعی به کار خود ادامه می‌دهند.

---

## قابلیت‌های کلیدی

- **تانل‌های چندموتوره و ضدقطعی:** پشتیبانی از **MPulse** (موتور بومی اختصاصی: `hybrid`، `udp-game`، `tcp-direct`، `tcp-mux`، `tls-mux`، `pulse-l3` با ۸ آی‌پی مجازی خودکار و `pulse-mesh` روی VXLAN)، **Backhaul** (`tcpmux`، `tlsmux`، `tls`، `tcp`، `wsmux`، `wssmux`، `xhttpmux`، `xhttpsmux`، `realitymux`، `grpcmux`، `kcpmux`، `quicmux`، `obfsmux`، `failover`، `udp`)، **EZTunnel** (`Parallax+FEC`، `Parallax Stream`، `DTLS`، `FEC-RAW`، `SRTP` با تله‌متری سوکت یونیکس و کلید `blake2s`)، **WatTunnel v4.6.4** (۱۶ ترنسپورت از جمله `icmp+tcp` bonding و تله‌متری `/stats`)، **Rathole** (`musl + rustls / Noise / WebSocket`)، **Paqet**، **WireGuard** و مسیرهای سه‌سروره (`Multi-Hop`). *(حالت‌های قدیمی GRE/IPIP/VXLAN و تنظیم دستی vIP `/30` با حالت‌های ۸-آی‌پی خودکار MPulse جایگزین شده‌اند.)*
- **تانل هوشمند (Smart Tunnel) و بنچمارکر MSmart:** سنجش هم‌زمان پینگ، جیتر، پکت‌لاس و سرعت واقعی بین دو سرور در کمتر از ۶۰ ثانیه و ساخت خودکار بهترین تانل همراه با **Auto-Switch Failover**.
- **هیلر خودکار تانل‌ها (Auto-Healer):** بررسی پیوسته سلامت تانل و باز بودن پورت‌های فوروارد، ریستارت اصولی سرور و کلاینت در زمان اختلال، و جایگزینی خودکار پروتکل بدون تغییر پورت‌های کاربران.
- **مدیریت ناوگان سرورها و جایگزینی فوری IP:** تشخیص خودکار نقش و GeoIP، ارتباط امن و رمزنگاری‌شده با **Peer Agent v4.1 (Veil)** (و پاک‌سازی خودکار پسورد SSH پس از جفت‌سازی)، شناسایی و ایمپورت تانل‌های موجود (`Adopt`) و **جایگزینی آنی IP فیلترشده** (انتقال تانل‌ها، آپدیت رکوردهای A در DNS و همگام‌سازی فایل‌های Storage Box).
- **مانیتورینگ چندنقطه‌ای و هشدارهای ضدنوسان تلگرام:** تست `HTTP/HTTPS` (همراه با انقضای SSL)، پورت `TCP`، پینگ سه‌بسته‌ای (`ping -c 3`)، `DNS` و سلامت زنده تانل‌ها از سرور مستر، اوتباند یا هر نود دلخواه؛ مجهز به فیلتر ضدآلرت کاذب (۳ خطای متوالی آفلاین / ۲ تایید برگشت، هشدار مصرف مستر پس از ۳ دقیقه پایداری با کول‌داون ۴۵ دقیقه‌ای و دیسک ۶ ساعته) و صفحه عمومی `/status` با ۶ تم.
- **مدیریت دامنه‌ها، کلادفلر، آروان‌کلاد و SSL تک‌کلیکی:** مدیریت رکوردهای DNS، فیلدهای پرشدن سریع IP سرور، تغییر خودکار DNS در زمان قطعی (Smart Failover)، هشدار انقضای دامنه و صدور خودکار گواهی **Let's Encrypt** (`DNS-01` / `HTTP-01`) با دانلود فایل `.zip`.
- **موتور تم v2، مصرف بهینه منابع و وب‌اپ تمام‌SVG موبایل (`PWA`):** تم‌های **iOS 27 Liquid Glass**، **Material** و **True Electric Neon** با داک شناور یکپارچه و منوی چرخ‌دنده، حلقه‌ی درصد زنده ساخت تانل، مصرف پایین رم و CPU (`GOGC=50`، `GOMEMLIMIT=128MiB` و استخر کانکشن TLS ایجنت)، اوتباند داخلی **Xray Core** با همگام‌سازی خودکار سابسکریپشن‌ها، ترمینال وب چندتب و SFTP، **Storage Box**، بکاپ رمزنگاری‌شده، API دیتاسنترها، `Viewer / Operator`، `2FA` و وب‌اپ موبایل بدون ایموجی (دارک آمولد + لایت + رنگ سیستم گوشی، ردیف‌های بازشوی فشرده برای سرور/تانل/مانیتور، فیلتر دوردیفه پرچم کشورها و نشانگر زنده آپدیت).

---

## نصب سریع

به عنوان `root` وارد SSH **سرور مستر** شوید و بسته به موقعیت سرور یکی از دستورهای زیر را اجرا کنید. اگر پورت را در انتهای دستور وارد نکنید، اسکریپت به‌طور تصادفی یک پورت بین `20000` تا `55000` انتخاب کرده و لینک پنل را نمایش می‌دهد.

### الف) سرور مستر داخل ایران (میرور ParsPack S3)

</div>

```bash
# پیشنهادی: نسخه پایدار پنل + باندل آماده تمام هسته‌های استاتیک
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --mirror --full

# سبک: فقط خود پنل پایدار
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --mirror --stable

# نسخه آزمایشی (Beta) + باندل آماده هسته‌ها
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/beta-latest/install.sh) --mirror --full-beta
```

<div dir="rtl">

### ب) سرور مستر خارج (مستقیم از GitHub)

</div>

```bash
# نسخه پایدار (پیشنهادی برای سرورهای خارج)
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh) --direct --stable

# نسخه پایدار + باندل آماده هسته‌های استاتیک
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh) --direct --full

# اجرای منوی تعاملی دو مرحله‌ای
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh)
```

<div dir="rtl">

> می‌توانید شماره پورت دلخواه (مثلاً `2053`) یا فلگ `--wipe` (برای پاک‌کردن دیتابیس قبلی و نصب کاملاً تازه) را هم به انتهای دستور اضافه کنید.

---

## لینک‌های رسمی میرور ایران (`ParsPack S3`)

تمام نسخه‌های پایدار، بیلدهای Beta و باندل ۶ ساعته هسته‌های استاتیک (`Backhaul`، `EZTunnel`، `WatTunnel`، `Xray Core`، `Rathole`، `Paqet`، `jq`، `iperf3`، `Speedtest`، `socat`، `curl` و `unzip`) همراه با فایل چک‌سام `.sha256` به‌صورت خودکار روی میرور داخلی ParsPack S3 قرار می‌گیرند:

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

- **سیستم‌عامل:** Ubuntu 20.04+، Debian 11+، AlmaLinux / Rocky / RHEL 9+ (`systemd`، `iptables`، `iproute2`)
- **سخت‌افزار:** حداقل ۱ هسته CPU و ۵۱۲ مگابایت رم برای مستر و نودها (`amd64` و `arm64`)
- **منوی مدیریتی در SSH:** با اجرای دستور `sudo mcontrol` روی سرور مستر در هر زمان به منوی ۱۴ گزینه‌ای (وضعیت سرویس، تغییر پورت، مسیر مخفی وب، ریست اضطراری HTTPS و `2FA`، تغییر رمز عبور و آپدیت) دسترسی دارید.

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

## کانال تلگرام و ارتباط

- **کانال تلگرام:** [https://t.me/mcontrolchannel](https://t.me/mcontrolchannel) (`@mcontrolchannel` — اطلاع‌رسانی آپدیت‌ها و انتشار نسخه‌های جدید)
- **ویکی گیتهاب (GitHub Wiki):** [https://github.com/htzserv/MControl/wiki](https://github.com/htzserv/MControl/wiki)
- **نسخه‌ها و فایل‌های انتشار (Releases):** [https://github.com/htzserv/MControl/releases](https://github.com/htzserv/MControl/releases)

</div>
