<div dir="rtl" align="center">

# MControl `v1.0.7`

**کنترل‌پلین متمرکز برای مدیریت سرورها، تانل‌های چندموتوره، Cloud DNS، گواهی SSL و مانیتورینگ آپتایم**

**[English](README.md)** · **فارسی**

[مستندات فارسی (FA)](https://htzserv.github.io/MControl/fa/) · [مستندات انگلیسی (EN)](https://htzserv.github.io/MControl/) · [آخرین نسخه‌ها](https://github.com/htzserv/MControl/releases) · [تغییرات نسخه‌ها](CHANGELOG.md)

</div>

---

<div dir="rtl">

## معرفی کلی

**MControl** یک کنترل‌پلین تک‌فایل (نوشته‌شده با Go و دیتابیس رمزنگاری‌شده SQLite با `AES-256-GCM`) است که روی یک **سرور مستر** نصب می‌شود و تمام سرورهای **ایران (ورودی)** و **خارج (خروجی)** را از یک جا مدیریت می‌کند؛ بدون اینکه روی نودهای تانل نیازی به نصب پنل وب یا دیتابیس باشد.

ترافیک کاربران به‌صورت مستقیم بین سرور ایران و سرور خارج جابه‌جا می‌شود؛ یعنی حتی اگر سرور مستر را ریستارت یا آپدیت کنید، تانل‌های فعال بدون قطعی به کار خود ادامه می‌دهند.

---

## قابلیت‌های کلیدی

- **تانل‌های چندموتوره و ضدقطعی:** پشتیبانی از **Backhaul** (`tcpmux`، `tlsmux`، `tls`، `tcp`، `wsmux`، `wssmux`، `xhttpmux`، `xhttpsmux`، `realitymux`، `grpcmux`، `kcpmux`، `quicmux`، `obfsmux`، `failover`، `udp`)، **Rathole** (نسخه استاتیک `musl` + `rustls` / `Noise` / `WebSocket` با رفع باگ half-close)، **GOST v3** (`tls`، `wss`، `mtls`، `mwss`، `grpc`، `quic`)، **Paqet**، **GRE / IP6GRE / IPIP / VXLAN / WireGuard**، مسیرهای سه‌سروره (`Multi-Hop`)، لود بالانسینگ با Virtual IP و تنظیمات بهینه کرنل در `v1.0.7` (بافرهای متعادل `128 KB / 8 MB`، `GOMEMLIMIT` پویا، ترتیب راه‌اندازی سرور قبل از کلاینت و تشخیص نشت `CLOSE_WAIT`).
- **تانل هوشمند (Smart Tunnel) و بنچمارکر MSmart:** سنجش هم‌زمان پینگ، جیتر، پکت‌لاس و سرعت واقعی بین دو سرور در کمتر از ۶۰ ثانیه و ساخت خودکار بهترین تانل همراه با **Auto-Switch Failover**.
- **هیلر خودکار تانل‌ها (Auto-Healer):** بررسی پیوسته سلامت تانل و باز بودن پورت‌های فوروارد، ریستارت اصولی سرور و کلاینت در زمان اختلال، و جایگزینی خودکار پروتکل بدون تغییر پورت‌های کاربران.
- **مدیریت ناوگان سرورها و جایگزینی فوری IP:** تشخیص خودکار نقش و GeoIP، ارتباط امن و رمزنگاری‌شده با **Peer Agent v4.1 (Veil)** (و پاک‌سازی خودکار پسورد SSH پس از جفت‌سازی)، شناسایی و ایمپورت تانل‌های موجود (`Adopt`) و **جایگزینی آنی IP فیلترشده** (انتقال تانل‌ها، آپدیت رکوردهای A در DNS و همگام‌سازی فایل‌های Storage Box).
- **مانیتورینگ چندنقطه‌ای و هشدارهای تلگرام:** تست `HTTP/HTTPS` (به‌همراه تاریخ انقضای SSL)، پورت `TCP`، `Ping`، `DNS` و سلامت زنده تانل‌ها از سرور مستر، اوتباند یا هر نود دلخواه؛ همراه با اعلان‌های خلاصه و خوانای تلگرام (`🔴`/`🟢`)، **بررسی سریع ۵ ثانیه‌ای برای تشخیص لحظه‌ای وصل‌شدن** و صفحه عمومی `/status` با ۶ تم.
- **مدیریت دامنه‌ها، کلادفلر، آروان‌کلاد و SSL تک‌کلیکی:** مدیریت رکوردهای DNS، فیلدهای پرشدن سریع IP سرور، تغییر خودکار DNS در زمان قطعی (Smart Failover)، هشدار انقضای دامنه و صدور خودکار گواهی **Let's Encrypt** (`DNS-01` / `HTTP-01`) با دانلود فایل `.zip`.
- **ابزارهای عملیات و وب‌اپ کامل موبایل (`PWA`):** اوتباند داخلی **Xray Core** (`127.0.0.1:10808`)، وب‌سرویس ترمینال SSH چندتب و فایل‌منیجر SFTP، **Storage Box** برای نگهداری و ارسال دسته‌ای فایل‌ها، بکاپ کامل و رمزنگاری‌شده، اتصال به API دیتاسنترها (Hetzner، DigitalOcean، Linode)، دسترسی محدود `Viewer / Operator`، تایید دو مرحله‌ای (`2FA`) و وب‌اپ کامل موبایل.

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

تمام نسخه‌های پایدار، بیلدهای Beta و باندل ۶ ساعته هسته‌های استاتیک (`Backhaul`، `Xray Core`، `Rathole`، `Paqet`، `Realm`، `GOST v3`، `jq`، `iperf3`، `Speedtest`، `socat`، `curl` و `unzip`) همراه با فایل چک‌سام `.sha256` به‌صورت خودکار روی میرور داخلی ParsPack S3 قرار می‌گیرند:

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

</div>
