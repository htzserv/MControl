# MControl v1.0.1 — راهنمای جامع نصب و استفاده

**MControl** یک پنل متمرکز، سریع و مستقل (تک‌باینری Go با طراحی **MDesign**) برای مدیریت هم‌زمان سرورهای ایران و خارج، ساخت و مانیتورینگ انواع تانل‌ها، بنچمارک هوشمند **MSmart v2**، مدیریت دامنه‌ها (Cloudflare و ArvanCloud)، پایش آپتایم زیر ۱۰ ثانیه و اپلیکیشن اندروید است.

---

## ۱. پیش‌نیازهای نصب

* سیستم‌عامل لینوکس ۶۴ بیتی: **Ubuntu 20.04 / 22.04 / 24.04** یا **Debian 11 / 12** (معماری `amd64` و `arm64`)
* دسترسی **`root`**
* ابزار `curl` و `systemd`

---

## ۲. دستورات سریع نصب

### نصب نسخه رسمی از GitHub (سرور خارج)
```bash
bash <(curl -fsSL https://github.com/htzserv/MControl/releases/latest/download/install.sh)
```

### نصب نسخه رسمی از میرور ایران (ParsPack — سرور داخل ایران)
```bash
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/install.sh) --mirror
```

### نصب نسخه Beta (از GitHub یا میرور ایران)
```bash
# GitHub (beta-latest)
bash <(curl -fsSL https://github.com/htzserv/MControl/releases/download/beta-latest/install.sh) --beta

# میرور ایران (beta-latest)
bash <(curl -fsSL https://c107328.parspack.net/c107328/MControl/beta-latest/install.sh) --mirror --beta
```

---

## ۳. گزینه‌های خط فرمان اسکریپت نصب (`install.sh`)

| گزینه | توضیح |
| :--- | :--- |
| `--mirror` / `iran` | دریافت فایل‌ها از میرور ایران (ParsPack) |
| `--direct` / `foreign` / `github` | دریافت مستقیم از GitHub Releases |
| `--stable` | نصب نسخه پایدار (فقط پنل) |
| `--full` | نصب نسخه پایدار همراه با باندل کامل موتورها (`Engines Bundle`) |
| `--beta` | نصب آخرین نسخه بتا (`beta-latest`) |
| `--full-beta` | نصب آخرین نسخه بتا همراه با باندل کامل موتورها |
| `--bundle` | دانلود و نصب باندل موتورها بدون نصب مجدد پنل |
| `--wipe` | پاک‌سازی کامل نصب قبلی پیش از نصب تازه |
| `[port]` | تعیین پورت دلخواه پنل (در صورت خالی بودن، پورت تصادفی `20000–54999`) |

---

## ۴. امکانات کلیدی نسخه `v1.0.1`

* **مدیریت سرورها و ویزارد ۳ مرحله‌ای هوشمند:** اسکن خودکار وضعیت باندل‌ها و تانل‌های قبلی در مرحله ۳، نصب از ۰ با نوار پیشرفت زنده، دکمه **Setup** روی کارت هر سرور با دو تب **Install / Uninstall**، **Uninstall All (با حفظ سرور)** و آپدیت دسته‌ای **Fresh Install Engines** (ایران از میرور پارس‌پک، خارج از گیت‌هاب).
* **موتورهای تانل و `Backhaul v1.2.0`:** پشتیبانی کامل از `TCP`، `TLS (uTLS)`، `WS/WSS`، `XHTTP/XHTTPS`، `OBFS`، `REALITY`، `gRPC`، `QUIC (HTTP/3 + Port Hopping)`، `KCP (FEC)`، `UDP`، `Failover` و نسخه‌های **MUX** + `Rathole`، `Paqet`، `Realm`، `GRE`، `IP6GRE`، `GRE 6to4`، `IPIP`، `VXLAN`، `WireGuard` و `Multi-Hop`.
* **بنچمارک هوشمند `MSmart v2`:** معماری Sink-First (TCP + UDP با تأیید حجم دریافتی سمت مقصد)، مقاوم در برابر لینک‌های با پینگ بالا (ایران ⇄ آمریکا/اروپا).
* **مانیتورینگ آپتایم زیر ۱۰ ثانیه:** انتخاب هوشمند سرورهای داخلی و تشخیص خودکار دامنه‌های ست‌شده روی IP سرور، انتخابگر پورت، بازه از **۱ ثانیه** و **۱ تا ۲۰ Retry** با تست مجدد سریع (`≤10s`) هنگام خطا.
* **بابل نوع حساب (`Free / Pro / Admin / Owner`) و تریال ۱۲ ساعته:** نصب‌های جدید به‌صورت خودکار با دوره تست ۱۲ ساعته و تایمر زنده `HH:MM:SS` شروع شده و پس از اتمام به نسخه `Free` تبدیل می‌شوند؛ برای فعال‌سازی نسخه `Pro` کافی است روی بابل کنار آپدیت کلیک کرده و **Authentication Token** را وارد کنید (شناسه `HWID` به‌صورت سخت‌افزاری روی یک دستگاه قفل می‌شود و با بک‌آپ/ریستور منتقل نمی‌گردد).

---

## ۵. مدیریت از ترمینال (`mcontrol`)

```bash
mcontrol
systemctl status mcontrol.service --no-pager
journalctl -u mcontrol.service -n 40 --no-pager
```

## رابط چهارم: Advanced 2 (Material)

در کنار سه رابط قبلی، فایل `web/advanced-2.html` رابط چهارم را اضافه می‌کند. این رابط بر پایه رابط کامل اصلی (نسخه `v1.0.1` با تمامی باگ‌فیکس‌ها) ساخته شده و یک لایه ظاهری Material Design روی آن اعمال می‌کند. حالت انتخاب‌شده با شناسه `advanced_2` ذخیره می‌شود.
