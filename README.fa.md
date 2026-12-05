<div dir="rtl" align="center">

# MControl — ام‌کنترل

**پنل یکپارچه مدیریت سرورها، تانل‌های چندموتوره و DNS (کلودفلر و آروان‌کلود)**  
*طراحی‌شده با زبان طراحی MDesign • بک‌اند Go • وب‌اپلیکیشن PWA • اپلیکیشن اندروید*

[![Version](https://img.shields.io/badge/version-v1.0.3.2-2563eb?style=for-the-badge)](./VERSION)
[![Go](https://img.shields.io/badge/Go-1.22+-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev)
[![PWA](https://img.shields.io/badge/PWA-Ready-10b981?style=for-the-badge)](./web/manifest.json)
[![Android](https://img.shields.io/badge/Android-APK-3DDC84?style=for-the-badge&logo=android&logoColor=white)](./app)

[English README](./README.md) • [مستندات کامل فارسی](./docs/DOCS.fa.md) • [Full Documentation (EN)](./docs/DOCS.md) • [تغییرات نسخه‌ها](./CHANGELOG.md)

</div>

---

<div dir="rtl">

## معرفی

**MControl** یک پنل مدیریتی سریع و خودمیزبان (Self-Hosted) برای مدیریت ناوگان سرورهای لینوکسی، ساخت و پایش تانل‌های پایدار بین سرورهای ایران و خارج، مدیریت خودکار دامنه‌ها روی **Cloudflare** و **ArvanCloud** و اتصال سریع ترمینال است.

## امکانات کلیدی نسخه `v1.0.3.2`

| بخش | قابلیت‌ها |
| :--- | :--- |
| **مدیریت تانل چندموتوره** | پشتیبانی از **Backhaul** (عادی و MUX با رنگ متمایز آبی)، **Rathole**، **Xray Core**، **Paqet** و **Realm**. پشتیبانی کامل از IPv4، IPv6 و تانل‌های ترکیبی `IPv6 ⇄ IPv4` و `IPv4 ⇄ IPv6` با بج مجزای هر سمت. |
| **چک زنده تداخل پورت** | بررسی هم‌زمان دیتابیس و `ss -tulnp` روی سرور ایران هنگام ساخت، ویرایش و استارت تانل برای جلوگیری از تداخل پورت (`409 Conflict`). |
| **نصب دانه‌دانه و خطاپذیر موتورها** | نصب مستقل تک‌تک باینری‌ها با بررسی هدر واقعی ELF و تست اجرا (`126/127`)، فالبک فوری به کش سرور مستر، نمایش درصد و مرحله زنده روی آیکون `ⓘ`، دکمه **Fresh Install** (حفظ و ری‌استارت خودکار تانل‌های فعال) و **Clean Uninstall**. |
| **جایگزینی زنده سرور (Server Replace)** | تغییر آی‌پی سرور در پنجره ویرایش همراه با بازسازی خودکار همه تانل‌ها و جایگزینی خودکار رکوردهای `A`/`AAAA` در کلودفلر و آروان‌کلود با مدال زنده قابل مینیمایز به گوشه پایین راست. |
| **مدیریت دامنه‌ها (DNS)** | ثبت آنی ساب‌دامین و رکورد روی Cloudflare و ArvanCloud، سینک خودکار مستقل برای هر ارائه‌دهنده، تفکیک ۳ خطی دامنه‌ها (`All Domains` / `Cloudflare` / `ArvanCloud`) و راهنمای مستقیم دریافت API. |
| **ترمینال سریع (سبک Termius)** | اتصال سریع با دکمه `+` (`user@ip:port`) برای سرورهای جدید و ذخیره‌شده همراه با مدیریت پروفایل‌های SSH. |
| **رابط کاربری MDesign** | سه رابط `Advanced v2`، `Classic` و `Simple PWA`؛ ۴ حالت ناوبری منتخب (`Island dock`، `Floating glass bar`، `Floating top`، `Floating left`)، ذخیره دائمی تم پس از آپدیت و فشرده‌سازی هوشمند نوار بالا برای بیش از ۵ تب. |

## نصب سریع روی سرور مستر

</div>

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/htzserv/MControl/main/install.sh)
```

<div dir="rtl">

پس از پایان نصب، آدرس پنل و اطلاعات ورود در ترمینال نمایش داده می‌شود.

## مستندات تکمیلی

- [مستندات جامع فنی و کاربری (فارسی)](./docs/DOCS.fa.md)
- [Technical & User Documentation (English)](./docs/DOCS.md)

</div>

## راهنمای کامل

برای آموزش مرحله‌به‌مرحله تمام بخش‌ها و قابلیت‌ها، از [فهرست مستندات فارسی](./docs/README.fa.md) شروع کنید. [راهنمای جامع فارسی](./docs/DOCS.fa.md) و [نسخه انگلیسی](./docs/DOCS.md) نیز در دسترس‌اند.
