<div dir="rtl">

# مستندات MControl

نسخه مستندات: `v1.0.3.2`

## شروع سریع

- [راهنمای جامع فارسی](./DOCS.fa.md)
- [Complete English Guide](./DOCS.md)
- [چک‌لیست اجرایی قابلیت‌ها](./FEATURE-CHECKLIST.fa.md)
- [مرجع فنی API](./API-REFERENCE.md)
- [چک‌لیست اجرایی قابلیت‌ها](./FEATURE-CHECKLIST.fa.md)
- [مرجع فنی API](./API-REFERENCE.md)
- [تغییرات نسخه‌ها](../CHANGELOG.md)
- [نسخه پروژه](../VERSION)

## مسیر پیشنهادی یادگیری

۱. ابتدا معماری و پیش‌نیازها را بخوانید.
۲. پنل را روی Master نصب و Setup اولیه را تکمیل کنید.
۳. یک Node آزمایشی اضافه کنید و اتصال SSH را تست کنید.
۴. Coreها و پیش‌نیازها را نصب کنید.
۵. یک Tunnel آزمایشی بسازید و عبور واقعی ترافیک را بررسی کنید.
۶. Monitor، DNS و Telegram را بعد از اطمینان از شبکه فعال کنید.
۷. در پایان Backup/Restore و Firewall Guard را در محیط آزمایشی تمرین کنید.

## مستندات بر اساس بخش

| بخش | موضوعات |
|---|---|
| Overview | منابع Master، ابزارهای محلی، تنظیم چیدمان |
| Servers | افزودن Node، SSH، Peer Agent، Probe، Ping، Replace |
| Engines | نصب Core، Prerequisites، Bundle، Cache، Uninstall |
| Tunnels | Engine، Transport، IP Mode، Port Check، عملیات Tunnel |
| Smart Tunnel | MSmart، Benchmark، Auto-Switch، Watchdog |
| DNS | Cloudflare، ArvanCloud، رکوردها، Auto-Sync، Failover |
| Monitor | HTTP/TCP/Ping/DNS/Tunnel، Incident، Auto-Heal، Status Page |
| Terminal | SSH، Snippets، Profiles، Split، SFTP، S2S Copy |
| Operations | Outbound، Telegram، Scheduler، Fleet Exec، Audit |
| Security | TLS، 2FA، Firewall Guard، Host Key، API Tokens |
| Maintenance | Backup، Restore، Update، Cache، Troubleshooting |
| Developer | Go، Agent، Android، ساختار Repository |

## هشدار عملیات حساس

قبل از `Clean Uninstall`، `Firewall Guard`، `Restore`، `Fleet Exec` یا عملیات Datacenter از داده‌ها بکاپ بگیرید و مسیر دسترسی جایگزین داشته باشید.

</div>
