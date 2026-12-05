<div dir="rtl">

# چک‌لیست اجرایی قابلیت‌ها

این صفحه خلاصه مراحل است؛ توضیح کامل، پیش‌نیازها و عیب‌یابی در [راهنمای جامع](./DOCS.fa.md) آمده است.

| قابلیت | مراحل ضروری | تست نهایی |
|---|---|---|
| نصب Master | انتخاب Mirror/GitHub ← Stable/Beta ← پورت ← Setup | `systemctl status mcontrol` و ورود به پنل |
| افزودن Node | Host/Port/User/Auth ← Test ← Save | Probe و Ping |
| Pair Agent | SSH سالم ← Pair ← انتظار نصب ← بررسی وضعیت | Probe مجدد و Agent Online |
| نصب Core | انتخاب Node ← Setup ← انتخاب Engine ← Install | مشاهده Version و Protocol Test |
| ساخت Tunnel | انتخاب دو Node ← Engine/Transport ← IP Mode ← Port/Forward ← Create | Live Ping و تست ترافیک واقعی |
| Smart Tunnel | انتخاب Nodeها ← Candidate ← تعداد تست ← Start | بررسی Loss/RTT و Deploy کنترل‌شده |
| DNS | API Token/Key ← Connect ← Sync ← انتخاب Zone ← Record | Resolve از چند Resolver |
| Monitor | Type/Target ← Interval/Timeout/Retry ← Probe From ← Save | Check Now و دریافت UP/DOWN |
| Terminal | انتخاب Node یا Quick Connect ← Connect | اجرای فرمان بی‌خطر مانند `hostname` |
| SFTP | اتصال SSH ← مسیر Remote ← Upload/Download | بررسی فایل، مالکیت و اندازه |
| Outbound | نصب Xray ← کانفیگ ← Start ← Test ← انتخاب Node | مقایسه Direct و Outbound Ping |
| Telegram | Bot Token/Chat ID/Topic ← Save ← Test | دریافت پیام واقعی |
| Firewall Guard | Scan ← بررسی Allowlist ← Safe Mode ← Apply ← تست نشست دوم ← Confirm | SSH و دسترسی مدیریتی باقی بماند |
| Backup | انتخاب Full/Selective ← Download ← ذخیره خارج Master | Inspect و Restore آزمایشی |
| Update | Backup ← Changelog ← منبع/کانال ← Update | Login، Probe و Tunnel Test |

## عملیات پرریسک

قبل از Clean Uninstall، Full Restore، Firewall Apply، Fleet Exec و عملیات ساخت/حذف Instance در Datacenter، Snapshot و مسیر بازیابی آماده کنید.

</div>
