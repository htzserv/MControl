/* ═══════════════════════════════════════════════════════════════════════════
   MControl Documentation Portal — Interactive UI, Search, Tabs, TOC & Router
   ═══════════════════════════════════════════════════════════════════════════ */
(function () {
  'use strict';

  /* ── 1. MControl In-Panel Help (#/<slug>) Compatibility Router ─────────── */
  function handlePanelHelpHash() {
    var h = window.location.hash || '';
    if (h.indexOf('#/') !== 0) return;
    var slug = h.slice(2).split('?')[0].replace(/^\/+|\/+$/g, '').toLowerCase();
    var routes = {
      'intro': 'index.html',
      'overview': 'index.html',
      'mirrors': 'index.html#mirrors',
      'install': 'index.html#installation',
      'servers': 'servers.html',
      'tunnels': 'tunnels.html',
      'monitor': 'monitoring.html',
      'monitoring': 'monitoring.html',
      'domains': 'domains.html',
      'cf': 'domains.html',
      'ssl': 'domains.html#ssl-certificates',
      'outbound': 'operations.html#outbound',
      'storage-terminal': 'operations.html#terminal-sftp',
      'terminal': 'operations.html#terminal-sftp',
      'storage-box': 'operations.html#storage-box',
      'telegram-ops': 'operations.html#backups-telegram',
      'datacenter-pro': 'operations.html#scheduled-ops',
      'backup-settings': 'troubleshooting.html#security-hardening',
      'cli': 'troubleshooting.html#cli-reference',
      'troubleshooting': 'troubleshooting.html#runbook'
    };
    var target = routes[slug] || 'index.html';
    var currentFile = (window.location.pathname.split('/').pop() || 'index.html').toLowerCase();
    var parts = target.split('#');
    var destFile = parts[0];
    var destAnchor = parts[1] ? '#' + parts[1] : '';
    if (currentFile === destFile) {
      if (destAnchor) {
        window.location.hash = destAnchor;
      } else {
        history.replaceState(null, '', window.location.pathname);
      }
    } else {
      window.location.replace(destFile + destAnchor);
    }
  }
  handlePanelHelpHash();
  window.addEventListener('hashchange', handlePanelHelpHash);

  /* ── 2. Built-in Full-Text Search Index (Works offline & on file:// too!) ─ */
  var isFa = (document.documentElement.lang === 'fa' || document.documentElement.dir === 'rtl');

  var SEARCH_INDEX_EN = [
    { page: 'Overview & Mirrors', url: 'index.html', title: 'MControl Architecture & Core Capabilities', desc: 'Single-binary Go control plane for Iran and Foreign nodes, multi-engine tunnels, Cloud DNS, SSL, and uptime monitoring.' },
    { page: 'Overview & Mirrors', url: 'index.html#installation', title: 'Quick Installation & CLI Installer Flags', desc: 'Install Stable, Rolling Beta, or Full Static Engines Bundle (--direct, --mirror, --stable, --beta, --full, --wipe).' },
    { page: 'Overview & Mirrors', url: 'index.html#mirrors', title: 'Iran Mirror Infrastructure & Official Mirror Links', desc: 'ParsPack S3 domestic mirror URLs (c107328.parspack.net), beta-latest mirror, static bundle cache, SHA-256 verification, and custom mirror overrides.' },
    { page: 'Overview & Mirrors', url: 'index.html#release-channels', title: 'Release Channels: Stable, Rolling Beta & Engines Bundle', desc: 'Compare production Stable releases, Rolling Beta builds, and the 6-hourly synced Static Engines Bundle.' },

    { page: 'Servers & Fleet', url: 'servers.html', title: 'Server Roles, GeoIP Auto-Detection & Fleet Organization', desc: 'How Iran (Entry) and Foreign (Exit) roles, country flags, custom server tags, and monthly Bandwidth Quota Guard work.' },
    { page: 'Servers & Fleet', url: 'servers.html#adding-a-server', title: 'Adding a Server (3-Step Provisioning Wizard)', desc: 'Step-by-step guide: IPv4 & auto-IPv6 detection, Direct vs Master Outbound route, SSH credentials/profiles, and 0-to-100 static bundle setup.' },
    { page: 'Servers & Fleet', url: 'servers.html#peer-agent', title: 'MControl Peer Agent v4.1 (Veil) & SSH Host-Key Pinning', desc: 'Pinned TLS + stream-cipher telemetry channel, automatic SSH password wipe after pairing, and Rebuilt / Fingerprint recovery.' },
    { page: 'Servers & Fleet', url: 'servers.html#engines-and-cores', title: 'Managing 6/6 Engines, Cores & Static Prerequisites', desc: 'Inspect, update, or fresh-reinstall Backhaul, EZTunnel, WatTunnel, Xray Core, Rathole, Paqet, jq, iperf3, Speedtest, and socat.' },
    { page: 'Servers & Fleet', url: 'servers.html#adopt-tunnels', title: 'Auto-Adopting Existing MControl Tunnels & Peers', desc: 'Scan existing systemd tunnel units on any server and import tunnels plus missing peer nodes in one click.' },
    { page: 'Servers & Fleet', url: 'servers.html#live-replace', title: 'Instant Live Server IP Replacement & Disaster Recovery', desc: 'Stage-1 active-engine fast boot, scoped A-record DNS swap, automatic Storage Box file sync, and tunnel rebuilds in seconds.' },

    { page: 'Tunnels & Engines', url: 'tunnels.html', title: 'Supported Tunnel Engines Ranked for Iran Routes', desc: 'Backhaul MUX/Direct, EZTunnel (Parallax+FEC/DTLS/SRTP), WatTunnel v4.6.4 (16 carriers), Rathole (musl + rustls/Noise), unified GRE (IPv4/6to4/IPv6), Paqet, WireGuard, and VXLAN.' },
    { page: 'Tunnels & Engines', url: 'tunnels.html#smart-tunnel', title: 'Smart Tunnel (✦ SMART <60s Auto-Optimizer)', desc: 'Automated bidirectional IPv4/IPv6 preflight + real-traffic benchmark that deploys the top protocol with Auto-Switch Failover.' },
    { page: 'Tunnels & Engines', url: 'tunnels.html#creating-a-tunnel', title: 'Creating a Tunnel Manually (4-Step Wizard)', desc: 'Configure Entry & Exit nodes, v4/v6/v64/v46 stacks, transport tuning, 3x-ui/Marzban port sync, and deploy to both servers.' },
    { page: 'Tunnels & Engines', url: 'tunnels.html#virtual-ips', title: 'Multi-Range Virtual IPs (vIP) & Load Balancing', desc: 'Generate up to 64 random /30 vIP pairs across 10.x, 172.16-31.x, and 192.168.x with Port Split, Round-Robin, Random, or Lowest Ping.' },
    { page: 'Tunnels & Engines', url: 'tunnels.html#msmart-benchmark', title: 'MSmart Protocol Benchmarker & 2-Phase Ping → Speed Test', desc: 'Test multiple protocols simultaneously with real TCP/UDP traffic and live re-ranking (Balanced, Max Speed, Low Ping).' },
    { page: 'Tunnels & Engines', url: 'tunnels.html#auto-healer', title: 'Smart Tunnel Auto-Healer (🛡️) & 60s Commit-Confirmed Edit', desc: 'Automatic Foreign-first tunnel recovery, scheduled periodic restarts (3h/6h/12h/24h), and safe live editing with auto-rollback.' },

    { page: 'Monitoring & Alerts', url: 'monitoring.html', title: 'Fleet Radar, MLocal Master Telemetry & 24h/7d History', desc: 'Real-time CPU, RAM, disk, network throughput, 5-minute SQLite historical charts, Speedtest, Kernel Tweak, and Clean RAM.' },
    { page: 'Monitoring & Alerts', url: 'monitoring.html#adding-monitors', title: 'Adding Uptime Monitors & One-Click Tunnel Import', desc: 'Create HTTP/HTTPS (+ SSL expiry), TCP Port, ICMP Ping, DNS Record, and Tunnel Live Health monitors with multi-point probing.' },
    { page: 'Monitoring & Alerts', url: 'monitoring.html#multi-point-probing', title: 'Multi-Point Probe Origins & Auto-Heal Actions', desc: 'Run uptime checks from Master Direct, Master Outbound (Xray), or remotely from any managed Iran or Foreign node.' },
    { page: 'Monitoring & Alerts', url: 'monitoring.html#telegram-and-status', title: 'Dedicated Uptime Telegram Bot & Public /status Page', desc: 'Independent Telegram bot with Forum Topic ID support, repeat DOWN alerts, SSL warnings, and 6-theme login-free /status page.' },

    { page: 'Domains, DNS & SSL', url: 'domains.html', title: 'Connecting Cloudflare & ArvanCloud DNS Providers', desc: 'Configure Cloudflare Scoped API Tokens / Global Keys and ArvanCloud Machine User API keys with encrypted storage and Auto-Sync.' },
    { page: 'Domains, DNS & SSL', url: 'domains.html#adding-records', title: 'Adding, Filtering & Bulk-Managing DNS Records', desc: 'Create A, AAAA, CNAME, and TXT records with Quick-Fill Server IPs, Matched Server badges, Proxy toggles, and Edge IP Scanner.' },
    { page: 'Domains, DNS & SSL', url: 'domains.html#failover-and-expiry', title: 'Smart DNS Auto-Failover & RDAP/WHOIS Domain Expiry', desc: 'Automatic Primary-to-Backup server DNS failover on outage, failback on recovery, and 60d/30d domain expiration alerts.' },
    { page: 'Domains, DNS & SSL', url: 'domains.html#ssl-certificates', title: 'One-Click Master SSL Certificate Issuance (Get SSL .zip)', desc: 'Issue Let\'s Encrypt certificates via DNS-01 (Cloudflare/Arvan API) or HTTP-01 with Outbound fallback and instant .zip download.' },

    { page: 'Operations & Tools', url: 'operations.html#outbound', title: 'Master Outbound Proxy (Xray Core 127.0.0.1:10808)', desc: 'Import subscriptions or proxy links with leastPing load balancing to route GitHub, Telegram, Foreign SSH, Cloudflare, and ACME.' },
    { page: 'Operations & Tools', url: 'operations.html#terminal-sftp', title: 'Termius-Style Web Terminal, Split Broadcast & SFTP', desc: 'Multi-tab WebSocket PTY, Quick-Connect saved IPs, side-by-side split terminal with broadcast input, Snippets, and root / SFTP.' },
    { page: 'Operations & Tools', url: 'operations.html#storage-box', title: 'Master Storage Box (File & Recursive Folder Vault)', desc: 'Upload files or folders once, push to multiple servers in one click, and automatically copy files to replacement server IPs.' },
    { page: 'Operations & Tools', url: 'operations.html#backups-telegram', title: 'Modular Encrypted Backups, Restore & Telegram Automation', desc: 'Selective or full AES-256-GCM backups including Panel TLS & Storage Box, cross-server restore, and scheduled Telegram backups.' },

    { page: 'Security, CLI & Fixes', url: 'troubleshooting.html#security-hardening', title: 'Panel Security Hardening, RBAC & AES-256-GCM Encryption', desc: 'Secret Web Path, Strict Listen Domain, Panel HTTPS TLS, TOTP 2FA, Viewer/Operator accounts, and Audit Log.' },
    { page: 'Security, CLI & Fixes', url: 'troubleshooting.html#cli-reference', title: 'mcontrol SSH CLI Menu Reference (14 Built-in Actions)', desc: 'Manage service state, port, secret web path, 2FA/HTTPS emergency reset, zero-dependency bcrypt password reset, and updates.' },
    { page: 'Security, CLI & Fixes', url: 'troubleshooting.html#runbook', title: 'Troubleshooting Runbook & Common Fixes', desc: 'Resolve HOST KEY CHANGED, DISCONNECTED tunnels, blocked Iran Master connections, missing binaries, and panel lockouts.' }
  ];

  var SEARCH_INDEX_FA = [
    { page: 'معرفی و میرورها', url: 'index.html', title: 'معماری MControl و قابلیت‌های اصلی', desc: 'کنترل‌پلین تک‌فایل Go برای سرورهای ایران و خارج، تانل‌های چندموتوره، Cloud DNS، گواهی SSL و مانیتورینگ آپتایم.' },
    { page: 'معرفی و میرورها', url: 'index.html#installation', title: 'نصب سریع و سوئیچ‌های اسکریپت نصب', desc: 'نصب نسخه Stable، Rolling Beta یا باندل کامل هسته‌ها (--direct, --mirror, --stable, --beta, --full, --wipe).' },
    { page: 'معرفی و میرورها', url: 'index.html#mirrors', title: 'زیرساخت میرور ایران و لینک‌های ParsPack S3', desc: 'لینک‌های مستقیم میرور داخلی c107328.parspack.net، میرور بتا، باندل ۶ ساعته هسته‌ها و بررسی SHA-256.' },
    { page: 'معرفی و میرورها', url: 'index.html#release-channels', title: 'کانال‌های انتشار: Stable، Beta و Bundle', desc: 'مقایسه نسخه پایدار، نسخه بتا و باندل آفلاین هسته‌های استاتیک.' },

    { page: 'سرورها و ناوگان', url: 'servers.html', title: 'نقش سرورها، تشخیص GeoIP و گروه‌بندی ناوگان', desc: 'تنظیم نقش ایران و خارج، نمایش پرچم کشور، برچسب‌های دلخواه و محدودیت مصرف ماهانه (Quota Guard).' },
    { page: 'سرورها و ناوگان', url: 'servers.html#adding-a-server', title: 'افزودن سرور (مراحل ثبت و نصب پیش‌نیازها)', desc: 'تشخیص خودکار IPv4 و IPv6، انتخاب مسیر مستقیم یا اوتباند مستر و نصب ۰ تا ۱۰۰ هسته‌های تانل.' },
    { page: 'سرورها و ناوگان', url: 'servers.html#peer-agent', title: 'Peer Agent v4.1 (Veil) و امنیت کلید SSH', desc: 'کانال امن TLS، پاک‌سازی خودکار پسورد SSH بعد از جفت‌سازی و بازیابی خطای HOST KEY CHANGED.' },
    { page: 'سرورها و ناوگان', url: 'servers.html#engines-and-cores', title: 'مدیریت ۶ هسته اصلی و ابزارهای پیش‌نیاز', desc: 'نصب، آپدیت و عیب‌یابی Backhaul، EZTunnel، WatTunnel، Xray Core، Rathole، Paqet، jq، iperf3، Speedtest و socat.' },
    { page: 'سرورها و ناوگان', url: 'servers.html#adopt-tunnels', title: 'ایمپورت خودکار تانل‌ها و سرورهای قبلی (Adopt)', desc: 'اسکن سرویس‌های systemd موجود روی سرور و وارد کردن تانل‌ها و نودهای همتا با یک کلیک.' },
    { page: 'سرورها و ناوگان', url: 'servers.html#live-replace', title: 'جایگزینی آنی IP سرور و بازیابی در قطعی', desc: 'انتقال تانل‌ها، آپدیت هوشمند رکوردهای A در DNS و کپی خودکار فایل‌های Storage Box روی سرور جدید.' },

    { page: 'تانل‌ها و موتورها', url: 'tunnels.html', title: 'موتورهای تانل و مقایسه پروتکل‌ها در مسیر ایران', desc: 'Backhaul MUX/Direct، EZTunnel (Parallax+FEC/DTLS/SRTP)، WatTunnel v4.6.4 (۱۶ ترنسپورت)، Rathole (rustls/Noise)، GRE یکپارچه، Paqet، WireGuard و VXLAN.' },
    { page: 'تانل‌ها و ناوگان', url: 'tunnels.html#smart-tunnel', title: 'تانل هوشمند (Smart Tunnel) زیر ۶۰ ثانیه', desc: 'بنچمارک هم‌زمان دوطرفه IPv4/IPv6 و ساخت خودکار سریع‌ترین تانل همراه با تعویض خودکار در قطعی.' },
    { page: 'تانل‌ها و ناوگان', url: 'tunnels.html#creating-a-tunnel', title: 'ساخت دستی تانل (مراحل تنظیم و اجرا)', desc: 'انتخاب نود مبدا و مقصد، حالت IP، پورت‌های فوروارد، همگام‌سازی با 3x-ui/Marzban و مسیرهای چندهاپ.' },
    { page: 'تانل‌ها و ناوگان', url: 'tunnels.html#virtual-ips', title: 'آی‌پی‌های مجازی چندبازه (vIP) و لود بالانسینگ', desc: 'تولید جفت‌آی‌پی‌های /30 در بازه‌های 10.x و 172.16.x با روش‌های تقسیم پورت، Round-Robin و کمترین پینگ.' },
    { page: 'تانل‌ها و ناوگان', url: 'tunnels.html#msmart-benchmark', title: 'بنچمارکر MSmart و تست واقعی ترافیک', desc: 'تست هم‌زمان چندین پروتکل با ترافیک واقعی TCP/UDP و رتبه‌بندی بر اساس سرعت، تعادل یا پینگ.' },
    { page: 'تانل‌ها و ناوگان', url: 'tunnels.html#auto-healer', title: 'هیلر خودکار (Auto-Healer) و ویرایش امن ۶۰ ثانیه‌ای', desc: 'ریستارت با ترتیب سرور-اول، تشخیص نشت CLOSE_WAIT، بازگشت خودکار و اسکجول ریستارت دوره‌ای.' },

    { page: 'مانیتورینگ و هشدارها', url: 'monitoring.html', title: 'رادار ناوگان، وضعیت زنده مستر و نمودارهای ۷ روزه', desc: 'پایش CPU، رم، دیسک، سرعت شبکه، تاریخچه ۵ دقیقه‌ای، تست سرعت، بهینه‌سازی BBR و پاک‌سازی کش رم.' },
    { page: 'مانیتورینگ و هشدارها', url: 'monitoring.html#adding-monitors', title: 'ساخت مانیتور آپتایم و ایمپورت از سرورها و تانل‌ها', desc: 'بررسی HTTP/HTTPS (همراه با انقضای SSL)، پورت TCP، Ping، DNS و سلامت تانل‌ها با ایمپورت گروهی.' },
    { page: 'مانیتورینگ و هشدارها', url: 'monitoring.html#multi-point-probing', title: 'مبداهای چندگانه تست و تشخیص سریع ۵ ثانیه‌ای', desc: 'تست از مستر مستقیم، اوتباند یا سرورهای راه دور؛ به‌همراه بررسی ۵ ثانیه‌ای پس از قطعی برای تشخیص آنی وصل‌شدن.' },
    { page: 'مانیتورینگ و هشدارها', url: 'monitoring.html#telegram-and-status', title: 'ربات تلگرام آپتایم و صفحه عمومی وضعیت (/status)', desc: 'پیام‌های جمع‌وجور UP/DOWN در تلگرام با پشتیبانی از تاپیک‌ها و صفحه وضعیت عمومی با ۶ تم.' },

    { page: 'دامنه‌ها، DNS و SSL', url: 'domains.html', title: 'اتصال کلادفلر و آروان‌کلاد', desc: 'ثبت API Token کلادفلر و کلید آروان‌کلاد با ذخیره‌سازی رمزنگاری‌شده و همگام‌سازی خودکار.' },
    { page: 'دامنه‌ها، DNS و SSL', url: 'domains.html#adding-records', title: 'افزودن، فیلتر و مدیریت گروهی رکوردهای DNS', desc: 'ساخت رکوردهای A، AAAA، CNAME و TXT، پرکردن سریع IP سرورها و اسکن Edge IP.' },
    { page: 'دامنه‌ها، DNS و SSL', url: 'domains.html#failover-and-expiry', title: 'تغییر خودکار DNS در قطعی و ردیابی انقضای دامنه', desc: 'جایگزینی خودکار IP سرور اصلی با بکاپ هنگام داون‌شدن و هشدارهای ۳۰ و ۶۰ روزه انقضای دامنه.' },
    { page: 'دامنه‌ها، DNS و SSL', url: 'domains.html#ssl-certificates', title: 'صدور تک‌کلیکی گواهی SSL (دانلود ZIP)', desc: 'دریافت گواهی Let\'s Encrypt از طریق DNS-01 (کلادفلر/آروان) یا HTTP-01 و دانلود مستقیم فایل ZIP.' },

    { page: 'ابزارها و عملیات', url: 'operations.html#outbound', title: 'اوتباند مستر (Xray Core 127.0.0.1:10808)', desc: 'وارد کردن کانفیگ یا سابسکریپشن با انتخاب کمترین پینگ برای دسترسی به گیت‌هاب، تلگرام، سرورهای خارج و SSL.' },
    { page: 'ابزارها و عملیات', url: 'operations.html#terminal-sftp', title: 'ترمینال تحت وب، اجرای دسته‌ای و فایل‌منیجر SFTP', desc: 'ترمینال چندتب WebSocket، اجرای هم‌زمان روی چند سرور (Fleet Exec)، اسنیپت‌ها و مدیریت فایل SFTP.' },
    { page: 'ابزارها و عملیات', url: 'operations.html#storage-box', title: 'Storage Box مستر و ارسال دسته‌ای فایل', desc: 'آپلود یک‌بار فایل‌ها و پوشه‌ها، ارسال به چند سرور با یک کلیک و انتقال خودکار هنگام تعویض IP.' },
    { page: 'ابزارها و عملیات', url: 'operations.html#backups-telegram', title: 'بکاپ کامل رمزنگاری‌شده، ریستور و ربات تلگرام', desc: 'بکاپ انتخابی یا کامل AES-256-GCM شامل کلیدها، گواهی TLS و فایل‌ها؛ همراه با بکاپ زمان‌بندی‌شده به تلگرام.' },

    { page: 'امنیت، CLI و عیب‌یابی', url: 'troubleshooting.html#security-hardening', title: 'سخت‌سازی امنیتی پنل، RBAC و رمزنگاری', desc: 'مسیر مخفی وب، محدودیت دامنه، HTTPS پنل، 2FA، حساب‌های Viewer/Operator، وب‌اپ PWA و Audit Log.' },
    { page: 'امنیت، CLI و عیب‌یابی', url: 'troubleshooting.html#cli-reference', title: 'راهنمای منوی ۱۴ گزینه‌ای CLI در SSH (mcontrol)', desc: 'مدیریت سرویس، تغییر پورت و مسیر مخفی، ریست اضطراری 2FA/HTTPS، تغییر رمز عبور و آپدیت.' },
    { page: 'امنیت، CLI و عیب‌یابی', url: 'troubleshooting.html#runbook', title: 'عیب‌یابی خطاهای متداول و راه‌حل‌ها', desc: 'رفع خطای HOST KEY CHANGED، قطعی تانل، محدودیت مستر ایران، باینری‌های ناقص و قفل‌شدن پنل.' }
  ];

  var SEARCH_INDEX = isFa ? SEARCH_INDEX_FA : SEARCH_INDEX_EN;

  /* ── 3. Theme Toggle ───────────────────────────────────────────────────── */
  var themeBtn = document.getElementById('theme-toggle');
  if (themeBtn) {
    themeBtn.addEventListener('click', function () {
      var cur = document.documentElement.getAttribute('data-theme');
      var next = cur === 'light' ? 'dark' : 'light';
      if (next === 'light') {
        document.documentElement.setAttribute('data-theme', 'light');
      } else {
        document.documentElement.removeAttribute('data-theme');
      }
      try { localStorage.setItem('mc_docs_theme', next); } catch (e) {}
    });
  }

  /* ── 4. Mobile Sidebar Drawer ──────────────────────────────────────────── */
  var menuBtn = document.getElementById('menu-toggle');
  var sidebar = document.getElementById('sidebar');
  var backdrop = document.getElementById('backdrop');
  function closeDrawer() {
    if (sidebar) sidebar.classList.remove('open');
    if (backdrop) backdrop.hidden = true;
  }
  if (menuBtn && sidebar) {
    menuBtn.addEventListener('click', function () {
      var open = sidebar.classList.toggle('open');
      if (backdrop) backdrop.hidden = !open;
    });
  }
  if (backdrop) backdrop.addEventListener('click', closeDrawer);

  /* ── 5. Interactive Tabbed Code Blocks ─────────────────────────────────── */
  document.querySelectorAll('.code-tabs').forEach(function (group) {
    var tabs = group.querySelectorAll('.code-tab');
    var panes = group.querySelectorAll('.code-pane');
    tabs.forEach(function (tab, idx) {
      tab.addEventListener('click', function () {
        tabs.forEach(function (t) { t.classList.remove('active'); });
        panes.forEach(function (p) { p.classList.remove('active'); });
        tab.classList.add('active');
        if (panes[idx]) panes[idx].classList.add('active');
      });
    });
  });

  /* ── 6. One-Click Copy for <pre> Blocks & Inline Mirror URLs ───────────── */
  function copyText(text, btn, defaultLabel) {
    if (!navigator.clipboard) {
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand('copy'); } catch (e) {}
      document.body.removeChild(ta);
    } else {
      navigator.clipboard.writeText(text);
    }
    btn.textContent = isFa ? 'کپی شد ✓' : 'Copied ✓';
    btn.classList.add('copied');
    setTimeout(function () {
      btn.textContent = defaultLabel;
      btn.classList.remove('copied');
    }, 1600);
  }

  var copyDef = isFa ? 'کپی' : 'Copy';
  document.querySelectorAll('pre').forEach(function (pre) {
    if (pre.querySelector('.copy-btn')) return;
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'copy-btn';
    btn.textContent = copyDef;
    btn.addEventListener('click', function () {
      var code = pre.querySelector('code');
      var raw = (code ? code.textContent : pre.textContent) || '';
      copyText(raw.trim(), btn, copyDef);
    });
    pre.appendChild(btn);
  });

  document.querySelectorAll('[data-copy]').forEach(function (btn) {
    var orig = btn.textContent || 'Copy';
    btn.addEventListener('click', function () {
      copyText(btn.getAttribute('data-copy') || '', btn, orig);
    });
  });

  /* ── 7. Auto Heading Anchors + Right-Hand TOC + ScrollSpy ──────────────── */
  var tocHost = document.getElementById('toc-list');
  var headings = Array.prototype.slice.call(document.querySelectorAll('.doc-main h2[id], .doc-main h3[id]'));
  var headingLabels = headings.map(function (h) {
    return h.textContent.trim();
  });
  headings.forEach(function (h) {
    var a = document.createElement('a');
    a.href = '#' + h.id;
    a.className = 'anchor-link';
    a.setAttribute('aria-label', 'Anchor link');
    a.textContent = '#';
    h.appendChild(a);
  });

  if (tocHost && headings.length > 0) {
    var ul = document.createElement('ul');
    var tocLinks = [];
    headings.forEach(function (h, idx) {
      var li = document.createElement('li');
      var link = document.createElement('a');
      link.href = '#' + h.id;
      link.textContent = headingLabels[idx];
      if (h.tagName === 'H3') link.className = 'toc-h3';
      li.appendChild(link);
      ul.appendChild(li);
      tocLinks.push({ id: h.id, el: h, link: link });
    });
    tocHost.innerHTML = '';
    tocHost.appendChild(ul);

    function updateScrollSpy() {
      var scrollY = window.scrollY + 100;
      var active = tocLinks[0];
      for (var i = 0; i < tocLinks.length; i++) {
        if (tocLinks[i].el.offsetTop <= scrollY) {
          active = tocLinks[i];
        }
      }
      tocLinks.forEach(function (item) {
        item.link.classList.toggle('active', item === active);
      });
    }
    window.addEventListener('scroll', updateScrollSpy, { passive: true });
    updateScrollSpy();
  }

  /* ── 8. Command-Palette Search Modal (Ctrl+K / /) ──────────────────────── */
  var searchModal = document.getElementById('search-modal');
  var searchInput = document.getElementById('search-input');
  var searchResults = document.getElementById('search-results');
  var searchTrigger = document.getElementById('search-open');
  var searchClose = document.getElementById('search-close');
  var focusIdx = 0;

  function escHtml(s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function highlight(text, terms) {
    var safe = escHtml(text);
    terms.forEach(function (t) {
      if (!t) return;
      var re = new RegExp('(' + t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + ')', 'ig');
      safe = safe.replace(re, '<mark>$1</mark>');
    });
    return safe;
  }

  function renderSearch(query) {
    if (!searchResults) return;
    var q = (query || '').trim().toLowerCase();
    var terms = q ? q.split(/\s+/).filter(Boolean) : [];
    var matches = SEARCH_INDEX.filter(function (item) {
      if (!terms.length) return true;
      var hay = (item.page + ' ' + item.title + ' ' + item.desc).toLowerCase();
      return terms.every(function (t) { return hay.indexOf(t) !== -1; });
    }).slice(0, 14);

    focusIdx = 0;
    if (!matches.length) {
      searchResults.innerHTML = '<div class="search-empty">' +
        (isFa ? ('نتیجه‌ای برای «' + escHtml(query) + '» پیدا نشد.') : ('No matching documentation topics found for "' + escHtml(query) + '".')) +
        '</div>';
      return;
    }

    searchResults.innerHTML = matches.map(function (m, i) {
      return '<a class="search-hit' + (i === 0 ? ' focused' : '') + '" href="' + escHtml(m.url) + '">' +
        '<div class="search-hit-top">' +
          '<span class="search-hit-title">' + highlight(m.title, terms) + '</span>' +
          '<span class="search-hit-page">' + escHtml(m.page) + '</span>' +
        '</div>' +
        '<div class="search-hit-desc">' + highlight(m.desc, terms) + '</div>' +
      '</a>';
    }).join('');

    searchResults.querySelectorAll('.search-hit').forEach(function (el) {
      el.addEventListener('click', function () {
        closeSearch();
      });
    });
  }

  function openSearch() {
    if (!searchModal) return;
    searchModal.classList.add('open');
    renderSearch(searchInput ? searchInput.value : '');
    if (searchInput) {
      setTimeout(function () { searchInput.focus(); searchInput.select(); }, 20);
    }
  }

  function closeSearch() {
    if (searchModal) searchModal.classList.remove('open');
  }

  if (searchTrigger) searchTrigger.addEventListener('click', openSearch);
  if (searchClose) searchClose.addEventListener('click', closeSearch);
  if (searchModal) {
    searchModal.addEventListener('click', function (e) {
      if (e.target === searchModal) closeSearch();
    });
  }
  if (searchInput) {
    searchInput.addEventListener('input', function () {
      renderSearch(searchInput.value);
    });
    searchInput.addEventListener('keydown', function (e) {
      var hits = searchResults ? searchResults.querySelectorAll('.search-hit') : [];
      if (!hits.length) return;
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        hits[focusIdx].classList.remove('focused');
        focusIdx = (focusIdx + 1) % hits.length;
        hits[focusIdx].classList.add('focused');
        hits[focusIdx].scrollIntoView({ block: 'nearest' });
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        hits[focusIdx].classList.remove('focused');
        focusIdx = (focusIdx - 1 + hits.length) % hits.length;
        hits[focusIdx].classList.add('focused');
        hits[focusIdx].scrollIntoView({ block: 'nearest' });
      } else if (e.key === 'Enter') {
        e.preventDefault();
        if (hits[focusIdx]) {
          window.location.href = hits[focusIdx].getAttribute('href');
          closeSearch();
        }
      }
    });
  }

  document.addEventListener('keydown', function (e) {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (searchModal && searchModal.classList.contains('open')) closeSearch();
      else openSearch();
    } else if (e.key === '/' && !/^(INPUT|TEXTAREA|SELECT)$/.test((document.activeElement && document.activeElement.tagName) || '')) {
      e.preventDefault();
      openSearch();
    } else if (e.key === 'Escape') {
      closeSearch();
      closeDrawer();
    }
  });
})();
