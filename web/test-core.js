/* MControl — "تست / Test" NOC Core Runtime, i18n, SVG Icons, Overlays & Live Telemetry */
'use strict';

const TX = {
  token: ls.get('mc_token', ''),
  lang: ls.get('mc_lang', 'fa') === 'en' ? 'en' : 'fa',
  themeMode: (() => {
    const m = ls.get('mc_test_theme_mode', '');
    if (m === 'auto' || m === 'dark' || m === 'light') return m;
    const legacy = ls.get('mc_test_theme', '');
    return (legacy === 'dark' || legacy === 'light') ? legacy : 'auto';
  })(),
  theme: 'light', // resolved effective mode ('dark' | 'light')
  themeStyle: ls.get('mc_test_theme_style', 'noc') || 'noc', // noc | neon | cyber | glass | amoled | prism
  themePalette: ls.get('mc_test_theme_pal', 'default') || 'default',
  themeBg: ls.get('mc_test_theme_bg', 'auto') || 'auto', // auto | solid | aurora | mesh | grid | dots
  themeRadius: parseInt(ls.get('mc_test_theme_rad', '0') || '0', 10) || 0,
  themeAccent: ls.get('mc_test_theme_acc', '') || '',
  themeAccent2: ls.get('mc_test_theme_acc2', '') || '',
  ecoMode: ls.get('mc_test_eco', '') === '1',
  railCompact: ls.get('mc_test_rail', '') === '1',
  collapsedGrps: (() => { try { return JSON.parse(ls.get('mc_test_nav_col', '{}')) || {}; } catch (e) { return {}; } })(),
  navHidden: (() => { try { const a = JSON.parse(ls.get('mc_test_nav_hide', '[]')); return Array.isArray(a) ? a : []; } catch (e) { return []; } })(),
  view: ls.get('mc_test_view', 'dashboard') || 'dashboard',
  panelName: 'MCONTROL NOC',
  version: 'v1.0.7',
  panelSettings: {},
  updCheck: null,
  updAvail: false,
  updPollTimer: null,
  lastUpdCheckAt: 0,
  lastNotifiedVer: '',
  servers: [],
  srvGroups: (() => { try { const a = JSON.parse(ls.get('mc_srv_groups_v1', '[]')); return Array.isArray(a) ? a : []; } catch (e) { return []; } })(),
  srvTags: {},
  srvQuotas: {},
  binStatus: {},
  binLatest: {},
  tunnels: [],
  tunPings: {},
  srvProbeBusy: false,
  srvProbeAt: 0,
  tunPingBusy: false,
  tunPingAt: 0,
  smartPolicies: {},
  healerCfg: {
    enabled: true, fail_threshold: 2, cooldown_sec: 180, periodic_hours: 0,
    telegram_alert: true, msmart_auto_switch: true, auto_rotate_port: true,
    port_rotate_minutes: 60, disabled_ids: [], rotate_disabled_ids: []
  },
  healerEvents: [],
  monitors: [],
  incidents: [],
  monCfg: {},
  outbound: { enabled: false, nodes: [], subs: [] },
  outboundRun: false,
  domains: { zones: [], records: [], config: {}, expiry: {} },
  dcStatus: { servers: [], config: {}, options: null },
  storageFiles: [],
  localStats: null,
  rxHist: [],
  txHist: [],
  timers: [],
  pollBusy: false,
  cmdItems: [],
  cmdIdx: 0
};

/* ── Theme Style Families & Color Palettes (Matching Advanced Mode) ── */
const TX_STYLES = [
  { id: 'noc',    fa: 'تمیز (NOC)',    en: 'Clean NOC',    descFa: 'مینیمال و استاندارد',     descEn: 'Crisp & balanced',      bg: '#131b31', acc: '#38bdf8', acc2: '#6366f1' },
  { id: 'neon',   fa: 'نئون (Neon)',   en: 'Neon Glow',    descFa: 'درخشش نئونی و شفق',      descEn: 'Neon borders & aurora', bg: '#0a1324', acc: '#22d3ee', acc2: '#a855f7' },
  { id: 'cyber',  fa: 'سایبر (Cyber)', en: 'Cyber HUD',    descFa: 'شبکه سایبری و تیز',      descEn: 'Sharp HUD & grid',      bg: '#090e1a', acc: '#00f5d4', acc2: '#f43f5e' },
  { id: 'glass',  fa: 'شیشه‌ای (Glass)', en: 'Liquid Glass', descFa: 'شفاف و مات مدرن',        descEn: 'Frosted glass blur',    bg: '#162440', acc: '#60a5fa', acc2: '#c084fc' },
  { id: 'amoled', fa: 'آمولد (AMOLED)', en: 'AMOLED Black', descFa: 'مشکی خالص کم‌مصرف',      descEn: 'Pure black contrast',   bg: '#000000', acc: '#38bdf8', acc2: '#818cf8' },
  { id: 'prism',  fa: 'پریزم (Prism)', en: 'Prism Bubbles', descFa: 'حبابی گرد و رنگی',       descEn: 'Rounded soft bubbles',  bg: '#162440', acc: '#60b4ff', acc2: '#f472b6' }
];

const TX_PALETTES = [
  { id: 'default',         en: 'Sky Blue',    fa: 'آبی آسمانی',  d: ['#0b1020','#131b31','#38bdf8','#6366f1'], l: ['#f4f7fb','#ffffff','#0284c7','#4f46e5'] },
  { id: 'neon-cyan',       en: 'Neon Cyan',   fa: 'نئون فیروزه', d: ['#06101f','#0d1c33','#22d3ee','#a855f7'], l: ['#ecfeff','#ffffff','#0891b2','#7c3aed'] },
  { id: 'ultraviolet',     en: 'Ultraviolet', fa: 'فرابنفش',     d: ['#0f0a21','#1b1336','#c084fc','#38bdf8'], l: ['#f5f3ff','#ffffff','#7c3aed','#2563eb'] },
  { id: 'jade',            en: 'Ion Jade',    fa: 'یشمی نئون',   d: ['#071c16','#0f2d24','#34d399','#22d3ee'], l: ['#ecfdf5','#ffffff','#059669','#0891b2'] },
  { id: 'ruby',            en: 'Ruby',        fa: 'یاقوتی',      d: ['#1f0d16','#301623','#fb7185','#f472b6'], l: ['#fff1f2','#ffffff','#be123c','#db2777'] },
  { id: 'ocean',           en: 'Ocean',       fa: 'اقیانوسی',    d: ['#0c1929','#142840','#60a5fa','#2dd4bf'], l: ['#eff6ff','#ffffff','#1d4ed8','#0d9488'] },
  { id: 'amber',           en: 'Amber',       fa: 'کهربایی',     d: ['#1f160c','#302313','#fbbf24','#fb923c'], l: ['#fffbeb','#ffffff','#b45309','#c2410c'] },
  { id: 'royal-lapis',     en: 'Lapis',       fa: 'لاجوردی',     d: ['#0d152e','#18254a','#818cf8','#f59e0b'], l: ['#eef2ff','#ffffff','#3730a3','#b45309'] },
  { id: 'royal-turquoise', en: 'Turquoise',   fa: 'فیروزه‌ای',   d: ['#071e1c','#0e302c','#2dd4bf','#fbbf24'], l: ['#f0fdfa','#ffffff','#0f766e','#b45309'] },
  { id: 'royal-carmine',   en: 'Carmine',     fa: 'لاکی',        d: ['#240e18','#381726','#f43f5e','#f59e0b'], l: ['#fff1f2','#ffffff','#9f1239','#b45309'] },
  { id: 'royal-saffron',   en: 'Saffron',     fa: 'زعفرانی',     d: ['#21170a','#332411','#f59e0b','#f43f5e'], l: ['#fffbeb','#ffffff','#92400e','#be123c'] },
  { id: 'royal-aubergine', en: 'Plum',        fa: 'بادمجانی',    d: ['#1c0f24','#2c1838','#e879f9','#fbbf24'], l: ['#fdf4ff','#ffffff','#86198f','#b45309'] },
  { id: 'royal-cypress',   en: 'Cypress',     fa: 'سرو',         d: ['#0d1e16','#163022','#4ade80','#fbbf24'], l: ['#f0fdf4','#ffffff','#15803d','#a16207'] },
  { id: 'royal-green',     en: 'Deep Green',  fa: 'سبز سیر',     d: ['#051914','#0b2b22','#10b981','#eab308'], l: ['#ecfdf5','#ffffff','#047857','#a16207'] },
  { id: 'burgundy',        en: 'Burgundy',    fa: 'شرابی',       d: ['#1c0f16','#2e1a24','#f472b6','#fb923c'], l: ['#fdf2f8','#ffffff','#831843','#9a3412'] }
];

/* ── SVG Thin-Stroke Icon Registry (Zero External Assets) ── */
function ic(name, sz = 16) {
  const s = `width="${sz}" height="${sz}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"`;
  const map = {
    radar: `<svg ${s}><circle cx="12" cy="12" r="9"/><path d="M12 12l5-5"/><path d="M12 3v3"/><path d="M3 12h3"/><circle cx="12" cy="12" r="2"/></svg>`,
    server: `<svg ${s}><rect x="2" y="3" width="20" height="7" rx="2"/><rect x="2" y="14" width="20" height="7" rx="2"/><line x1="6" y1="6.5" x2="6.01" y2="6.5"/><line x1="6" y1="17.5" x2="6.01" y2="17.5"/></svg>`,
    link: `<svg ${s}><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>`,
    map: `<svg ${s}><circle cx="5" cy="6" r="2.5"/><circle cx="19" cy="6" r="2.5"/><circle cx="12" cy="18" r="2.5"/><path d="M7.3 7.2L16.7 7.2"/><path d="M6.4 8.1L10.7 15.8"/><path d="M17.6 8.1L13.3 15.8"/></svg>`,
    activity: `<svg ${s}><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>`,
    shield: `<svg ${s}><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>`,
    globe: `<svg ${s}><circle cx="12" cy="12" r="9"/><line x1="3" y1="12" x2="21" y2="12"/><path d="M12 3a14 14 0 0 1 0 18 14 14 0 0 1 0-18z"/></svg>`,
    cloud: `<svg ${s}><path d="M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9Z"/></svg>`,
    terminal: `<svg ${s}><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>`,
    clock: `<svg ${s}><circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15 14"/></svg>`,
    sliders: `<svg ${s}><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z"/></svg>`,
    zap: `<svg ${s}><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>`,
    rotate: `<svg ${s}><path d="M21 2v6h-6"/><path d="M3 12a9 9 0 0 1 15-6.7L21 8"/><path d="M3 22v-6h6"/><path d="M21 12a9 9 0 0 1-15 6.7L3 16"/></svg>`,
    play: `<svg ${s}><polygon points="6 3 20 12 6 21 6 3"/></svg>`,
    stop: `<svg ${s}><rect x="5" y="5" width="14" height="14" rx="2"/></svg>`,
    trash: `<svg ${s}><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/></svg>`,
    edit: `<svg ${s}><path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 1 1 3 3L7 19l-4 1 1-4Z"/></svg>`,
    plus: `<svg ${s}><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>`,
    search: `<svg ${s}><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>`,
    sun: `<svg ${s}><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="M4.93 4.93l1.41 1.41"/><path d="M17.66 17.66l1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="M6.34 17.66l-1.41 1.41"/><path d="M19.07 4.93l-1.41 1.41"/></svg>`,
    moon: `<svg ${s}><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>`,
    x: `<svg ${s}><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`,
    menu: `<svg ${s}><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>`,
    copy: `<svg ${s}><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`,
    folder: `<svg ${s}><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z"/></svg>`,
    file: `<svg ${s}><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>`,
    upload: `<svg ${s}><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>`,
    download: `<svg ${s}><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>`,
    spark: `<svg ${s}><path d="m12 3 1.9 5.8a2 2 0 0 0 1.28 1.28L21 12l-5.8 1.9a2 2 0 0 0-1.28 1.28L12 21l-1.9-5.8a2 2 0 0 0-1.28-1.28L3 12l5.8-1.9a2 2 0 0 0 1.28-1.28L12 3Z"/></svg>`,
    sidebar: `<svg ${s}><rect x="3" y="3" width="18" height="18" rx="2"/><line x1="9" y1="3" x2="9" y2="21"/></svg>`,
    lock: `<svg ${s}><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`,
    cpu: `<svg ${s}><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3"/></svg>`,
    pin: `<svg ${s}><path d="M12 17v5"/><path d="M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z"/></svg>`,
    chevDown: `<svg ${s}><polyline points="6 9 12 15 18 9"/></svg>`,
    logout: `<svg ${s}><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>`,
    monitor: `<svg ${s}><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>`,
    palette: `<svg ${s}><circle cx="12" cy="12" r="9"/><circle cx="8.5" cy="10" r="1.2"/><circle cx="12" cy="7.5" r="1.2"/><circle cx="15.5" cy="10" r="1.2"/><path d="M12 21c-1.5 0-2-1.5-1-2.6.8-.9.4-2.4-1-2.4H8a4 4 0 0 1-4-4"/></svg>`,
    arrowUp: `<svg ${s}><line x1="12" y1="19" x2="12" y2="5"/><polyline points="5 12 12 5 19 12"/></svg>`,
    box: `<svg ${s}><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><polyline points="3.27 6.96 12 12.01 20.73 6.96"/><line x1="12" y1="22.08" x2="12" y2="12"/></svg>`
  };
  return map[name] || map.radar;
}

/* ── Complete Bilingual Dictionary ── */
const T = {
  fa: {
    ui_badge: 'تست',
    lg_sub: 'کنترل‌پلن جامع مدیریت شبکه',
    user: 'نام کاربری',
    pass: 'رمز عبور',
    totp: 'کد تایید دو مرحله‌ای (اختیاری)',
    lg_btn: 'ورود به پنل تست',
    lg_sw: 'تغییر رابط کاربری:',
    sw_adv: 'نسخه کامل',
    sw_mob: 'وب‌اپ موبایل',
    sw_test: 'تست (رابط جدید)',
    logout: 'خروج',
    cmd_lbl: 'جستجوی سریع',
    cmd_ph: 'جستجوی بخش، سرور، تانل یا دستور...',
    grp_core: 'هسته شبکه',
    grp_edge: 'پایش و لبه',
    grp_ops: 'ابزار و اتوماسیون',
    grp_sys: 'سیستم',
    v_dashboard: 'مرکز فرماندهی',
    v_servers: 'گره‌ها و سرورها',
    v_tunnels: 'تانل‌ها و روتینگ',
    v_topology: 'توپولوژی و بنچمارک',
    v_monitors: 'مانیتورینگ و آپتایم',
    v_outbound: 'اوتباند (Xray Core)',
    v_domains: 'دامنه‌ها و SSL',
    v_datacenters: 'دیتاسنترهای ابری',
    v_terminal: 'ترمینال، فایل و اسکریپت',
    v_automation: 'استوریج، زمان‌بندی و لاگ',
    v_settings: 'تنظیمات و امنیت',
    all: 'همه',
    iran: 'ایران',
    foreign: 'خارج',
    offline: 'آفلاین',
    online: 'آنلاین',
    active: 'فعال',
    stopped: 'متوقف',
    connected: 'متصل',
    down: 'قطع',
    save: 'ذخیره',
    cancel: 'انصراف',
    close: 'بستن',
    delete: 'حذف',
    edit: 'ویرایش',
    create: 'ساخت',
    refresh: 'بروزرسانی',
    run: 'اجرا',
    search: 'جستجو...',
    no_data: 'موردی ثبت نشده است.',
    healer_lbl: 'هیلر و چرخش پورت'
  },
  en: {
    ui_badge: 'Test',
    lg_sub: 'Unified Network Operations Control Plane',
    user: 'Username',
    pass: 'Password',
    totp: 'Two-Factor Code (Optional)',
    lg_btn: 'Sign In to Test UI',
    lg_sw: 'Switch interface:',
    sw_adv: 'Full Desktop',
    sw_mob: 'Mobile PWA',
    sw_test: 'Test (New UI)',
    logout: 'Sign Out',
    cmd_lbl: 'Command Palette',
    cmd_ph: 'Jump to workspace, node, tunnel, or action...',
    grp_core: 'Core Network',
    grp_edge: 'Monitoring & Edge',
    grp_ops: 'Ops & Files',
    grp_sys: 'System',
    v_dashboard: 'Command Center',
    v_servers: 'Nodes & Fleet',
    v_tunnels: 'Tunnels & Routing',
    v_topology: 'Topology & Benchmark',
    v_monitors: 'Uptime Monitors',
    v_outbound: 'Outbound (Xray Core)',
    v_domains: 'Domains & SSL',
    v_datacenters: 'Cloud Datacenters',
    v_terminal: 'Terminal, Files & Vault',
    v_automation: 'Storage, Cron & Audit',
    v_settings: 'System & Settings',
    all: 'All',
    iran: 'Iran',
    foreign: 'Foreign',
    offline: 'Offline',
    online: 'Online',
    active: 'Active',
    stopped: 'Stopped',
    connected: 'Connected',
    down: 'Disconnected',
    save: 'Save',
    cancel: 'Cancel',
    close: 'Close',
    delete: 'Delete',
    edit: 'Edit',
    create: 'Create',
    refresh: 'Refresh',
    run: 'Run',
    search: 'Search...',
    no_data: 'No records found.',
    healer_lbl: 'Healer & Port Rotate'
  }
};

function t(k) {
  return (T[TX.lang] && T[TX.lang][k]) || (T.en[k]) || k;
}
function isFa() { return TX.lang === 'fa'; }

function copyText(val, lbl) {
  if (!val) return;
  mcCopyRaw(val, () => toast((lbl || 'Text') + (isFa() ? ' کپی شد' : ' copied'), 'ok'), () => toast(String(val), 'ok'));
}

function toast(msg, kind = 'info') {
  const host = $('tx-toasts');
  if (!host) return;
  const el = document.createElement('div');
  el.className = 'tx-toast ' + (kind === true || kind === 'bad' ? 'bad' : (kind === 'ok' ? 'ok' : ''));
  el.textContent = String(msg || '');
  host.appendChild(el);
  setTimeout(() => {
    el.style.opacity = '0';
    el.style.transition = 'opacity 0.2s ease';
    setTimeout(() => el.remove(), 220);
  }, 3400);
}

/* ── API Client ── */
async function api(path, method = 'GET', body, timeoutMs = 25000) {
  const ctrl = new AbortController();
  const tm = setTimeout(() => ctrl.abort(), timeoutMs);
  const headers = {};
  if (TX.token) headers.Authorization = 'Bearer ' + TX.token;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  try {
    const res = await fetch(path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: ctrl.signal
    });
    if (res.status === 401 && path !== 'api/login') {
      TX.token = '';
      ls.del('mc_token');
      showLogin();
      return { ok: false, error: 'Unauthorized' };
    }
    const text = await res.text();
    try { return JSON.parse(text); } catch (e) { return { ok: res.ok, raw: text, error: res.ok ? '' : ('HTTP ' + res.status) }; }
  } catch (e) {
    return { ok: false, error: e.name === 'AbortError' ? (isFa() ? 'زمان درخواست تمام شد' : 'Request timed out') : (e.message || 'Network error') };
  } finally {
    clearTimeout(tm);
  }
}

async function apiForm(path, formData, timeoutMs = 60000) {
  const ctrl = new AbortController();
  const tm = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(path, {
      method: 'POST',
      headers: TX.token ? { Authorization: 'Bearer ' + TX.token } : {},
      body: formData,
      signal: ctrl.signal
    });
    return await res.json().catch(() => ({ ok: res.ok, error: 'HTTP ' + res.status }));
  } catch (e) {
    return { ok: false, error: e.message || 'Upload error' };
  } finally {
    clearTimeout(tm);
  }
}

async function apiDownload(path, filename) {
  try {
    const res = await fetch(path, { headers: TX.token ? { Authorization: 'Bearer ' + TX.token } : {} });
    if (!res.ok) { toast('Download failed (HTTP ' + res.status + ')', 'bad'); return; }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename || 'download';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 4000);
  } catch (e) {
    toast('Download error: ' + e.message, 'bad');
  }
}

/* ── SVG Data Viz Primitives ── */
function svgRing(pct, color = 'var(--accent)', sz = 42) {
  const p = Math.max(0, Math.min(100, Number(pct) || 0));
  const r = 16;
  const c = 2 * Math.PI * r;
  const off = c * (1 - p / 100);
  return `<svg width="${sz}" height="${sz}" viewBox="0 0 40 40" style="flex-shrink:0;">
    <circle cx="20" cy="20" r="${r}" fill="none" stroke="var(--well)" stroke-width="4.2"/>
    <circle cx="20" cy="20" r="${r}" fill="none" stroke="${color}" stroke-width="4.2" stroke-linecap="round"
      stroke-dasharray="${c.toFixed(1)}" stroke-dashoffset="${off.toFixed(1)}" transform="rotate(-90 20 20)"/>
    <text x="20" y="23.5" text-anchor="middle" fill="var(--text)" font-size="9.5" font-weight="800" font-family="var(--font-mono)">${Math.round(p)}%</text>
  </svg>`;
}

function svgSparkline(arr, color = '#38bdf8', h = 38) {
  const vals = (arr && arr.length >= 2) ? arr : [0, 0, 0, 0];
  const max = Math.max(1, ...vals);
  const w = 180;
  const pts = vals.map((v, i) => {
    const x = (i / (vals.length - 1)) * w;
    const y = h - 4 - ((v / max) * (h - 8));
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(' ');
  const poly = `0,${h} ${pts} ${w},${h}`;
  return `<svg viewBox="0 0 ${w} ${h}" style="width:100%; height:${h}px; display:block;" preserveAspectRatio="none">
    <polygon points="${poly}" fill="${color}" fill-opacity="0.14"/>
    <polyline points="${pts}" fill="none" stroke="${color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
  </svg>`;
}

function ansiToHtml(raw) {
  const s = String(raw || '')
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
    .replace(/\x1b\[[0-9;?]*[A-LN-Za-ln-z]/g, '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '');
  return esc(s).replace(/\x1b\[[0-9;]*m/g, '');
}

/* ── Overlays: Modal, Drawer, Command Palette ── */
function openModal(title, bodyHtml, footerHtml = '', size = '') {
  const box = $('tx-modal-box');
  if (box) box.className = 'tx-modal-box ' + (size || '');
  if ($('md-title')) $('md-title').textContent = title || '';
  if ($('md-body')) $('md-body').innerHTML = bodyHtml || '';
  const foot = $('md-foot');
  if (foot) {
    if (footerHtml) {
      foot.innerHTML = footerHtml;
      foot.classList.remove('hidden');
    } else {
      foot.innerHTML = '';
      foot.classList.add('hidden');
    }
  }
  if ($('tx-modal')) $('tx-modal').classList.add('open');
}

function closeModal() {
  if ($('tx-modal')) $('tx-modal').classList.remove('open');
}

function openDrawer(title, sub, bodyHtml) {
  if ($('dr-title')) $('dr-title').textContent = title || '';
  if ($('dr-sub')) $('dr-sub').textContent = sub || '';
  if ($('dr-body')) $('dr-body').innerHTML = bodyHtml || '';
  if ($('tx-backdrop')) $('tx-backdrop').classList.add('open');
  if ($('tx-drawer')) {
    $('tx-drawer').classList.add('open');
    $('tx-drawer').setAttribute('aria-hidden', 'false');
  }
}

function closeDrawer() {
  if ($('tx-drawer')) {
    $('tx-drawer').classList.remove('open');
    $('tx-drawer').setAttribute('aria-hidden', 'true');
  }
  if (!$('tx-rail')?.classList.contains('mob-open')) {
    if ($('tx-backdrop')) $('tx-backdrop').classList.remove('open');
  }
}

function toggleMobRail(force) {
  const r = $('tx-rail');
  if (!r) return;
  const open = force !== undefined ? !!force : !r.classList.contains('mob-open');
  r.classList.toggle('mob-open', open);
  if ($('tx-backdrop')) $('tx-backdrop').classList.toggle('open', open || $('tx-drawer')?.classList.contains('open'));
}

function closeOverlays() {
  closeDrawer();
  toggleMobRail(false);
}

/* ── Navigation & Shell Rendering ── */
const NAV_GROUPS = [
  {
    titleKey: 'grp_core',
    items: [
      { id: 'dashboard', ico: 'radar', lblKey: 'v_dashboard' },
      { id: 'servers', ico: 'server', lblKey: 'v_servers', cntFn: () => {
        const on = TX.servers.filter(s => s.status === 'online').length;
        return TX.servers.length ? `${on}/${TX.servers.length}` : '0';
      } },
      { id: 'tunnels', ico: 'link', lblKey: 'v_tunnels', cntFn: () => {
        const act = TX.tunnels.filter(x => x.status === 'active');
        if (!act.length) return String(TX.tunnels.length);
        let conn = 0;
        act.forEach(tu => {
          const lp = TX.tunPings[String(tu.id)];
          if (!lp || lp.connected) conn++;
        });
        return `${conn}/${TX.tunnels.length}`;
      } },
      { id: 'topology', ico: 'map', lblKey: 'v_topology' }
    ]
  },
  {
    titleKey: 'grp_edge',
    items: [
      { id: 'monitors', ico: 'activity', lblKey: 'v_monitors', cntFn: () => String(TX.monitors.length) },
      { id: 'outbound', ico: 'shield', lblKey: 'v_outbound' },
      { id: 'domains', ico: 'globe', lblKey: 'v_domains' },
      { id: 'datacenters', ico: 'cloud', lblKey: 'v_datacenters' }
    ]
  },
  {
    titleKey: 'grp_ops',
    items: [
      { id: 'terminal', ico: 'terminal', lblKey: 'v_terminal' },
      { id: 'automation', ico: 'clock', lblKey: 'v_automation' },
      { id: 'settings', ico: 'sliders', lblKey: 'v_settings' }
    ]
  }
];

function toggleNavGroup(key) {
  TX.collapsedGrps[key] = !TX.collapsedGrps[key];
  ls.set('mc_test_nav_col', JSON.stringify(TX.collapsedGrps));
  renderNav();
}

function renderNav() {
  const host = $('tx-nav-groups');
  const hiddenSet = new Set(TX.navHidden || []);
  if (host) {
    host.innerHTML = NAV_GROUPS.map(grp => {
      const visItems = grp.items.filter(it => it.id === 'dashboard' || it.id === 'settings' || !hiddenSet.has(it.id));
      if (!visItems.length) return '';
      const col = !!TX.collapsedGrps[grp.titleKey];
      return `
      <div class="tx-nav-card ${col ? 'is-collapsed' : ''}">
        <button type="button" class="tx-nav-card-hdr" onclick="toggleNavGroup('${grp.titleKey}')">
          <span>${esc(t(grp.titleKey))}</span>
          <span class="tx-nav-chev">${ic('chevDown', 14)}</span>
        </button>
        <div class="tx-nav-list">
          ${visItems.map(it => {
            const act = TX.view === it.id ? 'active' : '';
            const cnt = it.cntFn ? `<span class="tx-nav-cnt">${esc(it.cntFn())}</span>` : '';
            return `<button type="button" class="tx-nav-btn ${act}" onclick="goView('${it.id}')" title="${esc(t(it.lblKey))}">
              <span class="tx-nav-l"><span class="tx-nav-ico">${ic(it.ico, 17)}</span><span class="tx-nav-lbl">${esc(t(it.lblKey))}</span></span>
              ${cnt}
            </button>`;
          }).join('')}
        </div>
      </div>`;
    }).join('');
  }
  const bnav = $('tx-bnav');
  if (bnav) {
    const mobTabs = [
      { id: 'dashboard', ico: 'radar', lbl: t('v_dashboard') },
      { id: 'servers', ico: 'server', lbl: t('v_servers') },
      { id: 'tunnels', ico: 'link', lbl: t('v_tunnels') },
      { id: 'terminal', ico: 'terminal', lbl: isFa() ? 'ترمینال' : 'Terminal' },
      { id: 'settings', ico: 'sliders', lbl: t('v_settings') }
    ];
    bnav.innerHTML = mobTabs.map(m => `
      <button type="button" class="tx-bnav-btn ${TX.view === m.id ? 'active' : ''}" onclick="goView('${m.id}')">
        ${ic(m.ico, 18)}
        <span>${esc(m.lbl)}</span>
      </button>`).join('');
  }
}

function renderTopbarTelemetry() {
  const strip = $('top-tel-strip');
  if (strip) {
    const srvOn = TX.servers.filter(s => s.status === 'online').length;
    const tunAct = TX.tunnels.filter(x => x.status === 'active');
    let tunConn = 0, rxSum = 0, txSum = 0;
    tunAct.forEach(tu => {
      const lp = TX.tunPings[String(tu.id)];
      if (lp) {
        if (lp.connected) tunConn++;
        rxSum += Number(lp.rx_bps) || 0;
        txSum += Number(lp.tx_bps) || 0;
      } else {
        tunConn++;
      }
    });
    strip.innerHTML = `
      <span class="tx-tel-chip" onclick="goView('servers')"><span class="tx-dot ${srvOn === TX.servers.length && TX.servers.length ? 'ok' : (srvOn ? 'warn' : 'bad')}"></span>${isFa() ? 'گره‌ها:' : 'Nodes:'} <b class="mono">${srvOn}/${TX.servers.length}</b></span>
      <span class="tx-tel-chip" onclick="goView('tunnels')"><span class="tx-dot ${tunConn === tunAct.length && tunAct.length ? 'ok' : (tunConn ? 'warn' : 'bad')}"></span>${isFa() ? 'تانل:' : 'Tuns:'} <b class="mono">${tunConn}/${tunAct.length}</b></span>
      <span class="tx-tel-chip mono" onclick="goView('tunnels')">↓ ${fmtBytes(rxSum)}/s · ↑ ${fmtBytes(txSum)}/s</span>`;
  }
  const hBtn = $('top-healer-btn');
  if (hBtn) {
    const c = TX.healerCfg || {};
    const on = !!c.enabled;
    const rot = c.auto_rotate_port !== false;
    const rm = parseInt(c.port_rotate_minutes || 60, 10) || 60;
    const rTxt = rot ? (rm >= 60 && rm % 60 === 0 ? ` · 🎲${rm / 60}h` : ` · 🎲${rm}m`) : '';
    hBtn.className = 'tx-btn sm ' + (on ? 'purple' : 'bad');
    hBtn.innerHTML = `${ic('shield', 14)}<span>${isFa() ? (on ? 'هیلر: روشن' : 'هیلر: خاموش') : (on ? 'Healer: ON' : 'Healer: OFF')}${rTxt}</span>`;
  }
}

/* ── Theme Engine (Auto / Dark / Light + Neon / Cyber / Glass / AMOLED / Prism + 15 Palettes) ── */
const _txMQ = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
if (_txMQ && _txMQ.addEventListener) {
  _txMQ.addEventListener('change', () => { if (TX.themeMode === 'auto') applyTheme(); });
}

function resolveThemeMode() {
  if (TX.themeMode === 'auto') return (_txMQ && _txMQ.matches) ? 'dark' : 'light';
  return TX.themeMode === 'dark' ? 'dark' : 'light';
}

function applyTheme() {
  const eff = resolveThemeMode();
  TX.theme = eff;
  const root = document.documentElement;
  root.setAttribute('data-theme', eff);
  root.setAttribute('data-style', TX.themeStyle || 'noc');
  document.body.classList.toggle('tx-eco', !!TX.ecoMode);
  document.body.classList.toggle('rail-compact', TX.railCompact);

  // Background pattern override
  if (TX.themeBg && TX.themeBg !== 'auto') document.body.setAttribute('data-bg', TX.themeBg);
  else document.body.removeAttribute('data-bg');

  // Apply palette + custom accents
  const pal = TX_PALETTES.find(p => p.id === TX.themePalette) || TX_PALETTES[0];
  const cols = eff === 'dark' ? pal.d : pal.l;
  const bg = (TX.themeStyle === 'amoled' && eff === 'dark') ? '#000000' : cols[0];
  const surf = (TX.themeStyle === 'amoled' && eff === 'dark') ? '#0a0c10' : cols[1];
  const acc = /^#[0-9a-f]{6}$/i.test(TX.themeAccent) ? TX.themeAccent : cols[2];
  const acc2 = /^#[0-9a-f]{6}$/i.test(TX.themeAccent2) ? TX.themeAccent2 : cols[3];

  if (TX.themePalette !== 'default' || TX.themeAccent || TX.themeAccent2 || (TX.themeStyle === 'amoled' && eff === 'dark')) {
    root.style.setProperty('--bg', bg);
    root.style.setProperty('--surface', surf);
    root.style.setProperty('--bg-elev', surf);
    root.style.setProperty('--accent', acc);
    root.style.setProperty('--accent2', acc2);
    root.style.setProperty('--accent-2', acc2);
    root.style.setProperty('--accent-soft', `color-mix(in srgb, ${acc} ${eff === 'dark' ? '16%' : '12%'}, transparent)`);
    root.style.setProperty('--border-hi', `color-mix(in srgb, ${acc} 52%, transparent)`);
  } else {
    ['--bg', '--surface', '--bg-elev', '--accent', '--accent2', '--accent-2', '--accent-soft', '--border-hi'].forEach(k => root.style.removeProperty(k));
  }

  if (TX.themeRadius >= 4 && TX.themeRadius <= 28) {
    root.style.setProperty('--radius', TX.themeRadius + 'px');
  } else {
    root.style.removeProperty('--radius');
  }

  const ico = TX.themeMode === 'auto' ? ic('monitor', 15) : (eff === 'dark' ? ic('moon', 15) : ic('sun', 15));
  const modeLbl = TX.themeMode === 'auto'
    ? (isFa() ? 'خودکار' : 'Auto')
    : (eff === 'dark' ? (isFa() ? 'تیره' : 'Dark') : (isFa() ? 'روشن' : 'Light'));
  if ($('lg-theme-btn')) $('lg-theme-btn').innerHTML = ico;
  if ($('top-theme-btn')) $('top-theme-btn').innerHTML = ico;
  if ($('rail-theme-btn')) $('rail-theme-btn').innerHTML = `${ico}<span class="tx-foot-lbl">${esc(modeLbl)}</span>`;
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute('content', bg);
  if ($('tx-theme-pop')?.classList.contains('open')) renderThemePopover();
}

function persistThemePrefs(syncServer) {
  ls.set('mc_test_theme_mode', TX.themeMode);
  ls.set('mc_test_theme', TX.theme);
  ls.set('mc_test_theme_style', TX.themeStyle);
  ls.set('mc_test_theme_pal', TX.themePalette);
  ls.set('mc_test_theme_bg', TX.themeBg);
  ls.set('mc_test_theme_rad', String(TX.themeRadius || 0));
  ls.set('mc_test_theme_acc', TX.themeAccent || '');
  ls.set('mc_test_theme_acc2', TX.themeAccent2 || '');
  ls.set('mc_test_eco', TX.ecoMode ? '1' : '0');
  if (syncServer && TX.token) {
    const payload = JSON.stringify({
      test_ui: {
        mode: TX.themeMode, style: TX.themeStyle, palette: TX.themePalette,
        bg: TX.themeBg, radius: TX.themeRadius, accent: TX.themeAccent, accent2: TX.themeAccent2, eco: TX.ecoMode
      }
    });
    api('api/ui/theme', 'POST', { theme_json: payload }).catch(() => {});
  }
}

async function loadThemePrefsFromServer() {
  try {
    const r = await api('api/ui/theme');
    if (r && r.ok && r.theme_json) {
      const parsed = JSON.parse(r.theme_json);
      const tcfg = parsed && parsed.test_ui;
      if (tcfg && typeof tcfg === 'object') {
        if (!ls.get('mc_test_theme_mode', '') && tcfg.mode) TX.themeMode = tcfg.mode;
        if (!ls.get('mc_test_theme_style', '') && tcfg.style) TX.themeStyle = tcfg.style;
        if (!ls.get('mc_test_theme_pal', '') && tcfg.palette) TX.themePalette = tcfg.palette;
        if (tcfg.bg && !ls.get('mc_test_theme_bg', '')) TX.themeBg = tcfg.bg;
        if (tcfg.accent && !ls.get('mc_test_theme_acc', '')) TX.themeAccent = tcfg.accent;
        if (tcfg.accent2 && !ls.get('mc_test_theme_acc2', '')) TX.themeAccent2 = tcfg.accent2;
        applyTheme();
      }
    }
  } catch (e) {}
}

function setThemeMode(mode) {
  TX.themeMode = (mode === 'auto' || mode === 'dark' || mode === 'light') ? mode : 'auto';
  applyTheme();
  persistThemePrefs(true);
  if (TX.view === 'settings') renderCurrentView();
}

function setThemeStyle(style) {
  TX.themeStyle = style || 'noc';
  if (style === 'neon' && TX.themePalette === 'default') TX.themePalette = 'neon-cyan';
  if (style === 'amoled' && TX.themeMode === 'light') TX.themeMode = 'dark';
  applyTheme();
  persistThemePrefs(true);
  if (TX.view === 'settings') renderCurrentView();
}

function setThemePalette(palId) {
  TX.themePalette = palId || 'default';
  TX.themeAccent = '';
  TX.themeAccent2 = '';
  applyTheme();
  persistThemePrefs(true);
  if (TX.view === 'settings') renderCurrentView();
}

function setThemeBg(bg) {
  TX.themeBg = bg || 'auto';
  applyTheme();
  persistThemePrefs(true);
  if (TX.view === 'settings') renderCurrentView();
}

function setThemeRadius(rad) {
  TX.themeRadius = parseInt(rad || '0', 10) || 0;
  applyTheme();
  persistThemePrefs(true);
}

function setCustomAccent(which, val) {
  if (which === 2) TX.themeAccent2 = val || '';
  else TX.themeAccent = val || '';
  applyTheme();
  persistThemePrefs(true);
}

function toggleEcoMode() {
  TX.ecoMode = !TX.ecoMode;
  applyTheme();
  persistThemePrefs(true);
  if (TX.view === 'settings') renderCurrentView();
}

function resetTestTheme() {
  TX.themeMode = 'auto';
  TX.themeStyle = 'noc';
  TX.themePalette = 'default';
  TX.themeBg = 'auto';
  TX.themeRadius = 0;
  TX.themeAccent = '';
  TX.themeAccent2 = '';
  TX.ecoMode = false;
  applyTheme();
  persistThemePrefs(true);
  toast(isFa() ? '✔ ظاهر به حالت پیش‌فرض بازنشانی شد' : '✔ Theme reset to defaults', 'ok');
  if (TX.view === 'settings') renderCurrentView();
}

function toggleTheme() {
  const order = ['auto', 'dark', 'light'];
  const idx = order.indexOf(TX.themeMode);
  setThemeMode(order[(idx + 1) % order.length]);
}

function renderThemePopover() {
  const pop = $('tx-theme-pop');
  if (!pop) return;
  pop.innerHTML = `
    <div class="tx-between" style="margin-bottom:10px;">
      <strong style="font-size:0.86rem; display:flex; align-items:center; gap:6px;">${ic('palette', 15)}<span>${isFa() ? 'ظاهر و تم پنل' : 'Appearance & Theme'}</span></strong>
      <button type="button" class="tx-btn xs ghost" onclick="closeThemePopover()">✕</button>
    </div>
    <div style="font-size:0.7rem; color:var(--muted); font-weight:700; margin-bottom:5px;">${isFa() ? 'حالت نور (Auto / Dark / Light)' : 'Color Mode'}</div>
    <div class="tx-mode-seg" style="margin-bottom:11px;">
      <button type="button" class="tx-mode-btn ${TX.themeMode === 'auto' ? 'active' : ''}" onclick="setThemeMode('auto')">${ic('monitor', 13)}<span>${isFa() ? 'خودکار' : 'Auto'}</span></button>
      <button type="button" class="tx-mode-btn ${TX.themeMode === 'dark' ? 'active' : ''}" onclick="setThemeMode('dark')">${ic('moon', 13)}<span>${isFa() ? 'تیره' : 'Dark'}</span></button>
      <button type="button" class="tx-mode-btn ${TX.themeMode === 'light' ? 'active' : ''}" onclick="setThemeMode('light')">${ic('sun', 13)}<span>${isFa() ? 'روشن' : 'Light'}</span></button>
    </div>
    <div style="font-size:0.7rem; color:var(--muted); font-weight:700; margin-bottom:6px;">${isFa() ? 'استایل رابط (نئون، سایبر، شیشه‌ای...)' : 'Visual Style'}</div>
    <div style="display:grid; grid-template-columns:repeat(2, 1fr); gap:6px; margin-bottom:11px;">
      ${TX_STYLES.map(st => `
        <button type="button" class="tx-btn xs ${TX.themeStyle === st.id ? 'pri' : ''}" style="justify-content:flex-start;" onclick="setThemeStyle('${st.id}')">
          <span style="width:9px; height:9px; border-radius:50%; background:${st.acc}; box-shadow:0 0 6px ${st.acc}; flex-shrink:0;"></span>
          <span>${esc(isFa() ? st.fa : st.en)}</span>
        </button>`).join('')}
    </div>
    <div style="font-size:0.7rem; color:var(--muted); font-weight:700; margin-bottom:6px;">${isFa() ? 'پالت رنگ سریع' : 'Quick Palette'}</div>
    <div style="display:flex; flex-wrap:wrap; gap:5px; margin-bottom:12px;">
      ${TX_PALETTES.slice(0, 8).map(p => {
        const c = TX.theme === 'dark' ? p.d : p.l;
        return `<button type="button" class="tx-pal-chip ${TX.themePalette === p.id ? 'active' : ''}" style="padding:3px 8px; font-size:0.69rem;" onclick="setThemePalette('${p.id}')">
          <span class="tx-pal-dots"><i style="background:${c[2]};"></i><i style="background:${c[3]};"></i></span>
          <span>${esc(isFa() ? p.fa : p.en)}</span>
        </button>`;
      }).join('')}
    </div>
    <div class="tx-between" style="padding-top:9px; border-top:1px solid var(--border);">
      <button type="button" class="tx-btn xs ${TX.ecoMode ? 'ok' : ''}" onclick="toggleEcoMode()">⚡ ${isFa() ? 'حالت اکو' : 'Eco'}: ${TX.ecoMode ? 'ON' : 'OFF'}</button>
      ${TX.token ? `<button type="button" class="tx-btn xs pri" onclick="closeThemePopover(); if(window.openThemeStudio){openThemeStudio();}else{goView('settings');}">${isFa() ? 'استودیوی کامل تم →' : 'Full Studio →'}</button>` : ''}
    </div>`;
}

function toggleThemePopover(ev) {
  if (ev) ev.stopPropagation();
  const pop = $('tx-theme-pop');
  if (!pop) { toggleTheme(); return; }
  const willOpen = !pop.classList.contains('open');
  if (willOpen) {
    renderThemePopover();
    pop.classList.add('open');
  } else {
    pop.classList.remove('open');
  }
}

function closeThemePopover() {
  $('tx-theme-pop')?.classList.remove('open');
}

document.addEventListener('click', ev => {
  const pop = $('tx-theme-pop');
  if (!pop || !pop.classList.contains('open')) return;
  if (!pop.contains(ev.target) && !ev.target.closest('#top-theme-btn,#lg-theme-btn,#rail-theme-btn')) {
    closeThemePopover();
  }
});

function toggleRail() {
  TX.railCompact = !TX.railCompact;
  ls.set('mc_test_rail', TX.railCompact ? '1' : '0');
  document.body.classList.toggle('rail-compact', TX.railCompact);
}

function applyLang() {
  document.documentElement.lang = TX.lang;
  document.documentElement.dir = isFa() ? 'rtl' : 'ltr';
  const lbl = TX.lang.toUpperCase();
  if ($('lg-lang-btn')) $('lg-lang-btn').textContent = lbl;
  if ($('top-lang-btn')) $('top-lang-btn').textContent = lbl;
  const verTag = TX.version + ' • WEB APP';
  if ($('lg-ui-badge')) $('lg-ui-badge').textContent = verTag;
  if ($('app-ui-tag')) $('app-ui-tag').textContent = verTag;
  if ($('lg-sub')) $('lg-sub').textContent = t('lg_sub');
  if ($('lg-user-lbl')) $('lg-user-lbl').textContent = t('user');
  if ($('lg-pass-lbl')) $('lg-pass-lbl').textContent = t('pass');
  if ($('lg-totp-lbl')) $('lg-totp-lbl').textContent = t('totp');
  if ($('lg-btn')) $('lg-btn').textContent = t('lg_btn');
  if ($('lg-switch-lbl')) $('lg-switch-lbl').textContent = t('lg_sw');
  if ($('lg-sw-adv')) $('lg-sw-adv').textContent = t('sw_adv');
  if ($('lg-sw-mob')) $('lg-sw-mob').textContent = t('sw_mob');
  const thIco = TX.themeMode === 'auto' ? ic('monitor', 15) : (TX.theme === 'dark' ? ic('moon', 15) : ic('sun', 15));
  const modeLbl = TX.themeMode === 'auto' ? (isFa() ? 'خودکار' : 'Auto') : (TX.theme === 'dark' ? (isFa() ? 'تیره' : 'Dark') : (isFa() ? 'روشن' : 'Light'));
  if ($('rail-theme-btn')) $('rail-theme-btn').innerHTML = `${thIco}<span class="tx-foot-lbl">${esc(modeLbl)}</span>`;
  if ($('top-upd-badge')) $('top-upd-badge').textContent = isFa() ? '↑ آپدیت' : '↑ Update';
  if ($('rail-sync-btn')) $('rail-sync-btn').innerHTML = `${ic('rotate', 15)}<span class="tx-foot-lbl">${isFa() ? 'همگام‌سازی' : 'Sync'}</span>`;
  if ($('rail-sw-adv')) $('rail-sw-adv').innerHTML = `<span class="tx-foot-lbl">${esc(t('sw_adv'))}</span>`;
  if ($('rail-sw-mob')) $('rail-sw-mob').innerHTML = `<span class="tx-foot-lbl">${esc(t('sw_mob'))}</span>`;
  if ($('rail-logout-btn')) $('rail-logout-btn').innerHTML = `${ic('logout', 16)}<span class="tx-foot-lbl">${esc(t('logout'))}</span>`;
  if ($('top-cmd-lbl')) $('top-cmd-lbl').textContent = t('cmd_lbl');
  if ($('cmdk-inp')) $('cmdk-inp').placeholder = t('cmd_ph');
  if ($('btn-rail-toggle')) $('btn-rail-toggle').innerHTML = ic('pin', 16);
  if ($('btn-mob-menu')) $('btn-mob-menu').innerHTML = ic('menu', 16);
  if ($('top-cmd-ico')) $('top-cmd-ico').innerHTML = ic('search', 14);
  if ($('cmdk-ico')) $('cmdk-ico').innerHTML = ic('search', 16);
  if ($('dr-close-btn')) $('dr-close-btn').innerHTML = ic('x', 16);
  if ($('md-close-btn')) $('md-close-btn').innerHTML = ic('x', 16);
  renderNav();
  renderTopbarTelemetry();
  if (!$('tx-app')?.classList.contains('hidden')) renderCurrentView();
}

function toggleLang() {
  TX.lang = TX.lang === 'fa' ? 'en' : 'fa';
  ls.set('mc_lang', TX.lang);
  applyLang();
}

async function switchUIMode(mode) {
  const m = (mode === 'simple' || mode === 'advanced' || mode === 'test') ? mode : 'test';
  ls.set('mc_ui_mode', m);
  try { document.cookie = 'mc_ui_mode=' + encodeURIComponent(m) + '; path=/; max-age=31536000; SameSite=Lax'; } catch (e) {}
  if (TX.token) {
    try { await api('api/ui/mode', 'POST', { mode: m }); } catch (e) {}
  }
  window.location.replace('./?mode=' + encodeURIComponent(m));
}

/* ── View Router ── */
function goView(v) {
  TX.view = v || 'dashboard';
  ls.set('mc_test_view', TX.view);
  toggleMobRail(false);
  renderNav();
  if ($('top-crumb')) $('top-crumb').textContent = t('v_' + TX.view);
  renderCurrentView();
  loadViewData(TX.view);
}

function renderCurrentView() {
  const st = $('tx-stage');
  if (!st) return;
  const fns = {
    dashboard: window.renderDashboardView,
    servers: window.renderServersView,
    tunnels: window.renderTunnelsView,
    topology: window.renderTopologyView,
    monitors: window.renderMonitorsView,
    outbound: window.renderOutboundView,
    domains: window.renderDomainsView,
    datacenters: window.renderDatacentersView,
    terminal: window.renderTerminalView,
    automation: window.renderAutomationView,
    settings: window.renderSettingsView
  };
  const fn = fns[TX.view] || fns.dashboard;
  if (typeof fn === 'function') fn(st);
}

async function loadViewData(v) {
  if (v === 'dashboard') {
    await refreshCoreSnapshot(true);
  } else if (v === 'servers') {
    await Promise.all([fetchServers(), fetchServerGroups(), fetchTunnels()]);
    fetchTunnelLivePings();
    backgroundProbeServers();
  } else if (v === 'tunnels') {
    await Promise.all([fetchServers(), fetchTunnels(), fetchSmartPolicies(), fetchHealer()]);
    await fetchTunnelLivePings();
  } else if (v === 'topology') {
    if (typeof window.refreshTopologyWorkspace === 'function') await window.refreshTopologyWorkspace();
  } else if (v === 'monitors') {
    if (typeof window.fetchMonitors === 'function') await window.fetchMonitors();
  } else if (v === 'outbound') {
    if (typeof window.fetchOutbound === 'function') await window.fetchOutbound();
  } else if (v === 'domains') {
    if (typeof window.fetchDomains === 'function') await window.fetchDomains();
  } else if (v === 'datacenters') {
    if (typeof window.fetchDatacenters === 'function') await window.fetchDatacenters();
  } else if (v === 'terminal') {
    if (!TX.servers.length) await fetchServers();
    if (typeof window.refreshTermVault === 'function') await window.refreshTermVault();
  } else if (v === 'automation') {
    if (typeof window.fetchAutomationData === 'function') await window.fetchAutomationData();
  } else if (v === 'settings') {
    if (typeof window.fetchSettingsData === 'function') await window.fetchSettingsData();
  }
}

/* ── Core Data Loaders ── */
async function fetchLocalStats() {
  const r = await api('api/local/stats');
  if (r && r.ok && r.stats) {
    TX.localStats = r.stats;
    TX.rxHist.push(Number(r.stats.net_rx_speed) || 0);
    TX.txHist.push(Number(r.stats.net_tx_speed) || 0);
    if (TX.rxHist.length > 24) TX.rxHist.shift();
    if (TX.txHist.length > 24) TX.txHist.shift();
  }
}

function updateLiveViewOnly(views) {
  if (!views.includes(TX.view)) return;
  if (TX.view === 'servers' && typeof window.patchServersLiveDOM === 'function' && window.patchServersLiveDOM()) return;
  if (TX.view === 'tunnels' && typeof window.patchTunnelsLiveDOM === 'function' && window.patchTunnelsLiveDOM()) return;
  const active = document.activeElement;
  if (active && (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA' || active.tagName === 'SELECT') && active.closest('#tx-stage')) {
    return;
  }
  renderCurrentView();
}

async function fetchServerGroups() {
  try {
    const r = await api('api/ui/server-groups');
    if (r && r.ok && r.groups_json) {
      const parsed = JSON.parse(r.groups_json);
      if (Array.isArray(parsed)) {
        TX.srvGroups = parsed.filter(g => g && g.id && g.name).map(g => ({
          id: String(g.id),
          name: String(g.name),
          icon: String(g.icon || '⭐'),
          color: String(g.color || '#0284c7'),
          server_ids: Array.isArray(g.server_ids) ? g.server_ids.map(x => +x).filter(Boolean) : []
        }));
        ls.set('mc_srv_groups_v1', JSON.stringify(TX.srvGroups));
        updateLiveViewOnly(['servers']);
      }
    }
  } catch (e) {}
}

async function saveServerGroups() {
  const payload = JSON.stringify(TX.srvGroups || []);
  ls.set('mc_srv_groups_v1', payload);
  await api('api/ui/server-groups', 'POST', { groups_json: payload });
}

async function fetchServers() {
  const r = await api('api/servers');
  if (r && r.ok) {
    TX.servers = r.servers || [];
    renderNav();
    renderTopbarTelemetry();
    updateLiveViewOnly(['servers', 'dashboard']);
  }
}

async function backgroundProbeServers() {
  if (!TX.token || !TX.servers.length) return;
  if (TX.srvProbeBusy && (Date.now() - TX.srvProbeAt) < 18000) return;
  TX.srvProbeBusy = true;
  TX.srvProbeAt = Date.now();
  try {
    const r = await api('api/servers/probe-all', 'POST', undefined, 25000);
    if (r && r.ok && Array.isArray(r.servers)) {
      TX.servers = r.servers;
      renderNav();
      renderTopbarTelemetry();
      updateLiveViewOnly(['servers', 'dashboard']);
    }
  } catch (e) {
  } finally {
    TX.srvProbeBusy = false;
  }
}

async function fetchTunnels() {
  const r = await api('api/tunnels');
  if (r && r.ok) {
    TX.tunnels = (r.tunnels || []).filter(x => x.status !== 'deleted');
    renderNav();
    renderTopbarTelemetry();
    updateLiveViewOnly(['tunnels', 'servers', 'dashboard']);
  }
}

async function fetchTunnelLivePings(force) {
  if (!TX.token || !TX.tunnels.length) return;
  if (!force && TX.tunPingBusy && (Date.now() - TX.tunPingAt) < 11000) return;
  TX.tunPingBusy = true;
  TX.tunPingAt = Date.now();
  try {
    // Phase 1: Instant cached snapshot (<10ms) if any active tunnel has no live ping yet
    const hasMissing = TX.tunnels.some(tu => !TX.tunPings[String(tu.id)]);
    if (hasMissing) {
      api('api/tunnels/live-pings?cached=1', 'GET', undefined, 6000).then(cr => {
        if (cr && cr.ok && cr.pings && Object.keys(cr.pings).length) {
          TX.tunPings = Object.assign({}, TX.tunPings, cr.pings);
          renderNav();
          renderTopbarTelemetry();
          updateLiveViewOnly(['tunnels', 'servers', 'dashboard']);
        }
      }).catch(() => {});
    }

    // Phase 2: Parallel progressive probing per Iran entry server
    const byIran = new Map();
    TX.tunnels.forEach(tu => {
      const sid = +tu.iran_server_id || 0;
      if (sid > 0) {
        if (!byIran.has(sid)) byIran.set(sid, []);
        byIran.get(sid).push(String(tu.id));
      }
    });

    if (byIran.size <= 1) {
      const r = await api('api/tunnels/live-pings', 'GET', undefined, 18000);
      if (r && r.ok && r.pings) {
        TX.tunPings = Object.assign({}, TX.tunPings, r.pings);
        renderNav();
        renderTopbarTelemetry();
        updateLiveViewOnly(['tunnels', 'servers', 'dashboard']);
      }
    } else {
      const tasks = Array.from(byIran.keys()).map(sid =>
        api('api/tunnels/live-pings?server_id=' + encodeURIComponent(sid), 'GET', undefined, 16000)
          .then(r => {
            if (r && r.ok && r.pings) {
              TX.tunPings = Object.assign({}, TX.tunPings, r.pings);
              renderNav();
              renderTopbarTelemetry();
              updateLiveViewOnly(['tunnels', 'servers', 'dashboard']);
            }
          })
          .catch(() => {})
      );
      await Promise.allSettled(tasks);
    }
  } finally {
    TX.tunPingBusy = false;
  }
}

async function fetchSmartPolicies() {
  const r = await api('api/tunnels/smart/autofailover');
  if (r && r.ok && r.policies) TX.smartPolicies = r.policies;
}

async function fetchHealer() {
  const r = await api('api/tunnels/healer');
  if (r && r.ok) {
    if (r.config) TX.healerCfg = r.config;
    TX.healerEvents = Array.isArray(r.events) ? r.events : [];
    renderTopbarTelemetry();
  }
}

async function refreshCurrentWorkspace() {
  toast(isFa() ? '↻ در حال همگام‌سازی زنده...' : '↻ Syncing live telemetry...');
  await Promise.all([
    fetchLocalStats(),
    fetchServerGroups(),
    fetchTunnels(),
    fetchSmartPolicies(),
    fetchHealer(),
    backgroundProbeServers(),
    fetchTunnelLivePings(true)
  ]);
  await loadViewData(TX.view);
  toast(isFa() ? '✔ همگام‌سازی انجام شد' : '✔ Live data synced', 'ok');
}

async function refreshCoreSnapshot(all) {
  if (TX.pollBusy) return;
  TX.pollBusy = true;
  try {
    await fetchLocalStats();
    if (all) {
      await Promise.all([
        fetchServers(),
        fetchTunnels(),
        fetchSmartPolicies(),
        fetchHealer(),
        typeof window.fetchMonitors === 'function' ? window.fetchMonitors(true) : Promise.resolve(),
        typeof window.fetchOutbound === 'function' ? window.fetchOutbound(true) : Promise.resolve()
      ]);
    }
    await fetchTunnelLivePings();
    if (TX.view === 'dashboard') renderCurrentView();
  } finally {
    TX.pollBusy = false;
  }
}

/* ── Global Command Palette (Ctrl+K) ── */
function openCmdK() {
  if ($('tx-cmdk')) $('tx-cmdk').classList.add('open');
  if ($('cmdk-inp')) {
    $('cmdk-inp').value = '';
    setTimeout(() => $('cmdk-inp')?.focus(), 20);
  }
  TX.cmdIdx = 0;
  renderCmdKResults();
}

function closeCmdK() {
  if ($('tx-cmdk')) $('tx-cmdk').classList.remove('open');
}

function renderCmdKResults() {
  const q = ($('cmdk-inp')?.value || '').trim().toLowerCase();
  const items = [];
  NAV_GROUPS.forEach(g => g.items.forEach(it => {
    items.push({
      tag: t(g.titleKey),
      title: t(it.lblKey),
      sub: 'Workspace',
      fn: () => { closeCmdK(); goView(it.id); }
    });
  }));
  TX.servers.forEach(s => {
    items.push({
      tag: s.role === 'iran' ? 'IR' : 'FR',
      title: s.name + ' (' + (s.host || s.ipv4) + ')',
      sub: isFa() ? 'مدیریت گره / ترمینال' : 'Inspect Node / Terminal',
      fn: () => { closeCmdK(); goView('servers'); setTimeout(() => window.openNodeInspector && window.openNodeInspector(s.id), 40); }
    });
  });
  TX.tunnels.forEach(tu => {
    items.push({
      tag: String(tu.engine || '').toUpperCase(),
      title: tu.name + ' (:' + (tu.tunnel_port || '-') + ')',
      sub: isFa() ? 'ویرایش / مدیریت تانل' : 'Manage Tunnel',
      fn: () => { closeCmdK(); goView('tunnels'); setTimeout(() => window.openTunnelModal && window.openTunnelModal(tu.id), 40); }
    });
  });
  items.push(
    { tag: 'UPD', title: isFa() ? '⬆ مرکز بروزرسانی پنل (GitHub / Mirror / Beta / ZIP)' : '⬆ Panel Update Center (GitHub / Mirror / Beta / ZIP)', sub: 'System', fn: () => { closeCmdK(); openUpdateCenterModal(); } },
    { tag: 'THM', title: isFa() ? '🎨 استودیوی تم (نئون، سایبر، شیشه‌ای، خودکار)' : '🎨 Theme Studio (Neon, Cyber, Glass, Auto)', sub: 'Appearance', fn: () => { closeCmdK(); if (window.openThemeStudio) openThemeStudio(); else goView('settings'); } },
    { tag: 'PRO', title: isFa() ? '🔐 همگام‌سازی گروهی SSL روی سرورها' : '🔐 Bulk SSL Sync to Servers', sub: 'Pro Ops', fn: () => { closeCmdK(); if (window.openSSLSyncModal) openSSLSyncModal(); } },
    { tag: 'PRO', title: isFa() ? '🌐 اسکنر IP تمیز کلودفلر/لبه (Edge Scanner)' : '🌐 Iran Edge / Clean IP Scanner', sub: 'Pro Ops', fn: () => { closeCmdK(); if (window.openEdgeScanModal) openEdgeScanModal(); } },
    { tag: 'PRO', title: isFa() ? '📦 وضعیت باینری‌های موتورها روی همه سرورها' : '📦 Fleet Binaries Status & Updater', sub: 'Pro Ops', fn: () => { closeCmdK(); if (window.openBinariesStatusModal) openBinariesStatusModal(); } },
    { tag: 'PRO', title: isFa() ? '⚡ تست لینک و سرعت بین دو سرور (Linktest iperf3)' : '⚡ Linktest (Ping + iperf3 Bandwidth)', sub: 'Tunnels', fn: () => { closeCmdK(); if (window.openLinktestModal) openLinktestModal(); } },
    { tag: 'ACT', title: isFa() ? '🛡️ تنظیمات هیلر و چرخش خودکار پورت' : '🛡️ Auto-Healer & Port Rotation', sub: 'Action', fn: () => { closeCmdK(); window.openHealerDrawer && window.openHealerDrawer(); } },
    { tag: 'ACT', title: isFa() ? '✦ ساخت تانل هوشمند (Smart Tunnel)' : '✦ Deploy Smart Tunnel', sub: 'Action', fn: () => { closeCmdK(); goView('tunnels'); setTimeout(() => window.openTunnelModal && window.openTunnelModal(0, 'smart'), 40); } },
    { tag: 'ACT', title: isFa() ? '↻ بررسی همه سرورها (Probe All)' : '↻ Probe All Nodes', sub: 'Action', fn: () => { closeCmdK(); window.probeAllNodes && window.probeAllNodes(); } },
    { tag: 'UI', title: isFa() ? '🖥️ بازگشت به نسخه کامل دسکتاپ' : '🖥️ Switch to Full Desktop UI', sub: 'Interface', fn: () => switchUIMode('advanced') },
    { tag: 'UI', title: isFa() ? '📱 سوییچ به وب‌اپ موبایل' : '📱 Switch to Mobile Web App', sub: 'Interface', fn: () => switchUIMode('simple') }
  );

  TX.cmdItems = items.filter(x => !q || (`${x.tag} ${x.title} ${x.sub}`).toLowerCase().includes(q)).slice(0, 14);
  if (TX.cmdIdx >= TX.cmdItems.length) TX.cmdIdx = 0;
  const listEl = $('cmdk-list');
  if (!listEl) return;
  listEl.innerHTML = TX.cmdItems.length ? TX.cmdItems.map((it, idx) => `
    <button type="button" class="tx-cmdk-item ${idx === TX.cmdIdx ? 'active' : ''}" onclick="TX.cmdItems[${idx}] && TX.cmdItems[${idx}].fn()">
      <div>
        <div style="font-weight:700; font-size:0.84rem;">${esc(it.title)}</div>
        <div style="font-size:0.7rem; color:var(--muted);">${esc(it.sub)}</div>
      </div>
      <span class="tx-pill sky mono">${esc(it.tag)}</span>
    </button>`).join('') : `<div class="tx-empty" style="padding:18px;">${esc(t('no_data'))}</div>`;
}

function onCmdKKey(e) {
  if (e.key === 'Escape') { closeCmdK(); return; }
  if (!TX.cmdItems.length) return;
  if (e.key === 'ArrowDown') {
    e.preventDefault();
    TX.cmdIdx = (TX.cmdIdx + 1) % TX.cmdItems.length;
    renderCmdKResults();
  } else if (e.key === 'ArrowUp') {
    e.preventDefault();
    TX.cmdIdx = (TX.cmdIdx - 1 + TX.cmdItems.length) % TX.cmdItems.length;
    renderCmdKResults();
  } else if (e.key === 'Enter') {
    e.preventDefault();
    if (TX.cmdItems[TX.cmdIdx]) TX.cmdItems[TX.cmdIdx].fn();
  }
}

document.addEventListener('keydown', e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    if ($('tx-app')?.classList.contains('hidden')) return;
    if ($('tx-cmdk')?.classList.contains('open')) closeCmdK();
    else openCmdK();
  } else if (e.key === 'Escape') {
    closeCmdK();
    closeModal();
    closeOverlays();
    closeThemePopover();
  }
});

/* ── Auth & Boot Lifecycle ── */
function showLogin() {
  stopTimers();
  $('tx-app')?.classList.add('hidden');
  $('tx-login')?.classList.remove('hidden');
}

function stopTimers() {
  TX.timers.forEach(clearInterval);
  TX.timers = [];
}

async function doLogin() {
  const btn = $('lg-btn'), err = $('lg-err');
  if (err) err.classList.add('hidden');
  if (btn) btn.disabled = true;
  try {
    const r = await api('api/login', 'POST', {
      username: $('lg-user').value.trim(),
      password: $('lg-pass').value,
      totp_code: $('lg-totp').value.trim()
    });
    if (r && r.ok && r.token) {
      TX.token = r.token;
      ls.set('mc_token', TX.token);
      await enterApp();
    } else {
      if (err) {
        err.textContent = (r && r.error) || (isFa() ? 'نام کاربری یا رمز عبور اشتباه است' : 'Invalid credentials');
        err.classList.remove('hidden');
      }
    }
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function doLogout() {
  try { await api('api/logout', 'POST'); } catch (e) {}
  TX.token = '';
  ls.del('mc_token');
  showLogin();
}

/* ── Live Update Checker & Full Panel Update Center Modal ── */
async function checkUpdatesLive(notify) {
  if (!TX.token) return null;
  TX.lastUpdCheckAt = Date.now();
  try {
    const u = await api('api/update/check', 'GET', undefined, 12000);
    if (!u || !u.ok || !u.check) {
      if (notify) toast((u && u.error) || (isFa() ? 'خطا در بررسی آپدیت' : 'Update check failed'), 'bad');
      return null;
    }
    const c = u.check;
    TX.updCheck = c;
    TX.updAvail = !!c.update_available;
    const shortVer = 'v' + String(c.current_version || '1.0.7').replace(/^v/i, '') + (c.installed_beta_build > 0 ? (' • B' + c.installed_beta_build) : '');
    TX.version = shortVer;

    const verTag = TX.version + ' • WEB APP';
    if ($('app-ui-tag')) $('app-ui-tag').textContent = verTag;
    if ($('lg-ui-badge')) $('lg-ui-badge').textContent = verTag;
    if ($('top-upd-ver')) $('top-upd-ver').textContent = shortVer;
    const pill = $('top-upd-btn');
    const dot = $('top-upd-dot');
    if (pill) {
      pill.classList.toggle('has-upd', TX.updAvail);
      pill.title = TX.updAvail
        ? (isFa() ? 'نسخه جدید آماده است — برای باز کردن مرکز آپدیت کلیک کنید' : 'Update Available — Click to open Update Center')
        : ('MControl ' + shortVer);
    }
    if (dot) dot.className = 'tx-dot ' + (TX.updAvail ? 'warn pulse' : 'ok');

    const latestVer = (c.github && c.github.available && c.github.version)
      || (c.mirror && c.mirror.available && c.mirror.version)
      || (c.beta && c.beta.enabled && c.beta.available ? ('Beta #' + c.beta.build) : '')
      || (c.beta_mirror && c.beta_mirror.available ? ('Beta #' + c.beta_mirror.build) : '');

    if ($('top-upd-badge')) {
      $('top-upd-badge').textContent = latestVer
        ? ('↑ ' + (String(latestVer).startsWith('Beta') ? latestVer : ('v' + latestVer)))
        : (isFa() ? '↑ آپدیت' : '↑ Update');
    }

    if (TX.updAvail && latestVer && latestVer !== TX.lastNotifiedVer) {
      TX.lastNotifiedVer = latestVer;
      toast((isFa() ? '🔔 نسخه جدید MControl آماده است: ' : '🔔 New MControl update available: ') + latestVer, 'ok');
    } else if (notify) {
      toast(TX.updAvail
        ? ((isFa() ? 'نسخه جدید موجود است: ' : 'Update available: ') + (latestVer || ''))
        : (isFa() ? '✔ پنل به‌روز است' : '✔ MControl is up to date'), 'ok');
    }
    if ($('tx-upd-center-body')) renderUpdateCenterBody();
    return c;
  } catch (e) {
    return null;
  }
}

document.addEventListener('visibilitychange', () => {
  if (!document.hidden && TX.token && (Date.now() - TX.lastUpdCheckAt > 30000)) {
    checkUpdatesLive(false);
  }
});

function renderUpdateCenterBody() {
  const host = $('tx-upd-center-body');
  if (!host) return;
  const c = TX.updCheck;
  if (!c) {
    host.innerHTML = `<div class="tx-empty" style="padding:24px;">${isFa() ? '⏳ در حال بررسی آخرین نسخه از گیت‌هاب و میرور ایران...' : '⏳ Checking GitHub & Iran Mirror releases...'}</div>`;
    return;
  }
  const fmtSrc = s => {
    if (!s) return '<span style="color:var(--muted);">—</span>';
    if (s.error) return `<span style="color:var(--bad);">${esc(s.error)}</span>`;
    if (s.available) return `<span class="tx-pill warn mono">v${esc(s.version)} · ${isFa() ? 'جدید!' : 'NEW'}</span>`;
    return `<span class="tx-pill ok mono">v${esc(s.version)} · ${isFa() ? 'به‌روز' : 'Up to date'}</span>`;
  };
  const fmtBeta = b => {
    if (!b) return '<span style="color:var(--muted);">—</span>';
    if (b.error) return `<span style="color:var(--bad);">${esc(b.error)}</span>`;
    if (b.available) return `<span class="tx-pill warn mono">v${esc(b.tag || b.build)} · ${isFa() ? 'جدید!' : 'NEW'}</span>`;
    return `<span class="tx-pill ok mono">v${esc(b.tag || c.current_version)} · ${isFa() ? 'به‌روز' : 'Up to date'}</span>`;
  };
  const curLbl = 'v' + String(c.current_version || '').replace(/^v/i, '') + (c.installed_beta_build > 0 ? (' • Beta #' + c.installed_beta_build) : '');
  const betaOn = !!(c.beta && c.beta.enabled);

  host.innerHTML = `
    <div class="tx-kv"><span>${isFa() ? 'نسخه نصب‌شده' : 'Installed Version'}</span><span class="mono"><b>${esc(curLbl)}</b> ${c.via_outbound ? '<span class="tx-pill sky">via Outbound</span>' : ''}</span></div>
    <div class="tx-kv"><span>${isFa() ? 'گیت‌هاب رسمی (Official GitHub)' : 'Official GitHub'}</span><span>${fmtSrc(c.github)}</span></div>
    <div class="tx-kv"><span>${isFa() ? 'میرور ایران (Iran Mirror)' : 'Iran Mirror'}</span><span>${fmtSrc(c.mirror)}</span></div>
    ${betaOn ? `
      <div class="tx-kv"><span>Rolling Beta (GitHub)</span><span>${fmtBeta(c.beta)}</span></div>
      <div class="tx-kv"><span>Rolling Beta (Iran Mirror)</span><span>${fmtBeta(c.beta_mirror)}</span></div>` : ''}

    <label class="tx-check-row" style="margin-top:10px;">
      <span>${isFa() ? 'فعال‌سازی بیلدهای بتای روزانه (Rolling Beta Builds)' : 'Enable Rolling Beta Builds (latest commits before release)'}</span>
      <input type="checkbox" id="tx-upd-beta-chk" ${betaOn ? 'checked' : ''} onchange="toggleBetaBuildsFromModal(this.checked)">
    </label>

    ${c.changelog ? `
      <div class="tx-card" style="padding:11px 13px; margin:10px 0; background:var(--well);">
        <div style="font-weight:800; font-size:0.78rem; color:var(--accent); margin-bottom:6px;">${esc(c.changelog_title || "What's New")}</div>
        <pre class="tx-pre" style="max-height:150px; background:transparent; border:none; padding:0;">${esc(c.changelog)}</pre>
      </div>` : ''}

    <div class="tx-row" style="margin-top:12px; justify-content:center;">
      <button type="button" class="tx-btn sm" onclick="checkUpdatesLive(true)">🔍 ${isFa() ? 'بررسی مجدد' : 'Check Now'}</button>
      <button type="button" class="tx-btn sm pri" onclick="startPanelRemoteUpdate('github')">⬇ ${isFa() ? 'آپدیت از گیت‌هاب' : 'Update from GitHub'}</button>
      <button type="button" class="tx-btn sm ok" onclick="startPanelRemoteUpdate('mirror')">⬇ ${isFa() ? 'آپدیت از میرور ایران' : 'Update from Iran Mirror'}</button>
      ${betaOn ? `
        <button type="button" class="tx-btn sm warn" onclick="startPanelRemoteUpdate('beta')">⚡ Beta (GitHub)</button>
        <button type="button" class="tx-btn sm warn" onclick="startPanelRemoteUpdate('beta_mirror')">⚡ Beta (Mirror)</button>` : ''}
    </div>

    <div style="margin-top:14px; padding-top:12px; border-top:1px solid var(--border); display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:10px;">
      <div>
        <strong style="font-size:0.8rem;">${isFa() ? '📦 آپدیت آفلاین با فایل ZIP' : '📦 Offline ZIP Update'}</strong>
        <div class="tx-sub">${isFa() ? 'بسته رسمی .zip پنل را مستقیم آپلود و نصب کنید' : 'Upload a release .zip package directly'}</div>
      </div>
      <div class="tx-row" style="gap:6px;">
        <label class="tx-btn sm warn" style="cursor:pointer;">⬆ ${isFa() ? 'آپلود و نصب ZIP' : 'Upload & Install ZIP'}<input type="file" accept=".zip" hidden onchange="uploadOfflineUpdateZip(this)"></label>
        <button type="button" class="tx-btn sm" onclick="closeModal(); if(window.openBinariesStatusModal) openBinariesStatusModal();">🧩 ${isFa() ? 'وضعیت باینری‌ها' : 'Binaries'}</button>
      </div>
    </div>

    <div id="tx-upd-prog" class="hidden" style="margin-top:14px; padding-top:12px; border-top:1px solid var(--border);">
      <div class="tx-between" style="margin-bottom:6px;">
        <strong id="tx-upd-stage" style="font-size:0.82rem;">Running...</strong>
        <span class="tx-pill sky mono" id="tx-upd-pct">0%</span>
      </div>
      <div class="tx-bar-wrap" style="margin-bottom:8px;"><div class="tx-bar" id="tx-upd-bar" style="width:0%; background:var(--accent);"></div></div>
      <pre class="tx-pre" id="tx-upd-logs" style="max-height:170px;"></pre>
    </div>`;
}

function openUpdateCenterModal() {
  openModal(
    isFa() ? '⬆ مرکز بروزرسانی پنل MControl' : '⬆ MControl Panel Update Center',
    '<div id="tx-upd-center-body"></div>',
    `<button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('close'))}</button>`,
    'lg'
  );
  renderUpdateCenterBody();
  checkUpdatesLive(false);
}

async function toggleBetaBuildsFromModal(enabled) {
  const cur = await api('api/settings');
  const base = (cur && cur.ok && cur.settings) ? cur.settings : (TX.panelSettings || {});
  const r = await api('api/settings', 'POST', Object.assign({}, base, { beta_builds: !!enabled }));
  if (r && r.ok) {
    TX.panelSettings = Object.assign({}, base, { beta_builds: !!enabled });
    toast(enabled ? (isFa() ? '✔ بیلدهای بتا فعال شد' : '✔ Rolling Beta Builds enabled') : (isFa() ? 'بیلدهای بتا غیرفعال شد' : 'Rolling Beta Builds disabled'), 'ok');
    checkUpdatesLive(false);
  } else {
    toast((r && r.error) || 'Failed', 'bad');
  }
}

async function startPanelRemoteUpdate(source) {
  if (!confirm((isFa() ? 'پنل MControl از منبع ' : 'Update MControl from ') + source + (isFa() ? ' بروزرسانی و ریستارت شود؟' : ' and restart?'))) return;
  const prog = $('tx-upd-prog');
  if (prog) prog.classList.remove('hidden');
  if ($('tx-upd-stage')) $('tx-upd-stage').textContent = 'Starting update from ' + source + '...';
  if ($('tx-upd-pct')) $('tx-upd-pct').textContent = '5%';
  if ($('tx-upd-bar')) $('tx-upd-bar').style.width = '5%';
  const r = await api('api/update/remote', 'POST', { source }, 30000);
  if (!r || !r.ok) {
    toast((r && r.error) || 'Update failed', 'bad');
    if ($('tx-upd-stage')) $('tx-upd-stage').textContent = (r && r.error) || 'Failed';
    return;
  }
  pollUpdateJobStatus();
}

async function uploadOfflineUpdateZip(inp) {
  if (!inp.files || !inp.files[0]) return;
  if (!confirm(isFa() ? 'فایل ZIP آپلود و نصب شود؟' : 'Upload and install this offline update ZIP?')) { inp.value = ''; return; }
  const prog = $('tx-upd-prog');
  if (prog) prog.classList.remove('hidden');
  if ($('tx-upd-stage')) $('tx-upd-stage').textContent = 'Uploading offline ZIP...';
  if ($('tx-upd-pct')) $('tx-upd-pct').textContent = '10%';
  if ($('tx-upd-bar')) $('tx-upd-bar').style.width = '10%';
  const fd = new FormData();
  fd.append('file', inp.files[0]);
  const r = await apiForm('api/update/upload', fd, 120000);
  inp.value = '';
  if (!r || !r.ok) {
    toast((r && r.error) || 'Upload failed', 'bad');
    return;
  }
  pollUpdateJobStatus();
}

function pollUpdateJobStatus() {
  if (TX.updPollTimer) clearInterval(TX.updPollTimer);
  TX.updPollTimer = setInterval(async () => {
    try {
      const r = await api('api/update/status', 'GET', undefined, 5000);
      if (!r || !r.ok || !r.job) {
        // Panel likely restarting
        if ($('tx-upd-stage')) $('tx-upd-stage').textContent = isFa() ? 'در حال ریستارت پنل...' : 'Restarting panel...';
        return;
      }
      const j = r.job;
      const pct = Math.min(100, Number(j.percent) || 0);
      if ($('tx-upd-pct')) $('tx-upd-pct').textContent = pct + '%';
      if ($('tx-upd-bar')) $('tx-upd-bar').style.width = pct + '%';
      if ($('tx-upd-stage')) $('tx-upd-stage').textContent = j.stage || 'Running...';
      if (j.logs && $('tx-upd-logs')) {
        $('tx-upd-logs').textContent = Array.isArray(j.logs) ? j.logs.join('\n') : String(j.logs);
        $('tx-upd-logs').scrollTop = $('tx-upd-logs').scrollHeight;
      }
      if (j.done) {
        clearInterval(TX.updPollTimer);
        if (j.success) {
          toast(isFa() ? '✔ آپدیت کامل شد! در حال بارگذاری مجدد...' : '✔ Update complete! Reloading...', 'ok');
          setTimeout(() => location.reload(), 3400);
        } else {
          toast(j.error || 'Update failed', 'bad');
        }
      }
    } catch (e) {
      clearInterval(TX.updPollTimer);
      if ($('tx-upd-pct')) $('tx-upd-pct').textContent = '100%';
      if ($('tx-upd-bar')) $('tx-upd-bar').style.width = '100%';
      if ($('tx-upd-stage')) $('tx-upd-stage').textContent = isFa() ? 'در حال ریستارت با نسخه جدید...' : 'Restarting with new version...';
      setTimeout(() => location.reload(), 3500);
    }
  }, 950);
}

async function loadPanelMeta() {
  const [r, rt, rq, rsb] = await Promise.all([
    api('api/settings').catch(() => null),
    api('api/pro/tags').catch(() => null),
    api('api/pro/quotas').catch(() => null),
    api('api/storage-box/list').catch(() => null)
  ]);
  if (r && r.ok && r.settings) {
    TX.panelSettings = r.settings;
    const nm = (r.settings.panel_name || 'MControl').trim();
    TX.panelName = nm.toUpperCase().includes('NOC') ? nm : (nm.toUpperCase() + ' NOC');
  }
  if (rt && rt.ok && rt.tags) TX.srvTags = rt.tags;
  if (rq && rq.ok && rq.quotas) TX.srvQuotas = rq.quotas;
  if (rsb && rsb.ok && Array.isArray(rsb.files)) TX.storageFiles = rsb.files;
  if ($('app-panel-name')) $('app-panel-name').textContent = TX.panelName;
  if ($('lg-panel-name')) $('lg-panel-name').textContent = TX.panelName;
  document.title = TX.panelName + ' — ' + t('ui_badge');
  loadThemePrefsFromServer();
  checkUpdatesLive(false);
}

async function enterApp() {
  $('tx-login')?.classList.add('hidden');
  $('tx-app')?.classList.remove('hidden');
  stopTimers();
  await Promise.all([loadPanelMeta(), fetchServerGroups(), fetchTunnels(), fetchHealer()]);
  goView(TX.view);

  // Kick off immediate live server & tunnel probing so telemetry is live on every tab
  setTimeout(() => {
    if (!TX.token) return;
    backgroundProbeServers();
    fetchTunnelLivePings();
  }, 800);

  let fastTick = 0;
  TX.timers.push(setInterval(() => {
    if (!TX.token || document.hidden) return;
    fastTick++;
    if (TX.view === 'dashboard') {
      fetchLocalStats().then(() => { if (TX.view === 'dashboard') renderCurrentView(); });
    }
    if (TX.view === 'tunnels' || TX.view === 'dashboard' || (fastTick % 2 === 0)) {
      fetchTunnelLivePings();
    }
  }, 5000));

  TX.timers.push(setInterval(() => {
    if (!TX.token || document.hidden) return;
    backgroundProbeServers();
  }, 8000));

  TX.timers.push(setInterval(() => {
    if (!TX.token || document.hidden) return;
    fetchTunnels();
    fetchHealer();
  }, 16000));

  TX.timers.push(setInterval(() => {
    if (!TX.token || document.hidden) return;
    checkUpdatesLive(false);
  }, 60000));
}

(async function bootTestUI() {
  applyTheme();
  applyLang();
  ls.set('mc_ui_mode', 'test');
  try { document.cookie = 'mc_ui_mode=test; path=/; max-age=31536000; SameSite=Lax'; } catch (e) {}
  if (new URLSearchParams(location.search).get('mode')) {
    try { history.replaceState(null, '', location.pathname); } catch (e) {}
  }
  if (TX.token) {
    const r = await api('api/servers');
    if (r && r.ok) {
      TX.servers = r.servers || [];
      api('api/ui/mode', 'POST', { mode: 'test' }).catch(() => {});
      await enterApp();
      return;
    }
    TX.token = '';
    ls.del('mc_token');
  }
  showLogin();
})();
