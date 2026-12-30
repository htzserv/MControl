/* MControl — "تست / Test" NOC Core Runtime, i18n, SVG Icons, Overlays & Live Telemetry */
'use strict';

const TX = {
  token: ls.get('mc_token', ''),
  lang: ls.get('mc_lang', 'fa') === 'en' ? 'en' : 'fa',
  theme: (() => { const v = ls.get('mc_test_theme', 'dark'); return ['auto', 'dark', 'midnight', 'light'].includes(v) ? v : 'dark'; })(),
  accent: (() => { const v = ls.get('mc_test_accent', 'amber'); return ['amber', 'sky', 'cyan', 'indigo', 'emerald', 'rose'].includes(v) ? v : 'amber'; })(),
  density: ls.get('mc_test_density', 'normal') === 'compact' ? 'compact' : 'normal',
  radius: parseInt(ls.get('mc_test_radius', '14'), 10) || 14,
  accordion: ls.get('mc_test_accordion_v2', '0') === '1',
  railCompact: false,
  collapsedGrps: (() => {
    try {
      const saved = JSON.parse(ls.get('mc_test_nav_col_v4', 'null'));
      if (saved && typeof saved === 'object') return saved;
    } catch (e) {}
    return { grp_core: false, grp_edge: false, grp_ops: true };
  })(),
  view: ls.get('mc_test_view', 'dashboard') || 'dashboard',
  panelName: 'MControl',
  version: 'v1.2.1',
  servers: [],
  binStatus: {},
  updateAvailable: false,
  updateLatestVer: '',
  srvGroups: (() => { try { const a = JSON.parse(ls.get('mc_srv_groups_v1', '[]')); return Array.isArray(a) ? a : []; } catch (e) { return []; } })(),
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
  domains: { zones: [], records: [], config: {} },
  dcStatus: { servers: [], config: {}, options: null },
  localStats: null,
  rxHist: [],
  txHist: [],
  timers: [],
  pollBusy: false,
  cmdItems: [],
  cmdIdx: 0
};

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
    logout: `<svg ${s}><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>`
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
    grp_core: 'سرورها و تانل‌ها',
    grp_edge: 'مانیتورینگ و شبکه',
    grp_ops: 'عملیات و تنظیمات',
    grp_sys: 'سیستم',
    v_dashboard: 'داشبورد',
    v_servers: 'گره‌ها و سرورها',
    v_tunnels: 'تانل‌ها و روتینگ',
    v_benchmark: 'بنچمارک و ماتریس',
    v_monitors: 'مانیتورینگ و آپتایم',
    v_outbound: 'اوتباند (Xray Core)',
    v_domains: 'دامنه‌ها و SSL',
    v_datacenters: 'دیتاسنترهای ابری',
    v_terminal: 'ترمینال، فایل و اسکریپت',
    v_automation: 'استوریج، زمان‌بندی و لاگ',
    v_settings: 'تنظیمات و ظاهر پنل',
    v_updater: 'مرکز بروزرسانی',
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
    v_benchmark: 'Benchmark & Matrix',
    v_monitors: 'Uptime Monitors',
    v_outbound: 'Outbound (Xray Core)',
    v_domains: 'Domains & SSL',
    v_datacenters: 'Cloud Datacenters',
    v_terminal: 'Terminal, Files & Vault',
    v_automation: 'Storage, Cron & Audit',
    v_settings: 'Panel Settings',
    v_updater: 'Update Center',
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
    const isTermEp = /term-auth|ws-custom-ticket|terminal\/|exec/i.test(String(path || ''));
    if (res.status === 401 && path !== 'api/login' && !isTermEp) {
      const txt401 = await res.text().catch(() => '');
      let p401 = null;
      try { p401 = JSON.parse(txt401); } catch (e) {}
      const err401 = String((p401 && p401.error) || '').trim().toLowerCase();
      if (!err401 || err401 === 'unauthorized' || err401 === 'session expired') {
        TX.token = '';
        ls.del('mc_token');
        showLogin();
        return { ok: false, unauthorized: true, error: 'Unauthorized' };
      }
      return p401 || { ok: false, error: err401 };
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
    if (res.status === 401) { TX.token = ''; ls.del('mc_token'); showLogin(); return { ok: false, unauthorized: true, error: 'Unauthorized' }; }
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
    if (res.status === 401) { TX.token = ''; ls.del('mc_token'); showLogin(); return; }
    if (!res.ok) { toast('Download failed (HTTP ' + res.status + ')', 'bad'); return; }
    const cd = res.headers.get('Content-Disposition') || '';
    const mCd = /filename\*?=(?:UTF-8''|"?)([^";\n]+)"?/i.exec(cd);
    let outName = filename || 'download';
    if (mCd && mCd[1]) {
      try { outName = decodeURIComponent(mCd[1].trim()); } catch (_) { outName = mCd[1].trim(); }
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = outName;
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
  if ($('dr-title')) {
    if (String(title || '').includes('<svg')) $('dr-title').innerHTML = title;
    else $('dr-title').textContent = title || '';
  }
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
      { id: 'benchmark', ico: 'zap', lblKey: 'v_benchmark' }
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
      { id: 'settings', ico: 'sliders', lblKey: 'v_settings' },
      { id: 'updater', ico: 'download', lblKey: 'v_updater', onClick: 'openUpdateModal()' }
    ]
  }
];

function toggleNavGroup(key) {
  const el = document.querySelector(`.rail-grp[data-grp="${key}"]`);
  const willOpen = !!TX.collapsedGrps[key];
  if (willOpen && TX.accordion) {
    NAV_GROUPS.forEach(g => {
      if (g.titleKey !== key) {
        TX.collapsedGrps[g.titleKey] = true;
        const other = document.querySelector(`.rail-grp[data-grp="${g.titleKey}"]`);
        if (other) other.classList.remove('open');
      }
    });
  }
  TX.collapsedGrps[key] = !willOpen;
  ls.set('mc_test_nav_col_v4', JSON.stringify(TX.collapsedGrps));
  if (el) el.classList.toggle('open', willOpen);
  else renderNav();
}

function setAllNavGroups(open) {
  NAV_GROUPS.forEach(g => {
    TX.collapsedGrps[g.titleKey] = !open;
    const el = document.querySelector(`.rail-grp[data-grp="${g.titleKey}"]`);
    if (el) el.classList.toggle('open', !!open);
  });
  ls.set('mc_test_nav_col_v4', JSON.stringify(TX.collapsedGrps));
}

function toggleAllNavGroups() {
  const anyClosed = NAV_GROUPS.some(g => !!TX.collapsedGrps[g.titleKey]);
  setAllNavGroups(anyClosed);
}

function renderNav(forceRebuild) {
  const host = $('tx-nav-groups');
  if (host) {
    const canPatch = !forceRebuild && host.dataset.lang === TX.lang && host.querySelector('.rail-pin');
    if (canPatch) {
      const dashAct = TX.view === 'dashboard';
      const pin = host.querySelector('.rail-pin');
      if (pin) pin.classList.toggle('has-active', dashAct);
      host.querySelectorAll('.rail-nav-btn[data-vid]').forEach(btn => {
        btn.classList.toggle('active', btn.dataset.vid === TX.view);
      });
      const activeGrpKey = (NAV_GROUPS.find(g => g.items.some(it => it.id === TX.view)) || {}).titleKey || '';
      NAV_GROUPS.forEach(grp => {
        const hasAct = grp.titleKey === activeGrpKey;
        const gEl = host.querySelector(`.rail-grp[data-grp="${grp.titleKey}"]`);
        if (gEl) {
          gEl.classList.toggle('has-active', hasAct);
          if (hasAct && TX.collapsedGrps[grp.titleKey]) {
            TX.collapsedGrps[grp.titleKey] = false;
            gEl.classList.add('open');
          } else if (TX.accordion && activeGrpKey && !hasAct && !TX.collapsedGrps[grp.titleKey]) {
            TX.collapsedGrps[grp.titleKey] = true;
            gEl.classList.remove('open');
          }
        }
        grp.items.forEach(it => {
          if (it.cntFn) {
            const cEl = host.querySelector(`.rail-nav-cnt[data-cnt="${it.id}"]`);
            if (cEl) cEl.textContent = String(it.cntFn());
          }
        });
      });
    } else {
      host.dataset.lang = TX.lang;
      const dashAct = TX.view === 'dashboard';
      const pinHtml = `
        <div class="rail-pin ${dashAct ? 'has-active' : ''}">
          <button type="button" class="rail-nav-btn ${dashAct ? 'active' : ''}" data-vid="dashboard" onclick="goView('dashboard')">
            <span class="rail-nav-ico">${ic('radar', 16)}</span>
            <span class="rail-nav-lbl">${esc(t('v_dashboard'))}</span>
          </button>
        </div>`;
      const grpHtml = NAV_GROUPS.map(grp => {
        const hasAct = grp.items.some(it => it.id === TX.view);
        if (hasAct && TX.collapsedGrps[grp.titleKey]) {
          TX.collapsedGrps[grp.titleKey] = false;
        }
        const isOpen = !TX.collapsedGrps[grp.titleKey];
        return `
        <div class="rail-grp ${isOpen ? 'open' : ''} ${hasAct ? 'has-active' : ''}" data-grp="${grp.titleKey}">
          <button type="button" class="rail-h-btn" onclick="toggleNavGroup('${grp.titleKey}')">
            <span class="rail-h-l"><span>${esc(t(grp.titleKey))}</span><span class="rail-h-cnt">${grp.items.length}</span></span>
            <svg class="rail-chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><polyline points="6 9 12 15 18 9"/></svg>
          </button>
          <div class="rail-items"><div class="rail-items-in">
            ${grp.items.map(it => {
              const act = TX.view === it.id ? 'active' : '';
              const cnt = it.cntFn ? `<span class="rail-nav-cnt" data-cnt="${it.id}">${esc(it.cntFn())}</span>` : '';
              const clk = it.onClick ? it.onClick : `goView('${it.id}')`;
              return `<button type="button" class="rail-nav-btn ${act}" data-vid="${it.id}" onclick="${clk}" title="${esc(t(it.lblKey))}">
                <span class="rail-nav-ico">${ic(it.ico, 16)}</span>
                <span class="rail-nav-lbl">${esc(t(it.lblKey))}</span>
                ${cnt}
              </button>`;
            }).join('')}
          </div></div>
        </div>`;
      }).join('');
      host.innerHTML = pinHtml + grpHtml;
    }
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
    const allOk = srvOn === TX.servers.length && TX.servers.length > 0 && tunConn === tunAct.length;
    strip.innerHTML = `
      <span class="tx-tel-chip ${allOk ? 'ok-pill' : ''}" onclick="goView('servers')"><span class="tx-dot ${srvOn === TX.servers.length && TX.servers.length ? 'ok' : (srvOn ? 'warn' : 'bad')}"></span>${isFa() ? 'سرور:' : 'Nodes:'} <b class="mono">${srvOn}/${TX.servers.length}</b></span>
      <span class="tx-tel-chip" onclick="goView('tunnels')"><span class="tx-dot ${tunConn === tunAct.length && tunAct.length ? 'ok' : (tunConn ? 'warn' : 'bad')}"></span>${isFa() ? 'تانل:' : 'Tuns:'} <b class="mono">${tunConn}/${tunAct.length}</b></span>
      <span class="tx-tel-chip tx-tel-bw mono" onclick="goView('tunnels')">↓ ${fmtBytes(rxSum)}/s · ↑ ${fmtBytes(txSum)}/s</span>`;
  }
  const hBtn = $('top-healer-btn');
  if (hBtn) {
    const c = TX.healerCfg || {};
    const tgOn = c.telegram_alert !== false;
    hBtn.className = 'tx-btn sm ' + (tgOn ? 'ok' : '');
    hBtn.innerHTML = `${ic('shield', 14)}<span>${isFa() ? (tgOn ? 'هشدار: فعال' : 'هشدار: خاموش') : (tgOn ? 'Alerts: ON' : 'Alerts: OFF')}</span>`;
  }
}

/* ── Exact MBot Theme, 6-Accent Palette, Density & Radius Engine ── */
const MC_TEST_ACCENTS = {
  amber:   { dark: ['#fbbf24', '#f97316'], light: ['#d97706', '#f59e0b'], fa: 'طلایی / کهربایی', en: 'Amber Gold' },
  sky:     { dark: ['#38bdf8', '#6366f1'], light: ['#0284c7', '#0ea5e9'], fa: 'آبی آسمانی',     en: 'Sky Blue' },
  cyan:    { dark: ['#22d3ee', '#0284c7'], light: ['#0891b2', '#06b6d4'], fa: 'فیروزه‌ای',      en: 'Cyan' },
  indigo:  { dark: ['#818cf8', '#a855f7'], light: ['#4f46e5', '#7c3aed'], fa: 'نیلی / بنفش',    en: 'Indigo' },
  emerald: { dark: ['#34d399', '#059669'], light: ['#059669', '#10b981'], fa: 'سبز زمردی',      en: 'Emerald' },
  rose:    { dark: ['#fb7185', '#ec4899'], light: ['#e11d48', '#f43f5e'], fa: 'رز / صورتی',     en: 'Rose' }
};

function resolveEffectiveTestTheme(pref) {
  if (pref === 'auto') {
    return (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) ? 'dark' : 'light';
  }
  return ['dark', 'midnight', 'light'].includes(pref) ? pref : 'dark';
}

function applyTheme() {
  const th = resolveEffectiveTestTheme(TX.theme);
  document.documentElement.setAttribute('data-theme', th);
  document.documentElement.setAttribute('data-density', TX.density === 'compact' ? 'compact' : 'normal');
  const pal = MC_TEST_ACCENTS[TX.accent] || MC_TEST_ACCENTS.amber;
  const pair = th === 'light' ? pal.light : pal.dark;
  const rs = document.documentElement.style;
  rs.setProperty('--accent', pair[0]);
  rs.setProperty('--accent2', pair[1]);
  rs.setProperty('--accent-2', pair[1]);
  rs.setProperty('--accent-soft', `color-mix(in srgb, ${pair[0]} 14%, transparent)`);
  rs.setProperty('--border-hi', `color-mix(in srgb, ${pair[0]} 46%, transparent)`);
  const rad = Math.max(8, Math.min(20, parseInt(TX.radius || 14, 10) || 14));
  rs.setProperty('--radius', rad + 'px');
  rs.setProperty('--radius-sm', Math.max(7, rad - 4) + 'px');

  const ico = th === 'light' ? ic('moon', 15) : ic('sun', 15);
  if ($('lg-theme-btn')) $('lg-theme-btn').innerHTML = ico;
  if ($('top-theme-btn')) $('top-theme-btn').innerHTML = ico;
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute('content', th === 'light' ? '#f4f7fb' : (th === 'midnight' ? '#050810' : '#0b1020'));
}

function setTestUIPref(key, val) {
  if (key === 'theme') { TX.theme = val; ls.set('mc_test_theme', val); }
  else if (key === 'accent') { TX.accent = val; ls.set('mc_test_accent', val); }
  else if (key === 'density') { TX.density = val; ls.set('mc_test_density', val); }
  else if (key === 'radius') { TX.radius = parseInt(val, 10) || 14; ls.set('mc_test_radius', String(TX.radius)); }
  else if (key === 'accordion') { TX.accordion = !!val; ls.set('mc_test_accordion_v2', TX.accordion ? '1' : '0'); }
  applyTheme();
  if (TX.view === 'settings' && typeof OPS_UI !== 'undefined' && OPS_UI.setTab === 'appearance') renderCurrentView();
}

function toggleTheme() {
  const eff = resolveEffectiveTestTheme(TX.theme);
  TX.theme = eff === 'light' ? 'dark' : 'light';
  ls.set('mc_test_theme', TX.theme);
  applyTheme();
}

function replayTestLogo(svg) {
  if (!svg) return;
  svg.querySelectorAll('.mc-pen-stroke').forEach(p => {
    p.style.animation = 'none';
    void p.offsetWidth;
    p.style.animation = '';
  });
}

if (window.matchMedia) {
  const mq = window.matchMedia('(prefers-color-scheme: dark)');
  const onSys = () => { if (TX.theme === 'auto') applyTheme(); };
  if (typeof mq.addEventListener === 'function') mq.addEventListener('change', onSys);
  else if (typeof mq.addListener === 'function') mq.addListener(onSys);
}

function applyLang() {
  document.documentElement.lang = TX.lang;
  document.documentElement.dir = isFa() ? 'rtl' : 'ltr';
  const lbl = TX.lang.toUpperCase();
  if ($('lg-lang-btn')) $('lg-lang-btn').textContent = lbl;
  if ($('top-lang-btn')) $('top-lang-btn').textContent = lbl;
  if ($('lg-ui-badge')) $('lg-ui-badge').textContent = TX.version;
  if ($('app-ui-tag')) $('app-ui-tag').textContent = TX.version;
  if ($('top-ver-lbl')) $('top-ver-lbl').textContent = TX.version;
  if ($('app-role-badge')) $('app-role-badge').textContent = isFa() ? 'مستر' : 'MASTER';
  if ($('top-add-srv-btn')) $('top-add-srv-btn').textContent = isFa() ? '+ افزودن سرور' : '+ Add Server';
  if ($('top-webapp-btn')) $('top-webapp-btn').textContent = isFa() ? 'وب‌اپ' : 'WebApp';
  if ($('top-upd-txt')) $('top-upd-txt').textContent = isFa() ? 'آپدیت' : 'Update';
  document.title = isFa() ? 'MControl — داشبورد' : 'MControl — Dashboard';
  if ($('updm-title')) $('updm-title').textContent = isFa() ? 'مرکز بروزرسانی MControl' : 'MControl Update Center';
  if ($('updm-sub')) $('updm-sub').textContent = isFa() ? 'بررسی آخرین نسخه رسمی از گیت‌هاب / میرور یا نصب دستی با آپلود فایل باینری' : 'Check latest release from GitHub / Mirror or upload a binary / ZIP package';
  if ($('updm-close-btn')) $('updm-close-btn').textContent = isFa() ? 'بستن' : 'Close';
  if ($('updm-cur-lbl')) $('updm-cur-lbl').textContent = isFa() ? 'نسخه نصب‌شده' : 'Installed Version';
  if ($('updm-lat-lbl')) $('updm-lat-lbl').textContent = isFa() ? 'آخرین نسخه در دسترس' : 'Latest Available';
  if ($('updm-src-lbl')) $('updm-src-lbl').textContent = isFa() ? 'منبع دریافت آپدیت' : 'Update Source';
  if ($('updm-chk-lbl')) $('updm-chk-lbl').textContent = isFa() ? 'بررسی آپدیت جدید' : 'Check Updates';
  if ($('updm-go-lbl')) $('updm-go-lbl').textContent = isFa() ? 'نصب بروزرسانی' : 'Install Update';
  if ($('updm-man-lbl')) $('updm-man-lbl').textContent = isFa() ? 'آپلود دستی' : 'Manual Upload';
  if ($('updm-pick-lbl')) $('updm-pick-lbl').textContent = isFa() ? 'انتخاب فایل باینری یا ZIP بروزرسانی MControl:' : 'Select MControl binary or ZIP package:';
  if ($('updm-up-go')) $('updm-up-go').textContent = isFa() ? 'آپلود و نصب' : 'Upload & Install';
  if ($('top-theme-btn')) $('top-theme-btn').title = isFa() ? 'تغییر تم' : 'Toggle Theme';
  if ($('btn-rail-all')) $('btn-rail-all').title = isFa() ? 'باز / بسته کردن همه دسته‌ها' : 'Toggle All Groups';
  if ($('top-ver-bubble')) $('top-ver-bubble').title = isFa() ? 'مرکز بروزرسانی MControl' : 'MControl Update Center';
  if ($('lg-sub')) $('lg-sub').textContent = t('lg_sub');
  if ($('lg-user-lbl')) $('lg-user-lbl').textContent = t('user');
  if ($('lg-pass-lbl')) $('lg-pass-lbl').textContent = t('pass');
  if ($('lg-totp-lbl')) $('lg-totp-lbl').textContent = t('totp');
  if ($('lg-btn')) $('lg-btn').textContent = t('lg_btn');
  if ($('lg-switch-lbl')) $('lg-switch-lbl').textContent = t('lg_sw');
  if ($('lg-sw-adv')) $('lg-sw-adv').textContent = t('sw_adv');
  if ($('lg-sw-mob')) $('lg-sw-mob').textContent = t('sw_mob');
  if ($('rail-logout-btn')) $('rail-logout-btn').innerHTML = `${ic('logout', 16)}<span>${isFa() ? 'خروج از پنل' : 'Sign Out'}</span>`;
  if ($('cmdk-inp')) $('cmdk-inp').placeholder = t('cmd_ph');
  if ($('btn-mob-menu')) $('btn-mob-menu').innerHTML = ic('menu', 16);
  if ($('top-cmd-ico')) $('top-cmd-ico').innerHTML = ic('search', 14);
  if ($('cmdk-ico')) $('cmdk-ico').innerHTML = ic('search', 16);
  if ($('dr-close-btn')) $('dr-close-btn').innerHTML = ic('x', 16);
  if ($('md-close-btn')) $('md-close-btn').innerHTML = ic('x', 16);
  renderNav(true);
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
  if (v === 'topology') v = 'benchmark';
  const prevView = TX.view;
  TX.view = v || 'dashboard';
  if (prevView === 'benchmark' && TX.view !== 'benchmark' && typeof NET_UI !== 'undefined' && NET_UI.benchPoll) {
    clearInterval(NET_UI.benchPoll);
    NET_UI.benchPoll = null;
  }
  ls.set('mc_test_view', TX.view);
  toggleMobRail(false);
  renderNav();
  if ($('top-crumb')) $('top-crumb').textContent = t('v_' + TX.view);
  const st = $('tx-stage');
  if (st) {
    st.classList.remove('is-entering');
    void st.offsetWidth;
    st.classList.add('is-entering');
    clearTimeout(TX._enterTmr);
    TX._enterTmr = setTimeout(() => st.classList.remove('is-entering'), 220);
  }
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
    benchmark: window.renderBenchmarkView,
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
    fetchTunnelLivePings(false);
  } else if (v === 'tunnels') {
    await Promise.all([fetchServers(), fetchTunnels(), fetchSmartPolicies(), fetchHealer()]);
    await fetchTunnelLivePings(false);
  } else if (v === 'benchmark') {
    if (typeof window.refreshBenchmarkWorkspace === 'function') await window.refreshBenchmarkWorkspace();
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
  if (!TX.token || TX._localStatsBusy) return;
  TX._localStatsBusy = true;
  try {
    const r = await api('api/local/stats');
    if (r && r.ok && r.stats) {
      TX.localStats = r.stats;
      TX.rxHist.push(Number(r.stats.net_rx_speed) || 0);
      TX.txHist.push(Number(r.stats.net_tx_speed) || 0);
      if (TX.rxHist.length > 24) TX.rxHist.shift();
      if (TX.txHist.length > 24) TX.txHist.shift();
    }
  } finally {
    TX._localStatsBusy = false;
  }
}

function updateLiveViewOnly(views, liveOnly) {
  if (!views.includes(TX.view)) return;
  if (TX.view === 'dashboard' && typeof window.patchDashboardLiveDOM === 'function' && window.patchDashboardLiveDOM()) return;
  if (TX.view === 'servers' && typeof window.patchServersLiveDOM === 'function' && window.patchServersLiveDOM(!!liveOnly)) return;
  if (TX.view === 'tunnels' && typeof window.patchTunnelsLiveDOM === 'function' && window.patchTunnelsLiveDOM(!!liveOnly)) return;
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
          icon: String(g.icon || ''),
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

async function fetchBinariesStatus(force) {
  if (!TX.token || !TX.servers.length) return;
  const r = await api('api/servers/binaries-status' + (force ? '?refresh=1' : ''), 'GET', undefined, 25000).catch(() => null);
  const st = r && (r.statuses || r.servers);
  if (r && r.ok && st) {
    TX.binStatus = st;
    updateLiveViewOnly(['servers']);
  }
}

async function fetchServers() {
  const r = await api('api/servers');
  if (r && r.ok) {
    TX.servers = (r.servers || []).slice().sort((a, b) => String(a.name || '').localeCompare(String(b.name || ''), undefined, { numeric: true, sensitivity: 'base' }));
    renderNav();
    renderTopbarTelemetry();
    updateLiveViewOnly(['servers', 'dashboard']);
  }
}

async function syncServersQuiet() {
  if (!TX.token || document.hidden || TX._syncSrvBusy) return;
  TX._syncSrvBusy = true;
  try {
    const r = await api('api/servers', 'GET', undefined, 8000);
    if (r && r.ok && Array.isArray(r.servers)) {
      TX.servers = r.servers.slice().sort((a, b) => String(a.name || '').localeCompare(String(b.name || ''), undefined, { numeric: true, sensitivity: 'base' }));
      TX.lastSrvSyncAt = Date.now();
      renderNav();
      renderTopbarTelemetry();
      updateLiveViewOnly(['servers', 'dashboard']);
    }
  } catch (e) {} finally {
    TX._syncSrvBusy = false;
  }
}

async function backgroundProbeServers() {
  if (!TX.token || !TX.servers.length) return;
  if (TX.srvProbeBusy && (Date.now() - TX.srvProbeAt) < 35000) return;
  TX.srvProbeBusy = true;
  TX.srvProbeAt = Date.now();
  try {
    const r = await api('api/servers/probe-all', 'POST', undefined, 45000);
    if (r && r.ok && Array.isArray(r.servers)) {
      TX.servers = r.servers.slice().sort((a, b) => String(a.name || '').localeCompare(String(b.name || ''), undefined, { numeric: true, sensitivity: 'base' }));
      TX.lastSrvSyncAt = Date.now();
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
    TX.tunnels = (r.tunnels || [])
      .filter(x => x.status !== 'deleted')
      .slice()
      .sort((a, b) => String(a.name || '').localeCompare(String(b.name || ''), undefined, { numeric: true, sensitivity: 'base' }));
    renderNav();
    renderTopbarTelemetry();
    updateLiveViewOnly(['tunnels', 'servers', 'dashboard']);
  }
}

async function fetchTunnelLivePings(force) {
  if (!TX.token || !TX.tunnels.length) return;
  const useForce = force === true;
  if (!useForce && document.hidden) return;
  if (TX.tunPingBusy && (Date.now() - TX.tunPingAt) < 45000) return;
  TX.tunPingBusy = true;
  TX.tunPingAt = Date.now();
  try {
    // Background polling uses backend's live-checker cache (<10ms, zero SSH storm).
    // Full per-Iran live probe runs only when explicitly requested (force === true).
    if (!useForce) {
      const cr = await api('api/tunnels/live-pings?cached=1', 'GET', undefined, 8000).catch(() => null);
      if (cr && cr.ok && cr.pings && Object.keys(cr.pings).length) {
        TX.tunPings = Object.assign({}, TX.tunPings, cr.pings);
        TX.lastTunPingAt = Date.now();
        renderNav();
        renderTopbarTelemetry();
        updateLiveViewOnly(['tunnels', 'servers', 'dashboard'], true);
      }
      return;
    }

    // Explicit manual/post-action live probe per Iran entry server
    const byIran = new Map();
    TX.tunnels.forEach(tu => {
      const sid = +tu.iran_server_id || 0;
      if (sid > 0) {
        if (!byIran.has(sid)) byIran.set(sid, []);
        byIran.get(sid).push(String(tu.id));
      }
    });

    if (byIran.size <= 1) {
      const r = await api('api/tunnels/live-pings?force=1', 'GET', undefined, 18000);
      if (r && r.ok && r.pings) {
        TX.tunPings = Object.assign({}, TX.tunPings, r.pings);
        TX.lastTunPingAt = Date.now();
        renderNav();
        renderTopbarTelemetry();
        updateLiveViewOnly(['tunnels', 'servers', 'dashboard'], true);
      }
    } else {
      const tasks = Array.from(byIran.keys()).map(sid =>
        api('api/tunnels/live-pings?server_id=' + encodeURIComponent(sid) + '&force=1', 'GET', undefined, 16000)
          .then(r => {
            if (r && r.ok && r.pings) {
              TX.tunPings = Object.assign({}, TX.tunPings, r.pings);
              TX.lastTunPingAt = Date.now();
              renderNav();
              renderTopbarTelemetry();
              updateLiveViewOnly(['tunnels', 'servers', 'dashboard'], true);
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
  toast(isFa() ? 'همگام‌سازی انجام شد' : 'Live data synced', 'ok');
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
        typeof window.fetchOutbound === 'function' ? window.fetchOutbound(true) : Promise.resolve(),
        typeof window.fetchDomains === 'function' ? window.fetchDomains(true) : Promise.resolve()
      ]);
    }
    await fetchTunnelLivePings(false);
    if (TX.view === 'dashboard') {
      if (!(typeof window.patchDashboardLiveDOM === 'function' && window.patchDashboardLiveDOM())) renderCurrentView();
    }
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
      fn: () => { closeCmdK(); if (it.id === 'updater') openUpdateModal(); else goView(it.id); }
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
    { tag: 'ACT', title: isFa() ? 'تنظیمات هیلر و چرخش خودکار پورت' : 'Auto-Healer & Port Rotation', sub: 'Action', fn: () => { closeCmdK(); window.openHealerDrawer && window.openHealerDrawer(); } },
    { tag: 'ACT', title: isFa() ? 'ساخت تانل هوشمند (Smart Tunnel)' : 'Deploy Smart Tunnel', sub: 'Action', fn: () => { closeCmdK(); goView('tunnels'); setTimeout(() => window.openTunnelModal && window.openTunnelModal(0, 'smart'), 40); } },
    { tag: 'ACT', title: isFa() ? '↻ بررسی همه سرورها (Probe All)' : '↻ Probe All Nodes', sub: 'Action', fn: () => { closeCmdK(); window.probeAllNodes && window.probeAllNodes(); } },
    { tag: 'UI', title: isFa() ? 'بازگشت به نسخه کامل دسکتاپ' : 'Switch to Full Desktop UI', sub: 'Interface', fn: () => switchUIMode('advanced') },
    { tag: 'UI', title: isFa() ? 'سوییچ به وب‌اپ موبایل' : 'Switch to Mobile Web App', sub: 'Interface', fn: () => switchUIMode('simple') }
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
  }
});

/* ── Auth & Boot Lifecycle ── */
function showLogin() {
  stopTimers();
  if (typeof NET_UI !== 'undefined') {
    ['guardTimer', 'fwConfirmTimer', 'tunConfirmTimer', 'smartPoll', 'benchPoll'].forEach(k => {
      if (NET_UI[k]) { clearInterval(NET_UI[k]); NET_UI[k] = null; }
    });
  }
  if (typeof OPS_UI !== 'undefined') {
    if (OPS_UI.certPoll) { clearInterval(OPS_UI.certPoll); OPS_UI.certPoll = null; }
    if (OPS_UI.termWS) { try { OPS_UI.termWS.close(); } catch (e) {} OPS_UI.termWS = null; }
  }
  if (typeof _mcUpdPoll !== 'undefined' && _mcUpdPoll) { clearInterval(_mcUpdPoll); _mcUpdPoll = null; }
  document.querySelectorAll('.tx-modal-bg, .tx-drawer').forEach(el => el.classList.remove('open', 'active'));
  TX.tunnels = [];
  TX.tunPings = {};
  $('tx-app')?.classList.add('hidden');
  const lg = $('tx-login');
  if (lg) { lg.style.zIndex = '999999'; lg.classList.remove('hidden'); }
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

async function loadPanelMeta() {
  const [r, u] = await Promise.all([
    api('api/settings').catch(() => null),
    api('api/update/check', 'GET', undefined, 8000).catch(() => null)
  ]);
  if (r && r.ok && r.settings) {
    const nm = (r.settings.panel_name || 'MControl').trim();
    TX.panelName = nm.toUpperCase().includes('NOC') ? nm : (nm.toUpperCase() + ' NOC');
  }
  if (u && u.ok && u.check) {
    if (u.check.current_version) {
      TX.version = 'v' + String(u.check.current_version).replace(/^v/i, '');
    }
    TX.updateAvailable = !!u.check.update_available;
    const latestV = (u.check.github && u.check.github.available && u.check.github.version)
      || (u.check.mirror && u.check.mirror.available && u.check.mirror.version)
      || (u.check.beta && u.check.beta.available && u.check.beta.tag)
      || (u.check.beta_mirror && u.check.beta_mirror.available && u.check.beta_mirror.tag) || '';
    TX.updateLatestVer = latestV;
    const vb = $('top-ver-bubble');
    if (vb) vb.classList.toggle('has-upd', !!TX.updateAvailable);
    if ($('top-upd-txt')) {
      $('top-upd-txt').textContent = TX.updateAvailable && latestV
        ? ('v' + String(latestV).replace(/^v/i, ''))
        : (isFa() ? 'آپدیت' : 'Update');
    }
  }
  if ($('app-panel-name')) $('app-panel-name').textContent = TX.panelName;
  if ($('lg-panel-name')) $('lg-panel-name').textContent = TX.panelName;
  if ($('app-ui-tag')) $('app-ui-tag').textContent = TX.version;
  if ($('lg-ui-badge')) $('lg-ui-badge').textContent = TX.version;
  if ($('top-ver-lbl')) $('top-ver-lbl').textContent = TX.version;
  document.title = TX.panelName + ' — ' + t('ui_badge');
}

async function enterApp() {
  $('tx-login')?.classList.add('hidden');
  $('tx-app')?.classList.remove('hidden');
  stopTimers();
  await Promise.all([loadPanelMeta(), fetchServerGroups(), fetchTunnels(), fetchHealer()]);
  goView(TX.view);

  // Initial gentle telemetry warm-up (zero SSH storm!)
  setTimeout(() => {
    if (!TX.token) return;
    fetchLocalStats().then(() => {
      if (TX.view === 'dashboard' && typeof window.patchDashboardLiveDOM === 'function') window.patchDashboardLiveDOM();
    });
    fetchTunnelLivePings(false);
    fetchBinariesStatus(false);
    if (typeof window.fetchMonitors === 'function') window.fetchMonitors(true);
    if (typeof window.fetchDomains === 'function') window.fetchDomains(true);
  }, 600);

  // Calm, Zero-Flicker Live Loop (in-place DOM updates using cached endpoints, zero SSH storm!)
  let fastTick = 0;
  TX.timers.push(setInterval(() => {
    if (!TX.token || document.hidden) return;
    fastTick++;
    if (TX.view === 'dashboard') {
      fetchLocalStats().then(() => {
        if (TX.view === 'dashboard' && typeof window.patchDashboardLiveDOM === 'function') window.patchDashboardLiveDOM();
      });
      if (fastTick % 2 === 0) {
        fetchTunnelLivePings(false);
        syncServersQuiet();
      }
    } else if (TX.view === 'tunnels') {
      if (fastTick % 2 === 0) fetchTunnelLivePings(false);
    } else if (TX.view === 'servers') {
      syncServersQuiet();
    } else if (TX.view === 'monitors' && fastTick % 3 === 0) {
      if (typeof window.fetchMonitors === 'function') window.fetchMonitors(false);
    }
  }, 4000));

  TX.timers.push(setInterval(() => {
    if (!TX.token || document.hidden) return;
    syncServersQuiet();
  }, 15000));

  TX.timers.push(setInterval(() => {
    if (!TX.token || document.hidden) return;
    fetchTunnels();
    fetchHealer();
  }, 30000));
}


/* ── Exact MBot Update Center Modal (wired to MControl /api/update/*) ── */
let _mcUpdSource = '';
let _mcUpdPoll = null;

function openUpdateModal() {
  toggleMobRail(false);
  $('update-modal')?.classList.add('open');
  checkUpdatesModal(false);
}
function closeUpdateModal() {
  $('update-modal')?.classList.remove('open');
  if (_mcUpdPoll) { clearInterval(_mcUpdPoll); _mcUpdPoll = null; }
}
function setUpdModalProg(pct, stage, logLine) {
  $('updm-prog-box')?.classList.remove('hidden');
  if ($('updm-pct')) $('updm-pct').textContent = Math.min(100, Math.max(0, pct)) + '%';
  if ($('updm-bar')) $('updm-bar').style.width = Math.min(100, Math.max(0, pct)) + '%';
  if ($('updm-stage')) $('updm-stage').textContent = stage || '';
  if (logLine && $('updm-term')) {
    const t = $('updm-term');
    t.textContent = (t.textContent ? (t.textContent + '\n') : '') + logLine;
    t.scrollTop = t.scrollHeight;
  }
}
async function checkUpdatesModal(notify) {
  if (!TX.token) return;
  const chkBtn = $('updm-btn-chk');
  if (chkBtn) chkBtn.disabled = true;
  if ($('updm-cur')) $('updm-cur').textContent = TX.version;
  if ($('updm-latest')) $('updm-latest').textContent = isFa() ? 'در حال بررسی...' : 'Checking...';
  try {
    const r = await api('api/update/check', 'GET', undefined, 12000);
    const c = (r && r.check) || {};
    if (c.current_version) TX.version = 'v' + String(c.current_version).replace(/^v/i, '');
    if ($('updm-cur')) $('updm-cur').textContent = TX.version;
    if ($('top-ver-lbl')) $('top-ver-lbl').textContent = TX.version;
    if ($('app-ui-tag')) $('app-ui-tag').textContent = TX.version;

    let src = '', ver = '', srcLbl = 'GitHub';
    if (c.github && c.github.available) { src = 'github'; ver = c.github.version; srcLbl = 'GitHub Release'; }
    else if (c.mirror && c.mirror.available) { src = 'mirror'; ver = c.mirror.version; srcLbl = 'Mirror CDN'; }
    else if (c.beta && c.beta.enabled && c.beta.available) { src = 'beta'; ver = c.beta.tag; srcLbl = 'GitHub Beta'; }
    else if (c.beta_mirror && c.beta_mirror.available) { src = 'beta_mirror'; ver = c.beta_mirror.tag; srcLbl = 'Mirror Beta'; }

    _mcUpdSource = src;
    TX.updateAvailable = !!src;
    const vb = $('top-ver-bubble');
    if (vb) vb.classList.toggle('has-upd', !!src);
    if ($('top-upd-txt')) $('top-upd-txt').textContent = src && ver ? ('v' + String(ver).replace(/^v/i, '')) : (isFa() ? 'آپدیت' : 'Update');

    if ($('updm-latest')) $('updm-latest').textContent = src && ver ? ('v' + String(ver).replace(/^v/i, '')) : (isFa() ? 'به‌روز است ' : 'Up to date ');
    if ($('updm-src')) $('updm-src').textContent = src ? srcLbl : 'GitHub / Mirror';
    const goBtn = $('updm-btn-go');
    if (goBtn) goBtn.disabled = !src;
    if ($('updm-go-lbl')) $('updm-go-lbl').textContent = src ? (isFa() ? ('نصب نسخه v' + String(ver).replace(/^v/i, '')) : ('Install v' + String(ver).replace(/^v/i, ''))) : (isFa() ? 'نسخه جدیدی نیست' : 'Up to Date');
    if (notify) toast(src ? (isFa() ? 'نسخه جدید یافت شد: v' + ver : 'New version: v' + ver) : (isFa() ? 'نسخه شما به‌روز است ' : 'Already up to date '), 'ok');
  } finally {
    if (chkBtn) chkBtn.disabled = false;
  }
}
function startUpdateStatusPoll() {
  if (_mcUpdPoll) clearInterval(_mcUpdPoll);
  let ticks = 0;
  _mcUpdPoll = setInterval(async () => {
    ticks++;
    try {
      const r = await api('api/update/status', 'GET', undefined, 5000);
      if (r && r.ok) {
        const j = r.job || r;
        const pct = Number(j.percent || j.progress || Math.min(92, 20 + ticks * 8));
        const stg = j.stage || j.message || (isFa() ? 'در حال نصب و راه‌اندازی مجدد...' : 'Installing & restarting...');
        const logTxt = Array.isArray(j.logs) ? j.logs.join('\n') : (j.log || '');
        if ($('updm-term') && logTxt) { $('updm-term').textContent = logTxt; $('updm-term').scrollTop = $('updm-term').scrollHeight; }
        setUpdModalProg(pct, stg, '');
        if (j.done || j.state === 'done') {
          clearInterval(_mcUpdPoll); _mcUpdPoll = null;
          if (j.success === false || j.error) {
            setUpdModalProg(pct, (isFa() ? 'خطا در بروزرسانی: ' : 'Update failed: ') + (j.error || 'Error'), '[ERR] ' + (j.error || 'Failed'));
            if ($('updm-btn-go')) $('updm-btn-go').disabled = false;
            toast(j.error || 'Update failed', 'bad');
            return;
          }
          setUpdModalProg(100, isFa() ? 'بروزرسانی کامل شد! در حال بارگذاری مجدد...' : 'Updated! Reloading...', '[OK] Reloading panel...');
          setTimeout(() => location.reload(), 2500);
        }
      }
    } catch (e) {
      setUpdModalProg(Math.min(96, 65 + ticks * 4), isFa() ? 'در انتظار بالا آمدن نسخه جدید...' : 'Waiting for service restart...', '');
    }
    if (ticks > 30) { clearInterval(_mcUpdPoll); _mcUpdPoll = null; location.reload(); }
  }, 1500);
}
async function installUpdateFromModal() {
  if (!_mcUpdSource) return;
  if (!confirm(isFa() ? 'آپدیت MControl دانلود و نصب شود؟' : 'Download and install MControl update?')) return;
  if ($('updm-btn-go')) $('updm-btn-go').disabled = true;
  if ($('updm-term')) $('updm-term').textContent = '';
  setUpdModalProg(15, isFa() ? 'در حال دانلود بسته بروزرسانی...' : 'Downloading update package...', '[*] Starting remote update (' + _mcUpdSource + ')');
  const r = await api('api/update/remote', 'POST', { source: _mcUpdSource }, 60000);
  if (!r || !r.ok) {
    setUpdModalProg(0, (r && r.error) || 'Update failed', '[ERR] ' + ((r && r.error) || 'Failed'));
    if ($('updm-btn-go')) $('updm-btn-go').disabled = false;
    return toast((r && r.error) || 'Update failed', 'bad');
  }
  setUpdModalProg(55, isFa() ? 'نصب آغاز شد — در انتظار ریستارت سرویس...' : 'Update started — waiting for restart...', '[OK] Remote update accepted');
  startUpdateStatusPoll();
}
async function uploadUpdateFromModal() {
  const inp = $('updm-file');
  if (!inp || !inp.files || !inp.files[0]) return toast(isFa() ? 'فایل بروزرسانی را انتخاب کنید' : 'Select a file first', 'bad');
  const fd = new FormData();
  fd.append('file', inp.files[0]);
  if ($('updm-term')) $('updm-term').textContent = '';
  setUpdModalProg(25, isFa() ? 'در حال آپلود فایل بروزرسانی...' : 'Uploading update file...', '[*] Uploading ' + inp.files[0].name);
  const r = await apiForm('api/update/upload', fd, 90000);
  if (!r || !r.ok) {
    setUpdModalProg(0, (r && r.error) || 'Upload failed', '[ERR] ' + ((r && r.error) || 'Failed'));
    return toast((r && r.error) || 'Upload failed', 'bad');
  }
  setUpdModalProg(75, isFa() ? 'فایل نصب شد — در حال راه‌اندازی مجدد...' : 'Installed — restarting...', '[OK] Uploaded & applying update');
  startUpdateStatusPoll();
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

document.addEventListener('click', ev => {
  const dmp = $('tx-dom-more-pop');
  if (dmp && dmp.classList.contains('open') && !ev.target.closest('.tx-more-wrap')) {
    dmp.classList.remove('open');
  }
});
