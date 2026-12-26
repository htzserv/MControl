/* MControl Shared Frontend Utilities (used by test.html, owner-hub.html, etc.) */
'use strict';

const ls = {
  get(k, d = '') { try { const v = localStorage.getItem(k); return v === null ? d : v; } catch (e) { return d; } },
  set(k, v) { try { localStorage.setItem(k, String(v)); } catch (e) {} },
  del(k) { try { localStorage.removeItem(k); } catch (e) {} }
};

const $ = id => document.getElementById(id);

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

function fmtBytes(n) {
  const v = Number(n) || 0;
  if (v < 1024) return v.toFixed(0) + ' B';
  if (v < 1048576) return (v / 1024).toFixed(1) + ' KB';
  if (v < 1073741824) return (v / 1048576).toFixed(1) + ' MB';
  return (v / 1073741824).toFixed(2) + ' GB';
}

function ccFlag(cc) {
  const c = String(cc || '').trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(c)) return '';
  return String.fromCodePoint(...[...c].map(ch => 127397 + ch.charCodeAt(0)));
}

function flagSVG(cc) {
  const c = String(cc || '').trim().toUpperCase().replace(/[^A-Z0-9-]/g, '');
  const S = b => `<svg class="flag-svg" viewBox="0 0 30 20" xmlns="http://www.w3.org/2000/svg" aria-label="${c || 'GL'}">${b}</svg>`;
  const m = {
    IR: S('<rect width="30" height="6.67" fill="#239f40"/><rect y="6.67" width="30" height="6.67" fill="#fff"/><rect y="13.33" width="30" height="6.67" fill="#da0000"/><circle cx="15" cy="10" r="2.2" fill="#da0000"/>'),
    DE: S('<rect width="30" height="6.67" fill="#111"/><rect y="6.67" width="30" height="6.67" fill="#dd0000"/><rect y="13.33" width="30" height="6.67" fill="#ffce00"/>'),
    NL: S('<rect width="30" height="6.67" fill="#ae1c28"/><rect y="6.67" width="30" height="6.67" fill="#fff"/><rect y="13.33" width="30" height="6.67" fill="#21468b"/>'),
    FR: S('<rect width="10" height="20" fill="#002395"/><rect x="10" width="10" height="20" fill="#fff"/><rect x="20" width="10" height="20" fill="#ed2939"/>'),
    US: S('<rect width="30" height="20" fill="#fff"/><rect width="30" height="2.2" fill="#b22234"/><rect y="4.4" width="30" height="2.2" fill="#b22234"/><rect y="8.8" width="30" height="2.2" fill="#b22234"/><rect y="13.2" width="30" height="2.2" fill="#b22234"/><rect y="17.6" width="30" height="2.4" fill="#b22234"/><rect width="13" height="11" fill="#3c3b6e"/>'),
    GB: S('<rect width="30" height="20" fill="#012169"/><path d="M0 0L30 20M30 0L0 20" stroke="#fff" stroke-width="3.5"/><path d="M0 0L30 20M30 0L0 20" stroke="#c8102e" stroke-width="1.8"/><path d="M15 0V20M0 10H30" stroke="#fff" stroke-width="5"/><path d="M15 0V20M0 10H30" stroke="#c8102e" stroke-width="3"/>'),
    TR: S('<rect width="30" height="20" fill="#e30a17"/><circle cx="12" cy="10" r="5" fill="#fff"/><circle cx="13.5" cy="10" r="4" fill="#e30a17"/><circle cx="18" cy="10" r="1.5" fill="#fff"/>'),
    FI: S('<rect width="30" height="20" fill="#fff"/><rect x="8" width="5" height="20" fill="#003580"/><rect y="7.5" width="30" height="5" fill="#003580"/>'),
    SE: S('<rect width="30" height="20" fill="#006aa7"/><rect x="8" width="4.5" height="20" fill="#fecc00"/><rect y="7.8" width="30" height="4.5" fill="#fecc00"/>'),
    AE: S('<rect x="8" width="22" height="6.67" fill="#00732f"/><rect x="8" y="6.67" width="22" height="6.67" fill="#fff"/><rect x="8" y="13.33" width="22" height="6.67" fill="#111"/><rect width="8" height="20" fill="#ff0000"/>'),
    RU: S('<rect width="30" height="6.67" fill="#fff"/><rect y="6.67" width="30" height="6.67" fill="#0039a6"/><rect y="13.33" width="30" height="6.67" fill="#d52b1e"/>'),
    AT: S('<rect width="30" height="6.67" fill="#ed2939"/><rect y="6.67" width="30" height="6.67" fill="#fff"/><rect y="13.33" width="30" height="6.67" fill="#ed2939"/>'),
    CH: S('<rect width="30" height="20" fill="#d52b1e"/><rect x="12.5" y="4" width="5" height="12" fill="#fff"/><rect x="9" y="7.5" width="12" height="5" fill="#fff"/>'),
    PL: S('<rect width="30" height="10" fill="#fff"/><rect y="10" width="30" height="10" fill="#dc143c"/>'),
    IT: S('<rect width="10" height="20" fill="#009246"/><rect x="10" width="10" height="20" fill="#fff"/><rect x="20" width="10" height="20" fill="#ce2b37"/>'),
    ES: S('<rect width="30" height="5" fill="#aa151b"/><rect y="5" width="30" height="10" fill="#f1bf00"/><rect y="15" width="30" height="5" fill="#aa151b"/>'),
    CA: S('<rect width="7.5" height="20" fill="#ff0000"/><rect x="7.5" width="15" height="20" fill="#fff"/><rect x="22.5" width="7.5" height="20" fill="#ff0000"/><circle cx="15" cy="10" r="3.2" fill="#ff0000"/>'),
    SG: S('<rect width="30" height="10" fill="#ef3340"/><rect y="10" width="30" height="10" fill="#fff"/><circle cx="8" cy="5" r="3" fill="#fff"/><circle cx="9.2" cy="5" r="2.5" fill="#ef3340"/>'),
    JP: S('<rect width="30" height="20" fill="#fff"/><circle cx="15" cy="10" r="5.5" fill="#bc002d"/>'),
    KR: S('<rect width="30" height="20" fill="#fff"/><circle cx="15" cy="10" r="5" fill="#cd2e3a"/><path d="M10 10a5 5 0 0 0 10 0" fill="#0047a0"/>'),
    UA: S('<rect width="30" height="10" fill="#0057b7"/><rect y="10" width="30" height="10" fill="#ffd700"/>'),
    RO: S('<rect width="10" height="20" fill="#002b7f"/><rect x="10" width="10" height="20" fill="#fcd116"/><rect x="20" width="10" height="20" fill="#ce1126"/>'),
    BG: S('<rect width="30" height="6.67" fill="#fff"/><rect y="6.67" width="30" height="6.67" fill="#00966e"/><rect y="13.33" width="30" height="6.67" fill="#d62612"/>'),
    BE: S('<rect width="10" height="20" fill="#111"/><rect x="10" width="10" height="20" fill="#fae042"/><rect x="20" width="10" height="20" fill="#ed2939"/>'),
    NO: S('<rect width="30" height="20" fill="#ba0c2f"/><rect x="8" width="5" height="20" fill="#fff"/><rect y="7.5" width="30" height="5" fill="#fff"/><rect x="9.2" width="2.6" height="20" fill="#00205b"/><rect y="8.7" width="30" height="2.6" fill="#00205b"/>'),
    DK: S('<rect width="30" height="20" fill="#c60c30"/><rect x="8.5" width="3.5" height="20" fill="#fff"/><rect y="8.2" width="30" height="3.5" fill="#fff"/>'),
    CZ: S('<rect width="30" height="10" fill="#fff"/><rect y="10" width="30" height="10" fill="#d7141a"/><polygon points="0,0 14,10 0,20" fill="#11457e"/>'),
    HU: S('<rect width="30" height="6.67" fill="#cd2a3e"/><rect y="6.67" width="30" height="6.67" fill="#fff"/><rect y="13.33" width="30" height="6.67" fill="#436f4d"/>'),
    IE: S('<rect width="10" height="20" fill="#169b62"/><rect x="10" width="10" height="20" fill="#fff"/><rect x="20" width="10" height="20" fill="#ff883e"/>'),
    PT: S('<rect width="12" height="20" fill="#006600"/><rect x="12" width="18" height="20" fill="#ff0000"/><circle cx="12" cy="10" r="3.2" fill="#ffcc00"/>'),
    GR: S('<rect width="30" height="20" fill="#0d5eaf"/><rect y="2.2" width="30" height="2.2" fill="#fff"/><rect y="6.6" width="30" height="2.2" fill="#fff"/><rect y="11" width="30" height="2.2" fill="#fff"/><rect y="15.4" width="30" height="2.2" fill="#fff"/><rect width="11" height="11" fill="#0d5eaf"/><rect x="4.5" width="2" height="11" fill="#fff"/><rect y="4.5" width="11" height="2" fill="#fff"/>'),
    AU: S('<rect width="30" height="20" fill="#012169"/><rect width="13" height="9" fill="#012169"/><path d="M0 0L13 9M13 0L0 9" stroke="#fff" stroke-width="1.6"/><path d="M6.5 0V9M0 4.5H13" stroke="#fff" stroke-width="2.4"/><path d="M6.5 0V9M0 4.5H13" stroke="#c8102e" stroke-width="1.3"/><circle cx="22" cy="6" r="1.2" fill="#fff"/><circle cx="24" cy="12" r="1.2" fill="#fff"/><circle cx="20" cy="15" r="1.3" fill="#fff"/>'),
    IN: S('<rect width="30" height="6.67" fill="#ff9933"/><rect y="6.67" width="30" height="6.67" fill="#fff"/><rect y="13.33" width="30" height="6.67" fill="#138808"/><circle cx="15" cy="10" r="2.2" fill="none" stroke="#000080" stroke-width="0.9"/>'),
    BR: S('<rect width="30" height="20" fill="#009c3b"/><polygon points="15,2.5 27,10 15,17.5 3,10" fill="#ffdf00"/><circle cx="15" cy="10" r="3.6" fill="#002776"/>'),
    AM: S('<rect width="30" height="6.67" fill="#d90012"/><rect y="6.67" width="30" height="6.67" fill="#0033a0"/><rect y="13.33" width="30" height="6.67" fill="#f2a800"/>'),
    AZ: S('<rect width="30" height="6.67" fill="#00b5e2"/><rect y="6.67" width="30" height="6.67" fill="#ef3340"/><rect y="13.33" width="30" height="6.67" fill="#509e2f"/>'),
    GE: S('<rect width="30" height="20" fill="#fff"/><rect x="13" width="4" height="20" fill="#ff0000"/><rect y="8" width="30" height="4" fill="#ff0000"/>'),
    IQ: S('<rect width="30" height="6.67" fill="#ce1126"/><rect y="6.67" width="30" height="6.67" fill="#fff"/><rect y="13.33" width="30" height="6.67" fill="#111"/>'),
    KZ: S('<rect width="30" height="20" fill="#00afca"/><circle cx="15" cy="10" r="3.5" fill="#fec50c"/>'),
    HK: S('<rect width="30" height="20" fill="#de2910"/><circle cx="15" cy="10" r="4" fill="#fff"/>'),
    TW: S('<rect width="30" height="20" fill="#fe0000"/><rect width="15" height="10" fill="#000095"/><circle cx="7.5" cy="5" r="2.8" fill="#fff"/>'),
    SA: S('<rect width="30" height="20" fill="#006c35"/><rect x="7" y="12.5" width="16" height="1.5" fill="#fff"/>'),
    QA: S('<rect width="30" height="20" fill="#8d1b3d"/><rect width="9" height="20" fill="#fff"/>'),
    BH: S('<rect width="30" height="20" fill="#ce1126"/><rect width="9" height="20" fill="#fff"/>'),
    KW: S('<rect width="30" height="6.67" fill="#007a3d"/><rect y="6.67" width="30" height="6.67" fill="#fff"/><rect y="13.33" width="30" height="6.67" fill="#ce1126"/><polygon points="0,0 8,6.67 8,13.33 0,20" fill="#111"/>'),
    OM: S('<rect width="30" height="6.67" fill="#fff"/><rect y="6.67" width="30" height="6.67" fill="#db161b"/><rect y="13.33" width="30" height="6.67" fill="#008000"/><rect width="8" height="20" fill="#db161b"/>')
  };
  if (m[c]) return m[c];
  if (/^[A-Z]{2}$/.test(c)) {
    return S(`<rect width="30" height="20" rx="2" fill="#334155"/><text x="15" y="13.8" text-anchor="middle" fill="#f8fafc" font-size="9.5" font-weight="800" font-family="ui-monospace,sans-serif">${c}</text>`);
  }
  return S('<rect width="30" height="20" rx="2" fill="#1e293b"/><circle cx="15" cy="10" r="6" fill="none" stroke="#38bdf8" stroke-width="1.6"/><line x1="9" y1="10" x2="21" y2="10" stroke="#38bdf8" stroke-width="1.2"/><ellipse cx="15" cy="10" rx="2.8" ry="6" fill="none" stroke="#38bdf8" stroke-width="1.2"/>');
}


function mcCopyRaw(text, onOk, onFail) {
  const val = String(text == null ? '' : text);
  if (!val) { if (onFail) onFail(); return; }
  const fallback = () => {
    try {
      const ta = document.createElement('textarea');
      ta.value = val;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.top = '-9999px';
      ta.style.left = '-9999px';
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      ta.setSelectionRange(0, val.length);
      const copied = document.execCommand('copy');
      document.body.removeChild(ta);
      if (copied) { if (onOk) onOk(); return; }
    } catch (e) {}
    if (onFail) onFail();
  };
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(val).then(() => { if (onOk) onOk(); }).catch(fallback);
    return;
  }
  fallback();
}

document.addEventListener('click', ev => {
  const el = ev.target && ev.target.closest ? ev.target.closest('[data-copy]') : null;
  if (!el) return;
  const val = el.getAttribute('data-copy') || '';
  const lbl = el.getAttribute('data-copy-lbl') || '';
  if (!val) return;
  if (typeof copyVal === 'function') copyVal(val, lbl);
  else if (typeof copyText === 'function') copyText(val, lbl);
  else mcCopyRaw(val, () => { if (typeof toast === 'function') toast((lbl || 'Text') + ' copied'); });
});
