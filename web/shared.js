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
  if (!/^[A-Z]{2}$/.test(c)) return '🌐';
  return String.fromCodePoint(...[...c].map(ch => 127397 + ch.charCodeAt(0)));
}

function flagSVG(cc, extraCls) {
  const c = String(cc || '').trim().toUpperCase();
  const cls = 'flag-svg' + (extraCls ? (' ' + extraCls) : '');
  const S = b => `<svg class="${cls}" viewBox="0 0 30 20" xmlns="http://www.w3.org/2000/svg" aria-label="${esc(c)}">${b}</svg>`;
  const m = {
    IR: S('<rect width="30" height="6.67" fill="#239f40"/><rect y="6.67" width="30" height="6.67" fill="#fff"/><rect y="13.33" width="30" height="6.67" fill="#da0000"/><circle cx="15" cy="10" r="2.2" fill="#da0000"/>'),
    DE: S('<rect width="30" height="6.67" fill="#111"/><rect y="6.67" width="30" height="6.67" fill="#dd0000"/><rect y="13.33" width="30" height="6.67" fill="#ffce00"/>'),
    NL: S('<rect width="30" height="6.67" fill="#ae1c28"/><rect y="6.67" width="30" height="6.67" fill="#fff"/><rect y="13.33" width="30" height="6.67" fill="#21468b"/>'),
    FR: S('<rect width="10" height="20" fill="#002395"/><rect x="10" width="10" height="20" fill="#fff"/><rect x="20" width="10" height="20" fill="#ed2939"/>'),
    US: S('<rect width="30" height="20" fill="#fff"/><rect width="30" height="2.2" fill="#b22234"/><rect y="4.4" width="30" height="2.2" fill="#b22234"/><rect y="8.8" width="30" height="2.2" fill="#b22234"/><rect y="13.2" width="30" height="2.2" fill="#b22234"/><rect y="17.6" width="30" height="2.4" fill="#b22234"/><rect width="13" height="11" fill="#3c3b6e"/>'),
    GB: S('<rect width="30" height="20" fill="#012169"/><path d="M0 0L30 20M30 0L0 20" stroke="#fff" stroke-width="3.5"/><path d="M0 0L30 20M30 0L0 20" stroke="#c8102e" stroke-width="1.8"/><path d="M15 0V20M0 10H30" stroke="#fff" stroke-width="5"/><path d="M15 0V20M0 10H30" stroke="#c8102e" stroke-width="3"/>'),
    UK: S('<rect width="30" height="20" fill="#012169"/><path d="M0 0L30 20M30 0L0 20" stroke="#fff" stroke-width="3.5"/><path d="M0 0L30 20M30 0L0 20" stroke="#c8102e" stroke-width="1.8"/><path d="M15 0V20M0 10H30" stroke="#fff" stroke-width="5"/><path d="M15 0V20M0 10H30" stroke="#c8102e" stroke-width="3"/>'),
    TR: S('<rect width="30" height="20" fill="#e30a17"/><circle cx="12" cy="10" r="5" fill="#fff"/><circle cx="13.5" cy="10" r="4" fill="#e30a17"/><circle cx="18" cy="10" r="1.5" fill="#fff"/>'),
    FI: S('<rect width="30" height="20" fill="#fff"/><rect x="8" width="5" height="20" fill="#003580"/><rect y="7.5" width="30" height="5" fill="#003580"/>'),
    SE: S('<rect width="30" height="20" fill="#006aa7"/><rect x="8" width="4.5" height="20" fill="#fecc00"/><rect y="7.8" width="30" height="4.5" fill="#fecc00"/>'),
    AE: S('<rect x="8" width="22" height="6.67" fill="#00732f"/><rect x="8" y="6.67" width="22" height="6.67" fill="#fff"/><rect x="8" y="13.33" width="22" height="6.67" fill="#111"/><rect width="8" height="20" fill="#ff0000"/>'),
    RU: S('<rect width="30" height="6.67" fill="#fff"/><rect y="6.67" width="30" height="6.67" fill="#0039a6"/><rect y="13.33" width="30" height="6.67" fill="#d52b1e"/>'),
    AT: S('<rect width="30" height="6.67" fill="#ed2939"/><rect y="6.67" width="30" height="6.67" fill="#fff"/><rect y="13.33" width="30" height="6.67" fill="#ed2939"/>'),
    CH: S('<rect width="30" height="20" fill="#d52b1e"/><rect x="12.5" y="4" width="5" height="12" fill="#fff"/><rect x="9" y="7.5" width="12" height="5" fill="#fff"/>'),
    PL: S('<rect width="30" height="10" fill="#fff"/><rect y="10" width="30" height="10" fill="#dc143c"/>'),
    CA: S('<rect width="7.5" height="20" fill="#ff0000"/><rect x="7.5" width="15" height="20" fill="#fff"/><rect x="22.5" width="7.5" height="20" fill="#ff0000"/><circle cx="15" cy="10" r="3" fill="#ff0000"/>'),
    JP: S('<rect width="30" height="20" fill="#fff"/><circle cx="15" cy="10" r="5.5" fill="#bc002d"/>'),
    SG: S('<rect width="30" height="10" fill="#ef3340"/><rect y="10" width="30" height="10" fill="#fff"/><circle cx="7" cy="5" r="3" fill="#fff"/><circle cx="8.2" cy="5" r="2.6" fill="#ef3340"/>'),
    IT: S('<rect width="10" height="20" fill="#009246"/><rect x="10" width="10" height="20" fill="#fff"/><rect x="20" width="10" height="20" fill="#ce2b37"/>'),
    ES: S('<rect width="30" height="5" fill="#aa151b"/><rect y="5" width="30" height="10" fill="#f1bf00"/><rect y="15" width="30" height="5" fill="#aa151b"/>'),
    BE: S('<rect width="10" height="20" fill="#111"/><rect x="10" width="10" height="20" fill="#fae042"/><rect x="20" width="10" height="20" fill="#ed2939"/>'),
    UA: S('<rect width="30" height="10" fill="#005bbb"/><rect y="10" width="30" height="10" fill="#ffd500"/>'),
    RO: S('<rect width="10" height="20" fill="#002b7f"/><rect x="10" width="10" height="20" fill="#fcd116"/><rect x="20" width="10" height="20" fill="#ce1126"/>'),
    BG: S('<rect width="30" height="6.67" fill="#fff"/><rect y="6.67" width="30" height="6.67" fill="#00966e"/><rect y="13.33" width="30" height="6.67" fill="#d62612"/>'),
    CZ: S('<rect width="30" height="10" fill="#fff"/><rect y="10" width="30" height="10" fill="#d7141a"/><polygon points="0,0 14,10 0,20" fill="#11457e"/>'),
    NO: S('<rect width="30" height="20" fill="#ba0c2f"/><rect x="7.5" width="5.5" height="20" fill="#fff"/><rect y="7.2" width="30" height="5.5" fill="#fff"/><rect x="9" width="2.6" height="20" fill="#00205b"/><rect y="8.7" width="30" height="2.6" fill="#00205b"/>'),
    DK: S('<rect width="30" height="20" fill="#c60c30"/><rect x="8.5" width="3.5" height="20" fill="#fff"/><rect y="8.2" width="30" height="3.5" fill="#fff"/>'),
    IE: S('<rect width="10" height="20" fill="#169b62"/><rect x="10" width="10" height="20" fill="#fff"/><rect x="20" width="10" height="20" fill="#ff883e"/>'),
    PT: S('<rect width="12" height="20" fill="#006600"/><rect x="12" width="18" height="20" fill="#ff0000"/><circle cx="12" cy="10" r="3.4" fill="#ffcc00"/>'),
    HU: S('<rect width="30" height="6.67" fill="#cd2a3e"/><rect y="6.67" width="30" height="6.67" fill="#fff"/><rect y="13.33" width="30" height="6.67" fill="#436f4d"/>'),
    LU: S('<rect width="30" height="6.67" fill="#ed2939"/><rect y="6.67" width="30" height="6.67" fill="#fff"/><rect y="13.33" width="30" height="6.67" fill="#00a1de"/>'),
    EE: S('<rect width="30" height="6.67" fill="#0072ce"/><rect y="6.67" width="30" height="6.67" fill="#111"/><rect y="13.33" width="30" height="6.67" fill="#fff"/>'),
    LV: S('<rect width="30" height="20" fill="#9e3039"/><rect y="8" width="30" height="4" fill="#fff"/>'),
    LT: S('<rect width="30" height="6.67" fill="#fdb913"/><rect y="6.67" width="30" height="6.67" fill="#006a44"/><rect y="13.33" width="30" height="6.67" fill="#c1272d"/>'),
    HK: S('<rect width="30" height="20" fill="#de2910"/><circle cx="15" cy="10" r="4.5" fill="#fff"/><circle cx="15" cy="10" r="2.1" fill="#de2910"/>'),
    KR: S('<rect width="30" height="20" fill="#fff"/><circle cx="15" cy="10" r="4.8" fill="#cd2e3a"/><path d="M10.2 10a4.8 4.8 0 0 0 9.6 0 2.4 2.4 0 0 1-4.8 0 2.4 2.4 0 0 0-4.8 0z" fill="#0047a0"/>'),
    AU: S('<rect width="30" height="20" fill="#00008b"/><rect width="13" height="10" fill="#012169"/><path d="M0 0L13 10M13 0L0 10" stroke="#fff" stroke-width="1.6"/><path d="M6.5 0V10M0 5H13" stroke="#fff" stroke-width="2.5"/><path d="M6.5 0V10M0 5H13" stroke="#c8102e" stroke-width="1.4"/><circle cx="22" cy="6" r="1.4" fill="#fff"/><circle cx="25" cy="11" r="1.1" fill="#fff"/><circle cx="21" cy="14" r="1.3" fill="#fff"/>'),
    BR: S('<rect width="30" height="20" fill="#009c3b"/><polygon points="15,2 27,10 15,18 3,10" fill="#ffdf00"/><circle cx="15" cy="10" r="4.2" fill="#002776"/>'),
    IN: S('<rect width="30" height="6.67" fill="#ff9933"/><rect y="6.67" width="30" height="6.67" fill="#fff"/><rect y="13.33" width="30" height="6.67" fill="#138808"/><circle cx="15" cy="10" r="2.2" fill="none" stroke="#000080" stroke-width="0.9"/>'),
    AM: S('<rect width="30" height="6.67" fill="#d90012"/><rect y="6.67" width="30" height="6.67" fill="#0033a0"/><rect y="13.33" width="30" height="6.67" fill="#f2a800"/>'),
    AZ: S('<rect width="30" height="6.67" fill="#00b5e2"/><rect y="6.67" width="30" height="6.67" fill="#ef3340"/><rect y="13.33" width="30" height="6.67" fill="#509e2f"/><circle cx="14.5" cy="10" r="2" fill="#fff"/><circle cx="15.3" cy="10" r="1.6" fill="#ef3340"/>'),
    GE: S('<rect width="30" height="20" fill="#fff"/><rect x="13" width="4" height="20" fill="#ff0000"/><rect y="8" width="30" height="4" fill="#ff0000"/>'),
    KZ: S('<rect width="30" height="20" fill="#00afca"/><circle cx="15" cy="10" r="3.6" fill="#fec50c"/>'),
    IQ: S('<rect width="30" height="6.67" fill="#ce1126"/><rect y="6.67" width="30" height="6.67" fill="#fff"/><rect y="13.33" width="30" height="6.67" fill="#111"/><rect x="10" y="9" width="10" height="2" fill="#007a3d"/>'),
    GR: S('<rect width="30" height="20" fill="#0d5eaf"/><rect y="2.2" width="30" height="2.2" fill="#fff"/><rect y="6.6" width="30" height="2.2" fill="#fff"/><rect y="11" width="30" height="2.2" fill="#fff"/><rect y="15.4" width="30" height="2.2" fill="#fff"/><rect width="11" height="11" fill="#0d5eaf"/><rect x="4.4" width="2.2" height="11" fill="#fff"/><rect y="4.4" width="11" height="2.2" fill="#fff"/>'),
    CN: S('<rect width="30" height="20" fill="#de2910"/><circle cx="6.5" cy="6" r="2.6" fill="#ffde00"/>'),
    TW: S('<rect width="30" height="20" fill="#fe0000"/><rect width="15" height="10" fill="#000095"/><circle cx="7.5" cy="5" r="2.8" fill="#fff"/>')
  };
  if (m[c]) return m[c];
  if (/^[A-Z]{2}$/.test(c)) return `<span class="tx-cc-pill">${esc(c)}</span>`;
  return `<svg class="${cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="box-shadow:none;border:none;width:15px;height:15px;"><circle cx="12" cy="12" r="9"/><line x1="3" y1="12" x2="21" y2="12"/><path d="M12 3a14 14 0 0 1 0 18 14 14 0 0 1 0-18z"/></svg>`;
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
