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
