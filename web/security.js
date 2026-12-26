/* v1.1.4 security prompts: setup token, encrypted backups, untrusted certificates. */
(function () {
  'use strict';
  const isFa = () => document.documentElement.dir === 'rtl' || (localStorage.getItem('mc_lang') || '') === 'fa';
  const T = (fa, en) => (isFa() ? fa : en);
  const realFetch = window.fetch.bind(window);
  let setupToken = new URLSearchParams(location.search).get('setup_token') || '';
  const filePassCache = new WeakMap();

  async function askPrompt(msg) {
    if (typeof window.waPrompt === 'function') return await window.waPrompt(msg, '', { type: 'password' });
    return prompt(msg);
  }
  async function askConfirm(msg) {
    if (typeof window.waConfirm === 'function') return await window.waConfirm(msg);
    return confirm(msg);
  }
  function showNotice(msg, isErr) {
    if (typeof window.toast === 'function') { window.toast(msg, isErr); return; }
    alert(msg);
  }

  window.fetch = async function (input, init) {
    const url = String(input && input.url ? input.url : input);
    const opts = Object.assign({}, init || {});
    const isSetup = /api\/setup\/(complete|restore|inspect-backup)/.test(url);
    if (isSetup) {
      if (!setupToken) {
        setupToken = ((await askPrompt(T('توکن راه‌اندازی را وارد کنید (روی سرور: cat /var/lib/mcontrol/setup.token یا لاگ سرویس)',
          'Enter the setup token (shown by the installer and in the service log)'))) || '').trim();
      }
      const headers = new Headers(opts.headers || {});
      headers.set('X-Setup-Token', setupToken);
      opts.headers = headers;
    }
    const formFile = (opts.body instanceof FormData && /api\/(setup|backup)\//.test(url)) ? opts.body.get('file') : null;
    if (formFile && typeof formFile === 'object' && !opts.body.get('passphrase') && filePassCache.has(formFile)) {
      opts.body.set('passphrase', filePassCache.get(formFile));
    }
    const res = await realFetch(input, opts);
    if (res.ok || !/api\/(setup|backup|pro)\//.test(url)) return res;
    const body = await res.clone().json().catch(() => null);
    if (!body) return res;
    if (body.need_setup_token) { setupToken = ''; return res; }
    if (body.need_passphrase && opts.body instanceof FormData) {
      if (formFile && typeof formFile === 'object') filePassCache.delete(formFile);
      const pass = await askPrompt(T('این بکاپ رمزنگاری شده است. رمز بکاپ را وارد کنید', 'This backup is encrypted. Enter its passphrase'));
      if (!pass) return res;
      if (formFile && typeof formFile === 'object') filePassCache.set(formFile, pass);
      opts.body.set('passphrase', pass);
      return window.fetch(input, opts);
    }
    if (body.bad_certificate && typeof opts.body === 'string') {
      const go = await askConfirm(T('گواهی TLS این پنل معتبر نیست و رمز شما ممکن است شنود شود. ادامه می‌دهید؟',
        'This panel\'s TLS certificate is not trusted; your password could be intercepted. Continue anyway?'));
      if (!go) return res;
      let data;
      try { data = JSON.parse(opts.body); } catch (e) { return res; }
      data.allow_insecure = true;
      opts.body = JSON.stringify(data);
      return window.fetch(input, opts);
    }
    return res;
  };

  /* Backup passphrase control, shown next to the 2FA settings. */
  function mountPassphrase() {
    const anchor = document.getElementById('set-2fa-sec');
    if (!anchor || document.getElementById('sec-bak-btn')) return;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.id = 'sec-bak-btn';
    btn.className = 'btn';
    btn.style.marginBottom = '14px';
    btn.textContent = T('رمز رمزنگاری بکاپ', 'Backup encryption passphrase');
    btn.onclick = async () => {
      const value = await askPrompt(T('رمز بکاپ (حداقل ۱۰ کاراکتر، خالی = غیرفعال). آن را جایی امن نگه دارید.',
        'Backup passphrase (10+ characters, empty = off). Keep it somewhere safe.'));
      if (value === null) return;
      const auth = 'Bearer ' + (localStorage.getItem('mc_token') || '').replace(/^"|"$/g, '');
      const base = (typeof WA_API_BASE === 'string' && WA_API_BASE) ? WA_API_BASE : '';
      const res = await realFetch(base + 'api/backup/passphrase', {
        method: 'POST', headers: { Authorization: auth, 'Content-Type': 'application/json' },
        body: JSON.stringify({ passphrase: value })
      });
      const r = await res.json().catch(() => ({}));
      showNotice(r.ok ? (r.set ? T('بکاپ‌ها رمزنگاری می‌شوند.', 'Backups will be encrypted.') : T('رمزنگاری بکاپ خاموش شد.', 'Backup encryption is off.')) : (r.error || 'Failed'), !r.ok);
    };
    const row = anchor.closest('.kv') || anchor;
    row.insertAdjacentElement('afterend', btn);
  }
  mountPassphrase();
  document.querySelectorAll('input[type=file][accept*=".zip"]').forEach(i => { i.accept += ',.mcbak'; });
})();
