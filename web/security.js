/* v1.1.4 security prompts: setup token, encrypted backups, untrusted certificates. */
(function () {
  'use strict';
  const isFa = () => document.documentElement.dir === 'rtl' || (localStorage.getItem('mc_lang') || '') === 'fa';
  const T = (fa, en) => (isFa() ? fa : en);
  const realFetch = window.fetch.bind(window);
  let setupToken = new URLSearchParams(location.search).get('setup_token') || '';

  window.fetch = async function (input, init) {
    const url = String(input && input.url ? input.url : input);
    const opts = Object.assign({}, init || {});
    const isSetup = /api\/setup\/(complete|restore|inspect-backup)/.test(url);
    if (isSetup) {
      if (!setupToken) {
        setupToken = (prompt(T('توکن راه‌اندازی را وارد کنید (روی سرور: cat /var/lib/mcontrol/setup.token یا لاگ سرویس)',
          'Enter the setup token (shown by the installer and in the service log)')) || '').trim();
      }
      const headers = new Headers(opts.headers || {});
      headers.set('X-Setup-Token', setupToken);
      opts.headers = headers;
    }
    const res = await realFetch(input, opts);
    if (res.ok || !/api\/(setup|backup|pro)\//.test(url)) return res;
    const body = await res.clone().json().catch(() => null);
    if (!body) return res;
    if (body.need_setup_token) { setupToken = ''; return res; }
    if (body.need_passphrase && opts.body instanceof FormData) {
      const pass = prompt(T('این بکاپ رمزنگاری شده است. رمز بکاپ را وارد کنید', 'This backup is encrypted. Enter its passphrase'));
      if (!pass) return res;
      opts.body.set('passphrase', pass);
      return window.fetch(input, opts);
    }
    if (body.bad_certificate && typeof opts.body === 'string') {
      const go = confirm(T('گواهی TLS این پنل معتبر نیست و رمز شما ممکن است شنود شود. ادامه می‌دهید؟',
        'This panel\'s TLS certificate is not trusted; your password could be intercepted. Continue anyway?'));
      if (!go) return res;
      const data = JSON.parse(opts.body);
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
      const value = prompt(T('رمز بکاپ (حداقل ۱۰ کاراکتر، خالی = غیرفعال). آن را جایی امن نگه دارید.',
        'Backup passphrase (10+ characters, empty = off). Keep it somewhere safe.'));
      if (value === null) return;
      const auth = 'Bearer ' + (localStorage.getItem('mc_token') || '').replace(/^"|"$/g, '');
      const res = await realFetch('api/backup/passphrase', {
        method: 'POST', headers: { Authorization: auth, 'Content-Type': 'application/json' },
        body: JSON.stringify({ passphrase: value })
      });
      const r = await res.json().catch(() => ({}));
      alert(r.ok ? (r.set ? T('بکاپ‌ها رمزنگاری می‌شوند.', 'Backups will be encrypted.') : T('رمزنگاری بکاپ خاموش شد.', 'Backup encryption is off.')) : (r.error || 'Failed'));
    };
    const row = anchor.closest('.kv') || anchor;
    row.insertAdjacentElement('afterend', btn);
  }
  mountPassphrase();
  document.querySelectorAll('input[type=file][accept*=".zip"]').forEach(i => { i.accept += ',.mcbak'; });
})();
