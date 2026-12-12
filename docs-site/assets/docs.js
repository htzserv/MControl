(function () {
  var UI = window.DOCS_UI || { copy: 'Copy', copied: 'Copied', noResults: 'No matches for' };
  var input = document.getElementById('search-input');
  var nav = document.getElementById('nav');
  var results = document.getElementById('search-results');
  var sidebar = document.getElementById('sidebar');
  var backdrop = document.getElementById('backdrop');
  var menuBtn = document.getElementById('menu-btn');
  var index = null;
  var base = document.documentElement.getAttribute('data-root') || './';

  function loadIndex() {
    if (index || !input) return Promise.resolve([]);
    return fetch(base + 'search-index.json').then(function (r) { return r.json(); })
      .then(function (data) { index = data; return data; })
      .catch(function () { index = []; return index; });
  }

  function esc(s) {
    return s.replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function snippet(text, q) {
    var i = text.toLowerCase().indexOf(q);
    var start = Math.max(0, i - 60);
    var part = text.substr(start, 160);
    var out = esc(part);
    if (i >= 0) {
      var re = new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'ig');
      out = esc(part).replace(re, function (m) { return '<mark>' + m + '</mark>'; });
    }
    return (start > 0 ? '…' : '') + out + '…';
  }

  function search(q) {
    q = q.trim().toLowerCase();
    if (!q) {
      results.classList.remove('open'); results.innerHTML = '';
      nav.style.display = '';
      return;
    }
    nav.style.display = 'none';
    results.classList.add('open');
    loadIndex().then(function (docs) {
      var hits = [];
      docs.forEach(function (d) {
        var t = d.title.toLowerCase(), x = d.text.toLowerCase();
        var score = 0;
        if (t.indexOf(q) >= 0) score += 3;
        var n = x.split(q).length - 1;
        if (n > 0) score += Math.min(n, 5);
        if (score > 0) hits.push({ d: d, score: score, pos: x.indexOf(q) });
      });
      hits.sort(function (a, b) { return b.score - a.score; });
      if (!hits.length) { results.innerHTML = '<div class="no-results">' + UI.noResults + ' “' + esc(q) + '”.</div>'; return; }
      results.innerHTML = hits.slice(0, 12).map(function (h) {
        var body = h.pos >= 0 ? snippet(h.d.text, q) : esc(h.d.text.substr(0, 120)) + '…';
        return '<a class="result" href="' + base + h.d.url + '"><strong>' + esc(h.d.title) + '</strong><small>' + body + '</small></a>';
      }).join('');
    });
  }

  if (input) {
    input.addEventListener('input', function () { search(input.value); });
    input.addEventListener('focus', loadIndex);
    input.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') { input.value = ''; search(''); input.blur(); }
    });
    document.addEventListener('keydown', function (e) {
      if (e.key === '/' && document.activeElement !== input && !/INPUT|TEXTAREA/.test(document.activeElement.tagName)) {
        e.preventDefault(); input.focus();
      }
    });
  }

  function setMenu(open) {
    if (!sidebar) return;
    sidebar.classList.toggle('open', open);
    if (backdrop) backdrop.hidden = !open;
  }
  if (menuBtn) menuBtn.addEventListener('click', function () { setMenu(!sidebar.classList.contains('open')); });
  if (backdrop) backdrop.addEventListener('click', function () { setMenu(false); });
  document.querySelectorAll('.sidebar a').forEach(function (a) {
    a.addEventListener('click', function () { setMenu(false); });
  });

  document.querySelectorAll('pre').forEach(function (pre) {
    var btn = document.createElement('button');
    btn.className = 'copy';
    btn.type = 'button';
    btn.textContent = UI.copy;
    btn.addEventListener('click', function () {
      var code = pre.querySelector('code') || pre;
      var done = function () { btn.textContent = UI.copied; setTimeout(function () { btn.textContent = UI.copy; }, 1400); };
      if (navigator.clipboard) navigator.clipboard.writeText(code.innerText).then(done, done);
      else done();
    });
    pre.appendChild(btn);
  });

  // highlight the current section in the on-this-page list
  var links = Array.prototype.slice.call(document.querySelectorAll('.toc a'));
  if (links.length && 'IntersectionObserver' in window) {
    var map = {};
    links.forEach(function (a) { map[a.getAttribute('href').slice(1)] = a; });
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (en.isIntersecting && map[en.target.id]) {
          links.forEach(function (a) { a.style.color = ''; a.style.borderLeftColor = 'transparent'; });
          map[en.target.id].style.color = 'var(--accent)';
          map[en.target.id].style.borderLeftColor = 'var(--accent)';
        }
      });
    }, { rootMargin: '0px 0px -70% 0px' });
    document.querySelectorAll('main h2[id], main h3[id]').forEach(function (h) { io.observe(h); });
  }
})();
