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
  var SEARCH_INDEX = [
    { page: 'Overview & Mirrors', url: 'index.html', title: 'MControl Architecture & Core Capabilities', desc: 'Single-binary Go control plane for Iran and Foreign nodes, multi-engine tunnels, Cloud DNS, SSL, and uptime monitoring.' },
    { page: 'Overview & Mirrors', url: 'index.html#installation', title: 'Quick Installation & CLI Installer Flags', desc: 'Install Stable, Rolling Beta, or Full Static Engines Bundle (--direct, --mirror, --stable, --beta, --full, --wipe).' },
    { page: 'Overview & Mirrors', url: 'index.html#mirrors', title: 'Iran Mirror Infrastructure & Official Mirror Links', desc: 'ParsPack S3 domestic mirror URLs (c107328.parspack.net), beta-latest mirror, static bundle cache, SHA-256 verification, and custom mirror overrides.' },
    { page: 'Overview & Mirrors', url: 'index.html#release-channels', title: 'Release Channels: Stable, Rolling Beta & Engines Bundle', desc: 'Compare production Stable releases, Rolling Beta builds, and the 6-hourly synced Static Engines Bundle.' },

    { page: 'Servers & Fleet', url: 'servers.html', title: 'Server Roles, GeoIP Auto-Detection & Fleet Organization', desc: 'How Iran (Entry) and Foreign (Exit) roles, country flags, custom server tags, and monthly Bandwidth Quota Guard work.' },
    { page: 'Servers & Fleet', url: 'servers.html#adding-a-server', title: 'Adding a Server (3-Step Provisioning Wizard)', desc: 'Step-by-step guide: IPv4 & auto-IPv6 detection, Direct vs Master Outbound route, SSH credentials/profiles, and 0-to-100 static bundle setup.' },
    { page: 'Servers & Fleet', url: 'servers.html#peer-agent', title: 'MControl Peer Agent v4.1 (Veil) & SSH Host-Key Pinning', desc: 'Pinned TLS + stream-cipher telemetry channel, automatic SSH password wipe after pairing, and Rebuilt / Fingerprint recovery.' },
    { page: 'Servers & Fleet', url: 'servers.html#engines-and-cores', title: 'Managing 6/6 Engines, Cores & Static Prerequisites', desc: 'Inspect, update, or fresh-reinstall Backhaul, Xray Core, Rathole, Paqet, Realm, GOST v3, jq, iperf3, Speedtest, and socat.' },
    { page: 'Servers & Fleet', url: 'servers.html#adopt-tunnels', title: 'Auto-Adopting Existing MControl Tunnels & Peers', desc: 'Scan existing systemd tunnel units on any server and import tunnels plus missing peer nodes in one click.' },
    { page: 'Servers & Fleet', url: 'servers.html#live-replace', title: 'Instant Live Server IP Replacement & Disaster Recovery', desc: 'Stage-1 active-engine fast boot, scoped A-record DNS swap, automatic Storage Box file sync, and tunnel rebuilds in seconds.' },

    { page: 'Tunnels & Engines', url: 'tunnels.html', title: 'Supported Tunnel Engines Ranked for Iran Routes', desc: 'Backhaul MUX, Rathole (static musl + rustls/Noise), Backhaul Direct/Failover, GOST v3, IP6GRE, GRE, Paqet, WireGuard, VXLAN, KCP, and QUIC.' },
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
    btn.textContent = 'Copied ✓';
    btn.classList.add('copied');
    setTimeout(function () {
      btn.textContent = defaultLabel;
      btn.classList.remove('copied');
    }, 1600);
  }

  document.querySelectorAll('pre').forEach(function (pre) {
    if (pre.querySelector('.copy-btn')) return;
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'copy-btn';
    btn.textContent = 'Copy';
    btn.addEventListener('click', function () {
      var code = pre.querySelector('code');
      var raw = (code ? code.textContent : pre.textContent) || '';
      copyText(raw.trim(), btn, 'Copy');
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
      searchResults.innerHTML = '<div class="search-empty">No matching documentation topics found for "' + escHtml(query) + '".</div>';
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
