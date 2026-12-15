/* MControl — "تست / Test" Core Network Workspaces (Dashboard, Nodes, Tunnels, Topology & Benchmark) */
'use strict';

let NET_UI = {
  srvFilter: 'all',
  srvCat: ls.get('mc_test_srv_cat', 'ALL') || 'ALL',
  srvGroupBy: ls.get('mc_test_srv_grpby', 'role') || 'role',
  srvQuery: '',
  srvLayout: ls.get('mc_test_srv_lay', 'cards') || 'cards',
  tunFilter: 'all',
  tunEngine: 'all',
  tunGroupBy: ls.get('mc_test_tun_grpby', 'iran') || 'iran',
  tunQuery: '',
  topoTab: 'map',
  histTarget: 'master',
  histRange: '24h',
  histPoints: null,
  benchPoll: null,
  smartPoll: null,
  tunConfirm: null,
  tunConfirmTimer: null,
  guardPorts: [],
  guardSrvId: 0,
  guardTimer: null,
  fwSrvId: 0,
  fwConfirmToken: '',
  fwConfirmTimer: null,
  inspTab: 'setup',
  inspSrvId: 0
};

function engBadgeColor(eng) {
  const m = {
    backhaul: '#fb923c', rathole: '#f43f5e', gost: '#a855f7', paqet: '#facc15',
    gre: '#38bdf8', ip6gre: '#22d3ee', ipip: '#60a5fa', vxlan: '#ec4899', wireguard: '#10b981'
  };
  return m[String(eng || '').toLowerCase()] || '#38bdf8';
}

/* ════════════════════ 1. COMMAND CENTER (DASHBOARD) ════════════════════ */
window.renderDashboardView = function (root) {
  const st = TX.localStats || {};
  const cpu = Math.round(parseFloat(st.cpu_percent ?? st.cpu) || 0);
  const ram = Math.round(parseFloat(st.ram_percent ?? st.ram) || 0);
  const dsk = Math.round(st.disk_percent || 0);
  const srvOn = TX.servers.filter(s => s.status === 'online').length;
  const irCnt = TX.servers.filter(s => s.role === 'iran').length;
  const frCnt = TX.servers.filter(s => s.role !== 'iran').length;
  const tunAct = TX.tunnels.filter(x => x.status === 'active');
  let tunConn = 0, rxSum = 0, txSum = 0;
  tunAct.forEach(tu => {
    const lp = TX.tunPings[String(tu.id)];
    if (lp) {
      if (lp.connected) tunConn++;
      rxSum += Number(lp.rx_bps) || 0;
      txSum += Number(lp.tx_bps) || 0;
    } else tunConn++;
  });
  const monUp = TX.monitors.filter(m => m.status === 'up').length;
  const hc = TX.healerCfg || {};
  const rotMin = parseInt(hc.port_rotate_minutes || 60, 10) || 60;

  const sbFiles = TX.storageFiles || [];
  const diskStr = `${dsk}% (${Number(st.disk_used_gb || 0).toFixed(1)}/${Number(st.disk_total_gb || 0).toFixed(1)} GB)`;

  root.innerHTML = `
    <div class="tx-hdr">
      <div>
        <h2>${esc(t('v_dashboard'))}</h2>
        <div class="tx-sub">${isFa() ? 'پایش لحظه‌ای گره‌ها، ترافیک تانل‌ها، ابزارهای مستر و نمودار تاریخچه ۲۴ ساعته' : 'Real-time fleet telemetry, master toolbox, 24h/7d history & core control plane'}</div>
      </div>
      <div class="tx-row">
        <button type="button" class="tx-btn sm" onclick="probeAllNodes()">${ic('rotate', 13)}<span>${isFa() ? 'بررسی همه گره‌ها' : 'Probe Nodes'}</span></button>
        <button type="button" class="tx-btn sm" onclick="pingAllNodes()">${ic('zap', 13)}<span>${isFa() ? 'پینگ همه' : 'Ping All'}</span></button>
        <button type="button" class="tx-btn sm purple" onclick="openHealerDrawer()">${ic('shield', 13)}<span>${isFa() ? 'چرخش پورت:' : 'Port Rotate:'} ${hc.auto_rotate_port !== false ? (rotMin + 'm') : 'OFF'}</span></button>
        <button type="button" class="tx-btn sm pri" onclick="goView('tunnels'); setTimeout(() => openTunnelModal(0, 'smart'), 40)">${ic('spark', 13)}<span>${isFa() ? 'تانل هوشمند' : 'Smart Tunnel'}</span></button>
      </div>
    </div>

    <!-- Master Control Strip (Matching Advanced Overview) -->
    <div class="tx-card" style="padding:11px 16px; margin-bottom:14px;">
      <div class="tx-between" style="flex-wrap:wrap; gap:10px;">
        <div class="tx-row" style="gap:9px;">
          <span class="tx-dot ok pulse"></span>
          <strong style="font-size:0.95rem; cursor:pointer;" onclick="renamePanelQuickPrompt()" title="${isFa() ? 'تغییر نام پنل' : 'Click to rename panel'}">${esc(TX.panelName)}</strong>
          <button type="button" class="tx-btn xs ghost" onclick="renamePanelQuickPrompt()" title="${isFa() ? 'تغییر نام' : 'Rename'}">✎</button>
          <span class="tx-pill ${TX.updAvail ? 'warn' : 'ok'} mono" style="cursor:pointer;" onclick="openUpdateCenterModal()">${esc(TX.version)}${TX.updAvail ? (isFa() ? ' · ↑ آپدیت' : ' · ↑ Update') : ''}</span>
        </div>
        <div class="tx-row" style="gap:6px;">
          <span class="tx-ip-chip" data-copy="${esc(st.ipv4 || '')}" data-copy-lbl="IPv4">IPv4: ${esc(st.ipv4 || '---')}</span>
          ${st.ipv6 && st.ipv6 !== 'N/A' ? `<span class="tx-ip-chip" data-copy="${esc(st.ipv6)}" data-copy-lbl="IPv6">IPv6: ${esc(st.ipv6)}</span>` : ''}
          <span class="tx-pill mono">Disk: ${esc(diskStr)}</span>
          ${st.uptime ? `<span class="tx-pill mono">⏱ ${esc(st.uptime)}</span>` : ''}
        </div>
      </div>
    </div>

    <div class="tx-grid-5" style="margin-bottom:14px;">
      <div class="tx-kpi" onclick="openMasterTweakModal()">
        <div>
          <div class="tx-kpi-lbl">${isFa() ? 'پردازنده مستر' : 'Master CPU'}</div>
          <div class="tx-kpi-val">${cpu}%</div>
          <div class="tx-kpi-meta mono">Load ${esc(st.load_avg || '—')}</div>
        </div>
        ${svgRing(cpu, cpu > 85 ? 'var(--bad)' : 'var(--accent)')}
      </div>
      <div class="tx-kpi" onclick="masterCleanCache()">
        <div>
          <div class="tx-kpi-lbl">${isFa() ? 'حافظه مستر' : 'Master RAM'}</div>
          <div class="tx-kpi-val">${ram}%</div>
          <div class="tx-kpi-meta mono">${st.ram_used_mb || 0}/${st.ram_total_mb || 0} MB</div>
        </div>
        ${svgRing(ram, ram > 85 ? 'var(--warn)' : 'var(--accent-2)')}
      </div>
      <div class="tx-kpi" onclick="goView('servers')">
        <div>
          <div class="tx-kpi-lbl">${esc(t('v_servers'))}</div>
          <div class="tx-kpi-val" style="color:var(--ok);">${srvOn}/${TX.servers.length}</div>
          <div class="tx-kpi-meta" style="display:flex; align-items:center; gap:5px;">${flagSVG('IR')} ${irCnt} · ${ic('globe', 12)} ${frCnt}</div>
        </div>
        <span class="tx-pill ok">${isFa() ? 'گره' : 'Nodes'}</span>
      </div>
      <div class="tx-kpi" onclick="goView('tunnels')">
        <div>
          <div class="tx-kpi-lbl">${esc(t('v_tunnels'))}</div>
          <div class="tx-kpi-val" style="color:var(--accent);">${tunConn}/${tunAct.length}</div>
          <div class="tx-kpi-meta mono">↓${fmtBytes(rxSum)}/s ↑${fmtBytes(txSum)}/s</div>
        </div>
        <span class="tx-pill sky">${isFa() ? 'متصل' : 'Live'}</span>
      </div>
      <div class="tx-kpi" onclick="goView('monitors')">
        <div>
          <div class="tx-kpi-lbl">${isFa() ? 'مانیتور و اوتباند' : 'Monitors & Xray'}</div>
          <div class="tx-kpi-val" style="color:${TX.outboundRun ? 'var(--ok)' : 'var(--purple)'};">${monUp}/${TX.monitors.length}</div>
          <div class="tx-kpi-meta">Xray: <b>${TX.outboundRun ? 'ACTIVE' : 'OFF'}</b></div>
        </div>
        <span class="tx-pill ${TX.outboundRun ? 'ok' : ''}">${TX.outboundRun ? 'ON' : 'OFF'}</span>
      </div>
    </div>

    <div class="tx-grid-asymm" style="margin-bottom:14px;">
      <div class="tx-card">
        <div class="tx-card-hdr">
          <div class="tx-card-title">${ic('map', 16)}<span>${isFa() ? 'نقشه زنده تانل‌ها (کلیک برای جزئیات)' : 'Live Tunnel Topology Map'}</span></div>
          <div class="tx-row" style="gap:5px;">
            <button type="button" class="tx-btn xs" onclick="openLinktestModal()">⚡ Linktest</button>
            <button type="button" class="tx-btn xs" onclick="goView('topology')">${isFa() ? 'نمای کامل و ماتریس' : 'Full Map & Matrix'}</button>
          </div>
        </div>
        <div class="tx-topo-box">${buildMiniTopologySVG(660, 220)}</div>
      </div>

      <div class="tx-card">
        <div class="tx-card-hdr">
          <div class="tx-card-title">${ic('cpu', 16)}<span>${isFa() ? 'ترافیک زنده و ابزارهای سرور مستر' : 'Master Bandwidth & Toolbox'}</span></div>
          <button type="button" class="tx-btn xs bad" onclick="if(confirm(isFa()?'ریستارت سرویس پنل مستر؟':'Restart MControl panel service?')) api('api/local/restart','POST').then(()=>setTimeout(()=>location.reload(),3500))">↻ ${isFa() ? 'ریستارت پنل' : 'Restart'}</button>
        </div>
        <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px; margin-bottom:8px;">
          <div style="padding:7px 10px; border-radius:8px; background:var(--well); border:1px solid var(--border);">
            <div class="tx-tm-lbl">RX Rate</div>
            <div class="tx-tm-val" style="color:var(--ok);">↓ ${fmtBytes(st.net_rx_speed || 0)}/s</div>
          </div>
          <div style="padding:7px 10px; border-radius:8px; background:var(--well); border:1px solid var(--border);">
            <div class="tx-tm-lbl">TX Rate</div>
            <div class="tx-tm-val" style="color:var(--accent);">↑ ${fmtBytes(st.net_tx_speed || 0)}/s</div>
          </div>
        </div>
        <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px; margin-bottom:8px;">
          <div style="background:var(--well); border:1px solid var(--border); border-radius:8px; padding:4px 6px;">${svgSparkline(TX.rxHist, '#10B981', 34)}</div>
          <div style="background:var(--well); border:1px solid var(--border); border-radius:8px; padding:4px 6px;">${svgSparkline(TX.txHist, '#38bdf8', 34)}</div>
        </div>
        <div class="tx-between" style="font-size:0.71rem; color:var(--muted); margin-bottom:9px;">
          <span class="mono">Total: ↓${fmtBytes(st.net_rx_bytes || 0)} ↑${fmtBytes(st.net_tx_bytes || 0)}</span>
          <span class="mono">TCP ${st.tcp_conns || 0} · UDP ${st.udp_conns || 0}</span>
        </div>
        <div class="tx-tb-grid">
          <button type="button" class="tx-tb-btn" onclick="masterSpeedtestModal()">🚀 Speedtest</button>
          <button type="button" class="tx-tb-btn" onclick="openMasterTweakModal()">⚙️ ${isFa() ? 'تنظیمات هسته (Tweak)' : 'Master Tweaks'}</button>
          <button type="button" class="tx-tb-btn" onclick="masterCleanCache()">🧹 ${isFa() ? 'پاکسازی RAM' : 'Clean RAM'}</button>
          <button type="button" class="tx-tb-btn" onclick="goView('topology'); NET_UI.topoTab='bench'; renderCurrentView(); refreshBenchmarkLab();">⚡ MSmart Lab</button>
          <button type="button" class="tx-tb-btn" onclick="masterLogsModal()">📜 ${isFa() ? 'لاگ پنل' : 'Panel Logs'}</button>
          <button type="button" class="tx-tb-btn" onclick="openUpdateCenterModal()">⬆ ${isFa() ? 'مرکز آپدیت' : 'Updates'}</button>
        </div>
      </div>
    </div>

    <!-- Dedicated Master Storage Box Card (Matching Advanced Overview) -->
    <div class="tx-card" style="margin-bottom:14px; padding:13px 16px;">
      <div class="tx-between" style="flex-wrap:wrap; gap:10px;">
        <div class="tx-row" style="gap:11px;">
          <span class="tx-ico-btn" style="background:var(--accent-soft); border-color:var(--border-hi); color:var(--accent); cursor:default;">${ic('box', 17)}</span>
          <div>
            <div class="tx-row" style="gap:7px;">
              <strong>${isFa() ? 'استوریج باکس مرکزی مستر (Storage Box)' : 'Master Storage Box'}</strong>
              <span class="tx-pill ok mono">${sbFiles.length} ${isFa() ? 'فایل' : 'files'}</span>
            </div>
            <div class="tx-sub">${isFa() ? 'ذخیره گواهی SSL (.crt/.key/.pem)، کانفیگ و اسکریپت روی مستر و ارسال یک‌کلیک به /root تمام سرورها' : 'Store SSL certs (.crt/.key/.pem), configs & scripts on Master and push to /root of any server in 1 click.'}</div>
          </div>
        </div>
        <div class="tx-row" style="gap:6px;">
          ${sbFiles.slice(0, 3).map(f => `<span class="tx-pill mono">${esc(f.name)}</span>`).join('')}
          <button type="button" class="tx-btn sm pri" onclick="goView('automation')">📤 ${isFa() ? 'مدیریت و ارسال به سرورها' : 'Upload & Push to Servers'}</button>
        </div>
      </div>
    </div>

    <!-- 24h / 7d Metrics History Chart + Incident & Healer Timeline (Matching Advanced Overview) -->
    <div class="tx-grid-2" style="margin-bottom:14px;">
      <div class="tx-card">
        <div class="tx-card-hdr">
          <div class="tx-card-title">${ic('activity', 16)}<span>${isFa() ? 'تاریخچه مصرف منابع (۲۴ ساعته / ۷ روزه)' : 'Metrics History (24h / 7d)'}</span></div>
          <div class="tx-row" style="gap:6px;">
            <select id="tx-hist-tgt" class="tx-sel" style="width:auto; padding:4px 8px; font-size:0.74rem;" onchange="NET_UI.histTarget=this.value; loadDashMetricsHistory();">
              <option value="master" ${NET_UI.histTarget === 'master' ? 'selected' : ''}>Master Host</option>
              ${TX.servers.map(s => `<option value="srv:${s.id}" ${NET_UI.histTarget === ('srv:' + s.id) ? 'selected' : ''}>${esc(s.name)}</option>`).join('')}
            </select>
            <select id="tx-hist-rng" class="tx-sel" style="width:auto; padding:4px 8px; font-size:0.74rem;" onchange="NET_UI.histRange=this.value; loadDashMetricsHistory();">
              <option value="24h" ${NET_UI.histRange === '24h' ? 'selected' : ''}>24h</option>
              <option value="7d" ${NET_UI.histRange === '7d' ? 'selected' : ''}>7d</option>
            </select>
          </div>
        </div>
        <div id="tx-dash-hist-box">${renderMetricsHistorySVG(NET_UI.histPoints)}</div>
      </div>

      <div class="tx-card">
        <div class="tx-card-hdr">
          <div class="tx-card-title">${ic('shield', 16)}<span>${isFa() ? 'تایم‌لاین رخدادها، هیلر و آپتایم' : 'Incident, Healer & Port-Rotate Timeline'}</span></div>
          <div class="tx-row" style="gap:5px;">
            <button type="button" class="tx-btn xs" onclick="openHealerDrawer()">${isFa() ? 'هیلر' : 'Healer'}</button>
            <button type="button" class="tx-btn xs" onclick="goView('monitors')">${isFa() ? 'آپتایم ←' : 'Uptime →'}</button>
          </div>
        </div>
        ${renderDashActivityFeed()}
      </div>
    </div>

    <!-- Active Tunnel Matrix (Matching Advanced Overview) -->
    <div class="tx-card" style="margin-bottom:14px;">
      <div class="tx-card-hdr">
        <div class="tx-card-title">${ic('link', 16)}<span>${isFa() ? 'سلامت تانل‌های فعال' : 'Active Tunnel Matrix'}</span></div>
        <button type="button" class="tx-btn xs" onclick="goView('tunnels')">${isFa() ? 'مدیریت همه تانل‌ها' : 'Manage All'}</button>
      </div>
      ${TX.tunnels.length ? `
        <div class="tx-table-wrap">
          <table class="tx-table">
            <thead><tr><th>${isFa() ? 'تانل' : 'Tunnel'}</th><th>${isFa() ? 'مسیر' : 'Route'}</th><th>${isFa() ? 'موتور' : 'Engine'}</th><th>${isFa() ? 'پینگ' : 'RTT'}</th><th>${isFa() ? 'ترافیک' : 'Rate'}</th><th></th></tr></thead>
            <tbody>
              ${TX.tunnels.slice(0, 8).map(tu => {
                const lp = TX.tunPings[String(tu.id)] || {};
                const conn = tu.status === 'active' && (lp.connected !== false);
                const irS = TX.servers.find(x => +x.id === +tu.iran_server_id);
                const frS = TX.servers.find(x => +x.id === +tu.foreign_server_id);
                return `<tr>
                  <td><span class="tx-dot ${tu.status === 'active' ? (conn ? 'ok' : 'bad') : ''}" style="margin-inline-end:6px;"></span><b>${esc(tu.name)}</b></td>
                  <td style="font-size:0.75rem;"><span style="display:inline-flex; align-items:center; gap:5px;">${flagSVG((irS && irS.country_code) || 'IR')} ${esc(tu.iran_name || ('#' + tu.iran_server_id))} ⇄ ${flagSVG((frS && frS.country_code) || '')} ${esc(tu.foreign_name || ('#' + tu.foreign_server_id))}</span></td>
                  <td class="mono">${esc(String(tu.engine || '').toUpperCase())} <span style="color:var(--muted);">:${tu.tunnel_port || '-'}</span></td>
                  <td class="mono" style="color:${conn ? 'var(--ok)' : 'var(--bad)'};">${esc(lp.ping_ms || (conn ? 'OK' : 'DOWN'))}</td>
                  <td class="mono" style="font-size:0.72rem;">↓${esc(lp.rx_rate || '0B/s')} ↑${esc(lp.tx_rate || '0B/s')}</td>
                  <td><div class="tx-row" style="gap:4px; justify-content:flex-end;">
                    <button type="button" class="tx-btn xs" onclick="rotateTunnelPort(${tu.id})" title="Rotate Port">🎲</button>
                    <button type="button" class="tx-btn xs" onclick="tunnelAction(${tu.id},'restart')" title="Restart">↻</button>
                    <button type="button" class="tx-btn xs" onclick="goView('tunnels'); setTimeout(()=>openTunnelModal(${tu.id}), 40)" title="Edit">✏️</button>
                  </div></td>
                </tr>`;
              }).join('')}
            </tbody>
          </table>
        </div>` : `<div class="tx-empty">${esc(t('no_data'))}</div>`}
    </div>

    <!-- Fleet Hardware Radar Section (Matching Advanced Overview) -->
    <div class="tx-card">
      <div class="tx-card-hdr">
        <div class="tx-card-title">${ic('radar', 16)}<span>${isFa() ? 'رادار سخت‌افزاری ناوگان سرورها' : 'Fleet Hardware Radar'}</span></div>
        <div class="tx-row" style="gap:6px;">
          <button type="button" class="tx-btn xs" onclick="openSSLSyncModal()">🔐 SSL Sync</button>
          <button type="button" class="tx-btn xs" onclick="openEdgeScanModal()">🌐 Edge Scan</button>
          <button type="button" class="tx-btn xs" onclick="openBinariesStatusModal()">🧩 ${isFa() ? 'باینری‌ها' : 'Binaries'}</button>
          <button type="button" class="tx-btn xs warn" onclick="runCanaryRollout()">🐤 Canary</button>
          <button type="button" class="tx-btn xs pri" onclick="openNodeModal(0)">+ ${isFa() ? 'افزودن سرور' : 'Add Node'}</button>
        </div>
      </div>
      ${TX.servers.length ? `
        <div class="tx-grid-3">
          ${TX.servers.slice(0, 9).map(s => {
            const on = s.status === 'online';
            const scpu = Math.round(parseFloat(s.cpu) || 0), sram = Math.round(parseFloat(s.ram) || 0);
            return `<div class="tx-node-card" style="--stripe:${s.role === 'iran' ? '#10b981' : '#0284c7'}; padding:11px 13px;">
              <div class="tx-between">
                <div class="tx-row" style="gap:6px; min-width:0;">
                  <span class="tx-dot ${on ? 'ok' : 'bad'}"></span>
                  ${flagSVG(s.country_code)}
                  <strong style="font-size:0.84rem; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${esc(s.name)}</strong>
                </div>
                <span class="tx-pill ${on ? 'ok' : 'bad'} mono">${esc(s.ping_ms || (on ? 'ON' : 'OFF'))}</span>
              </div>
              <div class="tx-between mono" style="font-size:0.71rem; color:var(--muted);">
                <span>${esc(s.ipv4 || s.host)}</span>
                <span>CPU ${scpu}% · RAM ${sram}%</span>
              </div>
              <div style="display:grid; grid-template-columns:1fr 1fr; gap:6px;">
                <div class="tx-bar-wrap"><div class="tx-bar" style="width:${Math.min(100, scpu)}%; background:var(--accent);"></div></div>
                <div class="tx-bar-wrap"><div class="tx-bar" style="width:${Math.min(100, sram)}%; background:var(--purple);"></div></div>
              </div>
              <div class="tx-row" style="gap:5px;">
                <button type="button" class="tx-btn xs pri" onclick="openNodeInspector(${s.id})">${isFa() ? 'مدیریت' : 'Inspect'}</button>
                <button type="button" class="tx-btn xs" onclick="openTerminalFor(${s.id})">$_</button>
                <button type="button" class="tx-btn xs" onclick="probeNode(${s.id})">↻</button>
              </div>
            </div>`;
          }).join('')}
        </div>
        ${TX.servers.length > 9 ? `<div style="text-align:center; margin-top:10px;"><button type="button" class="tx-btn sm" onclick="goView('servers')">${isFa() ? 'مشاهده همه ' + TX.servers.length + ' سرور →' : 'View All ' + TX.servers.length + ' Nodes →'}</button></div>` : ''}` : `<div class="tx-empty">${esc(t('no_data'))}</div>`}
    </div>`;

  if (NET_UI.histPoints === null) loadDashMetricsHistory();
};

async function renamePanelQuickPrompt() {
  const cur = (TX.panelSettings && TX.panelSettings.panel_name) || TX.panelName;
  const nm = prompt(isFa() ? 'نام نمایشی جدید پنل:' : 'New Panel Display Name:', cur);
  if (!nm || !nm.trim()) return;
  const r = await api('api/settings/panel-name', 'POST', { panel_name: nm.trim() });
  toast(r && r.ok ? '✔ Panel renamed' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  if (r && r.ok) { await loadPanelMeta(); renderCurrentView(); }
}

function renderMetricsHistorySVG(points) {
  if (!points) return `<div class="tx-sub" style="padding:28px 0; text-align:center;">${isFa() ? '⏳ در حال بارگذاری تاریخچه...' : '⏳ Loading history...'}</div>`;
  if (!Array.isArray(points) || points.length < 2) {
    return `<div class="tx-sub" style="padding:28px 0; text-align:center;">${isFa() ? 'داده تاریخی کافی (اسنپ‌شات ۵ دقیقه‌ای) هنوز ثبت نشده است.' : 'Not enough 5-minute SQLite history points yet.'}</div>`;
  }
  const W = 520, H = 140, pad = 16;
  const poly = key => points.map((p, i) => {
    const x = pad + (i / (points.length - 1)) * (W - pad * 2);
    const val = Math.max(0, Math.min(100, Number(p[key]) || 0));
    const y = H - pad - (val / 100) * (H - pad * 2);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(' ');
  const last = points[points.length - 1] || {};
  return `
    <svg class="tx-hist-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
      <line x1="${pad}" y1="${H - pad}" x2="${W - pad}" y2="${H - pad}" stroke="var(--border)" stroke-width="1"/>
      <line x1="${pad}" y1="${H / 2}" x2="${W - pad}" y2="${H / 2}" stroke="var(--border)" stroke-dasharray="3 3" stroke-width="1"/>
      <polyline points="${poly('cpu')}" fill="none" stroke="var(--accent)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
      <polyline points="${poly('ram')}" fill="none" stroke="var(--purple)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>
    <div class="tx-between" style="font-size:0.71rem; color:var(--muted); margin-top:4px;">
      <span><b style="color:var(--accent);">● CPU ${Math.round(Number(last.cpu) || 0)}%</b> · <b style="color:var(--purple);">● RAM ${Math.round(Number(last.ram) || 0)}%</b></span>
      <span class="mono">${points.length} ${isFa() ? 'نقطه' : 'pts'} (${esc(NET_UI.histRange)})</span>
    </div>`;
}

async function loadDashMetricsHistory() {
  const tgt = NET_UI.histTarget || 'master';
  const rng = NET_UI.histRange || '24h';
  const r = await api('api/pro/metrics?target=' + encodeURIComponent(tgt) + '&range=' + encodeURIComponent(rng));
  NET_UI.histPoints = (r && r.ok && Array.isArray(r.points)) ? r.points : [];
  if ($('tx-dash-hist-box')) $('tx-dash-hist-box').innerHTML = renderMetricsHistorySVG(NET_UI.histPoints);
}

function renderDashActivityFeed() {
  const evs = (TX.healerEvents || []).slice(0, 5).map(e => ({
    ts: e.time || 0,
    ok: !!e.ok,
    title: `${e.tunnel_name || ('#' + e.tunnel_id)} (${String(e.engine || '').toUpperCase()})`,
    desc: `${e.reason || ''} ${e.detail ? '— ' + e.detail : ''}`
  }));
  const incs = (TX.incidents || []).slice(0, 5).map(i => ({
    ts: i.created_at || 0,
    ok: String(i.kind || '').includes('up') || String(i.kind || '').includes('recover'),
    title: i.monitor_name || 'Monitor',
    desc: i.message || i.kind || ''
  }));
  const all = [...evs, ...incs].sort((a, b) => (b.ts || 0) - (a.ts || 0)).slice(0, 7);
  if (!all.length) return `<div class="tx-empty">${isFa() ? 'هنوز رویدادی ثبت نشده است.' : 'No recent events recorded.'}</div>`;
  return all.map(x => `
    <div class="tx-between" style="padding:7px 0; border-bottom:1px solid var(--border); font-size:0.76rem;">
      <div style="min-width:0;">
        <div><span class="tx-dot ${x.ok ? 'ok' : 'warn'}" style="margin-inline-end:6px;"></span><b>${esc(x.title)}</b></div>
        <div style="color:var(--muted); font-size:0.71rem; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${esc(x.desc)}</div>
      </div>
      <span class="mono" style="color:var(--muted); font-size:0.68rem; flex-shrink:0;">${x.ts ? new Date(x.ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false }) : ''}</span>
    </div>`).join('');
}

function buildMiniTopologySVG(W = 660, H = 220) {
  const ir = TX.servers.filter(s => s.role === 'iran');
  const fr = TX.servers.filter(s => s.role !== 'iran');
  if (!TX.servers.length) {
    return `<svg class="tx-topo-svg" viewBox="0 0 ${W} ${H}"><text x="${W / 2}" y="${H / 2}" text-anchor="middle" fill="var(--muted)" font-size="13">${isFa() ? 'سروری ثبت نشده است' : 'No servers configured'}</text></svg>`;
  }
  const left = ir.length ? ir : TX.servers.slice(0, Math.ceil(TX.servers.length / 2));
  const right = ir.length ? fr : TX.servers.slice(Math.ceil(TX.servers.length / 2));
  const maxRows = Math.max(left.length, right.length, 1);
  const effH = Math.max(H, maxRows * 58 + 26);
  const pos = {};
  left.forEach((s, i) => { pos[s.id] = { x: 110, y: 38 + i * 54, s }; });
  right.forEach((s, i) => { pos[s.id] = { x: W - 110, y: 38 + i * 54, s }; });

  const edges = TX.tunnels.map(tu => {
    const a = pos[tu.iran_server_id], b = pos[tu.foreign_server_id];
    if (!a || !b) return '';
    const lp = TX.tunPings[String(tu.id)] || {};
    const conn = tu.status === 'active' && (lp.connected !== false);
    const col = tu.status !== 'active' ? '#64748b' : (conn ? '#10B981' : '#F43F5E');
    const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2;
    return `<g style="cursor:pointer;" data-tname="${esc(tu.name)}" onclick="inspectTunnelMetrics(${tu.id}, this.dataset.tname)">
      <path d="M ${a.x + 76} ${a.y} C ${mx} ${a.y}, ${mx} ${b.y}, ${b.x - 76} ${b.y}" fill="none" stroke="${col}" stroke-width="2.3" stroke-dasharray="${conn ? '' : '5 4'}"/>
      <rect x="${mx - 48}" y="${my - 10}" width="96" height="20" rx="10" fill="var(--surface)" stroke="${col}" stroke-width="1.2"/>
      <text x="${mx}" y="${my + 3.5}" text-anchor="middle" fill="var(--text)" font-size="9.5" font-weight="700" font-family="var(--font-mono)">${esc(String(tu.engine || '').toUpperCase())} ${esc(lp.ping_ms || (':' + (tu.tunnel_port || '')))}</text>
    </g>`;
  }).join('');

  const nodes = Object.values(pos).map(({ x, y, s }) => {
    const col = s.status === 'online' ? '#10B981' : '#F43F5E';
    return `<g style="cursor:pointer;" onclick="openNodeInspector(${s.id})">
      <rect x="${x - 76}" y="${y - 19}" width="152" height="38" rx="9" fill="var(--surface)" stroke="${col}" stroke-width="1.4"/>
      <circle cx="${x - 62}" cy="${y}" r="4" fill="${col}"/>
      <text x="${x - 52}" y="${y - 2}" fill="var(--text)" font-size="11" font-weight="700">${esc(String(s.name || '').slice(0, 14))}</text>
      <text x="${x - 52}" y="${y + 11}" fill="var(--muted)" font-size="9" font-family="var(--font-mono)">${esc(s.host || s.ipv4 || '')}</text>
    </g>`;
  }).join('');

  return `<svg class="tx-topo-svg" viewBox="0 0 ${W} ${effH}">${edges}${nodes}</svg>`;
}

async function masterLocalTweak(action) {
  toast('⏳ ' + action + '...');
  const r = await api('api/local/tweak', 'POST', { action }, 25000);
  toast((r && (r.output || r.error)) || 'Done', r && r.ok ? 'ok' : 'bad');
  fetchLocalStats();
}

async function masterCleanCache() {
  const r = await api('api/local/clean-cache', 'POST');
  toast((r && (r.message || r.error)) || 'Cleaned', r && r.ok ? 'ok' : 'bad');
}

async function masterSpeedtestModal() {
  openModal(isFa() ? '⚡ تست سرعت سرور مستر' : '⚡ Master Server Speedtest', '<pre class="tx-pre">Running speedtest on Master host...</pre>');
  const r = await api('api/local/speedtest', 'POST', {}, 60000);
  if ($('md-body')) $('md-body').innerHTML = `<pre class="tx-pre">${esc((r && (r.output || r.error)) || 'Done')}</pre>`;
}

async function masterLogsModal() {
  openModal(isFa() ? '📜 لاگ سرویس پنل مستر' : '📜 Master Panel Logs', '<pre class="tx-pre">Loading logs...</pre>', '', 'lg');
  const r = await api('api/local/logs');
  if ($('md-body')) $('md-body').innerHTML = `<pre class="tx-pre">${esc((r && (r.logs || r.error)) || 'No logs')}</pre>`;
}

/* ════════════════════ 2. NODES & FLEET (SERVERS) ════════════════════ */
function getSrvCC(s) {
  return String(s.country_code || (s.role === 'iran' ? 'IR' : '')).toUpperCase().trim() || 'OTHER';
}

function getGroupedServerIDSet() {
  const set = new Set();
  (TX.srvGroups || []).forEach(g => (g.server_ids || []).forEach(id => set.add(+id)));
  return set;
}

function buildServersBodyHtml() {
  const all = TX.servers || [];
  const grps = TX.srvGroups || [];
  const groupedSet = getGroupedServerIDSet();

  // Build Country stats (excluding custom-grouped servers, matching Desktop UI rule)
  const ccMap = new Map();
  let ungroupedCnt = 0, ungroupedOff = 0;
  all.forEach(s => {
    if (groupedSet.has(+s.id)) return;
    ungroupedCnt++;
    if (s.status !== 'online') ungroupedOff++;
    const cc = getSrvCC(s);
    const cur = ccMap.get(cc) || { cc, name: s.country || (cc === 'IR' ? 'Iran' : (cc === 'OTHER' ? 'Other' : cc)), count: 0, offline: 0 };
    cur.count++;
    if (s.status !== 'online') cur.offline++;
    ccMap.set(cc, cur);
  });
  const countries = Array.from(ccMap.values()).sort((a, b) => {
    if (a.cc === 'IR') return -1;
    if (b.cc === 'IR') return 1;
    if (a.cc === 'OTHER') return 1;
    if (b.cc === 'OTHER') return -1;
    return String(a.name).localeCompare(String(b.name));
  });

  // Validate active category
  if (NET_UI.srvCat.startsWith('GRP:')) {
    const gid = NET_UI.srvCat.slice(4);
    if (!grps.some(g => g.id === gid)) NET_UI.srvCat = 'ALL';
  } else if (NET_UI.srvCat !== 'ALL' && !ccMap.has(NET_UI.srvCat)) {
    NET_UI.srvCat = 'ALL';
  }

  // Country & Custom Group Dock
  const dockHtml = `
    <div class="tx-group-dock">
      <button type="button" class="tx-cat-chip ${NET_UI.srvCat === 'ALL' ? 'active' : ''}" onclick="setSrvCat('ALL')">
        <span>🌐</span><span>${isFa() ? 'همه' : 'All'}</span>
        <span class="tx-cat-cnt">${ungroupedCnt}</span>
        ${ungroupedOff ? `<span class="tx-cat-off">${ungroupedOff}</span>` : ''}
      </button>
      ${countries.map(c => `
        <button type="button" class="tx-cat-chip ${NET_UI.srvCat === c.cc ? 'active' : ''}" data-cc="${esc(c.cc)}" onclick="setSrvCat(this.dataset.cc)">
          <span style="display:inline-flex; align-items:center;">${c.cc === 'OTHER' ? ic('globe', 14) : flagSVG(c.cc)}</span>
          <span>${esc(c.name)}</span>
          <span class="tx-cat-cnt">${c.count}</span>
          ${c.offline ? `<span class="tx-cat-off">${c.offline}</span>` : ''}
        </button>`).join('')}
      ${grps.length ? '<span class="tx-dock-div"></span>' : ''}
      ${grps.map(g => {
        const key = 'GRP:' + g.id;
        const members = all.filter(s => (g.server_ids || []).includes(+s.id));
        const off = members.filter(s => s.status !== 'online').length;
        return `<button type="button" class="tx-cat-chip ${NET_UI.srvCat === key ? 'active' : ''}" data-cat="${esc(key)}" onclick="setSrvCat(this.dataset.cat)">
          <span>${esc(g.icon || '⭐')}</span>
          <span>${esc(g.name)}</span>
          <span class="tx-cat-cnt">${members.length}</span>
          ${off ? `<span class="tx-cat-off">${off}</span>` : ''}
        </button>`;
      }).join('')}
      <button type="button" class="tx-cat-chip" onclick="openSrvGroupModal('')" title="${isFa() ? 'ساخت گروه سفارشی' : 'New Custom Group'}">+ ${isFa() ? 'گروه' : 'Group'}</button>
    </div>`;

  // Active Custom Group bar if selected
  let activeGrp = null;
  let scoped = all.slice();
  if (NET_UI.srvCat.startsWith('GRP:')) {
    const gid = NET_UI.srvCat.slice(4);
    activeGrp = grps.find(g => g.id === gid) || null;
    const set = new Set((activeGrp && activeGrp.server_ids) ? activeGrp.server_ids.map(x => +x) : []);
    scoped = all.filter(s => set.has(+s.id));
  } else {
    scoped = all.filter(s => !groupedSet.has(+s.id));
    if (NET_UI.srvCat !== 'ALL') {
      scoped = scoped.filter(s => getSrvCC(s) === NET_UI.srvCat);
    }
  }

  const irCnt = scoped.filter(s => s.role === 'iran').length;
  const frCnt = scoped.filter(s => s.role !== 'iran').length;
  const offCnt = scoped.filter(s => s.status !== 'online').length;

  const q = NET_UI.srvQuery.trim().toLowerCase();
  const list = scoped.filter(s => {
    if (NET_UI.srvFilter === 'iran' && s.role !== 'iran') return false;
    if (NET_UI.srvFilter === 'foreign' && s.role === 'iran') return false;
    if (NET_UI.srvFilter === 'offline' && s.status === 'online') return false;
    if (q && !(`${s.name} ${s.host} ${s.ipv4} ${s.ipv6} ${s.country} ${s.datacenter}`).toLowerCase().includes(q)) return false;
    return true;
  });

  const grpBarHtml = activeGrp ? `
    <div class="tx-group-hdr" style="--grp-col:${esc(activeGrp.color || 'var(--accent)')}; margin-bottom:12px;">
      <div class="tx-group-title">
        <span>${esc(activeGrp.icon || '⭐')}</span>
        <span>${esc(activeGrp.name)}</span>
        <span class="tx-pill sky mono">${scoped.length}</span>
      </div>
      <div class="tx-row" style="gap:6px;">
        <button type="button" class="tx-btn xs" data-gid="${esc(activeGrp.id)}" onclick="openSrvGroupModal(this.dataset.gid)">✏️ ${esc(t('edit'))}</button>
        <button type="button" class="tx-btn xs bad" data-gid="${esc(activeGrp.id)}" onclick="deleteSrvGroup(this.dataset.gid)">🗑️ ${esc(t('delete'))}</button>
      </div>
    </div>` : '';

  const filterBarHtml = `
    <div class="tx-chips" style="margin-bottom:12px;">
      ${[
        ['all', `${t('all')} (${scoped.length})`],
        ['iran', `${flagSVG('IR')} ${t('iran')} (${irCnt})`],
        ['foreign', `🌍 ${t('foreign')} (${frCnt})`],
        ['offline', `🔴 ${t('offline')} (${offCnt})`]
      ].map(([f, lbl]) => `
        <button type="button" class="tx-chip ${NET_UI.srvFilter === f ? 'active' : ''}" onclick="NET_UI.srvFilter='${f}'; patchServersLiveDOM();">${esc(lbl)}</button>`).join('')}
    </div>`;

  const renderGroup = (title, icon, col, items) => {
    const on = items.filter(x => x.status === 'online').length;
    return `<div class="tx-group-sec">
      <div class="tx-group-hdr" style="--grp-col:${col};">
        <div class="tx-group-title">
          <span>${icon}</span>
          <span>${esc(title)}</span>
          <span class="tx-pill ${on === items.length ? 'ok' : (on ? 'warn' : 'bad')} mono">${on}/${items.length}</span>
        </div>
        <span class="mono" style="font-size:0.72rem; color:var(--muted);">${items.length} ${isFa() ? 'سرور' : 'nodes'}</span>
      </div>
      ${NET_UI.srvLayout === 'table' ? renderServersTable(items) : `<div class="tx-grid-2">${items.map(s => renderServerCard(s)).join('')}</div>`}
    </div>`;
  };

  let contentHtml = '';
  if (!list.length) {
    contentHtml = `<div class="tx-empty">${esc(t('no_data'))}</div>`;
  } else if (NET_UI.srvGroupBy === 'role' && NET_UI.srvFilter === 'all') {
    const irList = list.filter(s => s.role === 'iran');
    const frList = list.filter(s => s.role !== 'iran');
    if (irList.length) contentHtml += renderGroup(isFa() ? 'سرورهای ورودی ایران (Entry)' : 'Iran Entry Nodes', flagSVG('IR'), '#10b981', irList);
    if (frList.length) contentHtml += renderGroup(isFa() ? 'سرورهای خروجی خارج (Exit)' : 'Foreign Exit Nodes', '🌍', '#0284c7', frList);
  } else if (NET_UI.srvGroupBy === 'country') {
    const byCC = new Map();
    list.forEach(s => {
      const cc = getSrvCC(s);
      if (!byCC.has(cc)) byCC.set(cc, { cc, name: s.country || (cc === 'IR' ? 'Iran' : cc), items: [] });
      byCC.get(cc).items.push(s);
    });
    Array.from(byCC.values())
      .sort((a, b) => (a.cc === 'IR' ? -1 : (b.cc === 'IR' ? 1 : a.name.localeCompare(b.name))))
      .forEach(g => {
        contentHtml += renderGroup(g.name, g.cc === 'OTHER' ? ic('globe', 15) : flagSVG(g.cc), g.cc === 'IR' ? '#10b981' : '#0284c7', g.items);
      });
  } else {
    contentHtml = NET_UI.srvLayout === 'table'
      ? renderServersTable(list)
      : `<div class="tx-grid-2">${list.map(s => renderServerCard(s)).join('')}</div>`;
  }

  return dockHtml + grpBarHtml + filterBarHtml + contentHtml;
}

window.setSrvCat = function (cat) {
  NET_UI.srvCat = cat || 'ALL';
  ls.set('mc_test_srv_cat', NET_UI.srvCat);
  patchServersLiveDOM();
};

window.patchServersLiveDOM = function () {
  const host = $('tx-srv-body');
  if (!host) return false;
  host.innerHTML = buildServersBodyHtml();
  return true;
};

window.openSrvGroupModal = function (gid) {
  const g = gid ? (TX.srvGroups || []).find(x => x.id === gid) : null;
  const selSet = new Set((g && g.server_ids) ? g.server_ids.map(x => +x) : []);
  const body = `
    <div style="display:grid; grid-template-columns:2fr 1fr 1fr; gap:10px;">
      <div class="tx-field"><label>${isFa() ? 'نام گروه' : 'Group Name'}</label><input id="sg-name" class="tx-inp" value="${esc(g ? g.name : '')}" placeholder="e.g. VIP / Gaming"></div>
      <div class="tx-field"><label>${isFa() ? 'آیکون' : 'Icon'}</label><input id="sg-icon" class="tx-inp" value="${esc(g ? g.icon : '⭐')}"></div>
      <div class="tx-field"><label>${isFa() ? 'رنگ' : 'Color'}</label><input id="sg-color" type="color" class="tx-inp" style="padding:3px; height:36px;" value="${esc(g ? (g.color || '#0284c7') : '#0284c7')}"></div>
    </div>
    <div class="tx-field"><label>${isFa() ? 'انتخاب سرورهای عضو این گروه' : 'Select Member Servers'}</label>
      <div style="max-height:240px; overflow-y:auto; padding-inline-end:4px;">
        ${TX.servers.map(s => `
          <label class="tx-check-row">
            <span style="display:inline-flex; align-items:center; gap:6px;">${flagSVG(s.country_code)} <b>${esc(s.name)}</b> <span class="mono" style="color:var(--muted); font-size:0.72rem;">(${esc(s.ipv4 || s.host)})</span></span>
            <input type="checkbox" class="sg-mem-chk" value="${s.id}" ${selSet.has(+s.id) ? 'checked' : ''}>
          </label>`).join('')}
      </div>
    </div>`;
  const foot = `
    <button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('cancel'))}</button>
    <button type="button" class="tx-btn sm pri" data-gid="${esc(gid || '')}" onclick="saveSrvGroupModal(this.dataset.gid)">${esc(t('save'))}</button>`;
  openModal(g ? (isFa() ? 'ویرایش گروه سرور' : 'Edit Server Group') : (isFa() ? 'ساخت گروه سرور' : 'New Server Group'), body, foot);
};

window.saveSrvGroupModal = async function (gid) {
  const name = ($('sg-name')?.value || '').trim();
  if (!name) { toast(isFa() ? 'نام گروه را وارد کنید' : 'Group name required', 'bad'); return; }
  const icon = ($('sg-icon')?.value || '⭐').trim() || '⭐';
  const color = ($('sg-color')?.value || '#0284c7').trim();
  const ids = Array.from(document.querySelectorAll('.sg-mem-chk:checked')).map(el => parseInt(el.value, 10)).filter(Boolean);
  const idSet = new Set(ids);
  const list = (TX.srvGroups || []).map(x => Object.assign({}, x, {
    server_ids: (x.server_ids || []).filter(sid => !idSet.has(+sid) || x.id === gid)
  }));
  if (gid) {
    const idx = list.findIndex(x => x.id === gid);
    if (idx >= 0) list[idx] = { id: gid, name, icon, color, server_ids: ids };
  } else {
    const newId = 'g_' + Date.now().toString(36);
    list.push({ id: newId, name, icon, color, server_ids: ids });
    NET_UI.srvCat = 'GRP:' + newId;
    ls.set('mc_test_srv_cat', NET_UI.srvCat);
  }
  TX.srvGroups = list;
  closeModal();
  await saveServerGroups();
  patchServersLiveDOM();
  toast(isFa() ? '✔ گروه ذخیره شد' : '✔ Group saved', 'ok');
};

window.deleteSrvGroup = async function (gid) {
  if (!confirm(isFa() ? 'این گروه حذف شود؟ (سرورها حذف نمی‌شوند)' : 'Delete this group? (Servers will be kept)')) return;
  TX.srvGroups = (TX.srvGroups || []).filter(x => x.id !== gid);
  if (NET_UI.srvCat === 'GRP:' + gid) {
    NET_UI.srvCat = 'ALL';
    ls.set('mc_test_srv_cat', 'ALL');
  }
  await saveServerGroups();
  patchServersLiveDOM();
  toast(isFa() ? 'گروه حذف شد' : 'Group deleted', 'ok');
};

window.renderServersView = function (root) {
  root.innerHTML = `
    <div class="tx-hdr">
      <div>
        <h2>${esc(t('v_servers'))}</h2>
        <div class="tx-sub">${isFa() ? 'مدیریت زنده گره‌ها، دسته‌بندی کشور و گروه سفارشی، فایروال Guard/UFW و پیش‌نیازها' : 'Live node telemetry, country & custom grouping, Guard/UFW firewalls & bundles'}</div>
      </div>
      <div class="tx-row">
        <button type="button" class="tx-btn sm" onclick="openBinariesStatusModal()">🧩 ${isFa() ? 'باینری‌ها' : 'Binaries'}</button>
        <button type="button" class="tx-btn sm" onclick="openSSLSyncModal()">🔐 SSL Sync</button>
        <button type="button" class="tx-btn sm warn" onclick="runCanaryRollout()">🐤 Canary</button>
        <button type="button" class="tx-btn sm" onclick="probeAllNodes()">${ic('rotate', 13)}<span>${isFa() ? 'بررسی همه' : 'Probe All'}</span></button>
        <button type="button" class="tx-btn sm" onclick="pingAllNodes()">${ic('zap', 13)}<span>${isFa() ? 'پینگ همه' : 'Ping All'}</span></button>
        <button type="button" class="tx-btn sm pri" onclick="openNodeModal(0)">${ic('plus', 13)}<span>${isFa() ? 'افزودن سرور' : 'Add Node'}</span></button>
      </div>
    </div>

    <div class="tx-between" style="margin-bottom:12px; flex-wrap:wrap; gap:10px;">
      <div class="tx-row" style="gap:8px;">
        <input id="tx-srv-search" class="tx-inp" style="width:230px; padding:6px 11px;" value="${esc(NET_UI.srvQuery)}" placeholder="${esc(t('search'))}" oninput="NET_UI.srvQuery=this.value; patchServersLiveDOM();">
        <select class="tx-sel" style="width:auto; padding:6px 11px;" onchange="NET_UI.srvGroupBy=this.value; ls.set('mc_test_srv_grpby', this.value); patchServersLiveDOM();">
          <option value="role" ${NET_UI.srvGroupBy === 'role' ? 'selected' : ''}>${isFa() ? 'دسته‌بندی: ایران / خارج' : 'Group: Iran / Foreign'}</option>
          <option value="country" ${NET_UI.srvGroupBy === 'country' ? 'selected' : ''}>${isFa() ? 'دسته‌بندی: بر اساس کشور' : 'Group: By Country'}</option>
          <option value="flat" ${NET_UI.srvGroupBy === 'flat' ? 'selected' : ''}>${isFa() ? 'بدون دسته‌بندی (همه)' : 'Flat List'}</option>
        </select>
      </div>
      <div class="tx-tabs">
        <button type="button" class="tx-tab ${NET_UI.srvLayout === 'cards' ? 'active' : ''}" onclick="NET_UI.srvLayout='cards'; ls.set('mc_test_srv_lay','cards'); renderCurrentView();">${isFa() ? 'کارت' : 'Cards'}</button>
        <button type="button" class="tx-tab ${NET_UI.srvLayout === 'table' ? 'active' : ''}" onclick="NET_UI.srvLayout='table'; ls.set('mc_test_srv_lay','table'); renderCurrentView();">${isFa() ? 'جدول' : 'Table'}</button>
      </div>
    </div>

    <div id="tx-srv-body">${buildServersBodyHtml()}</div>`;
};

function renderServerCard(s) {
  const on = s.status === 'online';
  const stripe = s.role === 'iran' ? '#10b981' : '#0284c7';
  const linked = TX.tunnels.filter(tu => +tu.iran_server_id === +s.id || +tu.foreign_server_id === +s.id);
  const inlineHtml = linked.length ? `
    <div class="tx-inline-tuns">
      ${linked.map(tu => {
        const isAct = tu.status === 'active';
        const lp = TX.tunPings[String(tu.id)];
        const conn = isAct && (!lp || lp.connected);
        const peer = (+tu.iran_server_id === +s.id) ? (tu.foreign_name || ('#' + tu.foreign_server_id)) : (tu.iran_name || ('#' + tu.iran_server_id));
        return `<div class="tx-inline-tun-pill">
          <span class="tx-dot ${isAct ? (conn ? 'ok' : 'bad') : 'warn'}"></span>
          <b>${esc(tu.name)}</b>
          <span class="mono" style="color:var(--accent); font-size:0.66rem;">${esc(String(tu.engine || '').toUpperCase())}</span>
          <span style="color:var(--muted);">⇄ ${esc(peer)}</span>
          ${lp && lp.ping_ms && lp.ping_ms !== 'N/A' ? `<span class="mono" style="color:${conn ? 'var(--ok)' : 'var(--bad)'}; font-size:0.66rem;">${esc(lp.ping_ms)}</span>` : ''}
          <button type="button" class="tx-btn xs ${isAct ? 'warn' : 'ok'}" onclick="tunnelAction(${tu.id},'${isAct ? 'stop' : 'start'}')" title="${isAct ? 'Stop' : 'Resume'}">${isAct ? '■' : '▶'}</button>
          <button type="button" class="tx-btn xs bad" data-tname="${esc(tu.name)}" onclick="deleteTunnel(${tu.id}, this.dataset.tname)" title="Delete">✕</button>
        </div>`;
      }).join('')}
    </div>` : '';

  const tags = (TX.srvTags && TX.srvTags[String(s.id)]) || [];
  const quota = (TX.srvQuotas && TX.srvQuotas[String(s.id)]) || null;
  const qBadge = (quota && quota.limit_gb > 0) ? `<span class="tx-pill ${(quota.used_gb / quota.limit_gb) >= 0.85 ? 'warn' : ''} mono">📊 ${Math.round(quota.used_gb || 0)}/${quota.limit_gb}GB</span>` : '';

  return `<div class="tx-node-card" style="--stripe:${stripe};">
    <div class="tx-between">
      <div class="tx-row" style="gap:8px;">
        <span class="tx-dot ${on ? 'ok pulse' : 'bad'}"></span>
        ${flagSVG(s.country_code)}
        <strong style="font-size:0.96rem;">${esc(s.name)}</strong>
        <span class="tx-pill ${s.role === 'iran' ? 'ok' : 'sky'}">${s.role === 'iran' ? 'IR' : 'FR'}</span>
        ${s.auth_mode === 'peer' ? '<span class="tx-pill purple">PEER</span>' : ''}
        ${tags.map(tg => `<span class="tx-pill">${esc(tg)}</span>`).join('')}
        ${qBadge}
      </div>
      <div class="tx-row" style="gap:5px;">
        ${s.ping_ms ? `<span class="tx-pill ok mono">${esc(s.ping_ms)}</span>` : ''}
        <span class="tx-pill ${on ? 'ok' : 'bad'} mono">${on ? 'ONLINE' : 'OFFLINE'}</span>
      </div>
    </div>

    <div class="tx-row" style="gap:6px;">
      <span class="tx-ip-chip" data-copy="${esc(s.ipv4 || s.host)}" data-copy-lbl="IPv4">IPv4: ${esc(s.ipv4 || s.host)}</span>
      ${s.ipv6 && s.ipv6 !== 'N/A' ? `<span class="tx-ip-chip" data-copy="${esc(s.ipv6)}" data-copy-lbl="IPv6">IPv6: ${esc(s.ipv6)}</span>` : ''}
      ${s.isp || s.datacenter ? `<span class="tx-pill">${esc(s.datacenter || s.isp)}</span>` : ''}
    </div>

    <div style="display:grid; grid-template-columns:1fr 1fr 1fr; gap:8px; font-size:0.72rem;">
      <div><div class="tx-tm-lbl">CPU ${Math.round(parseFloat(s.cpu) || 0)}%</div><div class="tx-bar-wrap"><div class="tx-bar" style="width:${Math.min(100, parseFloat(s.cpu) || 0)}%; background:var(--accent);"></div></div></div>
      <div><div class="tx-tm-lbl">RAM ${Math.round(parseFloat(s.ram) || 0)}%</div><div class="tx-bar-wrap"><div class="tx-bar" style="width:${Math.min(100, parseFloat(s.ram) || 0)}%; background:var(--purple);"></div></div></div>
      <div><div class="tx-tm-lbl">Traffic</div><div class="tx-tm-val" style="color:var(--ok);">↓${esc(s.net_rx || '0')} ↑${esc(s.net_tx || '0')}</div></div>
    </div>

    <div class="tx-between" style="flex-wrap:wrap; gap:6px;">
      <div class="tx-row" style="gap:5px;">
        <button type="button" class="tx-btn sm pri" onclick="openNodeInspector(${s.id})">${ic('sliders', 13)}<span>${isFa() ? 'مدیریت کامل' : 'Inspector'}</span></button>
        <button type="button" class="tx-btn sm" onclick="openTerminalFor(${s.id})">${ic('terminal', 13)}<span>${isFa() ? 'ترمینال' : 'Terminal'}</span></button>
        <button type="button" class="tx-btn sm" onclick="probeNode(${s.id})">↻ ${isFa() ? 'پروب' : 'Probe'}</button>
      </div>
      <div class="tx-row" style="gap:5px;">
        <button type="button" class="tx-btn sm" onclick="openNodeModal(${s.id})">${ic('edit', 13)}</button>
        <button type="button" class="tx-btn sm bad" data-sname="${esc(s.name)}" onclick="deleteNode(${s.id}, this.dataset.sname)">${ic('trash', 13)}</button>
      </div>
    </div>
    ${inlineHtml}
  </div>`;
}

function renderServersTable(list) {
  return `<div class="tx-table-wrap"><table class="tx-table">
    <thead><tr><th>${isFa() ? 'گره' : 'Node'}</th><th>IP</th><th>CPU / RAM</th><th>${isFa() ? 'تانل‌ها' : 'Tunnels'}</th><th></th></tr></thead>
    <tbody>
      ${list.map(s => {
        const cnt = TX.tunnels.filter(x => +x.iran_server_id === +s.id || +x.foreign_server_id === +s.id).length;
        return `<tr>
          <td><span style="display:inline-flex; align-items:center; gap:7px;"><span class="tx-dot ${s.status === 'online' ? 'ok' : 'bad'}"></span>${flagSVG(s.country_code)} <b>${esc(s.name)}</b> <span class="tx-pill">${s.role === 'iran' ? 'IR' : 'FR'}</span></span></td>
          <td class="mono">${esc(s.ipv4 || s.host)}</td>
          <td class="mono">${Math.round(parseFloat(s.cpu) || 0)}% / ${Math.round(parseFloat(s.ram) || 0)}%</td>
          <td class="mono">${cnt}</td>
          <td><div class="tx-row" style="gap:4px; justify-content:flex-end;">
            <button type="button" class="tx-btn xs pri" onclick="openNodeInspector(${s.id})">${isFa() ? 'مدیریت' : 'Inspect'}</button>
            <button type="button" class="tx-btn xs" onclick="openTerminalFor(${s.id})">$_</button>
            <button type="button" class="tx-btn xs" onclick="openNodeModal(${s.id})">✏️</button>
          </div></td>
        </tr>`;
      }).join('')}
    </tbody>
  </table></div>`;
}

async function probeNode(id) {
  toast('↻ Probing node...');
  const r = await api('api/servers/' + id + '/probe', 'POST');
  toast(r && r.ok ? '✔ Probed' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  fetchServers();
}

async function probeAllNodes() {
  toast('↻ Probing all nodes...');
  await api('api/servers/probe-all', 'POST');
  fetchServers();
}

async function pingAllNodes() {
  toast('⚡ Pinging all nodes...');
  await api('api/servers/ping-all', 'POST');
  fetchServers();
}

async function openNodeModal(id) {
  const s = id ? TX.servers.find(x => +x.id === +id) : null;
  let sshProfs = [];
  try { const rp = await api('api/profiles/ssh'); if (rp && rp.ok) sshProfs = rp.profiles || []; } catch (e) {}
  window._TX_SSH_PROFS = sshProfs;
  const body = `
    <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
      <div class="tx-field"><label>${isFa() ? 'نام سرور' : 'Node Name'}</label><input id="nd-name" class="tx-inp" value="${esc(s ? s.name : '')}" placeholder="e.g. Germany-1"></div>
      <div class="tx-field"><label>${isFa() ? 'نقش' : 'Role'}</label>
        <select id="nd-role" class="tx-sel">
          <option value="iran" ${s && s.role === 'iran' ? 'selected' : ''}>[IR] ${esc(t('iran'))}</option>
          <option value="foreign" ${!s || s.role !== 'iran' ? 'selected' : ''}>[GL] ${esc(t('foreign'))}</option>
        </select>
      </div>
    </div>
    <div style="display:grid; grid-template-columns:2fr 1fr; gap:10px;">
      <div class="tx-field"><label>Host / IP</label>
        <div class="tx-row" style="flex-wrap:nowrap;">
          <input id="nd-host" class="tx-inp mono" value="${esc(s ? s.host : '')}" placeholder="1.2.3.4">
          <button type="button" class="tx-btn sm" onclick="resolveNodeIPv6Now()" title="Auto-Resolve IPv6">IPv6</button>
        </div>
        <div id="nd-v6-res" class="tx-sub mono" style="margin-top:3px;">${s && s.ipv6 && s.ipv6 !== 'N/A' ? ('IPv6: ' + esc(s.ipv6)) : ''}</div>
      </div>
      <div class="tx-field"><label>SSH Port</label><input id="nd-port" type="number" class="tx-inp mono" value="${s ? (s.port || 22) : 22}"></div>
    </div>
    ${sshProfs.length ? `
      <div class="tx-field"><label>${isFa() ? 'پروفایل SSH ذخیره (اختیاری — پر کردن خودکار)' : 'Saved SSH Profile (Optional Quick-Fill)'}</label>
        <select id="nd-prof" class="tx-sel" onchange="applySSHProfToNodeModal(this.value)">
          <option value="">— ${isFa() ? 'ورود دستی' : 'Manual Entry'} —</option>
          ${sshProfs.map(p => `<option value="${p.id}">${esc(p.name)} (${esc(p.username)}:${p.port})</option>`).join('')}
        </select>
      </div>` : ''}
    <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
      <div class="tx-field"><label>SSH User</label><input id="nd-user" class="tx-inp mono" value="${esc(s ? (s.username || 'root') : 'root')}"></div>
      <div class="tx-field"><label>${isFa() ? 'احراز هویت' : 'Auth Mode'}</label>
        <select id="nd-auth" class="tx-sel" onchange="$('nd-pass-wrap').classList.toggle('hidden', this.value==='key'); $('nd-key-wrap').classList.toggle('hidden', this.value!=='key');">
          <option value="password" ${!s || s.auth_type !== 'key' ? 'selected' : ''}>Password</option>
          <option value="key" ${s && s.auth_type === 'key' ? 'selected' : ''}>SSH Private Key</option>
        </select>
      </div>
    </div>
    <div id="nd-pass-wrap" class="tx-field ${s && s.auth_type === 'key' ? 'hidden' : ''}">
      <label>${isFa() ? 'رمز SSH (در ویرایش برای عدم تغییر خالی بگذارید)' : 'SSH Password'}</label>
      <input id="nd-pass" type="password" class="tx-inp" placeholder="••••••••">
    </div>
    <div id="nd-key-wrap" class="tx-field ${s && s.auth_type === 'key' ? '' : 'hidden'}">
      <label>Private Key</label>
      <textarea id="nd-key" class="tx-ta mono" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea>
    </div>`;
  const foot = `
    <button type="button" class="tx-btn sm" onclick="testNodeSSH()">⚡ ${isFa() ? 'تست SSH' : 'Test SSH'}</button>
    <button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('cancel'))}</button>
    <button type="button" class="tx-btn sm pri" onclick="saveNode(${id || 0})">${esc(t('save'))}</button>`;
  openModal(s ? (isFa() ? 'ویرایش گره' : 'Edit Node') : (isFa() ? 'افزودن گره جدید' : 'Add New Node'), body, foot);
}

function applySSHProfToNodeModal(pid) {
  const p = (window._TX_SSH_PROFS || []).find(x => String(x.id) === String(pid));
  if (!p) return;
  if ($('nd-port')) $('nd-port').value = p.port || 22;
  if ($('nd-user')) $('nd-user').value = p.username || 'root';
}

async function resolveNodeIPv6Now() {
  const host = ($('nd-host')?.value || '').trim();
  if (!host) { toast('Enter host first', 'bad'); return; }
  if ($('nd-v6-res')) $('nd-v6-res').textContent = 'Resolving IPv6...';
  const r = await api('api/servers/resolve-ipv6?host=' + encodeURIComponent(host));
  if ($('nd-v6-res')) $('nd-v6-res').textContent = (r && r.ok && r.ipv6) ? ('✔ IPv6: ' + r.ipv6) : (isFa() ? 'IPv6 یافت نشد' : 'No IPv6 resolved');
}

function collectNodePayload() {
  const auth = $('nd-auth').value;
  const profId = parseInt($('nd-prof')?.value || '0', 10) || 0;
  const p = {
    name: $('nd-name').value.trim(),
    role: $('nd-role').value,
    host: $('nd-host').value.trim(),
    port: parseInt($('nd-port').value || '22', 10) || 22,
    username: $('nd-user').value.trim() || 'root',
    auth_type: auth,
    secret: auth === 'password' ? $('nd-pass').value : $('nd-key').value
  };
  if (profId > 0) p.ssh_profile_id = profId;
  return p;
}

async function testNodeSSH() {
  const p = collectNodePayload();
  if (!p.host) { toast('Host required', 'bad'); return; }
  toast('⚡ Testing SSH...');
  const r = await api('api/servers/test', 'POST', p, 25000);
  toast((r && (r.message || r.error)) || (r && r.ok ? 'SSH OK' : 'SSH Failed'), r && r.ok ? 'ok' : 'bad');
}

async function saveNode(id) {
  const p = collectNodePayload();
  if (!p.name || !p.host) { toast('Name and Host required', 'bad'); return; }
  const r = id ? await api('api/servers/' + id, 'PUT', p) : await api('api/servers', 'POST', p);
  if (r && r.ok) {
    toast(isFa() ? '✔ سرور ذخیره شد' : '✔ Node saved', 'ok');
    closeModal();
    fetchServers();
  } else toast((r && r.error) || 'Failed', 'bad');
}

async function deleteNode(id, name) {
  if (!confirm((isFa() ? 'حذف گره ' : 'Delete node ') + name + '?')) return;
  const r = await api('api/servers/' + id, 'DELETE');
  if (r && r.ok) { toast('✔ Deleted', 'ok'); fetchServers(); } else toast((r && r.error) || 'Failed', 'bad');
}

/* ── Node Inspector Slide-Over Drawer (7 Sub-Modules) ── */
async function openNodeInspector(id, tab) {
  const s = TX.servers.find(x => +x.id === +id);
  if (!s) return;
  NET_UI.inspSrvId = id;
  if (tab) NET_UI.inspTab = tab;
  const tabs = [
    { id: 'setup', lbl: isFa() ? 'نصب و اسکن' : 'Setup & Adopt' },
    { id: 'guard', lbl: 'Guard (nft)' },
    { id: 'ports', lbl: isFa() ? 'پورت و UFW' : 'Ports & FW' },
    { id: 'services', lbl: isFa() ? 'سرویس‌ها' : 'Services' },
    { id: 'tweaks', lbl: isFa() ? 'بهینه‌سازی و سرعت' : 'Tweaks & Speed' },
    { id: 'peer', lbl: 'Peer Agent' },
    { id: 'replace', lbl: isFa() ? 'جایگزینی IP' : 'Replace IP' },
    { id: 'metrics', lbl: isFa() ? 'نمودار و تگ' : 'Metrics & Quota' }
  ];
  const html = `
    <div class="tx-tabs" style="margin-bottom:12px; width:100%;">
      ${tabs.map(tb => `<button type="button" class="tx-tab ${NET_UI.inspTab === tb.id ? 'active' : ''}" onclick="openNodeInspector(${id},'${tb.id}')">${esc(tb.lbl)}</button>`).join('')}
    </div>
    <div id="insp-pane"><div class="tx-empty">⏳ Loading...</div></div>`;
  openDrawer(`${s.name}`, `${s.ipv4 || s.host} • ${s.role.toUpperCase()}`, html);
  if ($('dr-title')) $('dr-title').innerHTML = `<span style="display:inline-flex; align-items:center; gap:7px;">${flagSVG(s.country_code)}<span>${esc(s.name)}</span></span>`;
  renderInspTab(s, NET_UI.inspTab);
}

async function renderInspTab(s, tab) {
  const pane = $('insp-pane');
  if (!pane) return;
  if (tab === 'setup') {
    const [st, sc] = await Promise.all([
      api('api/servers/' + s.id + '/setup/status'),
      api('api/servers/' + s.id + '/mcontrol/scan')
    ]);
    const units = ((sc && sc.tunnels) || []).filter(u => !u.already_in_panel);
    const stObj = (st && st.status && typeof st.status === 'object') ? st.status : {};
    const stPills = Object.entries(stObj).map(([k, v]) => {
      if (typeof v === 'boolean') return `<span class="tx-pill ${v ? 'ok' : ''}">${v ? '✔' : '○'} ${esc(k)}</span>`;
      return `<span class="tx-pill sky mono">${esc(k)}: ${esc(v)}</span>`;
    }).join('');
    pane.innerHTML = `
      <div class="tx-card" style="margin-bottom:12px;">
        <div class="tx-card-hdr"><b>${isFa() ? 'پیش‌نیازها و هسته‌های تانل' : 'Prerequisites & Tunnel Cores'}</b>
          <div class="tx-row" style="gap:5px;">
            <button type="button" class="tx-btn xs pri" onclick="runNodeSetup(${s.id}, 'all')">${isFa() ? 'نصب موارد نصب‌نشده' : 'Install Missing'}</button>
            <button type="button" class="tx-btn xs" onclick="runNodeSetup(${s.id}, 'kernel')">Kernel</button>
          </div>
        </div>
        <div style="display:flex; flex-wrap:wrap; gap:6px; margin-bottom:10px;">
          ${stPills || `<span class="mono" style="font-size:0.74rem;">${esc(s.installed_tools || 'Click Install Missing')}</span>`}
        </div>
        <pre class="tx-pre" id="insp-setup-out" style="max-height:150px;">${esc((st && st.error) || (st && st.ok ? 'Inspected live node successfully.' : 'Ready'))}</pre>
      </div>
      <div class="tx-card">
        <div class="tx-card-hdr"><b>${isFa() ? 'تانل‌های شناسایی‌شده روی سرور (Adopt)' : 'Detected Tunnels on Server'}</b></div>
        ${units.length ? units.map(u => `
          <div class="tx-between" style="padding:6px 0; border-bottom:1px solid var(--border); font-size:0.76rem;">
            <div><b class="mono">${esc(u.unit || u.name)}</b> <span class="tx-pill">${esc(u.engine || '')}</span></div>
            <button type="button" class="tx-btn xs ok" data-unit="${esc(u.unit)}" onclick="adoptDetectedUnit(${s.id}, this.dataset.unit)">Adopt</button>
          </div>`).join('') : `<div class="tx-sub">${isFa() ? 'تانل خارج از پنل یافت نشد.' : 'No unmanaged tunnel units found.'}</div>`}
      </div>`;
  } else if (tab === 'guard') {
    NET_UI.guardSrvId = s.id;
    const r = await api('api/servers/' + s.id + '/guard/scan', 'POST');
    NET_UI.guardPorts = (r && r.ports) || [];
    pane.innerHTML = `
      <div id="insp-guard-safe" class="tx-banner hidden">
        <span id="insp-guard-msg" style="font-size:0.76rem; font-weight:700;">⏳ Safe Mode active</span>
        <button type="button" class="tx-btn xs ok" onclick="confirmNodeGuard(${s.id})">✔ Confirm</button>
      </div>
      <div class="tx-card" style="margin-bottom:10px;">
        <div class="tx-between" style="margin-bottom:8px;">
          <span class="tx-pill ${r && r.active ? 'ok' : ''}">${r && r.active ? 'GUARD ACTIVE' : 'INACTIVE'}</span>
          <span class="tx-sub">nftables: <b>${r && r.has_nftables ? 'OK' : 'Auto-Install'}</b></span>
        </div>
        <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px;">
          <div class="tx-field"><label>ICMP Ping Policy</label>
            <select id="grd-ping" class="tx-sel"><option value="all">Allow All</option><option value="iran">Iran Only</option><option value="closed">Drop</option></select>
          </div>
          <div class="tx-field"><label>Allow IPs</label><input id="grd-ips" class="tx-inp mono" placeholder="1.2.3.4, 5.6.7.8"></div>
        </div>
        <label class="tx-check-row"><span>${isFa() ? 'حالت امن (بازگشت خودکار بعد از ۹۰ ثانیه بدون تایید)' : 'Safe Mode (90s auto-rollback unless confirmed)'}</span><input type="checkbox" id="grd-safe" checked></label>
        <div class="tx-row">
          <button type="button" class="tx-btn sm pri" onclick="applyNodeGuard(${s.id})">${isFa() ? 'اعمال Guard Firewall' : 'Apply Guard'}</button>
          <button type="button" class="tx-btn sm bad" onclick="disableNodeGuard(${s.id})">${isFa() ? 'غیرفعال‌سازی' : 'Disable Guard'}</button>
        </div>
      </div>
      <div class="tx-card">
        ${NET_UI.guardPorts.map((p, i) => `
          <div class="tx-between" style="padding:6px 0; border-bottom:1px solid var(--border); font-size:0.76rem;">
            <span class="mono"><b>${esc(String(p.proto || '').toUpperCase())} :${p.port}</b> (${esc(p.process || 'svc')})</span>
            ${p.protected ? '<span class="tx-pill ok">PROTECTED</span>' : `
              <select class="tx-sel" style="width:130px; padding:4px 6px;" onchange="NET_UI.guardPorts[${i}].scope=this.value">
                <option value="all" ${p.scope === 'all' ? 'selected' : ''}>Open (All)</option>
                <option value="iran" ${p.scope === 'iran' ? 'selected' : ''}>Iran Only</option>
                <option value="closed" ${p.scope === 'closed' ? 'selected' : ''}>Closed</option>
              </select>`}
          </div>`).join('') || '<div class="tx-sub">No listening ports detected.</div>'}
      </div>`;
  } else if (tab === 'ports') {
    NET_UI.fwSrvId = s.id;
    const r = await api('api/servers/' + s.id + '/ports');
    const ports = (r && r.ports) || [];
    pane.innerHTML = `
      <div id="insp-fw-banner" class="tx-banner hidden">
        <span id="insp-fw-lbl" style="font-size:0.75rem; font-weight:700;"></span>
        <button type="button" class="tx-btn xs ok" onclick="confirmNodeFw(${s.id})">✔ Confirm Rule</button>
      </div>
      <div class="tx-card" style="margin-bottom:10px;">
        <div style="display:grid; grid-template-columns:1fr 100px auto auto; gap:7px; align-items:center;">
          <input id="ifw-port" type="number" class="tx-inp mono" placeholder="Port">
          <select id="ifw-proto" class="tx-sel"><option value="tcp">TCP</option><option value="udp">UDP</option></select>
          <button type="button" class="tx-btn sm ok" onclick="applyNodeFw(${s.id},'allow')">Allow</button>
          <button type="button" class="tx-btn sm bad" onclick="applyNodeFw(${s.id},'deny')">Deny</button>
        </div>
        <div class="tx-between" style="margin-top:8px;">
          <label style="font-size:0.74rem; display:flex; align-items:center; gap:6px;"><input type="checkbox" id="ifw-cc" checked> Commit-Confirmed (60s)</label>
          <button type="button" class="tx-btn xs warn" onclick="lockNodeMaster(${s.id})">🔒 Lock Master IP</button>
        </div>
      </div>
      <div class="tx-card" style="margin-bottom:10px;">
        ${ports.slice(0, 35).map(p => `
          <div class="tx-between" style="padding:5px 0; border-bottom:1px solid var(--border); font-size:0.75rem;">
            <span class="mono"><b>${esc(p.proto)} :${p.port}</b> · ${esc(p.process || '-')}</span>
            <div class="tx-row" style="gap:4px;">
              ${p.pid ? `<button type="button" class="tx-btn xs bad" data-proc="${esc(p.process || '')}" onclick="killNodePid(${s.id}, ${p.pid}, this.dataset.proc)">Kill PID ${p.pid}</button>` : ''}
            </div>
          </div>`).join('') || '<div class="tx-sub">No open sockets.</div>'}
      </div>
      <pre class="tx-pre" style="max-height:130px;">${esc((r && (r.firewall || r.output)) || '')}</pre>`;
  } else if (tab === 'services') {
    const r = await api('api/servers/' + s.id + '/services');
    const list = (r && r.statuses) || [];
    pane.innerHTML = `
      <div class="tx-card" style="margin-bottom:10px;">
        <div class="tx-field"><label>${isFa() ? 'لیست سرویس‌ها (با کاما)' : 'Watched Services (comma-separated)'}</label>
          <div class="tx-row" style="flex-wrap:nowrap;">
            <input id="isvc-list" class="tx-inp mono" value="${esc(list.map(x => x.name).join(', '))}">
            <button type="button" class="tx-btn sm pri" onclick="saveNodeSvcs(${s.id})">${esc(t('save'))}</button>
          </div>
        </div>
      </div>
      <div class="tx-card">
        ${list.map(x => `
          <div class="tx-between" style="padding:7px 0; border-bottom:1px solid var(--border);">
            <div><span class="tx-dot ${x.status === 'active' ? 'ok' : 'bad'}" style="margin-inline-end:6px;"></span><b class="mono">${esc(x.name)}</b></div>
            <div class="tx-row" style="gap:5px;">
              <button type="button" class="tx-btn xs ok" data-svc="${esc(x.name)}" onclick="actNodeSvc(${s.id}, this.dataset.svc, 'restart')">Restart</button>
              <button type="button" class="tx-btn xs warn" data-svc="${esc(x.name)}" onclick="actNodeSvc(${s.id}, this.dataset.svc, 'stop')">Stop</button>
            </div>
          </div>`).join('') || '<div class="tx-sub">No services configured.</div>'}
      </div>`;
  } else if (tab === 'tweaks') {
    pane.innerHTML = `
      <div class="tx-card" style="margin-bottom:10px;">
        <div style="font-weight:800; margin-bottom:8px;">${isFa() ? 'تنظیمات هسته و شبکه سرور' : 'Kernel & Network Optimizations'}</div>
        <div class="tx-row">
          <button type="button" class="tx-btn sm ok" onclick="nodeTweak(${s.id},'bbr_on')">⚡ BBR ON</button>
          <button type="button" class="tx-btn sm pri" onclick="nodeTweak(${s.id},'net_opt')">🔧 Sysctl Optimize</button>
          <button type="button" class="tx-btn sm" onclick="nodeTweak(${s.id},'ipv6_on')">IPv6 ON</button>
          <button type="button" class="tx-btn sm" onclick="nodeTweak(${s.id},'fw_off')">UFW Off</button>
          <button type="button" class="tx-btn sm warn" onclick="nodeTweak(${s.id},'clear_cache')">🧹 Clear Cache</button>
          <button type="button" class="tx-btn sm bad" onclick="if(confirm('Reboot server?')) nodeTweak(${s.id},'reboot')">↻ Reboot</button>
        </div>
      </div>
      <div class="tx-card" style="margin-bottom:10px;">
        <div class="tx-row" style="margin-bottom:8px;">
          <button type="button" class="tx-btn sm pri" onclick="nodeSpeedtest(${s.id})">🚀 Speedtest</button>
          <button type="button" class="tx-btn sm ok" onclick="nodeIranCheck(${s.id})">${flagSVG('IR')} Iran Reachability</button>
          <button type="button" class="tx-btn sm" onclick="nodeTweak(${s.id},'enable_root')">🔑 Enable Root</button>
        </div>
        <pre class="tx-pre" id="insp-twk-out">Click an action to run diagnostics...</pre>
      </div>`;
  } else if (tab === 'peer') {
    const obOn = !!(s.use_outbound || s.effective_outbound);
    pane.innerHTML = `
      <div class="tx-card" style="margin-bottom:10px;">
        <div class="tx-between" style="margin-bottom:10px;">
          <span>Auth Mode: <b class="mono">${esc(s.auth_mode || 'ssh')}</b></span>
          <span class="tx-pill ${s.auth_mode === 'peer' ? 'ok' : ''}">${s.auth_mode === 'peer' ? 'PAIRED' : 'SSH ONLY'}</span>
        </div>
        <div class="tx-row">
          <button type="button" class="tx-btn sm pri" onclick="nodePeerAct(${s.id},'pair')">🔗 Pair Peer Agent</button>
          <button type="button" class="tx-btn sm" onclick="nodePeerAct(${s.id},'agent/update')">⬆ Update Agent</button>
          <button type="button" class="tx-btn sm warn" onclick="nodePeerAct(${s.id},'agent/rotate-key')">🔑 Rotate Key</button>
          <button type="button" class="tx-btn sm bad" onclick="nodePeerAct(${s.id},'unpair')">✖ Unpair</button>
        </div>
      </div>
      <div class="tx-card">
        <div class="tx-between">
          <div><b>${isFa() ? 'عبور از اوتباند سرور' : 'Server Outbound Route'}</b><div class="tx-sub">Route outbound traffic on this node via Master/Outbound proxy</div></div>
          <button type="button" class="tx-btn sm ${obOn ? 'ok' : ''}" onclick="nodeToggleOutbound(${s.id})">${obOn ? 'ON' : 'OFF'}</button>
        </div>
      </div>`;
  } else if (tab === 'replace') {
    const others = TX.servers.filter(x => +x.id !== +s.id);
    pane.innerHTML = `
      <div class="tx-card" style="margin-bottom:10px;">
        <div style="font-weight:800; margin-bottom:8px;">${isFa() ? 'جایگزینی IP سرور (Live)' : 'Live Server IP Replacement'}</div>
        <div class="tx-field"><label>New IP / Host</label><input id="rep-host" class="tx-inp mono" placeholder="1.2.3.4"></div>
        <div class="tx-field"><label>New SSH Password</label><input id="rep-pass" type="password" class="tx-inp" placeholder="••••••••"></div>
        <label class="tx-check-row"><span>Migrate Tunnels</span><input type="checkbox" id="rep-tun" checked></label>
        <label class="tx-check-row"><span>Update DNS Records</span><input type="checkbox" id="rep-dns" checked></label>
        <button type="button" class="tx-btn sm pri" onclick="runLiveReplace(${s.id})">🔄 Start Live Replace</button>
        <pre class="tx-pre" id="rep-out" style="margin-top:8px;">Ready</pre>
      </div>
      <div class="tx-card">
        <div style="font-weight:800; margin-bottom:8px;">${isFa() ? 'مهاجرت تانل‌ها به سرور دیگر' : 'Migrate to Existing Node'}</div>
        <div class="tx-field"><label>Target Server</label><select id="mig-tgt" class="tx-sel">${others.map(o => `<option value="${o.id}">${esc(o.name)} (${esc(o.host)})</option>`).join('')}</select></div>
        <button type="button" class="tx-btn sm warn" onclick="runNodeMigrate(${s.id})">⚡ Execute Migration</button>
      </div>`;
  } else if (tab === 'metrics') {
    const r = await api('api/pro/metrics?target=' + encodeURIComponent('srv:' + s.id) + '&range=24h');
    const pts = (r && r.ok && Array.isArray(r.points)) ? r.points : [];
    const tags = ((TX.srvTags && TX.srvTags[String(s.id)]) || []).join(', ');
    const q = (TX.srvQuotas && TX.srvQuotas[String(s.id)]) || {};
    pane.innerHTML = `
      <div class="tx-card" style="margin-bottom:12px;">
        <div class="tx-card-hdr"><b>📊 ${isFa() ? 'نمودار ۲۴ ساعته مصرف CPU و RAM' : '24h CPU & RAM History'}</b></div>
        ${renderMetricsHistorySVG(pts)}
      </div>
      <div class="tx-card">
        <div class="tx-card-hdr"><b>🏷️ ${isFa() ? 'تگ‌ها و سهمیه ترافیک ماهانه' : 'Tags & Monthly Quota Guard'}</b></div>
        <div class="tx-field"><label>${isFa() ? 'تگ‌ها (جدا با کاما)' : 'Tags (comma-separated)'}</label><input id="iq-tags" class="tx-inp" value="${esc(tags)}" placeholder="Iran-Main, Backup, EU"></div>
        <div style="display:grid; grid-template-columns:1fr 1fr 1fr; gap:8px;">
          <div class="tx-field"><label>Limit (GB)</label><input id="iq-lim" type="number" class="tx-inp mono" value="${q.limit_gb || 0}"></div>
          <div class="tx-field"><label>Used (GB)</label><input id="iq-used" type="number" class="tx-inp mono" value="${q.used_gb || 0}"></div>
          <div class="tx-field"><label>Reset Day</label><input id="iq-day" type="number" class="tx-inp mono" value="${q.reset_day || 1}" min="1" max="28"></div>
        </div>
        <button type="button" class="tx-btn sm pri" onclick="saveInspTagsQuota(${s.id})">💾 ${esc(t('save'))}</button>
      </div>`;
  }
}

async function saveInspTagsQuota(sid) {
  const tags = ($('iq-tags')?.value || '').split(',').map(x => x.trim()).filter(Boolean);
  const lim = parseInt($('iq-lim')?.value || '0', 10) || 0;
  const used = parseFloat($('iq-used')?.value || '0') || 0;
  const day = parseInt($('iq-day')?.value || '1', 10) || 1;
  const [rt, rq] = await Promise.all([
    api('api/pro/tags', 'POST', { server_id: sid, tags }),
    api('api/pro/quotas', 'POST', { server_id: sid, limit_gb: lim, used_gb: used, reset_day: day })
  ]);
  if (rt && rt.ok) TX.srvTags[String(sid)] = tags;
  if (rq && rq.ok) TX.srvQuotas[String(sid)] = { limit_gb: lim, used_gb: used, reset_day: day };
  toast((rt && rt.ok && rq && rq.ok) ? '✔ Saved' : 'Failed', (rt && rt.ok && rq && rq.ok) ? 'ok' : 'bad');
  patchServersLiveDOM();
}

async function runNodeSetup(id, action) {
  const out = $('insp-setup-out');
  if (out) out.textContent = 'Running ' + action + '...';
  const s = TX.servers.find(x => +x.id === +id);
  const r = await api('api/servers/' + id + '/setup/run', 'POST', { action, source: s && s.role === 'iran' ? 'master' : 'github' }, 120000);
  if (out) out.textContent = (r && (r.output || r.message || r.error)) || 'Done';
  toast(r && r.ok ? '✔ Setup complete' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  fetchServers();
}

async function adoptDetectedUnit(id, unit) {
  const r = await api('api/servers/' + id + '/mcontrol/adopt', 'POST', { units: [unit] });
  toast((r && (r.message || r.error)) || 'Adopted', r && r.ok ? 'ok' : 'bad');
  fetchTunnels();
}

async function applyNodeGuard(id) {
  const safe = $('grd-safe')?.checked !== false;
  const r = await api('api/servers/' + id + '/guard/apply', 'POST', {
    ports: NET_UI.guardPorts,
    ping_policy: $('grd-ping')?.value || 'all',
    allow_ips: $('grd-ips')?.value.trim() || '',
    safe_mode: safe
  });
  toast((r && (r.message || r.error)) || 'Done', r && r.ok ? 'ok' : 'bad');
  if (r && r.ok && safe && $('insp-guard-safe')) {
    $('insp-guard-safe').classList.remove('hidden');
    let sec = 90;
    if (NET_UI.guardTimer) clearInterval(NET_UI.guardTimer);
    NET_UI.guardTimer = setInterval(() => {
      sec--;
      if ($('insp-guard-msg')) $('insp-guard-msg').textContent = `⏳ Safe Mode rollback in ${sec}s`;
      if (sec <= 0) { clearInterval(NET_UI.guardTimer); $('insp-guard-safe')?.classList.add('hidden'); }
    }, 1000);
  }
}

async function confirmNodeGuard(id) {
  const r = await api('api/servers/' + id + '/guard/confirm', 'POST');
  if (NET_UI.guardTimer) clearInterval(NET_UI.guardTimer);
  $('insp-guard-safe')?.classList.add('hidden');
  toast((r && (r.message || r.error)) || 'Confirmed', r && r.ok ? 'ok' : 'bad');
}

async function disableNodeGuard(id) {
  if (!confirm('Disable Guard Firewall?')) return;
  const r = await api('api/servers/' + id + '/guard/disable', 'POST');
  toast((r && (r.message || r.error)) || 'Disabled', r && r.ok ? 'ok' : 'bad');
  openNodeInspector(id, 'guard');
}

async function applyNodeFw(id, action) {
  const port = parseInt($('ifw-port')?.value || '0', 10);
  if (!port) { toast('Enter port', 'bad'); return; }
  const r = await api('api/servers/' + id + '/firewall', 'POST', {
    port, proto: $('ifw-proto')?.value || 'tcp', action, commit_confirmed: !!$('ifw-cc')?.checked
  });
  toast((r && (r.output || r.error)) || 'Applied', r && r.ok ? 'ok' : 'bad');
  if (r && r.ok && r.confirm_token && $('insp-fw-banner')) {
    NET_UI.fwConfirmToken = r.confirm_token;
    $('insp-fw-banner').classList.remove('hidden');
    let sec = r.rollback_seconds || 60;
    if (NET_UI.fwConfirmTimer) clearInterval(NET_UI.fwConfirmTimer);
    NET_UI.fwConfirmTimer = setInterval(() => {
      sec--;
      if ($('insp-fw-lbl')) $('insp-fw-lbl').textContent = `⏳ Rollback in ${sec}s`;
      if (sec <= 0) { clearInterval(NET_UI.fwConfirmTimer); $('insp-fw-banner')?.classList.add('hidden'); }
    }, 1000);
  }
}

async function confirmNodeFw(id) {
  const r = await api('api/servers/' + id + '/firewall/confirm', 'POST', { token: NET_UI.fwConfirmToken });
  if (NET_UI.fwConfirmTimer) clearInterval(NET_UI.fwConfirmTimer);
  $('insp-fw-banner')?.classList.add('hidden');
  toast((r && (r.message || r.error)) || 'Confirmed', r && r.ok ? 'ok' : 'bad');
}

async function lockNodeMaster(id) {
  const r = await api('api/servers/' + id + '/fw/lock-master', 'POST');
  toast((r && (r.message || r.error)) || 'Done', r && r.ok ? 'ok' : 'bad');
}

async function killNodePid(id, pid, proc) {
  if (!confirm(`Kill PID ${pid} (${proc})?`)) return;
  const r = await api('api/servers/' + id + '/ports/kill', 'POST', { pid, process: proc });
  toast((r && (r.message || r.error)) || 'Killed', r && r.ok ? 'ok' : 'bad');
  openNodeInspector(id, 'ports');
}

async function saveNodeSvcs(id) {
  const arr = ($('isvc-list')?.value || '').split(',').map(x => x.trim()).filter(Boolean);
  await api('api/servers/' + id + '/services', 'POST', { action: 'save', services: arr });
  openNodeInspector(id, 'services');
}

async function actNodeSvc(id, unit, action) {
  await api('api/servers/' + id + '/services', 'POST', { action, unit });
  openNodeInspector(id, 'services');
}

async function nodeTweak(id, action) {
  const out = $('insp-twk-out');
  if (out) out.textContent = 'Running ' + action + '...';
  const r = await api('api/servers/' + id + '/tweak', 'POST', { action }, 25000);
  if (out) out.textContent = (r && (r.output || r.error)) || 'Done';
  toast(r && r.ok ? '✔ Done' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
}

async function nodeSpeedtest(id) {
  const out = $('insp-twk-out');
  if (out) out.textContent = 'Running live speedtest...';
  const r = await api('api/servers/' + id + '/speedtest', 'POST', { async: false }, 60000);
  if (out) out.textContent = (r && (r.output || r.message || r.error)) || 'Done';
}

async function nodeIranCheck(id) {
  const out = $('insp-twk-out');
  if (out) out.textContent = 'Testing reachability from Iran nodes...';
  const r = await api('api/servers/' + id + '/iran-check', 'POST', {}, 30000);
  if (out) out.textContent = (r && (r.output || r.summary || r.error)) || 'Done';
}

async function nodePeerAct(id, ep) {
  toast('⏳ Running ' + ep + '...');
  const r = await api('api/servers/' + id + '/' + ep, 'POST', {}, 45000);
  toast((r && (r.message || r.error)) || 'Done', r && r.ok ? 'ok' : 'bad');
  fetchServers();
  openNodeInspector(id, 'peer');
}

async function nodeToggleOutbound(id) {
  const r = await api('api/servers/' + id + '/outbound', 'POST', { use_outbound: !(((TX.servers.find(x => +x.id === +id)) || {}).use_outbound) });
  toast((r && (r.message || r.error)) || 'Toggled', r && r.ok ? 'ok' : 'bad');
  fetchServers();
  openNodeInspector(id, 'peer');
}

async function runLiveReplace(id) {
  const host = $('rep-host')?.value.trim();
  if (!host) { toast('New IP required', 'bad'); return; }
  const s = TX.servers.find(x => +x.id === +id);
  const r = await api('api/servers/' + id + '/replace/live', 'POST', {
    name: s ? s.name : host,
    role: s ? s.role : 'foreign',
    host,
    port: (s && s.port) || 22,
    username: (s && s.username) || 'root',
    auth_type: 'password',
    secret: $('rep-pass')?.value || '',
    rebuild_tunnels: !!$('rep-tun')?.checked,
    update_domains: !!$('rep-dns')?.checked
  }, 30000);
  if ($('rep-out')) $('rep-out').textContent = (r && (r.message || r.error)) || 'Started';
  fetchServers();
  fetchTunnels();
}

async function runNodeMigrate(id) {
  const nid = parseInt($('mig-tgt')?.value || '0', 10);
  if (!nid) return;
  const r = await api('api/servers/' + id + '/replace', 'POST', { new_server_id: nid, migrate_tunnels: true, migrate_dns: true }, 60000);
  toast((r && (r.message || r.error)) || 'Migrated', r && r.ok ? 'ok' : 'bad');
  fetchServers();
  fetchTunnels();
}

/* ════════════════════ 3. TUNNELS & ROUTING ════════════════════ */
function isTunnelSmart(tu) {
  let sm = false;
  try { sm = !!(JSON.parse(tu.extra_json || '{}').smart_tunnel); } catch (e) {}
  return sm || !!TX.smartPolicies[String(tu.id)];
}

function isTunnelConn(tu) {
  if (tu.status !== 'active') return false;
  const lp = TX.tunPings[String(tu.id)];
  return lp && typeof lp.connected === 'boolean' ? !!lp.connected : true;
}

function buildTunnelsBodyHtml() {
  const all = TX.tunnels || [];
  const engCounts = new Map();
  let cntConn = 0, cntDown = 0, cntStop = 0, cntSmart = 0;
  all.forEach(tu => {
    const e = String(tu.engine || 'backhaul').toLowerCase();
    engCounts.set(e, (engCounts.get(e) || 0) + 1);
    if (tu.status !== 'active') cntStop++;
    else if (isTunnelConn(tu)) cntConn++;
    else cntDown++;
    if (isTunnelSmart(tu)) cntSmart++;
  });

  if (NET_UI.tunEngine !== 'all' && !engCounts.has(NET_UI.tunEngine)) NET_UI.tunEngine = 'all';

  const q = NET_UI.tunQuery.trim().toLowerCase();
  const list = all.filter(tu => {
    if (NET_UI.tunFilter === 'connected' && !(tu.status === 'active' && isTunnelConn(tu))) return false;
    if (NET_UI.tunFilter === 'down' && !(tu.status === 'active' && !isTunnelConn(tu))) return false;
    if (NET_UI.tunFilter === 'stopped' && tu.status === 'active') return false;
    if (NET_UI.tunFilter === 'smart' && !isTunnelSmart(tu)) return false;
    if (NET_UI.tunEngine !== 'all' && String(tu.engine || 'backhaul').toLowerCase() !== NET_UI.tunEngine) return false;
    if (q && !(`${tu.name} ${tu.engine} ${tu.transport} ${tu.ports} ${tu.tunnel_port} ${tu.iran_name} ${tu.foreign_name}`).toLowerCase().includes(q)) return false;
    return true;
  });

  const engineDock = engCounts.size > 1 ? `
    <div class="tx-group-dock">
      <button type="button" class="tx-cat-chip ${NET_UI.tunEngine === 'all' ? 'active' : ''}" onclick="NET_UI.tunEngine='all'; patchTunnelsLiveDOM();">
        <span>⚡</span><span>${isFa() ? 'همه موتورها' : 'All Engines'}</span><span class="tx-cat-cnt">${all.length}</span>
      </button>
      ${Array.from(engCounts.entries()).sort((a, b) => b[1] - a[1]).map(([eng, cnt]) => `
        <button type="button" class="tx-cat-chip ${NET_UI.tunEngine === eng ? 'active' : ''}" data-eng="${esc(eng)}" onclick="NET_UI.tunEngine=this.dataset.eng; patchTunnelsLiveDOM();">
          <span class="tx-dot" style="background:${engBadgeColor(eng)};"></span>
          <span class="mono">${esc(eng.toUpperCase())}</span>
          <span class="tx-cat-cnt">${cnt}</span>
        </button>`).join('')}
    </div>` : '';

  const statusChips = `
    <div class="tx-chips" style="margin-bottom:12px;">
      ${[
        ['all', `${t('all')} (${all.length})`],
        ['connected', `🟢 ${t('connected')} (${cntConn})`],
        ['down', `🔴 ${t('down')} (${cntDown})`],
        ['stopped', `⏸ ${t('stopped')} (${cntStop})`],
        ['smart', `✦ Smart (${cntSmart})`]
      ].map(([id, lbl]) => `<button type="button" class="tx-chip ${NET_UI.tunFilter === id ? 'active' : ''}" onclick="NET_UI.tunFilter='${id}'; patchTunnelsLiveDOM();">${esc(lbl)}</button>`).join('')}
    </div>`;

  const renderTunGroup = (title, icon, sub, col, items) => {
    let gConn = 0, gRx = 0, gTx = 0;
    items.forEach(tu => {
      const lp = TX.tunPings[String(tu.id)];
      if (tu.status === 'active' && (!lp || lp.connected)) gConn++;
      if (lp) {
        gRx += Number(lp.rx_bps) || 0;
        gTx += Number(lp.tx_bps) || 0;
      }
    });
    return `<div class="tx-group-sec">
      <div class="tx-group-hdr" style="--grp-col:${col};">
        <div class="tx-group-title">
          <span>${icon}</span>
          <span>${esc(title)}</span>
          ${sub ? `<span class="mono" style="font-size:0.72rem; color:var(--muted); font-weight:600;">${esc(sub)}</span>` : ''}
          <span class="tx-pill ${gConn === items.length ? 'ok' : (gConn ? 'warn' : 'bad')} mono">${gConn}/${items.length}</span>
        </div>
        <span class="mono" style="font-size:0.73rem; color:var(--text-2); font-weight:700;">↓ ${fmtBytes(gRx)}/s · ↑ ${fmtBytes(gTx)}/s</span>
      </div>
      <div class="tx-grid-2">${items.map(tu => renderTunnelCard(tu)).join('')}</div>
    </div>`;
  };

  let bodyHtml = '';
  if (!list.length) {
    bodyHtml = `<div class="tx-empty">${esc(t('no_data'))}</div>`;
  } else if (NET_UI.tunGroupBy === 'iran') {
    const byIr = new Map();
    list.forEach(tu => {
      const sid = +tu.iran_server_id || 0;
      const srv = TX.servers.find(x => +x.id === sid);
      const key = String(sid || tu.iran_name || 'unknown');
      if (!byIr.has(key)) byIr.set(key, {
        title: (srv && srv.name) || tu.iran_name || ('Iran #' + sid),
        icon: flagSVG((srv && srv.country_code) || 'IR'),
        sub: (srv && (srv.ipv4 || srv.host)) || tu.iran_host || '',
        items: []
      });
      byIr.get(key).items.push(tu);
    });
    Array.from(byIr.values()).forEach(g => {
      bodyHtml += renderTunGroup(g.title, g.icon, g.sub, '#10b981', g.items);
    });
  } else if (NET_UI.tunGroupBy === 'foreign') {
    const byFr = new Map();
    list.forEach(tu => {
      const sid = +tu.foreign_server_id || 0;
      const srv = TX.servers.find(x => +x.id === sid);
      const key = String(sid || tu.foreign_name || 'unknown');
      if (!byFr.has(key)) byFr.set(key, {
        title: (srv && srv.name) || tu.foreign_name || ('Foreign #' + sid),
        icon: (srv && srv.country_code) ? flagSVG(srv.country_code) : ic('globe', 15),
        sub: (srv && (srv.ipv4 || srv.host)) || tu.foreign_host || '',
        items: []
      });
      byFr.get(key).items.push(tu);
    });
    Array.from(byFr.values()).forEach(g => {
      bodyHtml += renderTunGroup(g.title, g.icon, g.sub, '#0284c7', g.items);
    });
  } else if (NET_UI.tunGroupBy === 'engine') {
    const byEng = new Map();
    list.forEach(tu => {
      const e = String(tu.engine || 'backhaul').toLowerCase();
      if (!byEng.has(e)) byEng.set(e, []);
      byEng.get(e).push(tu);
    });
    Array.from(byEng.entries()).forEach(([eng, items]) => {
      bodyHtml += renderTunGroup(eng.toUpperCase(), '⚡', '', engBadgeColor(eng), items);
    });
  } else {
    bodyHtml = `<div class="tx-grid-2">${list.map(tu => renderTunnelCard(tu)).join('')}</div>`;
  }

  return engineDock + statusChips + bodyHtml;
}

window.patchTunnelsLiveDOM = function () {
  const host = $('tx-tun-body');
  if (!host) return false;
  host.innerHTML = buildTunnelsBodyHtml();
  return true;
};

window.renderTunnelsView = function (root) {
  const c = TX.healerCfg || {};
  const rotOn = c.auto_rotate_port !== false;
  const rotMin = parseInt(c.port_rotate_minutes || 60, 10) || 60;

  root.innerHTML = `
    <div class="tx-hdr">
      <div>
        <h2>${esc(t('v_tunnels'))}</h2>
        <div class="tx-sub">${isFa() ? 'پایش لحظه‌ای پینگ و ترافیک تانل‌ها، دسته‌بندی بر اساس سرور/موتور، هیلر و Smart Tunnel' : 'Live RTT & bandwidth telemetry, grouping by server/engine, auto-healer & Smart Tunnel'}</div>
      </div>
      <div class="tx-row">
        <button type="button" class="tx-btn sm" onclick="openLinktestModal()">⚡ Linktest</button>
        <button type="button" class="tx-btn sm purple" onclick="openHealerDrawer()">${ic('shield', 13)}<span>${isFa() ? 'هیلر و چرخش پورت:' : 'Healer / Rotate:'} ${rotOn ? (rotMin + 'm') : 'OFF'}</span></button>
        <button type="button" class="tx-btn sm ok" onclick="openTunnelModal(0, 'smart')">${ic('spark', 13)}<span>Smart Tunnel</span></button>
        <button type="button" class="tx-btn sm" onclick="openTunnelModal(0, 'multihop')">🔗 Multi-Hop</button>
        <button type="button" class="tx-btn sm pri" onclick="openTunnelModal(0, 'manual')">${ic('plus', 13)}<span>${isFa() ? 'تانل جدید' : 'New Tunnel'}</span></button>
      </div>
    </div>

    <div id="tx-tun-confirm-banner" class="tx-banner ${NET_UI.tunConfirm ? '' : 'hidden'}">
      <span id="tx-tun-confirm-msg" style="font-size:0.8rem; font-weight:700;"></span>
      <button type="button" class="tx-btn sm ok" onclick="confirmTunnelEdit()">✔ ${isFa() ? 'تایید تغییرات' : 'Confirm Keep'}</button>
    </div>

    <div class="tx-between" style="margin-bottom:12px; flex-wrap:wrap; gap:10px;">
      <div class="tx-row" style="gap:8px;">
        <input id="tx-tun-search" class="tx-inp" style="width:230px; padding:6px 11px;" value="${esc(NET_UI.tunQuery)}" placeholder="${esc(t('search'))}" oninput="NET_UI.tunQuery=this.value; patchTunnelsLiveDOM();">
        <select class="tx-sel" style="width:auto; padding:6px 11px;" onchange="NET_UI.tunGroupBy=this.value; ls.set('mc_test_tun_grpby', this.value); patchTunnelsLiveDOM();">
          <option value="iran" ${NET_UI.tunGroupBy === 'iran' ? 'selected' : ''}>${isFa() ? 'دسته‌بندی: سرور ایران' : 'Group: By Iran Node'}</option>
          <option value="foreign" ${NET_UI.tunGroupBy === 'foreign' ? 'selected' : ''}>${isFa() ? 'دسته‌بندی: سرور خارج' : 'Group: By Foreign Node'}</option>
          <option value="engine" ${NET_UI.tunGroupBy === 'engine' ? 'selected' : ''}>${isFa() ? 'دسته‌بندی: موتور تانل' : 'Group: By Engine'}</option>
          <option value="flat" ${NET_UI.tunGroupBy === 'flat' ? 'selected' : ''}>${isFa() ? 'بدون دسته‌بندی (همه)' : 'Flat List'}</option>
        </select>
      </div>
      <button type="button" class="tx-btn sm" onclick="fetchTunnelLivePings(true)">↻ ${esc(t('refresh'))}</button>
    </div>

    <div id="tx-tun-body">${buildTunnelsBodyHtml()}</div>`;
};

function renderTunnelCard(tu) {
  const eng = String(tu.engine || 'backhaul').toLowerCase();
  const [tr, ipm] = String(tu.transport || '').split('@');
  const lp = TX.tunPings[String(tu.id)] || null;
  const isAct = tu.status === 'active';
  const hasLive = !!(lp && typeof lp.connected === 'boolean');
  const conn = isAct && (hasLive ? !!lp.connected : true);
  let ex = {};
  try { ex = tu.extra_json ? JSON.parse(tu.extra_json) : {}; } catch (e) {}
  const pol = TX.smartPolicies[String(tu.id)];
  const isSmart = !!(ex.smart_tunnel || pol);
  const canRot = ['backhaul', 'rathole', 'gost', 'paqet', 'vxlan', 'wireguard'].includes(eng) || (['gre', 'ipip'].includes(eng) && ex.kernel_encap === 'fou');
  const irSrv = TX.servers.find(x => +x.id === +tu.iran_server_id);
  const frSrv = TX.servers.find(x => +x.id === +tu.foreign_server_id);
  const rxTxt = (lp && lp.rx_rate) ? lp.rx_rate : (lp && lp.rx_bps ? fmtBytes(lp.rx_bps) + '/s' : '0 B/s');
  const txTxt = (lp && lp.tx_rate) ? lp.tx_rate : (lp && lp.tx_bps ? fmtBytes(lp.tx_bps) + '/s' : '0 B/s');
  const stLbl = !isAct ? String(tu.status || 'STOPPED').toUpperCase() : (hasLive ? (conn ? 'CONNECTED' : 'DOWN') : (isFa() ? 'بررسی...' : 'CHECKING'));

  return `<div class="tx-tun-card" style="--stripe:${engBadgeColor(eng)};">
    <div class="tx-between">
      <div class="tx-row" style="gap:7px;">
        <span class="tx-dot ${isAct ? (conn ? 'ok pulse' : 'bad') : ''}"></span>
        <strong style="font-size:0.95rem;">${esc(tu.name)}</strong>
        <span class="tx-pill sky mono">${esc(eng.toUpperCase())}${tr && tr !== 'raw' ? ':' + esc(tr.toUpperCase()) : ''}${ipm ? '@' + esc(ipm.toUpperCase()) : ''}</span>
        ${isSmart ? `<span class="tx-pill ${pol && !pol.enabled ? '' : 'purple'}" style="cursor:pointer;" onclick="toggleSmartFailover(${tu.id})" title="Toggle Smart Auto-Failover">✦ SMART${pol && !pol.enabled ? '·OFF' : ''}</span>` : ''}
      </div>
      <span class="tx-pill ${isAct ? (hasLive ? (conn ? 'ok' : 'bad') : 'warn') : ''} mono" title="${esc((lp && lp.conn_detail) || '')}">${esc(stLbl)}</span>
    </div>

    <div class="tx-between" style="font-size:0.78rem; color:var(--text-2);">
      <span style="display:inline-flex; align-items:center; gap:5px; flex-wrap:wrap;">${flagSVG((irSrv && irSrv.country_code) || 'IR')} <span>${esc(tu.iran_name || ('#' + tu.iran_server_id))}</span> ⇄ ${(frSrv && frSrv.country_code) ? flagSVG(frSrv.country_code) : ic('globe', 14)} <span>${esc(tu.foreign_name || ('#' + tu.foreign_server_id))}</span></span>
      <span class="mono" style="color:var(--accent);">Ctrl :${tu.tunnel_port || '—'}</span>
    </div>

    <div class="tx-tun-metrics">
      <div><div class="tx-tm-lbl">RTT / Ping</div><div class="tx-tm-val" style="color:${conn ? 'var(--ok)' : 'var(--bad)'};">${esc((lp && lp.ping_ms) || '—')}</div></div>
      <div><div class="tx-tm-lbl">RX / TX</div><div class="tx-tm-val">↓${esc(rxTxt)} ↑${esc(txTxt)}</div></div>
      <div><div class="tx-tm-lbl">Total</div><div class="tx-tm-val">${esc((lp && lp.total_traffic) || '0 B')}</div></div>
      <div><div class="tx-tm-lbl">Uptime</div><div class="tx-tm-val">${esc((lp && lp.uptime) || '—')}</div></div>
    </div>

    <div class="tx-between" style="font-size:0.73rem; color:var(--muted);">
      <span class="mono" style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">Ports: ${esc(tu.ports || '—')}</span>
      ${tu.lb_mode && tu.lb_mode !== 'none' ? `<span class="tx-pill">LB: ${esc(tu.lb_mode)}</span>` : ''}
    </div>

    <div class="tx-row" style="gap:5px;">
      <button type="button" class="tx-btn xs ok" onclick="tunnelAction(${tu.id},'restart')">↻ ${isFa() ? 'ریستارت' : 'Restart'}</button>
      <button type="button" class="tx-btn xs ${isAct ? 'warn' : 'pri'}" onclick="tunnelAction(${tu.id},'${isAct ? 'stop' : 'start'}')">${isAct ? '■ ' + (isFa() ? 'توقف' : 'Stop') : '▶ ' + (isFa() ? 'شروع' : 'Start')}</button>
      ${canRot ? `<button type="button" class="tx-btn xs purple" onclick="rotateTunnelPort(${tu.id})" title="Rotate Port Now">🎲 ${isFa() ? 'چرخش پورت' : 'Rotate'}</button>` : ''}
      <button type="button" class="tx-btn xs" onclick="tunnelSpeedtest(${tu.id})">⚡ Speed</button>
      <button type="button" class="tx-btn xs" data-tname="${esc(tu.name)}" onclick="tunnelLogs(${tu.id}, this.dataset.tname)">📜 Logs</button>
      ${['gre', 'ip6gre', 'ipip', 'vxlan', 'wireguard'].includes(eng) ? `<button type="button" class="tx-btn xs" onclick="tunnelPMTU(${tu.id})">PMTU</button>` : ''}
      ${['gre', 'ip6gre', 'ipip'].includes(eng) ? `<button type="button" class="tx-btn xs" onclick="tunnelMikrotik(${tu.id})">MikroTik</button>` : ''}
      <button type="button" class="tx-btn xs" onclick="resetTunnelTraffic(${tu.id})" title="Reset Traffic">0B</button>
      <button type="button" class="tx-btn xs pri" onclick="openTunnelModal(${tu.id})">✏️ ${esc(t('edit'))}</button>
      <button type="button" class="tx-btn xs bad" data-tname="${esc(tu.name)}" onclick="deleteTunnel(${tu.id}, this.dataset.tname)">✕</button>
    </div>
  </div>`;
}

async function tunnelAction(id, action) {
  toast('⏳ ' + action + '...');
  const r = await api('api/tunnels/' + id + '/action', 'POST', { action }, 45000);
  toast((r && (r.message || r.error)) || 'Done', r && r.ok ? 'ok' : 'bad');
  await fetchTunnels();
  fetchTunnelLivePings();
}

async function rotateTunnelPort(id) {
  toast(isFa() ? '🎲 در حال تغییر پورت کنترل تانل...' : '🎲 Rotating control port...');
  const r = await api('api/tunnels/' + id + '/rotate-port', 'POST', {}, 60000);
  toast((r && (r.message || r.error)) || 'Rotated', r && r.ok ? 'ok' : 'bad');
  await fetchTunnels();
  fetchTunnelLivePings();
}

async function tunnelSpeedtest(id) {
  openModal('⚡ Tunnel Speedtest', '<pre class="tx-pre">Measuring RTT and 4-stream throughput inside tunnel...</pre>');
  const r = await api('api/tunnels/' + id + '/speedtest', 'POST', {}, 60000);
  if ($('md-body')) $('md-body').innerHTML = `<pre class="tx-pre">${esc((r && (r.output || r.message || r.error)) || 'Done')}</pre>`;
}

async function tunnelLogs(id, name) {
  openModal('📜 Logs — ' + name, '<pre class="tx-pre">Loading logs...</pre>', '', 'lg');
  const r = await api('api/tunnels/' + id + '/action', 'POST', { action: 'logs' });
  if ($('md-body')) $('md-body').innerHTML = `<pre class="tx-pre">${esc((r && (r.output || r.error)) || 'No logs')}</pre>`;
}

async function tunnelPMTU(id) {
  toast('⏳ Probing Path MTU...');
  const r = await api('api/tunnels/' + id + '/pmtu', 'POST', {}, 35000);
  toast((r && (r.message || r.error)) || 'Done', r && r.ok ? 'ok' : 'bad');
}

async function tunnelMikrotik(id) {
  openModal('MikroTik Script', '<pre class="tx-pre">Generating...</pre>');
  const r = await api('api/tunnels/' + id + '/mikrotik');
  if ($('md-body')) $('md-body').innerHTML = `<pre class="tx-pre">${esc((r && (r.script || r.output || r.error)) || '')}</pre>`;
}

async function resetTunnelTraffic(id) {
  const r = await api('api/tunnels/' + id + '/traffic/reset', 'POST');
  toast((r && (r.message || r.error)) || 'Reset', r && r.ok ? 'ok' : 'bad');
  fetchTunnelLivePings();
}

async function toggleSmartFailover(id) {
  const r = await api('api/tunnels/smart/autofailover', 'POST', { tunnel_id: id, enabled: !!(TX.smartPolicies && TX.smartPolicies[String(id)] && !TX.smartPolicies[String(id)].enabled) });
  toast((r && (r.message || r.error)) || 'Toggled', r && r.ok ? 'ok' : 'bad');
  await fetchSmartPolicies();
  renderCurrentView();
}

async function deleteTunnel(id, name) {
  if (!confirm((isFa() ? 'حذف تانل ' : 'Delete tunnel ') + name + '?')) return;
  const r = await api('api/tunnels/' + id, 'DELETE', undefined, 45000);
  if (r && r.ok) {
    if (r.cleanup_warnings && r.cleanup_warnings.length) toast('⚠ ' + (r.message || r.cleanup_warnings.join('; ')), 'bad');
    else toast(isFa() ? '✔ تانل با موفقیت حذف و پورت‌ها آزاد شد' : '✔ Tunnel deleted & ports freed', 'ok');
  } else {
    toast((r && r.error) || 'Failed', 'bad');
  }
  fetchTunnels();
}

/* ── Tunnel Create / Edit / Smart / Multi-Hop Modal ── */
function openTunnelModal(id = 0, mode = 'manual') {
  const tu = id ? TX.tunnels.find(x => +x.id === +id) : null;
  const ir = TX.servers.filter(s => s.role === 'iran');
  const fr = TX.servers.filter(s => s.role !== 'iran');
  let ex = {};
  try { ex = tu && tu.extra_json ? JSON.parse(tu.extra_json) : {}; } catch (e) {}
  const [trCur, ipCur] = String(tu ? tu.transport : 'realitymux@v4').split('@');
  const engines = ['backhaul', 'rathole', 'gost', 'paqet', 'gre', 'ip6gre', 'vxlan', 'wireguard'];
  const irOpts = ir.map(s => `<option value="${s.id}" ${tu && +tu.iran_server_id === +s.id ? 'selected' : ''}>[${esc(s.country_code || 'IR')}] ${esc(s.name)} (${esc(s.host)})</option>`).join('') || '<option value="0">No Iran node</option>';
  const frOpts = fr.map(s => `<option value="${s.id}" ${tu && +tu.foreign_server_id === +s.id ? 'selected' : ''}>[${esc(s.country_code || 'FR')}] ${esc(s.name)} (${esc(s.host)})</option>`).join('') || '<option value="0">No Foreign node</option>';
  const allOpts = TX.servers.map(s => `<option value="${s.id}">${esc(s.name)} (${esc(s.host)})</option>`).join('');

  const body = `
    ${!tu ? `
      <div class="tx-tabs" style="margin-bottom:12px;">
        <button type="button" class="tx-tab ${mode === 'manual' ? 'active' : ''}" onclick="openTunnelModal(0,'manual')">⚙️ Manual</button>
        <button type="button" class="tx-tab ${mode === 'smart' ? 'active' : ''}" onclick="openTunnelModal(0,'smart')">✦ Smart Tunnel</button>
        <button type="button" class="tx-tab ${mode === 'multihop' ? 'active' : ''}" onclick="openTunnelModal(0,'multihop')">🔗 Multi-Hop</button>
      </div>` : ''}

    <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
      <div class="tx-field"><label>${isFa() ? 'نام تانل' : 'Tunnel Name'}</label><input id="tm-name" class="tx-inp" value="${esc(tu ? tu.name : ('tun-' + Math.floor(1000 + Math.random() * 8999)))}"></div>
      <div class="tx-field"><label>${isFa() ? 'پورت کنترل' : 'Control Port'}</label>
        <div class="tx-row" style="flex-wrap:nowrap;">
          <input id="tm-cport" type="number" class="tx-inp mono" value="${tu ? (tu.tunnel_port || 24080) : Math.floor(20000 + Math.random() * 32000)}">
          <button type="button" class="tx-btn sm" onclick="pickFreeControlPort()" title="Find Free Port">🎲</button>
        </div>
      </div>
    </div>

    <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
      <div class="tx-field"><label style="display:flex; align-items:center; gap:6px;">${flagSVG('IR')} ${isFa() ? 'سرور ایران (ورودی)' : 'Iran Server (Entry)'}</label><select id="tm-ir" class="tx-sel">${irOpts}</select></div>
      <div class="tx-field"><label style="display:flex; align-items:center; gap:6px;">${ic('globe', 13)} ${isFa() ? 'سرور خارج (خروجی)' : 'Foreign Server (Exit)'}</label><select id="tm-fr" class="tx-sel">${frOpts}</select></div>
    </div>

    <div class="tx-row" style="margin-bottom:10px; gap:6px;">
      <button type="button" class="tx-btn xs" id="tm-pp-btn" onclick="runTunnelModalPairPing()">📡 ${isFa() ? 'پینگ دوطرفه (v4/v6)' : 'Pair Ping (v4/v6)'}</button>
      <button type="button" class="tx-btn xs" onclick="runTunnelModalPing8()">🎯 ${isFa() ? 'تست ۸ بسته ICMP' : '8-Packet Ping'}</button>
      ${mode !== 'smart' ? `<button type="button" class="tx-btn xs purple" id="tm-ms-btn" onclick="runTunnelModalMSmartTest()">🧪 ${isFa() ? 'تست MSmart پروتکل' : 'MSmart Protocol Test'}</button>` : ''}
      <button type="button" class="tx-btn xs ok" onclick="openPanelPortSyncModal('tm-ports')">🔄 ${isFa() ? 'دریافت پورت از پنل (3x-ui/Marzban)' : 'Sync Panel Ports'}</button>
    </div>
    <div id="tm-diag-out" class="hidden" style="margin-bottom:10px; padding:8px 10px; border-radius:9px; background:var(--well); border:1px solid var(--border); font-size:0.74rem;"></div>

    ${mode === 'multihop' ? `<div class="tx-field"><label>🔀 ${isFa() ? 'سرور میانی (Relay)' : 'Relay Server'}</label><select id="tm-relay" class="tx-sel">${allOpts}</select></div>` : ''}

    <div class="tx-field">
      <label>${isFa() ? 'پورت‌های فوروارد (با کاما جدا کنید)' : 'Forward Ports (comma-separated)'}</label>
      <div class="tx-row" style="flex-wrap:nowrap;">
        <input id="tm-ports" class="tx-inp mono" value="${esc(tu ? tu.ports : '443, 8443')}" placeholder="443, 2053, 8443">
        <button type="button" class="tx-btn sm" onclick="pickPortProfileForTunnel()">📋</button>
        <button type="button" class="tx-btn sm" onclick="checkTunnelPortConflict()">Check</button>
      </div>
    </div>

    ${mode === 'smart' ? `
      <div class="tx-card" style="background:var(--well);">
        <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
          <div class="tx-field"><label>${isFa() ? 'تعداد کاندیداهای تست' : 'Candidates to Test'}</label><input id="tm-smt-cnt" type="number" class="tx-inp mono" value="5" min="3" max="10"></div>
          <div class="tx-field" style="display:flex; align-items:flex-end;">
            <label class="tx-check-row" style="width:100%;"><span>Auto-Failover</span><input type="checkbox" id="tm-smt-af" checked></label>
          </div>
        </div>
        <div id="tm-smt-prog" class="hidden" style="margin-top:8px;">
          <div class="tx-between" style="font-size:0.75rem; margin-bottom:4px;"><span id="tm-smt-msg">Starting...</span><b id="tm-smt-pct" class="mono">0%</b></div>
          <div class="tx-bar-wrap"><div id="tm-smt-bar" class="tx-bar" style="width:0%; background:var(--accent);"></div></div>
        </div>
      </div>` : `
      <div style="display:grid; grid-template-columns:1fr 1fr 1fr; gap:10px;">
        <div class="tx-field"><label>Engine</label>
          <select id="tm-eng" class="tx-sel" onchange="syncTunnelModalTr()">
            ${engines.map(e => `<option value="${e}" ${tu && tu.engine === e ? 'selected' : ''}>${e.toUpperCase()}</option>`).join('')}
          </select>
        </div>
        <div class="tx-field"><label>Transport</label><select id="tm-tr" class="tx-sel" data-cur="${esc(trCur || 'realitymux')}"></select></div>
        <div class="tx-field"><label>IP Mode</label>
          <select id="tm-ipm" class="tx-sel">
            ${['v4', 'v6', 'v64', 'v46', '6to4', '6to6'].map(m => `<option value="${m}" ${(ipCur || 'v4') === m ? 'selected' : ''}>${m.toUpperCase()}</option>`).join('')}
          </select>
        </div>
      </div>

      <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
        <div class="tx-field"><label>Preset</label>
          <select id="tm-preset" class="tx-sel">
            ${['balanced', 'many_users', 'gaming', 'streaming'].map(p => `<option value="${p}" ${(ex.preset || 'balanced') === p ? 'selected' : ''}>${p}</option>`).join('')}
          </select>
        </div>
        <div class="tx-field"><label>Token</label><input id="tm-tok" class="tx-inp mono" value="${esc(tu ? tu.token : '')}" placeholder="Auto"></div>
      </div>

      <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
        <div class="tx-field"><label>TLS SNI (${isFa() ? 'خالی = SNI تمیز خودکار' : 'Blank = Clean Anti-DPI SNI'})</label><input id="tm-sni" class="tx-inp mono" value="${esc(ex.sni || '')}" placeholder="updates.cdn-apple.com"></div>
        <div class="tx-field"><label>uTLS Fingerprint</label>
          <select id="tm-utls" class="tx-sel">
            ${['chrome', 'firefox', 'safari', 'ios', 'edge', 'random', 'none'].map(u => `<option value="${u}" ${(ex.utls_fingerprint || 'chrome') === u ? 'selected' : ''}>${u}</option>`).join('')}
          </select>
        </div>
      </div>

      <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
        <label class="tx-check-row"><span>${isFa() ? 'فرگمنت TLS ضد DPI' : 'TLS Fragment (Anti-DPI)'}</span><input type="checkbox" id="tm-frag" ${ex.tls_fragment !== false ? 'checked' : ''}></label>
        <label class="tx-check-row"><span>Aggressive Pool</span><input type="checkbox" id="tm-aggr" ${ex.aggressive_pool ? 'checked' : ''}></label>
      </div>

      <details style="margin-top:6px;">
        <summary style="cursor:pointer; font-size:0.78rem; color:var(--accent); font-weight:700;">${isFa() ? 'تنظیمات پیشرفته (VIP / LB / IP Override / Kernel MTU)' : 'Advanced Options (VIP / LB / IP Overrides / Kernel MTU)'}</summary>
        <div style="padding-top:10px; display:grid; grid-template-columns:1fr 1fr; gap:10px;">
          <div class="tx-field"><label>VIP Targets</label><input id="tm-vip" class="tx-inp mono" value="${esc(tu ? (tu.vip_targets || '') : '')}" placeholder="10.10.20.2"></div>
          <div class="tx-field"><label>LB Mode</label>
            <select id="tm-lb" class="tx-sel">
              ${['none', 'port_split', 'roundrobin', 'random', 'lowest_ping'].map(l => `<option value="${l}" ${(tu && tu.lb_mode === l) ? 'selected' : ''}>${l}</option>`).join('')}
            </select>
          </div>
          <div class="tx-field"><label>Iran IP Override</label><input id="tm-irovr" class="tx-inp mono" value="${esc(ex.iran_ip_override || '')}"></div>
          <div class="tx-field"><label>Foreign IP Override</label><input id="tm-frovr" class="tx-inp mono" value="${esc(ex.foreign_ip_override || '')}"></div>
          <div class="tx-field"><label>Kernel MTU (0=Auto)</label><input id="tm-mtu" type="number" class="tx-inp mono" value="${ex.mtu || 0}"></div>
          <div class="tx-field"><label>Port Hop Range</label><input id="tm-phop" class="tx-inp mono" value="${esc(ex.port_hop_range || '')}" placeholder="20000-20500"></div>
        </div>
      </details>

      ${tu ? `<label class="tx-check-row" style="margin-top:10px;"><span>${isFa() ? 'تغییر امن ۶۰ ثانیه‌ای (Commit-Confirmed)' : 'Safe 60s Commit-Confirmed Rollback'}</span><input type="checkbox" id="tm-cc"></label>` : ''}`}
  `;

  const foot = mode === 'smart'
    ? `<button type="button" class="tx-btn sm bad hidden" id="tm-smt-stop" onclick="stopSmartDeploy()">${esc(t('close'))} / Stop</button>
       <button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('cancel'))}</button>
       <button type="button" class="tx-btn sm pri" id="tm-smt-go" onclick="startSmartDeploy()">✦ ${isFa() ? 'شروع بنچمارک و ساخت' : 'Start Smart Tunnel'}</button>`
    : `<button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('cancel'))}</button>
       <button type="button" class="tx-btn sm pri" id="tm-deploy-btn" onclick="submitTunnelModal(${id || 0}, '${mode}')">${tu ? (isFa() ? 'ذخیره و اعمال' : 'Save & Redeploy') : (isFa() ? 'ساخت و اجرا' : 'Deploy Tunnel')}</button>`;

  openModal(tu ? (isFa() ? 'ویرایش تانل' : 'Edit Tunnel') : (isFa() ? 'ساخت تانل' : 'Create Tunnel'), body, foot, 'lg');
  if (mode !== 'smart') syncTunnelModalTr();
}

function syncTunnelModalTr() {
  const eng = $('tm-eng')?.value || 'backhaul';
  const sel = $('tm-tr');
  if (!sel) return;
  const cur = sel.getAttribute('data-cur') || sel.value || '';
  const optsMap = {
    backhaul: ['realitymux', 'xhttpsmux', 'tlsmux', 'wssmux', 'tcpmux', 'wsmux', 'tls', 'tcp', 'quicmux', 'grpcmux', 'obfsmux', 'kcpmux', 'failover'],
    rathole: ['tcp', 'tls', 'noise', 'wss', 'websocket', 'udp'],
    gost: ['tls', 'wss', 'mtls', 'mwss', 'grpc', 'quic'],
    paqet: ['kcp'],
    gre: ['raw'], ip6gre: ['raw'], ipip: ['raw'], vxlan: ['raw'], wireguard: ['raw']
  };
  const arr = optsMap[eng] || ['tcp'];
  sel.innerHTML = arr.map(tr => `<option value="${tr}" ${tr === cur ? 'selected' : ''}>${tr}</option>`).join('');
  sel.removeAttribute('data-cur');
}

async function pickFreeControlPort() {
  const irId = $('tm-ir')?.value || 0;
  const r = await api(`api/tunnels/free-port?iran_id=${irId}&foreign_id=${$('tm-fr')?.value || 0}&preferred=${$('tm-cport')?.value || 3080}`);
  if (r && r.ok && r.port && $('tm-cport')) {
    $('tm-cport').value = r.port;
    toast('🎲 Free port: ' + r.port, 'ok');
  }
}

async function checkTunnelPortConflict() {
  const r = await api('api/tunnels/check-ports', 'POST', {
    iran_server_id: parseInt($('tm-ir')?.value || '0', 10),
    foreign_server_id: parseInt($('tm-fr')?.value || '0', 10),
    tunnel_port: parseInt($('tm-cport')?.value || '0', 10),
    ports: $('tm-ports')?.value.trim() || '',
    check_live: true
  });
  if (r && r.ok) {
    toast(r.has_conflict ? ('⚠ ' + (r.conflicts || []).map(c => c.port + ':' + c.detail).join(', ')) : '✔ No port conflicts', r.has_conflict ? 'bad' : 'ok');
  }
}

async function submitTunnelModal(id, mode) {
  const btn = $('tm-deploy-btn');
  if (btn) btn.disabled = true;
  try {
    const payload = {
      name: $('tm-name').value.trim(),
      engine: $('tm-eng').value,
      transport: $('tm-tr').value,
      ip_mode: $('tm-ipm').value,
      iran_server_id: parseInt($('tm-ir').value || '0', 10),
      foreign_server_id: parseInt($('tm-fr').value || '0', 10),
      tunnel_port: parseInt($('tm-cport').value || '24080', 10),
      ports: $('tm-ports').value.trim(),
      token: $('tm-tok').value.trim(),
      preset: $('tm-preset').value,
      sni: $('tm-sni').value.trim(),
      utls_fingerprint: $('tm-utls').value,
      tls_fragment: !!$('tm-frag')?.checked,
      aggressive_pool: !!$('tm-aggr')?.checked,
      vip_targets: $('tm-vip')?.value.trim() || '',
      lb_mode: $('tm-lb')?.value || 'none',
      iran_ip_override: $('tm-irovr')?.value.trim() || '',
      foreign_ip_override: $('tm-frovr')?.value.trim() || '',
      override_ips_set: true,
      mtu: parseInt($('tm-mtu')?.value || '0', 10) || 0,
      port_hop_range: $('tm-phop')?.value.trim() || '',
      commit_confirmed: !!$('tm-cc')?.checked
    };
    let r;
    if (mode === 'multihop') {
      payload.relay_server_id = parseInt($('tm-relay').value || '0', 10);
      r = await api('api/tunnels/multihop', 'POST', payload, 60000);
    } else if (id > 0) {
      r = await api('api/tunnels/' + id, 'PUT', payload, 60000);
    } else {
      r = await api('api/tunnels', 'POST', payload, 60000);
    }
    if (r && r.ok) {
      toast(r.message || (isFa() ? '✔ تانل با موفقیت اعمال شد' : '✔ Tunnel applied'), 'ok');
      closeModal();
      if (r.confirm_token && id > 0) startTunnelConfirmCountdown(id, r.confirm_token, r.rollback_seconds || 60);
      await fetchTunnels();
      fetchTunnelLivePings();
    } else {
      toast((r && r.error) || 'Failed', 'bad');
    }
  } finally {
    if (btn) btn.disabled = false;
  }
}

function startTunnelConfirmCountdown(id, token, secs) {
  if (NET_UI.tunConfirmTimer) clearInterval(NET_UI.tunConfirmTimer);
  NET_UI.tunConfirm = { id, token, left: secs || 60 };
  renderCurrentView();
  NET_UI.tunConfirmTimer = setInterval(() => {
    if (!NET_UI.tunConfirm) { clearInterval(NET_UI.tunConfirmTimer); return; }
    NET_UI.tunConfirm.left--;
    if ($('tx-tun-confirm-msg')) $('tx-tun-confirm-msg').textContent = `⏳ Commit-Confirmed rollback in ${NET_UI.tunConfirm.left}s unless confirmed`;
    if (NET_UI.tunConfirm.left <= 0) {
      clearInterval(NET_UI.tunConfirmTimer);
      NET_UI.tunConfirm = null;
      renderCurrentView();
      fetchTunnels();
    }
  }, 1000);
}

async function confirmTunnelEdit() {
  if (!NET_UI.tunConfirm) return;
  const { id, token } = NET_UI.tunConfirm;
  const r = await api('api/tunnels/' + id + '/confirm', 'POST', { token });
  if (NET_UI.tunConfirmTimer) clearInterval(NET_UI.tunConfirmTimer);
  NET_UI.tunConfirm = null;
  toast((r && (r.message || r.error)) || 'Confirmed', r && r.ok ? 'ok' : 'bad');
  renderCurrentView();
}

async function startSmartDeploy() {
  const go = $('tm-smt-go'), stp = $('tm-smt-stop'), box = $('tm-smt-prog');
  if (go) go.disabled = true;
  stp?.classList.remove('hidden');
  box?.classList.remove('hidden');
  const r = await api('api/tunnels/smart/start', 'POST', {
    name: $('tm-name').value.trim(),
    iran_server_id: parseInt($('tm-ir').value || '0', 10),
    foreign_server_id: parseInt($('tm-fr').value || '0', 10),
    ports: $('tm-ports').value.trim(),
    tunnel_port: parseInt($('tm-cport').value || '0', 10) || 0,
    count: parseInt($('tm-smt-cnt').value || '5', 10) || 5,
    auto_switch: !!$('tm-smt-af')?.checked
  }, 30000);
  if (!r || !r.ok) {
    toast((r && r.error) || 'Smart Tunnel failed', 'bad');
    if (go) go.disabled = false;
    stp?.classList.add('hidden');
    return;
  }
  if (NET_UI.smartPoll) clearInterval(NET_UI.smartPoll);
  NET_UI.smartPoll = setInterval(async () => {
    const s = await api('api/tunnels/smart/status');
    const j = s && s.job;
    if (!j) return;
    const pct = Math.max(0, Math.min(100, j.percent || 0));
    if ($('tm-smt-pct')) $('tm-smt-pct').textContent = pct + '%';
    if ($('tm-smt-bar')) $('tm-smt-bar').style.width = pct + '%';
    if ($('tm-smt-msg')) $('tm-smt-msg').textContent = j.message || j.phase || '...';
    if (!j.running && j.done) {
      clearInterval(NET_UI.smartPoll);
      if (go) go.disabled = false;
      stp?.classList.add('hidden');
      if (j.error) toast(j.error, 'bad');
      else {
        toast('✔ Smart Tunnel deployed!', 'ok');
        closeModal();
        await Promise.all([fetchTunnels(), fetchSmartPolicies()]);
        fetchTunnelLivePings();
      }
    }
  }, 1500);
}

async function stopSmartDeploy() {
  await api('api/tunnels/smart/stop', 'POST');
  toast('Stopping Smart Tunnel...');
}

/* ── Auto-Healer & 1h Auto Port Rotation Drawer ── */
async function openHealerDrawer() {
  await fetchHealer();
  const c = TX.healerCfg || {};
  const actTuns = TX.tunnels.filter(x => x.status === 'active');
  const disSet = new Set((c.disabled_ids || []).map(Number));
  const rotDis = new Set((c.rotate_disabled_ids || []).map(Number));
  const rotTuns = actTuns.filter(t => ['backhaul', 'rathole', 'gost', 'paqet', 'vxlan', 'wireguard'].includes(String(t.engine || '').toLowerCase()));

  const html = `
    <div class="tx-card" style="margin-bottom:12px;">
      <label class="tx-check-row"><span>${isFa() ? 'فعال بودن هیلر اتوماتیک تانل‌ها' : 'Enable Automatic Tunnel Healer'}</span><input type="checkbox" id="hl-en" ${c.enabled ? 'checked' : ''}></label>
      <label class="tx-check-row"><span>${isFa() ? '⚡ جایگزینی هوشمند با MSmart در قطعی' : '⚡ MSmart Auto-Switch Protocol on Failure'}</span><input type="checkbox" id="hl-ms" ${c.msmart_auto_switch !== false ? 'checked' : ''}></label>
      <label class="tx-check-row" style="border-color:rgba(168,85,247,0.4);">
        <span>🎲 ${isFa() ? 'تغییر خودکار پورت کنترل تانل (ضد کندی و بسته شدن پورت)' : 'Auto-Rotate Tunnel Control Port (Anti-DPI)'}</span>
        <input type="checkbox" id="hl-rot" ${c.auto_rotate_port !== false ? 'checked' : ''} onchange="$('hl-rotm').disabled=!this.checked;">
      </label>
      <label class="tx-check-row"><span>${isFa() ? 'ارسال هشدار تلگرام' : 'Telegram Alerts'}</span><input type="checkbox" id="hl-tg" ${c.telegram_alert !== false ? 'checked' : ''}></label>

      <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px; margin-top:8px;">
        <div class="tx-field"><label>${isFa() ? 'بازه تغییر خودکار پورت' : 'Port Rotation Interval'}</label>
          <select id="hl-rotm" class="tx-sel" ${c.auto_rotate_port === false ? 'disabled' : ''}>
            ${[[30, '30m'], [60, '1h (Default)'], [120, '2h'], [180, '3h'], [360, '6h'], [720, '12h'], [1440, '24h']].map(([v, l]) => `<option value="${v}" ${(c.port_rotate_minutes || 60) == v ? 'selected' : ''}>${l}</option>`).join('')}
          </select>
        </div>
        <div class="tx-field"><label>${isFa() ? 'ریستارت پس از چند قطعی' : 'Fail Threshold'}</label>
          <select id="hl-th" class="tx-sel">${[1, 2, 3, 4].map(n => `<option value="${n}" ${(c.fail_threshold || 2) == n ? 'selected' : ''}>${n}</option>`).join('')}</select>
        </div>
        <div class="tx-field"><label>${isFa() ? 'فاصله بین هیل (ثانیه)' : 'Cooldown (sec)'}</label>
          <select id="hl-cd" class="tx-sel">${[60, 120, 180, 300, 600].map(n => `<option value="${n}" ${(c.cooldown_sec || 180) == n ? 'selected' : ''}>${n}s</option>`).join('')}</select>
        </div>
        <div class="tx-field"><label>${isFa() ? 'ریستارت دوره‌ای' : 'Periodic Restart'}</label>
          <select id="hl-per" class="tx-sel">${[[0, 'Off'], [3, '3h'], [6, '6h'], [12, '12h'], [24, '24h']].map(([v, l]) => `<option value="${v}" ${(c.periodic_hours || 0) == v ? 'selected' : ''}>${l}</option>`).join('')}</select>
        </div>
      </div>

      <div class="tx-field" style="margin-top:6px;">
        <label>${isFa() ? 'تانل‌های تحت پوشش هیلر' : 'Protected Tunnels'}</label>
        <div class="tx-row" style="gap:6px;">
          ${actTuns.map(tu => `<label class="tx-pill" style="cursor:pointer;"><input type="checkbox" class="hl-tun-chk" value="${tu.id}" ${disSet.has(+tu.id) ? '' : 'checked'}> ${esc(tu.name)}</label>`).join('') || '<span class="tx-sub">None</span>'}
        </div>
      </div>

      <div class="tx-field">
        <label>${isFa() ? 'تانل‌های مشمول چرخش خودکار پورت (تیک را بردارید تا ثابت بماند)' : 'Auto-Rotate Port Tunnels'}</label>
        <div class="tx-row" style="gap:6px;">
          ${rotTuns.map(tu => `<label class="tx-pill" style="cursor:pointer;"><input type="checkbox" class="hl-rot-chk" value="${tu.id}" ${rotDis.has(+tu.id) ? '' : 'checked'}> ${esc(tu.name)} (:${tu.tunnel_port})</label>`).join('') || '<span class="tx-sub">None</span>'}
        </div>
      </div>

      <div class="tx-between" style="margin-top:10px;">
        <button type="button" class="tx-btn sm warn" onclick="runHealerNow()">⚡ ${isFa() ? 'اجرای فوری هیلر' : 'Heal Disconnected Now'}</button>
        <button type="button" class="tx-btn sm pri" onclick="saveHealerDrawer()">💾 ${esc(t('save'))}</button>
      </div>
    </div>

    <div class="tx-card">
      <div style="font-weight:800; margin-bottom:8px;">${isFa() ? 'تاریخچه هیلر و چرخش پورت' : 'Recent Healer & Port-Rotate History'}</div>
      ${(TX.healerEvents || []).slice(0, 18).map(e => `
        <div class="tx-between" style="padding:6px 0; border-bottom:1px solid var(--border); font-size:0.74rem;">
          <div style="min-width:0;">
            <div><span class="tx-dot ${e.ok ? 'ok' : 'bad'}" style="margin-inline-end:6px;"></span><b>${esc(e.tunnel_name || ('#' + e.tunnel_id))}</b> <span class="mono" style="color:var(--muted);">(${esc(e.engine)})</span></div>
            <div style="color:var(--muted); font-size:0.69rem;">${esc(e.reason)} ${e.detail ? '— ' + esc(e.detail) : ''}</div>
          </div>
          <span class="mono" style="color:var(--muted); font-size:0.67rem;">${e.time ? new Date(e.time * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false }) : ''}</span>
        </div>`).join('') || `<div class="tx-sub">${esc(t('no_data'))}</div>`}
    </div>`;
  openDrawer(isFa() ? '🛡️ هیلر هوشمند و چرخش خودکار پورت' : '🛡️ Auto-Healer & Port Rotation', isFa() ? 'چرخش خودکار پورت هر ۱ ساعت + بازیابی قطعی' : 'Hourly control port rotation + automatic recovery', html);
}

async function saveHealerDrawer() {
  const disabled_ids = [], rotate_disabled_ids = [];
  document.querySelectorAll('.hl-tun-chk').forEach(ch => { if (!ch.checked) disabled_ids.push(parseInt(ch.value, 10)); });
  document.querySelectorAll('.hl-rot-chk').forEach(ch => { if (!ch.checked) rotate_disabled_ids.push(parseInt(ch.value, 10)); });
  const payload = {
    enabled: !!$('hl-en')?.checked,
    msmart_auto_switch: !!$('hl-ms')?.checked,
    auto_rotate_port: !!$('hl-rot')?.checked,
    port_rotate_minutes: parseInt($('hl-rotm')?.value || '60', 10) || 60,
    fail_threshold: parseInt($('hl-th')?.value || '2', 10) || 2,
    cooldown_sec: parseInt($('hl-cd')?.value || '180', 10) || 180,
    periodic_hours: parseInt($('hl-per')?.value || '0', 10) || 0,
    telegram_alert: !!$('hl-tg')?.checked,
    disabled_ids,
    rotate_disabled_ids
  };
  const r = await api('api/tunnels/healer', 'POST', payload);
  if (r && r.ok) {
    TX.healerCfg = r.config || payload;
    toast(isFa() ? '✔ تنظیمات ذخیره شد' : '✔ Settings saved', 'ok');
    renderTopbarTelemetry();
    if (TX.view === 'tunnels' || TX.view === 'dashboard') renderCurrentView();
    closeDrawer();
  } else toast((r && r.error) || 'Failed', 'bad');
}

async function runHealerNow() {
  toast('⚡ Running Auto-Healer...');
  const r = await api('api/tunnels/healer/run', 'POST', {}, 45000);
  toast((r && (r.message || r.error)) || 'Done', r && r.ok ? 'ok' : 'bad');
  openHealerDrawer();
}

/* ════════════════════ 4. TOPOLOGY, MATRIX & BENCHMARK ════════════════════ */
window.renderTopologyView = function (root) {
  const ir = TX.servers.filter(s => s.role === 'iran');
  const fr = TX.servers.filter(s => s.role !== 'iran');
  root.innerHTML = `
    <div class="tx-hdr">
      <div>
        <h2>${esc(t('v_topology'))}</h2>
        <div class="tx-sub">${isFa() ? 'توپولوژی گرافیکی تانل‌ها، ماتریس دسترسی گره‌ها و آزمایشگاه بنچمارک MSmart' : 'Interactive network graph, cross-node reachability matrix & MSmart benchmark lab'}</div>
      </div>
      <div class="tx-tabs">
        <button type="button" class="tx-tab ${NET_UI.topoTab === 'map' ? 'active' : ''}" onclick="NET_UI.topoTab='map'; renderCurrentView();">${isFa() ? 'نقشه توپولوژی' : 'Topology Map'}</button>
        <button type="button" class="tx-tab ${NET_UI.topoTab === 'matrix' ? 'active' : ''}" onclick="NET_UI.topoTab='matrix'; renderCurrentView();">${isFa() ? 'ماتریس دسترسی' : 'Reachability Matrix'}</button>
        <button type="button" class="tx-tab ${NET_UI.topoTab === 'bench' ? 'active' : ''}" onclick="NET_UI.topoTab='bench'; renderCurrentView(); refreshBenchmarkLab();">${isFa() ? 'بنچمارک MSmart' : 'MSmart Benchmark'}</button>
      </div>
    </div>

    ${NET_UI.topoTab === 'map' ? `
      <div class="tx-card">
        <div class="tx-card-hdr"><b>${isFa() ? 'نقشه زنده ایران ⇄ خارج' : 'Live Iran ⇄ Foreign Mesh'}</b>
          <button type="button" class="tx-btn xs" onclick="refreshTopologyWorkspace()">↻ ${esc(t('refresh'))}</button>
        </div>
        <div class="tx-topo-box">${buildMiniTopologySVG(820, 340)}</div>
      </div>` : ''}

    ${NET_UI.topoTab === 'matrix' ? `
      <div class="tx-card">
        <div class="tx-card-hdr"><b>${isFa() ? 'اسکن دسترسی IPv4 و IPv6 بین همه گره‌ها' : 'Cross-Node IPv4 & IPv6 Reachability Matrix'}</b>
          <button type="button" class="tx-btn sm pri" id="mtx-go" onclick="runReachMatrix()">▶ ${isFa() ? 'شروع اسکن ماتریس' : 'Run Matrix Scan'}</button>
        </div>
        <div id="mtx-body"><div class="tx-empty">${isFa() ? 'برای تست ارتباط پینگ و مسیر بین تمام سرورها روی دکمه بالا بزنید.' : 'Click Run Matrix Scan to test IPv4 & IPv6 reachability between nodes.'}</div></div>
      </div>` : ''}

    ${NET_UI.topoTab === 'bench' ? `
      <div class="tx-card" style="margin-bottom:14px;">
        <div style="display:grid; grid-template-columns:1fr 1fr 1fr 120px auto; gap:10px; align-items:end;">
          <div class="tx-field" style="margin:0;"><label style="display:flex; align-items:center; gap:5px;">${flagSVG('IR')} Iran</label><select id="bn-ir" class="tx-sel">${ir.map(s => `<option value="${s.id}">${esc(s.name)}</option>`).join('')}</select></div>
          <div class="tx-field" style="margin:0;"><label style="display:flex; align-items:center; gap:5px;">${ic('globe', 13)} Foreign</label><select id="bn-fr" class="tx-sel">${fr.map(s => `<option value="${s.id}">${esc(s.name)}</option>`).join('')}</select></div>
          <div class="tx-field" style="margin:0;"><label>Profile</label><select id="bn-prof" class="tx-sel"><option value="balanced">Balanced (Anti-DPI)</option><option value="speed">Max Speed</option><option value="ping">Lowest Ping</option></select></div>
          <div class="tx-field" style="margin:0;"><label>Ctrl Port</label><input id="bn-port" type="number" class="tx-inp mono" value="24080"></div>
          <div class="tx-row">
            <button type="button" class="tx-btn sm pri" id="bn-go" onclick="startBenchmarkLab()">⚡ ${isFa() ? 'تست' : 'Start'}</button>
            <button type="button" class="tx-btn sm bad" onclick="stopBenchmarkLab()">■</button>
          </div>
        </div>
        <div id="bn-prog" style="margin-top:10px; font-size:0.78rem; color:var(--muted);">Ready</div>
      </div>
      <div id="bn-results" class="tx-card" style="margin-bottom:14px;"></div>
      <div id="bn-history" class="tx-card"></div>` : ''}`;
};

window.refreshTopologyWorkspace = async function () {
  await Promise.all([fetchServers(), fetchTunnels(), fetchTunnelLivePings()]);
  if (NET_UI.topoTab === 'bench') refreshBenchmarkLab();
};

async function inspectTunnelMetrics(id, name) {
  openModal('📊 Tunnel Metrics — ' + name, '<pre class="tx-pre">Loading telemetry...</pre>');
  const r = await api('api/tunnels/' + id + '/metrics');
  if ($('md-body')) $('md-body').innerHTML = `<pre class="tx-pre">${esc(JSON.stringify(r, null, 2))}</pre>`;
}

async function runReachMatrix() {
  const btn = $('mtx-go'), box = $('mtx-body');
  if (btn) btn.disabled = true;
  if (box) box.innerHTML = '<div class="tx-empty">⏳ Running IPv4/IPv6 ICMP scan across all pairs...</div>';
  try {
    const r = await api('api/pro/matrix', 'POST', {}, 60000);
    const cells = (r && r.cells) || [];
    if (!box) return;
    box.innerHTML = cells.length ? `
      <div class="tx-table-wrap"><table class="tx-table">
        <thead><tr><th>From</th><th>To</th><th>IPv4</th><th>IPv6</th></tr></thead>
        <tbody>${cells.map(c => `<tr><td><b>${esc(c.src_name)}</b></td><td><b>${esc(c.dst_name)}</b></td><td class="mono">${esc(c.v4)}</td><td class="mono">${esc(c.v6)}</td></tr>`).join('')}</tbody>
      </table></div>` : `<div class="tx-empty">${esc((r && r.error) || t('no_data'))}</div>`;
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function startBenchmarkLab() {
  const r = await api('api/tunnels/benchmark', 'POST', {
    iran_server_id: parseInt($('bn-ir')?.value || '0', 10),
    foreign_server_id: parseInt($('bn-fr')?.value || '0', 10),
    profile: $('bn-prof')?.value || 'balanced',
    ctrl_port: parseInt($('bn-port')?.value || '24080', 10) || 24080
  }, 30000);
  if (!r || !r.ok) { toast((r && r.error) || 'Failed', 'bad'); return; }
  if (NET_UI.benchPoll) clearInterval(NET_UI.benchPoll);
  NET_UI.benchPoll = setInterval(refreshBenchmarkLab, 1800);
  refreshBenchmarkLab();
}

async function stopBenchmarkLab() {
  await api('api/tunnels/benchmark/stop', 'POST');
  if (NET_UI.benchPoll) clearInterval(NET_UI.benchPoll);
  refreshBenchmarkLab();
}

async function refreshBenchmarkLab() {
  const [st, hs] = await Promise.all([api('api/tunnels/benchmark/status'), api('api/tunnels/benchmark/history')]);
  const j = (st && st.job) || {};
  if ($('bn-prog')) $('bn-prog').textContent = j.running ? `⏳ ${j.percent || 0}% — ${j.current || 'Running...'}` : (j.current || 'Idle');
  if (!j.running && NET_UI.benchPoll) { clearInterval(NET_UI.benchPoll); NET_UI.benchPoll = null; }
  const res = j.results || [];
  if ($('bn-results')) {
    $('bn-results').innerHTML = `<div class="tx-card-hdr"><b>${isFa() ? 'نتایج رتبه‌بندی پروتکل‌ها' : 'Ranked Protocol Results'}</b></div>` + (res.length ? `
      <div class="tx-table-wrap"><table class="tx-table">
        <thead><tr><th>#</th><th>Protocol</th><th>Score</th><th>Speed</th><th>Ping</th><th>Loss</th></tr></thead>
        <tbody>${res.map(x => `<tr>
          <td class="mono">${x.rank || '-'}</td>
          <td><b>${esc(x.label)}</b></td>
          <td class="mono"><span class="tx-pill ${x.ok ? 'ok' : 'bad'}">${x.ok ? (x.score || 0) : 'ERR'}</span></td>
          <td class="mono">${Number(x.mbps || 0).toFixed(1)} Mbps</td>
          <td class="mono">${Number(x.ping_ms || 0).toFixed(1)} ms</td>
          <td class="mono">${Number(x.loss_pct || 0).toFixed(0)}%</td>
        </tr>`).join('')}</tbody>
      </table></div>` : `<div class="tx-sub">${esc(t('no_data'))}</div>`);
  }
  const hist = ((hs && (hs.runs || hs.history)) || []).map(h => {
    let w = null;
    try { const arr = JSON.parse(h.results_json || '[]'); w = (Array.isArray(arr) ? arr : []).filter(x => x && x.ok).sort((a, b) => (b.mbps || 0) - (a.mbps || 0))[0] || null; } catch (e) {}
    return Object.assign({}, h, { winner_label: w ? (w.label + ' · ' + Number(w.mbps || 0).toFixed(1) + ' Mbps') : '' });
  });
  if ($('bn-history')) {
    $('bn-history').innerHTML = `<div class="tx-card-hdr"><b>${isFa() ? 'تاریخچه تست‌ها' : 'Benchmark History'}</b>${hist.length ? `<button type="button" class="tx-btn xs bad" onclick="clearBenchmarkHistory()">🗑 ${isFa() ? 'پاکسازی تاریخچه' : 'Clear History'}</button>` : ''}</div>` + (hist.slice(0, 8).map(h => `
      <div class="tx-between" style="padding:6px 0; border-bottom:1px solid var(--border); font-size:0.76rem;">
        <span>${esc(h.iran_name)} ⇄ ${esc(h.foreign_name)} (${esc(h.profile)})</span>
        <span class="tx-pill sky">${esc(h.winner_label || '-')}</span>
      </div>`).join('') || `<div class="tx-sub">${esc(t('no_data'))}</div>`);
  }
}

async function clearBenchmarkHistory() {
  if (!confirm(isFa() ? 'تاریخچه بنچمارک‌ها پاک شود؟' : 'Clear all benchmark history?')) return;
  const r = await api('api/tunnels/benchmark/clear', 'POST');
  toast(r && r.ok ? '✔ Cleared' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  refreshBenchmarkLab();
}

/* ════════════════════ PRO DIAGNOSTICS & FLEET MODALS (PARITY WITH ADVANCED MODE) ════════════════════ */
async function runTunnelModalPairPing() {
  const irId = parseInt($('tm-ir')?.value || '0', 10);
  const frId = parseInt($('tm-fr')?.value || '0', 10);
  const box = $('tm-diag-out');
  if (!irId || !frId) { toast('Select Iran & Foreign servers first', 'bad'); return; }
  if (box) { box.classList.remove('hidden'); box.innerHTML = '⏳ Running bidirectional v4/v6 pair ping...'; }
  const r = await api('api/tunnels/pair-ping', 'POST', { iran_server_id: irId, foreign_server_id: frId }, 30000);
  if (!box) return;
  if (!r || !r.ok) { box.innerHTML = `<span style="color:var(--bad);">✖ ${esc((r && r.error) || 'Ping failed')}</span>`; return; }
  const fmt = (lbl, st) => st ? `<span class="tx-pill ${st.ok ? 'ok' : 'bad'} mono">${esc(lbl)}: ${st.ok ? (st.avg_ms ? st.avg_ms + 'ms' : 'OK') : (st.error || 'FAIL')}</span>` : '';
  box.innerHTML = `<div class="tx-row" style="gap:6px;">
    ${fmt('IR→FR v4', r.ir_to_fr_v4 || r.v4)}
    ${fmt('FR→IR v4', r.fr_to_ir_v4)}
    ${fmt('IR→FR v6', r.ir_to_fr_v6 || r.v6)}
    ${fmt('FR→IR v6', r.fr_to_ir_v6)}
  </div>`;
}

async function runTunnelModalPing8() {
  const irId = parseInt($('tm-ir')?.value || '0', 10);
  const frId = parseInt($('tm-fr')?.value || '0', 10);
  const box = $('tm-diag-out');
  if (!irId || !frId) { toast('Select Iran & Foreign servers first', 'bad'); return; }
  if (box) { box.classList.remove('hidden'); box.innerHTML = '⏳ Sending 8 ICMP packets...'; }
  const r = await api('api/tunnels/ping8', 'POST', { iran_server_id: irId, foreign_server_id: frId, iran_ip_ver: 'v4', foreign_ip_ver: 'v4', direction: 'iran_to_foreign' }, 30000);
  if (!box) return;
  if (!r || !r.ok) { box.innerHTML = `<span style="color:var(--bad);">✖ ${esc((r && r.error) || 'Failed')}</span>`; return; }
  box.innerHTML = `<div class="mono" style="color:var(--ok);">✔ Avg: ${esc(r.avg_ms || r.avg || '-')} ms · Loss: ${esc(r.loss_pct ?? r.loss ?? 0)}% · ${esc(r.summary || '')}</div>`;
}

async function runTunnelModalMSmartTest() {
  const irId = parseInt($('tm-ir')?.value || '0', 10);
  const frId = parseInt($('tm-fr')?.value || '0', 10);
  const eng = $('tm-eng')?.value || 'backhaul';
  const tr = $('tm-tr')?.value || 'tcpmux';
  const ipm = $('tm-ipm')?.value || 'v4';
  const tPort = parseInt($('tm-cport')?.value || '24080', 10) || 24080;
  const box = $('tm-diag-out');
  if (!irId || !frId) { toast('Select Iran & Foreign servers first', 'bad'); return; }
  if (box) { box.classList.remove('hidden'); box.innerHTML = `⏳ Testing ${esc(eng.toUpperCase())} ${esc(tr.toUpperCase())} via MSmart (~10s)...`; }
  const r = await api('api/tunnels/msmart-test', 'POST', { iran_server_id: irId, foreign_server_id: frId, engine: eng, transport: tr, ip_mode: ipm, tunnel_port: tPort }, 45000);
  if (!box) return;
  if (!r || !r.ok) { box.innerHTML = `<span style="color:var(--bad);">✖ ${esc((r && r.error) || 'MSmart test failed')}</span>`; return; }
  box.innerHTML = `<div class="tx-row" style="gap:6px;"><span class="tx-pill ok mono">✔ ${esc(eng.toUpperCase())}:${esc(tr)}</span><span class="tx-pill sky mono">Speed: ${Number(r.mbps || 0).toFixed(1)} Mbps</span><span class="tx-pill mono">Ping: ${Number(r.ping_ms || 0).toFixed(1)} ms</span><span class="tx-pill mono">Loss: ${Number(r.loss_pct || 0).toFixed(0)}%</span></div>`;
}

async function pickPortProfileForTunnel() {
  const r = await api('api/profiles/ports');
  const list = (r && r.ok && r.profiles) || [];
  if (!list.length) { toast(isFa() ? 'پروفایل پورتی ثبت نشده — از تنظیمات بسازید' : 'No port profiles saved yet (create one in Settings)', 'warn'); return; }
  const names = list.map((p, i) => `${i + 1}. ${p.name}: ${p.ports}`).join('\n');
  const pick = prompt((isFa() ? 'شماره پروفایل پورت را وارد کنید:\n' : 'Enter Port Profile number:\n') + names, '1');
  const idx = (parseInt(pick || '0', 10) || 0) - 1;
  if (list[idx] && $('tm-ports')) {
    $('tm-ports').value = list[idx].ports || '';
    toast('✔ Applied ' + list[idx].name, 'ok');
  }
}

window.openPanelPortSyncModal = function (targetInputId) {
  openModal(isFa() ? '🔄 دریافت پورت‌های فعال از پنل (3x-ui / Marzban / Hiddify)' : '🔄 Sync Active Ports from Proxy Panel', `
    <input type="hidden" id="ps-tgt" value="${esc(targetInputId || 'tm-ports')}">
    <div class="tx-field"><label>Panel Type</label>
      <select id="ps-type" class="tx-sel"><option value="3x-ui">3x-ui / x-ui</option><option value="marzban">Marzban</option><option value="hiddify">Hiddify / Custom</option></select>
    </div>
    <div class="tx-field"><label>Panel Base URL</label><input id="ps-url" class="tx-inp mono" placeholder="http://1.2.3.4:2053/panel"></div>
    <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
      <div class="tx-field"><label>Username</label><input id="ps-user" class="tx-inp"></div>
      <div class="tx-field"><label>Password</label><input id="ps-pass" type="password" class="tx-inp"></div>
    </div>`,
    `<button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('cancel'))}</button><button type="button" class="tx-btn sm pri" id="ps-go" onclick="runPanelPortSyncNow()">🔄 Fetch Ports</button>`, 'sm');
};

async function runPanelPortSyncNow() {
  const btn = $('ps-go'); if (btn) btn.disabled = true;
  try {
    const r = await api('api/pro/panel-sync', 'POST', {
      panel_type: $('ps-type').value, base_url: $('ps-url').value.trim(),
      username: $('ps-user').value.trim(), password: $('ps-pass').value
    }, 30000);
    if (r && r.ok && r.ports_csv) {
      const tid = $('ps-tgt')?.value || 'tm-ports';
      if ($(tid)) $(tid).value = r.ports_csv;
      copyText(r.ports_csv, 'Synced Ports');
      toast(`✔ Synced ${r.count || ''} active ports: ${r.ports_csv}`, 'ok');
      closeModal();
    } else toast((r && r.error) || 'Sync failed', 'bad');
  } finally { if (btn) btn.disabled = false; }
}

window.openLinktestModal = function () {
  const ir = TX.servers.filter(s => s.role === 'iran');
  const fr = TX.servers.filter(s => s.role !== 'iran');
  const all = TX.servers;
  openModal(isFa() ? '⚡ تست لینک و سرعت بین دو سرور (Ping + iperf3)' : '⚡ Interactive Linktest (Ping + iperf3)', `
    <div style="display:grid; grid-template-columns:1fr 1fr 1fr; gap:10px;">
      <div class="tx-field"><label>Source (Iran)</label><select id="lt-ir" class="tx-sel">${(ir.length ? ir : all).map(s => `<option value="${s.id}">${esc(s.name)}</option>`).join('')}</select></div>
      <div class="tx-field"><label>Target (Foreign)</label><select id="lt-fr" class="tx-sel">${(fr.length ? fr : all).map(s => `<option value="${s.id}">${esc(s.name)}</option>`).join('')}</select></div>
      <div class="tx-field"><label>Direction</label><select id="lt-dir" class="tx-sel"><option value="down">Download (FR → IR)</option><option value="up">Upload (IR → FR)</option></select></div>
    </div>
    <pre class="tx-pre" id="lt-out" style="min-height:180px;">Select two servers and click Run Linktest...</pre>`,
    `<button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('close'))}</button><button type="button" class="tx-btn sm pri" id="lt-go" onclick="runLinktestNow()">⚡ Run Ping & iperf3</button>`, 'lg');
};

async function runLinktestNow() {
  const btn = $('lt-go'); if (btn) btn.disabled = true;
  if ($('lt-out')) $('lt-out').textContent = 'Running Ping + iperf3 bandwidth test...';
  try {
    const r = await api('api/tunnels/linktest', 'POST', {
      iran_server_id: parseInt($('lt-ir').value || '0', 10),
      foreign_server_id: parseInt($('lt-fr').value || '0', 10),
      port: 0, reverse: $('lt-dir').value !== 'up'
    }, 60000);
    if ($('lt-out')) $('lt-out').textContent = (r && (r.output || r.error)) || 'Done';
  } finally { if (btn) btn.disabled = false; }
}

window.openMasterTweakModal = async function () {
  openModal(isFa() ? '⚙️ تنظیمات هسته سرور مستر (Master Tweaks)' : '⚙️ Master Server Tweaks (Local)', `
    <div class="tx-tweak-grid">
      <button type="button" class="tx-tweak-bub" id="mtw-bbr" onclick="toggleMasterTweakKey('bbr')"><span>⚡ BBR</span><span class="tx-pill mono" id="mtw-bbr-st">...</span></button>
      <button type="button" class="tx-tweak-bub" id="mtw-ipv6" onclick="toggleMasterTweakKey('ipv6')"><span>🌐 IPv6</span><span class="tx-pill mono" id="mtw-ipv6-st">...</span></button>
      <button type="button" class="tx-tweak-bub" id="mtw-fw" onclick="toggleMasterTweakKey('fw')"><span>🛡️ UFW</span><span class="tx-pill mono" id="mtw-fw-st">...</span></button>
    </div>
    <div class="tx-row" style="margin-bottom:10px;">
      <button type="button" class="tx-btn xs ok" onclick="runMasterTweakAction('sysctl_opt')">⚡ Sysctl Network Optimize</button>
      <button type="button" class="tx-btn xs" onclick="runMasterTweakAction('swap_2g')">💾 Add 2GB Swap</button>
      <button type="button" class="tx-btn xs warn" onclick="masterCleanCache()">🧹 Clean RAM Cache</button>
    </div>
    <pre class="tx-pre" id="mtw-out">Loading current kernel status...</pre>`,
    `<button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('close'))}</button>`);
  loadMasterTweakStatus();
};

let _mtwState = { bbr: false, ipv6: true, fw: false };
async function loadMasterTweakStatus() {
  const r = await api('api/local/tweak/status');
  if (r && r.ok) {
    _mtwState = { bbr: !!r.bbr, ipv6: !!r.ipv6, fw: !!r.fw };
    ['bbr', 'ipv6', 'fw'].forEach(k => {
      const b = $('mtw-' + k), st = $('mtw-' + k + '-st');
      if (b) { b.classList.toggle('is-on', _mtwState[k]); b.classList.toggle('is-off', !_mtwState[k]); }
      if (st) st.textContent = _mtwState[k] ? 'ON' : 'OFF';
    });
    if ($('mtw-out')) $('mtw-out').textContent = 'Ready — click any toggle bubble to turn it ON or OFF.';
  }
}

async function toggleMasterTweakKey(k) {
  const next = _mtwState[k] ? (k + '_off') : (k + '_on');
  if (!confirm(`Turn ${k.toUpperCase()} ${_mtwState[k] ? 'OFF' : 'ON'} on Master server?`)) return;
  await runMasterTweakAction(next);
  loadMasterTweakStatus();
}

async function runMasterTweakAction(action) {
  if ($('mtw-out')) $('mtw-out').textContent = 'Executing ' + action + '...';
  const r = await api('api/local/tweak', 'POST', { action }, 30000);
  if ($('mtw-out')) $('mtw-out').textContent = (r && (r.output || r.message || r.error)) || 'Done';
  toast(r && r.ok ? '✔ Done' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
}

window.openSSLSyncModal = function () {
  openModal(isFa() ? '🔐 همگام‌سازی گروهی گواهی SSL روی سرورها' : '🔐 Bulk SSL Certificate Sync', `
    <div class="tx-field"><label>${isFa() ? 'مسیر مقصد روی سرورها' : 'Destination Directory'}</label><input id="ssl-dest" class="tx-inp mono" value="/etc/ssl/mcontrol"></div>
    <div class="tx-field"><label>Certificate PEM (.crt)</label><textarea id="ssl-cert" class="tx-ta mono" placeholder="-----BEGIN CERTIFICATE-----"></textarea></div>
    <div class="tx-field"><label>Private Key PEM (.key)</label><textarea id="ssl-key" class="tx-ta mono" placeholder="-----BEGIN PRIVATE KEY-----"></textarea></div>
    <div class="tx-field"><label>${isFa() ? 'سرورهای هدف (خالی = همه سرورها)' : 'Target Servers (none checked = ALL)'}</label>
      <div style="max-height:130px; overflow:auto;">
        ${TX.servers.map(s => `<label class="tx-check-row" style="padding:5px 9px;"><span style="display:inline-flex; align-items:center; gap:6px;">${flagSVG(s.country_code)} ${esc(s.name)}</span><input type="checkbox" class="ssl-srv-chk" value="${s.id}"></label>`).join('')}
      </div>
    </div>
    <pre class="tx-pre" id="ssl-out" style="max-height:140px;">Ready</pre>`,
    `<button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('close'))}</button><button type="button" class="tx-btn sm pri" id="ssl-go" onclick="runSSLSyncNow()">🔐 Sync SSL Now</button>`, 'lg');
};

async function runSSLSyncNow() {
  const checked = Array.from(document.querySelectorAll('.ssl-srv-chk:checked')).map(x => parseInt(x.value, 10)).filter(Boolean);
  const ids = checked.length ? checked : TX.servers.map(s => s.id);
  if (!ids.length) { toast('No servers available', 'bad'); return; }
  const btn = $('ssl-go'); if (btn) btn.disabled = true;
  if ($('ssl-out')) $('ssl-out').textContent = 'Syncing SSL across ' + ids.length + ' server(s)...';
  try {
    const r = await api('api/pro/ssl-sync', 'POST', {
      server_ids: ids, cert_pem: $('ssl-cert').value, key_pem: $('ssl-key').value, dest_dir: $('ssl-dest').value.trim()
    }, 60000);
    if ($('ssl-out')) $('ssl-out').textContent = (r && ((r.logs || []).join('\n') || r.message || r.error)) || 'Done';
    toast((r && (r.message || r.error)) || 'Done', r && r.ok ? 'ok' : 'bad');
  } finally { if (btn) btn.disabled = false; }
}

window.openEdgeScanModal = function () {
  const ir = TX.servers.filter(s => s.role === 'iran');
  openModal(isFa() ? '🌐 اسکنر IP تمیز لبه (Cloudflare / Arvan / Fastly)' : '🌐 Iran Edge / Clean IP Scanner', `
    <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
      <div class="tx-field"><label>${isFa() ? 'اسکن از سرور' : 'Scan From Server'}</label>
        <select id="es-srv" class="tx-sel">
          <option value="0">Master Host</option>
          ${(ir.length ? ir : TX.servers).map(s => `<option value="${s.id}">${esc(s.name)} (${esc(s.host)})</option>`).join('')}
        </select>
      </div>
      <div class="tx-field"><label>Provider</label>
        <select id="es-prov" class="tx-sel"><option value="cloudflare">Cloudflare</option><option value="arvan">ArvanCloud</option><option value="fastly">Fastly / Gcore</option><option value="custom">Custom IPs</option></select>
      </div>
    </div>
    <div class="tx-field"><label>Custom IPs / CIDRs (optional)</label><input id="es-cust" class="tx-inp mono" placeholder="104.16.132.229, 172.67.x.x"></div>
    <div id="es-res" style="max-height:240px; overflow:auto;"></div>`,
    `<button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('close'))}</button><button type="button" class="tx-btn sm pri" id="es-go" onclick="runEdgeScanNow()">🔍 Start Scan</button>`, 'lg');
};

async function runEdgeScanNow() {
  const btn = $('es-go'), box = $('es-res');
  if (btn) btn.disabled = true;
  if (box) box.innerHTML = '<div class="tx-sub">⏳ Scanning TCP/TLS 443 latency...</div>';
  try {
    const r = await api('api/pro/edge-scan', 'POST', {
      server_id: parseInt($('es-srv').value || '0', 10),
      provider: $('es-prov').value || 'cloudflare',
      custom: $('es-cust').value.trim(), port: 443
    }, 60000);
    if (!r || !r.ok) { if (box) box.innerHTML = `<div class="tx-pill bad">${esc((r && r.error) || 'Scan failed')}</div>`; return; }
    const items = r.results || [];
    if (box) {
      box.innerHTML = items.map(it => `
        <div class="tx-kv">
          <span class="mono"><b>${esc(it.ip)}</b></span>
          <div class="tx-row" style="gap:6px;">
            <span class="tx-pill ${it.ok ? (it.latency_ms < 120 ? 'ok' : 'sky') : 'bad'} mono">${it.ok ? (it.latency_ms + ' ms') : 'TIMEOUT'}</span>
            ${it.ok ? `<button type="button" class="tx-btn xs" data-copy="${esc(it.ip)}" data-copy-lbl="Clean IP">Copy</button>` : ''}
          </div>
        </div>`).join('') || `<div class="tx-empty">${esc(t('no_data'))}</div>`;
    }
  } finally { if (btn) btn.disabled = false; }
}

window.openBinariesStatusModal = async function (forceRefresh) {
  openModal(isFa() ? '🧩 وضعیت باینری‌های موتورها روی تمام سرورها' : '🧩 Fleet Engine Binaries Status', `
    <div id="bin-st-body"><div class="tx-empty">⏳ Checking installed binaries (Backhaul, Rathole, Paqet, GOST, Agent)...</div></div>`,
    `<button type="button" class="tx-btn sm" onclick="openBinariesStatusModal(true)">↻ ${isFa() ? 'بررسی مجدد' : 'Refresh'}</button><button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('close'))}</button>`, 'lg');
  const r = await api('api/servers/binaries-status' + (forceRefresh ? '?refresh=1' : ''), 'GET', undefined, 45000);
  const host = $('bin-st-body');
  if (!host) return;
  if (!r || !r.ok) { host.innerHTML = `<div class="tx-pill bad">${esc((r && r.error) || 'Failed')}</div>`; return; }
  TX.binStatus = r.servers || {};
  TX.binLatest = r.latest || {};
  const rows = TX.servers.map(s => {
    const st = TX.binStatus[String(s.id)] || {};
    const bins = st.binaries || st.bins || {};
    const pills = Object.entries(bins).map(([k, v]) => {
      const ver = typeof v === 'object' ? (v.version || (v.installed ? 'OK' : '—')) : String(v || '—');
      const upd = typeof v === 'object' && v.update_available;
      return `<span class="tx-pill ${upd ? 'warn' : (ver !== '—' ? 'ok' : '')} mono">${esc(k)}: ${esc(ver)}</span>`;
    }).join(' ');
    return `<tr>
      <td><span style="display:inline-flex; align-items:center; gap:6px;">${flagSVG(s.country_code)} <b>${esc(s.name)}</b></span></td>
      <td><div class="tx-row" style="gap:4px;">${pills || '<span class="tx-sub">Not checked</span>'}</div></td>
      <td><button type="button" class="tx-btn xs pri" onclick="closeModal(); openNodeInspector(${s.id}, 'setup')">Setup</button></td>
    </tr>`;
  }).join('');
  host.innerHTML = `<div class="tx-table-wrap"><table class="tx-table"><thead><tr><th>Node</th><th>Installed Binaries</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`;
};

window.runCanaryRollout = async function () {
  if (!confirm(isFa() ? 'آپدیت تدریجی (Canary Rollout) ایجنت روی سرورها اجرا شود؟' : 'Run staged Agent Canary Rollout across nodes?')) return;
  toast('🐤 Running Canary Rollout...');
  const r = await api('api/agents/canary-rollout', 'POST', {}, 60000);
  toast((r && (r.message || r.error)) || 'Done', r && r.ok ? 'ok' : 'bad');
  fetchServers();
};
