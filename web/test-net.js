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
  tunGroupBy: ls.get('mc_test_tun_grpby_v2', 'flat') || 'flat',
  tunQuery: '',
  topoTab: 'map',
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

function mpulseCatOf(tr, ex) {
  const t = String(tr || '').split('@')[0].trim().toLowerCase();
  if (['hybrid', 'udp-game', 'udpsmux', 'udp', 'pulse-udp', 'mhybrid', 'mudp'].includes(t)) return 'mpulse_gaming';
  if (['pulse-ipip', 'pulse-l3', 'pulse-mesh', 'pulse-mtls', 'pulse-grpc', 'pulse-ws', 'pulse-stealth', 'pulse-dns', 'pulse-icmp', 'mipip', 'mgre', 'mxlan', 'mtls', 'mgrpc', 'mws', 'mstealth', 'mdns', 'micmp'].includes(t)) return 'mpulse_direct';
  if (['pulse-realitymux', 'pulse-xhttpsmux', 'pulse-xhttpmux', 'pulse-tlsmux', 'pulse-kcpmux', 'udpmux', 'tcp-mux', 'tls-mux'].includes(t) || t.endsWith('mux')) return 'mpulse_mux';
  if (ex && String(ex.preset || '').toLowerCase() === 'gaming') return 'mpulse_gaming';
  return 'mpulse_rev';
}

const TX_TUN_COLORS = {
  'mpulse:pulse-l3': ['#38A3FF', '#0052CC'], 'mpulse:pulse-ipip': ['#60C5FF', '#003399'], 'mpulse:pulse-mtls': ['#2DD4BF', '#007A87'],
  'mpulse:pulse-mesh': ['#7AA2F7', '#3B5998'], 'mpulse:pulse-grpc': ['#4CC9F0', '#1D4ED8'], 'mpulse:pulse-ws': ['#22D3EE', '#0284C7'],
  'mpulse:pulse-stealth': ['#CBD5E1', '#1F2937'], 'mpulse:pulse-dns': ['#FBBF24', '#9A6700'], 'mpulse:pulse-icmp': ['#9CA3AF', '#4B5563'],
  'mpulse:pulse-realitymux': ['#FF4D6D', '#DC143C'], 'mpulse:pulse-tlsmux': ['#FF922B', '#D95B00'], 'mpulse:pulse-xhttpsmux': ['#FFD43B', '#B47B00'],
  'mpulse:udpmux': ['#E09F5A', '#7B3F00'], 'mpulse:pulse-kcpmux': ['#A78BFA', '#6D28D9'], 'mpulse:pulse-xhttpmux': ['#A3E635', '#5C7200'],
  'mpulse:tcp-mux': ['#E4E4E7', '#18181B'], 'mpulse:tls-mux': ['#94A3B8', '#475569'],
  'mpulse:pulse-xhttps': ['#FACC15', '#A16207'], 'mpulse:pulse-reality': ['#C084FC', '#7C3AED'], 'mpulse:pulse-tls': ['#F472B6', '#BE185D'],
  'mpulse:pulse-kcp': ['#FB923C', '#C2410C'], 'mpulse:pulse-xhttp': ['#D99B52', '#854D0E'], 'mpulse:tcp-direct': ['#D1D5DB', '#374151'], 'mpulse:pulse-splice': ['#93C5FD', '#1E3A8A'],
  'mpulse:hybrid': ['#818CF8', '#4338CA'], 'mpulse:udp-game': ['#A3E635', '#4D7C0F'], 'mpulse:udpsmux': ['#22D3EE', '#0E7490'],
  'mpulse:udp': ['#FBBF24', '#B45309'], 'mpulse:pulse-udp': ['#E879F9', '#A21CAF'],
  'wattun:tls': ['#00BFFF', '#007FFF'], 'wattun:tcp': ['#1E90FF', '#0047AB'], 'wattun:wss': ['#00CCFF', '#007BA7'],
  'wattun:h2': ['#73C2FB', '#0F52BA'], 'wattun:grpc': ['#45B1E8', '#1560BD'], 'wattun:tls-rev': ['#87CEFA', '#4169E1'],
  'wattun:tcp-rev': ['#56A0D3', '#0070FF'], 'wattun:wss-rev': ['#0FC0FC', '#006DB0'], 'wattun:udp-hop': ['#89CFF0', '#4682B4'],
  'wattun:udp': ['#7CB9E8', '#0087BD'], 'wattun:udp-dns': ['#71A6D2', '#0077BE'], 'wattun:ws': ['#00B7EB', '#26619C'],
  'wattun:icmp': ['#94A3B8', '#1E293B'], 'wattun:tls+udp': ['#318CE7', '#1034A6'], 'wattun:tcp+udp': ['#5B92E5', '#035096'],
  'backhaul:tcp': ['#FF9F00', '#D94E00'], 'backhaul:tcpmux': ['#FF8C00', '#C2410C'], 'backhaul:tls': ['#FF7F50', '#B7410E'],
  'backhaul:tlsmux': ['#FF6E4A', '#9A3412'], 'backhaul:ws': ['#FBBF24', '#B45309'], 'backhaul:wsmux': ['#FFA343', '#92400E'],
  'backhaul:wss': ['#F59E0B', '#A16207'], 'backhaul:wssmux': ['#D97706', '#7C2D12'], 'backhaul:udp': ['#FB7185', '#B91C1C'],
  'backhaul:xhttpmux': ['#FF9966', '#EA580C'], 'backhaul:xhttpsmux': ['#FF5A36', '#C04000'], 'backhaul:realitymux': ['#F87171', '#881337'],
  'backhaul:grpcmux': ['#FFA812', '#B87333'], 'backhaul:kcpmux': ['#FFAE42', '#D97706'], 'backhaul:quicmux': ['#F4A460', '#80461B'],
  'backhaul:obfsmux': ['#FF9E64', '#9A4424'], 'backhaul:failover': ['#FDE047', '#A16207'],
  'rathole:noise': ['#E2E8F0', '#1E293B'], 'rathole:tcp': ['#E2E8F0', '#1E293B'], 'rathole:tls': ['#E2E8F0', '#1E293B'], 'rathole:websocket': ['#E2E8F0', '#1E293B'],
  'paqet:kcp': ['#FDE047', '#854D0E'],
  'gost:grpc': ['#A3E635', '#4D7C0F'], 'gost:mtls': ['#BEF264', '#3F6212'], 'gost:mwss': ['#84CC16', '#365314'],
  'gost:quic': ['#D9F99D', '#65A30D'], 'gost:tls': ['#93C572', '#4F7942'], 'gost:wss': ['#86EFAC', '#166534'],
  'mpulse_direct': ['#38A3FF', '#0052CC'], 'mpulse_gaming': ['#818CF8', '#4338CA'], 'mpulse_rev': ['#FACC15', '#A16207'], 'mpulse_mux': ['#FF4D6D', '#DC143C'],
  mpulse: ['#FACC15', '#A16207'], wattun: ['#38BDF8', '#0369A1'], backhaul: ['#FB923C', '#C2410C'], rathole: ['#E2E8F0', '#1E293B'],
  paqet: ['#FDE047', '#854D0E'], gost: ['#A3E635', '#4D7C0F'], gre: ['#94A3B8', '#475569'], ip6gre: ['#CBD5E1', '#334155'],
  vxlan: ['#A1A1AA', '#52525B'], ipip: ['#D6D3D1', '#57534E'], wireguard: ['#FB7185', '#881337']
};

function engBadgePair(eng, tr, ex) {
  const e = String(eng || '').toLowerCase();
  const t = String(tr || '').split('@')[0].trim().toLowerCase();
  if (TX_TUN_COLORS[e + ':' + t]) return TX_TUN_COLORS[e + ':' + t];
  if (e === 'mpulse') {
    const cat = mpulseCatOf(t, ex);
    return TX_TUN_COLORS[cat] || TX_TUN_COLORS.mpulse;
  }
  return TX_TUN_COLORS[e] || ['#38A3FF', '#0052CC'];
}

function engBadgeColor(eng, tr, ex) {
  const pair = engBadgePair(eng, tr, ex);
  const isLight = document.documentElement && document.documentElement.getAttribute('data-theme') === 'light';
  return isLight ? pair[1] : pair[0];
}

function txEngPillInfo(eng, tr, ipm, ex) {
  const e = String(eng || '').toLowerCase();
  const t = String(tr || '').split('@')[0].trim().toLowerCase();
  const ipSfx = (ipm && ipm.toLowerCase() !== 'v4') ? ('@' + ipm.toUpperCase()) : '';
  if (e === 'mpulse') {
    const mpShort = {
      'pulse-ipip': 'MIPIP', 'pulse-l3': 'MGRE', 'pulse-mesh': 'MXLAN', 'pulse-mtls': 'MTLS',
      'pulse-grpc': 'MGRPC', 'pulse-ws': 'MWS', 'pulse-stealth': 'MSTEALTH', 'pulse-dns': 'MDNS', 'pulse-icmp': 'MICMP',
      'hybrid': 'MHYBRID', 'udp-game': 'MUDP-GAME', 'udpsmux': 'MUDPSMUX', 'udp': 'MUDP', 'pulse-udp': 'MUDP-REV',
      'pulse-reality': 'MREALITY', 'pulse-xhttps': 'MXHTTPS', 'pulse-xhttp': 'MXHTTP',
      'pulse-tls': 'MTLS-REV', 'pulse-kcp': 'MKCP', 'tcp-direct': 'MTCP-DIR', 'pulse-splice': 'MSPLICE',
      'pulse-realitymux': 'MREALITY-MUX', 'pulse-xhttpsmux': 'MXHTTPS-MUX', 'pulse-xhttpmux': 'MXHTTP-MUX',
      'pulse-tlsmux': 'MTLS-MUX', 'pulse-kcpmux': 'MKCP-MUX', 'udpmux': 'MUDPMUX', 'tcp-mux': 'MTCP-MUX', 'tls-mux': 'TLS-MUX'
    }[t] || (t ? ('M' + t.replace(/^pulse-/, '').toUpperCase()) : 'MPULSE');
    const fam = { mpulse_direct: 'MPulse Direct', mpulse_gaming: 'MPulse Gaming', mpulse_rev: 'MPulse Reverse', mpulse_mux: 'MPulse MUX' }[mpulseCatOf(t, ex)] || 'MPulse';
    return { text: mpShort + ipSfx, title: fam + ' · ' + mpShort + ipSfx };
  }
  const trDisp = (t && t !== 'raw') ? (t === 'websocket' ? 'WS' : t.toUpperCase()) : '';
  const txt = e.toUpperCase() + (trDisp && ['backhaul', 'wattun', 'gost'].includes(e) ? ':' + trDisp : '') + ipSfx;
  return { text: txt, title: e.toUpperCase() + (trDisp ? ' · ' + trDisp : '') + ipSfx };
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

  root.innerHTML = `
    <div class="tx-hdr">
      <div>
        <h2>${esc(t('v_dashboard'))}</h2>
        <div class="tx-sub">${isFa() ? 'پایش لحظه‌ای گره‌ها، ترافیک تانل‌ها و وضعیت هسته شبکه' : 'Real-time fleet telemetry, tunnel throughput & core control plane'}</div>
      </div>
      <div class="tx-row">
        <button type="button" class="tx-btn sm" onclick="probeAllNodes()">${ic('rotate', 13)}<span>${isFa() ? 'بررسی همه گره‌ها' : 'Probe Nodes'}</span></button>
        <button type="button" class="tx-btn sm ok" onclick="openHealerDrawer()">${ic('shield', 13)}<span>${isFa() ? (hc.telegram_alert !== false ? 'هشدار تانل: فعال' : 'هشدار تانل: خاموش') : (hc.telegram_alert !== false ? 'Alerts: ON' : 'Alerts: OFF')}</span></button>
        <button type="button" class="tx-btn sm pri" onclick="goView('tunnels'); setTimeout(() => openTunnelModal(0, 'smart'), 40)">${ic('spark', 13)}<span>${isFa() ? 'تانل هوشمند' : 'Smart Tunnel'}</span></button>
      </div>
    </div>

    <div class="tx-grid-5" style="margin-bottom:14px;">
      <div class="tx-kpi" onclick="goView('settings')">
        <div>
          <div class="tx-kpi-lbl">${isFa() ? 'پردازنده مستر' : 'Master CPU'}</div>
          <div class="tx-kpi-val" data-df="cpu">${cpu}%</div>
          <div class="tx-kpi-meta mono">Load ${esc(st.load_avg || '—')}</div>
        </div>
        ${svgRing(cpu, cpu > 85 ? 'var(--bad)' : 'var(--accent)')}
      </div>
      <div class="tx-kpi" onclick="goView('settings')">
        <div>
          <div class="tx-kpi-lbl">${isFa() ? 'حافظه مستر' : 'Master RAM'}</div>
          <div class="tx-kpi-val" data-df="ram">${ram}%</div>
          <div class="tx-kpi-meta mono">${st.ram_used_mb || 0}/${st.ram_total_mb || 0} MB</div>
        </div>
        ${svgRing(ram, ram > 85 ? 'var(--warn)' : 'var(--accent-2)')}
      </div>
      <div class="tx-kpi" onclick="goView('servers')">
        <div>
          <div class="tx-kpi-lbl">${esc(t('v_servers'))}</div>
          <div class="tx-kpi-val" data-df="srv" style="color:var(--ok);">${srvOn}/${TX.servers.length}</div>
          <div class="tx-kpi-meta" style="display:flex;align-items:center;gap:5px;">${flagSVG("IR")} <span>${irCnt}</span> · ${flagSVG("")} <span>${frCnt}</span></div>
        </div>
        <span class="tx-pill ok">${isFa() ? 'گره' : 'Nodes'}</span>
      </div>
      <div class="tx-kpi" onclick="goView('tunnels')">
        <div>
          <div class="tx-kpi-lbl">${esc(t('v_tunnels'))}</div>
          <div class="tx-kpi-val" data-df="tun" style="color:var(--accent);">${tunConn}/${tunAct.length}</div>
          <div class="tx-kpi-meta mono" data-df="bw">↓${fmtBytes(rxSum)}/s ↑${fmtBytes(txSum)}/s</div>
        </div>
        <span class="tx-pill sky">${isFa() ? 'متصل' : 'Live'}</span>
      </div>
      <div class="tx-kpi" onclick="goView('monitors')">
        <div>
          <div class="tx-kpi-lbl">${isFa() ? 'مانیتور و اوتباند' : 'Monitors & Xray'}</div>
          <div class="tx-kpi-val" data-df="mon" style="color:${TX.outboundRun ? 'var(--ok)' : 'var(--purple)'};">${monUp}/${TX.monitors.length}</div>
          <div class="tx-kpi-meta">Xray: <b>${TX.outboundRun ? 'ACTIVE' : 'OFF'}</b></div>
        </div>
        <span class="tx-pill ${TX.outboundRun ? 'ok' : ''}">${TX.outboundRun ? 'ON' : 'OFF'}</span>
      </div>
    </div>

    <div class="tx-grid-asymm" style="margin-bottom:14px;">
      <div class="tx-card">
        <div class="tx-card-hdr">
          <div class="tx-card-title">${ic('link', 16)}<span>${isFa() ? 'وضعیت زنده تانل‌ها' : 'Live Tunnels Status'}</span><span class="tx-live-pulse"><span class="tx-dot ok pulse"></span>LIVE</span></div>
          <button type="button" class="tx-btn xs" onclick="goView('tunnels')">${isFa() ? 'مدیریت تانل‌ها' : 'All Tunnels'}</button>
        </div>
        <div class="tx-table-wrap">
          <table class="tx-table">
            <thead><tr><th>${isFa() ? 'تانل' : 'Tunnel'}</th><th>${isFa() ? 'موتور' : 'Engine'}</th><th>RTT</th><th>RX / TX</th><th>${isFa() ? 'وضعیت' : 'Status'}</th></tr></thead>
            <tbody>
              ${(TX.tunnels || []).slice(0, 8).map(tu => {
                const lp = TX.tunPings[String(tu.id)] || null;
                const isAct = tu.status === 'active';
                const conn = isAct && (!lp || lp.connected);
                const rxTxt = (lp && lp.rx_rate) ? lp.rx_rate : (lp && lp.rx_bps ? fmtBytes(lp.rx_bps) + '/s' : '0 B/s');
                const txTxt = (lp && lp.tx_rate) ? lp.tx_rate : (lp && lp.tx_bps ? fmtBytes(lp.tx_bps) + '/s' : '0 B/s');
                return `<tr data-dtid="${tu.id}" style="cursor:pointer;" onclick="goView('tunnels')">
                  <td><b>${esc(tu.name)}</b></td>
                  <td><span class="tx-pill sky mono">${esc(String(tu.engine || '').toUpperCase())}</span></td>
                  <td data-dc="rtt" class="mono" style="color:${conn ? 'var(--ok)' : 'var(--bad)'};">${esc((lp && lp.ping_ms) || '—')}</td>
                  <td data-dc="bw" class="mono" style="font-size:0.72rem;white-space:nowrap;">↓${esc(rxTxt)} · ↑${esc(txTxt)}</td>
                  <td><span data-dc="st" class="tx-pill ${isAct ? (conn ? 'ok' : 'bad') : ''}">${isAct ? (conn ? 'CONNECTED' : 'DOWN') : 'STOPPED'}</span></td>
                </tr>`;
              }).join('') || `<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:18px;">${isFa() ? 'تانلی ثبت نشده است' : 'No tunnels deployed yet'}</td></tr>`}
            </tbody>
          </table>
        </div>
      </div>

      <div class="tx-card">
        <div class="tx-card-hdr">
          <div class="tx-card-title">${ic('cpu', 16)}<span>${isFa() ? 'میزبان مستر و ترافیک شبکه' : 'Master Host & Live Bandwidth'}</span></div>
          <span class="tx-ip-chip" data-copy="${esc(st.ipv4 || '')}" data-copy-lbl="IPv4">${esc(st.ipv4 || 'Master')}</span>
        </div>
        <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px; margin-bottom:10px;">
          <div style="padding:8px 10px; border-radius:8px; background:var(--well); border:1px solid var(--border);">
            <div class="tx-tm-lbl">RX Rate</div>
            <div class="tx-tm-val" style="color:var(--ok);">↓ ${fmtBytes(st.net_rx_speed || 0)}/s</div>
          </div>
          <div style="padding:8px 10px; border-radius:8px; background:var(--well); border:1px solid var(--border);">
            <div class="tx-tm-lbl">TX Rate</div>
            <div class="tx-tm-val" style="color:var(--accent);">↑ ${fmtBytes(st.net_tx_speed || 0)}/s</div>
          </div>
        </div>
        <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px; margin-bottom:10px;">
          <div style="background:var(--well); border:1px solid var(--border); border-radius:8px; padding:4px 6px;">${svgSparkline(TX.rxHist, '#10B981', 36)}</div>
          <div style="background:var(--well); border:1px solid var(--border); border-radius:8px; padding:4px 6px;">${svgSparkline(TX.txHist, '#38bdf8', 36)}</div>
        </div>
        <div class="tx-between" style="font-size:0.73rem; color:var(--muted); margin-bottom:10px;">
          <span class="mono">Disk ${dsk}% (${Number(st.disk_used_gb || 0).toFixed(1)}/${Number(st.disk_total_gb || 0).toFixed(1)}GB)</span>
          <span class="mono">TCP ${st.tcp_conns || 0} · UDP ${st.udp_conns || 0}</span>
        </div>
        <div class="tx-row">
          <button type="button" class="tx-btn xs ok" onclick="masterLocalTweak('bbr_on')"><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg></span> BBR</button>
          <button type="button" class="tx-btn xs" onclick="masterSpeedtestModal()"><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4.5 16.5c-1.5 1.26-2 5-2 5s3.74-.5 5-2c.71-.84.7-2.13-.09-2.91a2.18 2.18 0 0 0-2.91-.09z"/><path d="m12 15-3-3a22 22 0 0 1 2-3.95A12.88 12.88 0 0 1 22 2c0 2.72-.78 7.5-6 11a22.35 22.35 0 0 1-4 2z"/></svg></span> Speedtest</button>
          <button type="button" class="tx-btn xs" onclick="masterLogsModal()"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg></span> Logs</button>
          <button type="button" class="tx-btn xs warn" onclick="masterCleanCache()"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg></span> RAM</button>
        </div>
      </div>
    </div>

    <div class="tx-grid-2">
      <div class="tx-card">
        <div class="tx-card-hdr">
          <div class="tx-card-title">${ic('link', 16)}<span>${isFa() ? 'سلامت تانل‌های فعال' : 'Active Tunnel Matrix'}</span></div>
          <button type="button" class="tx-btn xs" onclick="goView('tunnels')">${isFa() ? 'مدیریت تانل‌ها' : 'Manage All'}</button>
        </div>
        ${TX.tunnels.length ? `
          <div class="tx-table-wrap">
            <table class="tx-table">
              <thead><tr><th>${isFa() ? 'تانل' : 'Tunnel'}</th><th>${isFa() ? 'موتور' : 'Engine'}</th><th>${isFa() ? 'پینگ' : 'RTT'}</th><th>${isFa() ? 'ترافیک' : 'Rate'}</th><th></th></tr></thead>
              <tbody>
                ${TX.tunnels.slice(0, 7).map(tu => {
                  const lp = TX.tunPings[String(tu.id)] || {};
                  const conn = tu.status === 'active' && (lp.connected !== false);
                  return `<tr>
                    <td><span class="tx-dot ${tu.status === 'active' ? (conn ? 'ok' : 'bad') : ''}" style="margin-inline-end:6px;"></span><b>${esc(tu.name)}</b></td>
                    <td class="mono">${esc(String(tu.engine || '').toUpperCase())} <span style="color:var(--muted);">:${tu.tunnel_port || '-'}</span></td>
                    <td class="mono" style="color:${conn ? 'var(--ok)' : 'var(--bad)'};">${esc(lp.ping_ms || (conn ? 'OK' : 'DOWN'))}</td>
                    <td class="mono" style="font-size:0.72rem;">↓${esc(lp.rx_rate || '0B/s')} ↑${esc(lp.tx_rate || '0B/s')}</td>
                    <td><div class="tx-row" style="gap:4px; justify-content:flex-end;">
                      <button type="button" class="tx-btn xs" onclick="rotateTunnelPort(${tu.id})" title="Rotate Port"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="16 3 21 3 21 8"/><line x1="4" y1="20" x2="21" y2="3"/><polyline points="21 16 21 21 16 21"/><line x1="15" y1="15" x2="21" y2="21"/></svg></span></button>
                      <button type="button" class="tx-btn xs" onclick="tunnelAction(${tu.id},'restart')" title="Restart">↻</button>
                      <button type="button" class="tx-btn xs" onclick="goView('tunnels'); setTimeout(()=>openTunnelModal(${tu.id}), 40)" title="Edit"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.83 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/></svg></span></button>
                    </div></td>
                  </tr>`;
                }).join('')}
              </tbody>
            </table>
          </div>` : `<div class="tx-empty">${esc(t('no_data'))}</div>`}
      </div>

      <div class="tx-card">
        <div class="tx-card-hdr">
          <div class="tx-card-title">${ic('activity', 16)}<span>${isFa() ? 'رویدادهای اخیر هیلر، پورت و مانیتورینگ' : 'Recent Healer, Port-Rotate & Monitor Events'}</span></div>
          <button type="button" class="tx-btn xs" onclick="openHealerDrawer()">${isFa() ? 'لاگ هیلر' : 'Healer Log'}</button>
        </div>
        ${renderDashActivityFeed()}
      </div>
    </div>`;
};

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
  const effH = Math.max(H, maxRows * 62 + 32, Math.min(TX.tunnels.length, 20) * 26 + 44);
  const stepL = Math.max(56, Math.floor((effH - 44) / Math.max(left.length, 1)));
  const stepR = Math.max(56, Math.floor((effH - 44) / Math.max(right.length, 1)));
  const pos = {};
  left.forEach((s, i) => { pos[s.id] = { x: 110, y: 38 + i * stepL, s }; });
  right.forEach((s, i) => { pos[s.id] = { x: W - 110, y: 38 + i * stepR, s }; });

  const pairCount = {};
  const pairSeen = {};
  TX.tunnels.forEach(tu => {
    const pk = tu.iran_server_id + ':' + tu.foreign_server_id;
    pairCount[pk] = (pairCount[pk] || 0) + 1;
  });

  const edges = TX.tunnels.map(tu => {
    const a = pos[tu.iran_server_id], b = pos[tu.foreign_server_id];
    if (!a || !b) return '';
    const pk = tu.iran_server_id + ':' + tu.foreign_server_id;
    const totalP = pairCount[pk] || 1;
    const idxP = pairSeen[pk] || 0;
    pairSeen[pk] = idxP + 1;
    const offset = totalP > 1 ? (idxP - (totalP - 1) / 2) * 24 : 0;
    const lp = TX.tunPings[String(tu.id)] || {};
    const conn = tu.status === 'active' && (lp.connected !== false);
    const col = tu.status !== 'active' ? '#64748b' : (conn ? '#10B981' : '#F43F5E');
    const mx = (a.x + b.x) / 2;
    const my = (a.y + b.y) / 2 + offset;
    return `<g style="cursor:pointer;" data-tname="${esc(tu.name)}" onclick="inspectTunnelMetrics(${tu.id}, this.dataset.tname)">
      <path d="M ${a.x + 76} ${a.y} Q ${mx} ${my}, ${b.x - 76} ${b.y}" fill="none" stroke="${col}" stroke-width="2.2" stroke-dasharray="${conn ? '' : '5 4'}"/>
      <rect x="${mx - 50}" y="${my - 10}" width="100" height="20" rx="10" fill="var(--surface)" stroke="${col}" stroke-width="1.2"/>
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
  toast('' + action + '...');
  const r = await api('api/local/tweak', 'POST', { action }, 25000);
  toast((r && (r.output || r.error)) || 'Done', r && r.ok ? 'ok' : 'bad');
  fetchLocalStats();
}

async function masterCleanCache() {
  const r = await api('api/local/clean-cache', 'POST');
  toast((r && (r.message || r.error)) || 'Cleaned', r && r.ok ? 'ok' : 'bad');
}

window.patchDashboardLiveDOM = function () {
  const host = $('tx-stage');
  if (!host || !host.querySelector('[data-df="cpu"]')) return false;
  const st = TX.localStats || {};
  const cpu = Math.round(parseFloat(st.cpu_percent ?? st.cpu) || 0);
  const ram = Math.round(parseFloat(st.ram_percent ?? st.ram) || 0);
  const srvOn = TX.servers.filter(s => s.status === 'online').length;
  const tunAct = TX.tunnels.filter(x => x.status === 'active');
  let tunConn = 0, rxSum = 0, txSum = 0;
  tunAct.forEach(tu => {
    const lp = TX.tunPings[String(tu.id)];
    if (lp) { if (lp.connected) tunConn++; rxSum += Number(lp.rx_bps) || 0; txSum += Number(lp.tx_bps) || 0; }
    else tunConn++;
  });
  const monUp = TX.monitors.filter(m => m.status === 'up').length;
  const setTxt = (sel, v) => { const el = host.querySelector(sel); if (el && el.textContent !== v) el.textContent = v; };
  setTxt('[data-df="cpu"]', cpu + '%');
  setTxt('[data-df="ram"]', ram + '%');
  setTxt('[data-df="srv"]', `${srvOn}/${TX.servers.length}`);
  setTxt('[data-df="tun"]', `${tunConn}/${tunAct.length}`);
  setTxt('[data-df="bw"]', `↓${fmtBytes(rxSum)}/s ↑${fmtBytes(txSum)}/s`);
  setTxt('[data-df="mon"]', `${monUp}/${TX.monitors.length}`);
  host.querySelectorAll('tr[data-dtid]').forEach(tr => {
    const tid = tr.dataset.dtid;
    const tu = TX.tunnels.find(x => String(x.id) === tid);
    if (!tu) return;
    const lp = TX.tunPings[tid] || null;
    const isAct = tu.status === 'active';
    const conn = isAct && (!lp || lp.connected);
    const rxTxt = (lp && lp.rx_rate) ? lp.rx_rate : (lp && lp.rx_bps ? fmtBytes(lp.rx_bps) + '/s' : '0 B/s');
    const txTxt = (lp && lp.tx_rate) ? lp.tx_rate : (lp && lp.tx_bps ? fmtBytes(lp.tx_bps) + '/s' : '0 B/s');
    const pEl = tr.querySelector('[data-dc="rtt"]');
    if (pEl) { pEl.textContent = (lp && lp.ping_ms) || '—'; pEl.style.color = conn ? 'var(--ok)' : 'var(--bad)'; }
    const bEl = tr.querySelector('[data-dc="bw"]');
    if (bEl) bEl.textContent = `↓${rxTxt} · ↑${txTxt}`;
    const sEl = tr.querySelector('[data-dc="st"]');
    if (sEl) {
      sEl.className = 'tx-pill ' + (isAct ? (conn ? 'ok' : 'bad') : '');
      sEl.textContent = isAct ? (conn ? 'CONNECTED' : 'DOWN') : 'STOPPED';
    }
  });
  return true;
};

async function masterSpeedtestModal() {
  const title = isFa() ? 'تست سرعت سرور مستر' : 'Master Server Speedtest';
  openModal(title, renderTxProgBox('ms-prog', isFa() ? 'در حال شروع تست سرعت روی سرور مستر...' : 'Starting speedtest on Master host...') + '<div id="ms-res-wrap"></div>',
    `<button type="button" class="tx-btn sm pri" id="ms-retest" disabled onclick="masterSpeedtestModal()">↻ ${isFa() ? 'تست مجدد' : 'Run Again'}</button><button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('close'))}</button>`);
  const prog = startTxProgress('ms-prog', isFa() ? [
    [0, 'اتصال به سرور تست سرعت...'],
    [25, 'اندازه‌گیری پینگ و جیتر...'],
    [50, 'در حال تست سرعت دانلود...'],
    [78, 'در حال تست سرعت آپلود...']
  ] : [
    [0, 'Connecting to speedtest server...'],
    [25, 'Measuring ping & jitter...'],
    [50, 'Testing download bandwidth...'],
    [78, 'Testing upload bandwidth...']
  ], 340);
  const r = await api('api/local/speedtest', 'POST', {}, 65000);
  const ok = !!(r && r.ok);
  await prog.finish(ok, ok ? (isFa() ? 'تست سرعت کامل شد' : 'Speedtest Done') : (isFa() ? 'خطا در تست سرعت' : 'Speedtest Failed'));
  if ($('ms-retest')) $('ms-retest').disabled = false;
  if ($('ms-res-wrap')) $('ms-res-wrap').innerHTML = `<pre class="tx-pre">${esc((r && (r.output || r.error)) || 'Done')}</pre>`;
}

async function masterLogsModal() {
  openModal(isFa() ? 'لاگ سرویس پنل مستر' : 'Master Panel Logs', '<pre class="tx-pre">Loading logs...</pre>', '', 'lg');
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
        <span><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg></span></span><span>${isFa() ? 'همه' : 'All'}</span>
        <span class="tx-cat-cnt">${ungroupedCnt}</span>
        ${ungroupedOff ? `<span class="tx-cat-off">${ungroupedOff}</span>` : ''}
      </button>
      ${countries.map(c => `
        <button type="button" class="tx-cat-chip ${NET_UI.srvCat === c.cc ? 'active' : ''}" data-cc="${esc(c.cc)}" onclick="setSrvCat(this.dataset.cc)">
          <span>${flagSVG(c.cc === 'OTHER' ? '' : c.cc)}</span>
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
          <span>${esc(g.icon || '')}</span>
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
  }).slice().sort((a, b) => String(a.name || '').localeCompare(String(b.name || ''), undefined, { numeric: true, sensitivity: 'base' }));

  const grpBarHtml = activeGrp ? `
    <div class="tx-group-hdr" style="--grp-col:${esc(activeGrp.color || 'var(--accent)')}; margin-bottom:12px;">
      <div class="tx-group-title">
        <span>${esc(activeGrp.icon || '')}</span>
        <span>${esc(activeGrp.name)}</span>
        <span class="tx-pill sky mono">${scoped.length}</span>
      </div>
      <div class="tx-row" style="gap:6px;">
        <button type="button" class="tx-btn xs" data-gid="${esc(activeGrp.id)}" onclick="openSrvGroupModal(this.dataset.gid)"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.83 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/></svg></span> ${esc(t('edit'))}</button>
        <button type="button" class="tx-btn xs bad" data-gid="${esc(activeGrp.id)}" onclick="deleteSrvGroup(this.dataset.gid)"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg></span> ${esc(t('delete'))}</button>
      </div>
    </div>` : '';

  const filterBarHtml = `
    <div class="tx-chips" style="margin-bottom:12px;">
      ${[
        ['all', `${esc(t('all'))} (${scoped.length})`],
        ['iran', `${flagSVG('IR')} ${esc(t('iran'))} (${irCnt})`],
        ['foreign', `${flagSVG('')} ${esc(t('foreign'))} (${frCnt})`],
        ['offline', `<span class="tx-dot bad"></span> ${esc(t('offline'))} (${offCnt})`]
      ].map(([f, lbl]) => `
        <button type="button" class="tx-chip ${NET_UI.srvFilter === f ? 'active' : ''}" onclick="NET_UI.srvFilter='${f}'; patchServersLiveDOM();">${lbl}</button>`).join('')}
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
    if (frList.length) contentHtml += renderGroup(isFa() ? 'سرورهای خروجی خارج (Exit)' : 'Foreign Exit Nodes', flagSVG(''), '#0284c7', frList);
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
        contentHtml += renderGroup(g.name, flagSVG(g.cc === 'OTHER' ? '' : g.cc), g.cc === 'IR' ? '#10b981' : '#0284c7', g.items);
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

let _lastSrvHtmlHash = '';
window.patchServersLiveDOM = function (force) {
  const host = $('tx-srv-body');
  if (!host) return false;
  const html = buildServersBodyHtml();
  if (!force && html === _lastSrvHtmlHash) return true;
  _lastSrvHtmlHash = html;
  host.innerHTML = html;
  return true;
};

window.openSrvGroupModal = function (gid) {
  const g = gid ? (TX.srvGroups || []).find(x => x.id === gid) : null;
  const selSet = new Set((g && g.server_ids) ? g.server_ids.map(x => +x) : []);
  const body = `
    <div style="display:grid; grid-template-columns:2fr 1fr 1fr; gap:10px;">
      <div class="tx-field"><label>${isFa() ? 'نام گروه' : 'Group Name'}</label><input id="sg-name" class="tx-inp" value="${esc(g ? g.name : '')}" placeholder="e.g. VIP / Gaming"></div>
      <div class="tx-field"><label>${isFa() ? 'آیکون' : 'Icon'}</label><input id="sg-icon" class="tx-inp" value="${esc(g ? g.icon : '')}"></div>
      <div class="tx-field"><label>${isFa() ? 'رنگ' : 'Color'}</label><input id="sg-color" type="color" class="tx-inp" style="padding:3px; height:36px;" value="${esc(g ? (g.color || '#0284c7') : '#0284c7')}"></div>
    </div>
    <div class="tx-field"><label>${isFa() ? 'انتخاب سرورهای عضو این گروه' : 'Select Member Servers'}</label>
      <div style="max-height:240px; overflow-y:auto; padding-inline-end:4px;">
        ${TX.servers.map(s => `
          <label class="tx-check-row">
            <span>${flagSVG(s.country_code)} <b>${esc(s.name)}</b> <span class="mono" style="color:var(--muted); font-size:0.72rem;">(${esc(s.ipv4 || s.host)})</span></span>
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
  const icon = ($('sg-icon')?.value || '').trim() || '';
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
  toast(isFa() ? 'گروه ذخیره شد' : 'Group saved', 'ok');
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
          <button type="button" class="tx-btn xs ${isAct ? 'warn' : 'ok'}" onclick="tunnelAction(${tu.id},'${isAct ? 'stop' : 'start'}')" title="${isAct ? 'Stop' : 'Resume'}">${isAct ? '■' : ''}</button>
          <button type="button" class="tx-btn xs bad" data-tname="${esc(tu.name)}" onclick="deleteTunnel(${tu.id}, this.dataset.tname)" title="Delete"><span class="tx-vi is-err" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></span></button>
        </div>`;
      }).join('')}
    </div>` : '';

  return `<div class="tx-node-card" style="--stripe:${stripe};">
    <div class="tx-between">
      <div class="tx-row" style="gap:8px;">
        <span class="tx-dot ${on ? 'ok pulse' : 'bad'}"></span>
        <span>${flagSVG(s.country_code)}</span>
        <strong style="font-size:0.96rem;">${esc(s.name)}</strong>
        <span class="tx-pill ${s.role === 'iran' ? 'ok' : 'sky'}">${s.role === 'iran' ? 'IR' : 'FR'}</span>
        ${s.auth_mode === 'peer' ? '<span class="tx-pill purple">PEER</span>' : ''}
      </div>
      <div class="tx-row" style="gap:5px;">
        ${(() => {
          const bi = TX.binStatus && TX.binStatus[String(s.id)];
          if (!bi || !bi.needs_update) return '';
          const cnt = ((bi.outdated && bi.outdated.length) || 0) + ((bi.missing && bi.missing.length) || 0);
          return `<span class="tx-pill warn" style="cursor:pointer;" onclick="openNodeInspector(${s.id})" title="${esc('Outdated/Missing: ' + [...(bi.outdated || []), ...(bi.missing || [])].join(', '))}">⬆ ${cnt} ${isFa() ? 'آپدیت' : 'Upd'}</span>`;
        })()}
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
          <td><span class="tx-dot ${s.status === 'online' ? 'ok' : 'bad'}" style="margin-inline-end:6px;"></span>${flagSVG(s.country_code)} <b>${esc(s.name)}</b> <span class="tx-pill">${s.role === 'iran' ? 'IR' : 'FR'}</span></td>
          <td class="mono">${esc(s.ipv4 || s.host)}</td>
          <td class="mono">${Math.round(parseFloat(s.cpu) || 0)}% / ${Math.round(parseFloat(s.ram) || 0)}%</td>
          <td class="mono">${cnt}</td>
          <td><div class="tx-row" style="gap:4px; justify-content:flex-end;">
            <button type="button" class="tx-btn xs pri" onclick="openNodeInspector(${s.id})">${isFa() ? 'مدیریت' : 'Inspect'}</button>
            <button type="button" class="tx-btn xs" onclick="openTerminalFor(${s.id})">$_</button>
            <button type="button" class="tx-btn xs" onclick="openNodeModal(${s.id})"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.83 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/></svg></span></button>
          </div></td>
        </tr>`;
      }).join('')}
    </tbody>
  </table></div>`;
}

async function probeNode(id) {
  toast('↻ Probing node...');
  const r = await api('api/servers/' + id + '/probe', 'POST');
  toast(r && r.ok ? 'Probed' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  fetchServers();
}

async function probeAllNodes() {
  toast('↻ Probing all nodes...');
  await api('api/servers/probe-all', 'POST');
  fetchServers();
}

async function pingAllNodes() {
  toast('Pinging all nodes...');
  await api('api/servers/ping-all', 'POST');
  fetchServers();
}

function openNodeModal(id) {
  const s = id ? TX.servers.find(x => +x.id === +id) : null;
  const body = `
    <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
      <div class="tx-field"><label>${isFa() ? 'نام سرور' : 'Node Name'}</label><input id="nd-name" class="tx-inp" value="${esc(s ? s.name : '')}" placeholder="e.g. Germany-1"></div>
      <div class="tx-field"><label>${isFa() ? 'نقش' : 'Role'}</label>
        <select id="nd-role" class="tx-sel">
          <option value="iran" ${s && s.role === 'iran' ? 'selected' : ''}>${esc(t('iran'))}</option>
          <option value="foreign" ${!s || s.role !== 'iran' ? 'selected' : ''}>${esc(t('foreign'))}</option>
        </select>
      </div>
    </div>
    <div style="display:grid; grid-template-columns:2fr 1fr; gap:10px;">
      <div class="tx-field"><label>Host / IP</label><div class="tx-row" style="flex-wrap:nowrap;"><input id="nd-host" class="tx-inp mono" value="${esc(s ? s.host : '')}" placeholder="1.2.3.4"><button type="button" class="tx-btn sm" onclick="resolveNodeIPv6()" title="Resolve IPv6">v6</button></div></div>
      <div class="tx-field"><label>SSH Port</label><input id="nd-port" type="number" class="tx-inp mono" value="${s ? (s.port || 22) : 22}"></div>
    </div>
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
    <button type="button" class="tx-btn sm" onclick="testNodeSSH()"><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg></span> ${isFa() ? 'تست SSH' : 'Test SSH'}</button>
    <button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('cancel'))}</button>
    <button type="button" class="tx-btn sm pri" onclick="saveNode(${id || 0})">${esc(t('save'))}</button>`;
  openModal(s ? (isFa() ? 'ویرایش گره' : 'Edit Node') : (isFa() ? 'افزودن گره جدید' : 'Add New Node'), body, foot);
}

function collectNodePayload() {
  const auth = $('nd-auth').value;
  return {
    name: $('nd-name').value.trim(),
    role: $('nd-role').value,
    host: $('nd-host').value.trim(),
    port: parseInt($('nd-port').value || '22', 10) || 22,
    username: $('nd-user').value.trim() || 'root',
    auth_type: auth,
    secret: auth === 'password' ? $('nd-pass').value : $('nd-key').value
  };
}

async function testNodeSSH() {
  const p = collectNodePayload();
  if (!p.host) { toast('Host required', 'bad'); return; }
  toast('Testing SSH...');
  const r = await api('api/servers/test', 'POST', p, 25000);
  toast((r && (r.message || r.error)) || (r && r.ok ? 'SSH OK' : 'SSH Failed'), r && r.ok ? 'ok' : 'bad');
}

async function saveNode(id) {
  const p = collectNodePayload();
  if (!p.name || !p.host) { toast('Name and Host required', 'bad'); return; }
  const r = id ? await api('api/servers/' + id, 'PUT', p) : await api('api/servers', 'POST', p);
  if (r && r.ok) {
    toast(isFa() ? 'سرور ذخیره شد' : 'Node saved', 'ok');
    closeModal();
    fetchServers();
  } else toast((r && r.error) || 'Failed', 'bad');
}

async function deleteNode(id, name) {
  if (!confirm((isFa() ? 'حذف گره ' : 'Delete node ') + name + '?')) return;
  const r = await api('api/servers/' + id, 'DELETE');
  if (r && r.ok) { toast('Deleted', 'ok'); fetchServers(); } else toast((r && r.error) || 'Failed', 'bad');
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
    { id: 'replace', lbl: isFa() ? 'جایگزینی IP' : 'Replace IP' }
  ];
  const html = `
    <div class="tx-tabs" style="margin-bottom:12px; width:100%;">
      ${tabs.map(tb => `<button type="button" class="tx-tab ${NET_UI.inspTab === tb.id ? 'active' : ''}" onclick="openNodeInspector(${id},'${tb.id}')">${esc(tb.lbl)}</button>`).join('')}
    </div>
    <div id="insp-pane"><div class="tx-empty"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg></span> Loading...</div></div>`;
  openDrawer(`${flagSVG(s.country_code)} ${esc(s.name)}`, `${s.ipv4 || s.host} • ${s.role.toUpperCase()}`, html);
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
      if (typeof v === 'boolean') return `<span class="tx-pill ${v ? 'ok' : ''}">${v ? '<span class="tx-vi is-ok" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg></span>' : '○'} ${esc(k)}</span>`;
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
        <div id="insp-setup-prog"></div>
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
        <span id="insp-guard-msg" style="font-size:0.76rem; font-weight:700;"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg></span> Safe Mode active</span>
        <button type="button" class="tx-btn xs ok" onclick="confirmNodeGuard(${s.id})"><span class="tx-vi is-ok" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg></span> Confirm</button>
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
        <button type="button" class="tx-btn xs ok" onclick="confirmNodeFw(${s.id})"><span class="tx-vi is-ok" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg></span> Confirm Rule</button>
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
          <button type="button" class="tx-btn xs warn" onclick="lockNodeMaster(${s.id})"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg></span> Lock Master IP</button>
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
          <button type="button" class="tx-btn sm ok" onclick="nodeTweak(${s.id},'bbr_on')"><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg></span> BBR ON</button>
          <button type="button" class="tx-btn sm pri" onclick="nodeTweak(${s.id},'net_opt')"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z"/></svg></span> Sysctl Optimize</button>
          <button type="button" class="tx-btn sm" onclick="nodeTweak(${s.id},'ipv6_on')">IPv6 ON</button>
          <button type="button" class="tx-btn sm" onclick="nodeTweak(${s.id},'fw_off')">UFW Off</button>
          <button type="button" class="tx-btn sm warn" onclick="nodeTweak(${s.id},'clear_cache')"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg></span> Clear Cache</button>
          <button type="button" class="tx-btn sm bad" onclick="if(confirm(isFa() ? 'همه فایل‌های sysctl قدیمی و قوانین mc_global_mss/mc_tun_* این سرور پاک و تنظیمات پیش‌فرض + BBR/FQ اعمال شود؟' : 'Remove all old 99-mcontrol-* sysctls and mc_global_mss/mc_tun_* rules on this server?')) nodeTweak(${s.id},'clean_reset')"><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m12 3-1.9 5.8a2 2 0 0 1-1.3 1.3L3 12l5.8 1.9a2 2 0 0 1 1.3 1.3L12 21l1.9-5.8a2 2 0 0 1 1.3-1.3L21 12l-5.8-1.9a2 2 0 0 1-1.3-1.3Z"/></svg></span> ${isFa() ? 'پاکسازی کامل تنظیمات' : 'Clean Reset'}</button>
          <button type="button" class="tx-btn sm bad" onclick="if(confirm('Reboot server?')) nodeTweak(${s.id},'reboot')">↻ Reboot</button>
        </div>
      </div>
      <div class="tx-card" style="margin-bottom:10px;">
        <div class="tx-row" style="margin-bottom:8px;">
          <button type="button" class="tx-btn sm pri" onclick="nodeSpeedtest(${s.id})"><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4.5 16.5c-1.5 1.26-2 5-2 5s3.74-.5 5-2c.71-.84.7-2.13-.09-2.91a2.18 2.18 0 0 0-2.91-.09z"/><path d="m12 15-3-3a22 22 0 0 1 2-3.95A12.88 12.88 0 0 1 22 2c0 2.72-.78 7.5-6 11a22.35 22.35 0 0 1-4 2z"/></svg></span> Speedtest</button>
          <button type="button" class="tx-btn sm ok" onclick="nodeIranCheck(${s.id})"><svg class="flag-svg" style="width:18px;height:12px;vertical-align:-1px;border-radius:2px;" viewBox="0 0 30 20"><rect width="30" height="6.67" fill="#239f40"/><rect y="6.67" width="30" height="6.67" fill="#fff"/><rect y="13.33" width="30" height="6.67" fill="#da0000"/><circle cx="15" cy="10" r="2.2" fill="#da0000"/></svg> Iran Reachability</button>
          <button type="button" class="tx-btn sm" onclick="nodeTweak(${s.id},'enable_root')"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21 2-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0 3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg></span> Enable Root</button>
        </div>
        <div id="insp-twk-prog"></div>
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
          <button type="button" class="tx-btn sm pri" onclick="nodePeerAct(${s.id},'pair')"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg></span> Pair Peer Agent</button>
          <button type="button" class="tx-btn sm" onclick="nodePeerAct(${s.id},'agent/update')">⬆ Update Agent</button>
          <button type="button" class="tx-btn sm warn" onclick="nodePeerAct(${s.id},'agent/rotate-key')"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21 2-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0 3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg></span> Rotate Key</button>
          <button type="button" class="tx-btn sm bad" onclick="nodePeerAct(${s.id},'unpair')"><span class="tx-vi is-err" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></span> Unpair</button>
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
        <button type="button" class="tx-btn sm pri" onclick="runLiveReplace(${s.id})"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg></span> Start Live Replace</button>
        <pre class="tx-pre" id="rep-out" style="margin-top:8px;">Ready</pre>
      </div>
      <div class="tx-card">
        <div style="font-weight:800; margin-bottom:8px;">${isFa() ? 'مهاجرت تانل‌ها به سرور دیگر' : 'Migrate to Existing Node'}</div>
        <div class="tx-field"><label>Target Server</label><select id="mig-tgt" class="tx-sel">${others.map(o => `<option value="${o.id}">${esc(o.name)} (${esc(o.host)})</option>`).join('')}</select></div>
        <button type="button" class="tx-btn sm warn" onclick="runNodeMigrate(${s.id})"><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg></span> Execute Migration</button>
      </div>`;
  }
}

async function runNodeSetup(id, action) {
  const out = $('insp-setup-out');
  const pHost = $('insp-setup-prog');
  if (pHost) pHost.innerHTML = renderTxProgBox('ns-prog', isFa() ? 'در حال نصب پیش‌نیازها و هسته‌ها...' : 'Installing prerequisites & cores...');
  if (out) out.textContent = '';
  const prog = startTxProgress('ns-prog', isFa() ? [
    [0, 'اتصال به سرور و بررسی پیش‌نیازها...'],
    [25, 'دریافت بسته هسته‌های تانل...'],
    [60, 'نصب باینری‌ها و تنظیم دسترسی‌ها...'],
    [85, 'بررسی نهایی و تایید سلامت سرویس‌ها...']
  ] : [
    [0, 'Connecting to server & checking prerequisites...'],
    [25, 'Downloading tunnel core bundle...'],
    [60, 'Installing binaries & kernel modules...'],
    [85, 'Verifying installation...']
  ], 420);
  const s = TX.servers.find(x => +x.id === +id);
  const r = await api('api/servers/' + id + '/setup/run', 'POST', { action, source: s && s.role === 'iran' ? 'master' : 'github' }, 120000);
  await prog.finish(!!(r && r.ok), r && r.ok ? (isFa() ? 'نصب کامل شد' : 'Setup Complete') : (isFa() ? 'خطا در نصب' : 'Setup Failed'));
  if (out) out.textContent = (r && (r.output || r.message || r.error)) || 'Done';
  toast(r && r.ok ? 'Setup complete' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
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
      if ($('insp-guard-msg')) $('insp-guard-msg').textContent = `Safe Mode rollback in ${sec}s`;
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
      if ($('insp-fw-lbl')) $('insp-fw-lbl').textContent = `Rollback in ${sec}s`;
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
  toast(r && r.ok ? 'Done' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
}

async function nodeSpeedtest(id) {
  const out = $('insp-twk-out');
  const pHost = $('insp-twk-prog');
  if (pHost) pHost.innerHTML = renderTxProgBox('nt-prog', isFa() ? 'در حال تست سرعت سرور...' : 'Running node speedtest...');
  if (out) out.textContent = '';
  const prog = startTxProgress('nt-prog', isFa() ? [
    [0, 'اتصال به سرور و شروع تست سرعت...'],
    [30, 'اندازه‌گیری پینگ...'],
    [55, 'در حال تست سرعت دانلود...'],
    [80, 'در حال تست سرعت آپلود...']
  ] : [
    [0, 'Connecting & starting speedtest...'],
    [30, 'Measuring latency...'],
    [55, 'Testing download speed...'],
    [80, 'Testing upload speed...']
  ], 340);
  const r = await api('api/servers/' + id + '/speedtest', 'POST', { async: false }, 65000);
  await prog.finish(!!(r && r.ok), r && r.ok ? (isFa() ? 'تست سرعت کامل شد' : 'Speedtest Done') : (isFa() ? 'خطا در تست' : 'Speedtest Failed'));
  if (out) out.textContent = (r && (r.output || r.message || r.error)) || 'Done';
}

async function nodeIranCheck(id) {
  const out = $('insp-twk-out');
  if (out) out.textContent = 'Testing reachability from Iran nodes...';
  const r = await api('api/servers/' + id + '/iran-check', 'POST', {}, 30000);
  if (out) out.textContent = (r && (r.output || r.summary || r.error)) || 'Done';
}

async function nodePeerAct(id, ep) {
  toast('Running ' + ep + '...');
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
  }).slice().sort((a, b) => String(a.name || '').localeCompare(String(b.name || ''), undefined, { numeric: true, sensitivity: 'base' }));

  const engineDock = engCounts.size > 1 ? `
    <div class="tx-group-dock">
      <button type="button" class="tx-cat-chip ${NET_UI.tunEngine === 'all' ? 'active' : ''}" onclick="NET_UI.tunEngine='all'; patchTunnelsLiveDOM();">
        <span><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg></span></span><span>${isFa() ? 'همه موتورها' : 'All Engines'}</span><span class="tx-cat-cnt">${all.length}</span>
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
        ['connected', `<span class="tx-vi is-ok" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="5" fill="currentColor" stroke="none"/></svg></span> ${t('connected')} (${cntConn})`],
        ['down', `<span class="tx-vi is-err" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="5" fill="currentColor" stroke="none"/></svg></span> ${t('down')} (${cntDown})`],
        ['stopped', `<span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/></svg></span> ${t('stopped')} (${cntStop})`],
        ['smart', `<span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m12 3-1.9 5.8a2 2 0 0 1-1.3 1.3L3 12l5.8 1.9a2 2 0 0 1 1.3 1.3L12 21l1.9-5.8a2 2 0 0 1 1.3-1.3L21 12l-5.8-1.9a2 2 0 0 1-1.3-1.3Z"/></svg></span> Smart (${cntSmart})`]
      ].map(([id, lbl]) => `<button type="button" class="tx-chip ${NET_UI.tunFilter === id ? 'active' : ''}" onclick="NET_UI.tunFilter='${id}'; patchTunnelsLiveDOM();">${lbl}</button>`).join('')}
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
      <div class="tx-grid-2 ${items.length === 1 ? 'is-single' : ''}">${items.map(tu => renderTunnelCard(tu)).join('')}</div>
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
    Array.from(byIr.values())
      .sort((a, b) => String(a.title || '').localeCompare(String(b.title || ''), undefined, { numeric: true, sensitivity: 'base' }))
      .forEach(g => {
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
        icon: flagSVG((srv && srv.country_code) || ''),
        sub: (srv && (srv.ipv4 || srv.host)) || tu.foreign_host || '',
        items: []
      });
      byFr.get(key).items.push(tu);
    });
    Array.from(byFr.values())
      .sort((a, b) => String(a.title || '').localeCompare(String(b.title || ''), undefined, { numeric: true, sensitivity: 'base' }))
      .forEach(g => {
        bodyHtml += renderTunGroup(g.title, g.icon, g.sub, '#0284c7', g.items);
      });
  } else if (NET_UI.tunGroupBy === 'engine') {
    const byEng = new Map();
    list.forEach(tu => {
      const e = String(tu.engine || 'backhaul').toLowerCase();
      if (!byEng.has(e)) byEng.set(e, []);
      byEng.get(e).push(tu);
    });
    Array.from(byEng.entries())
      .sort(([a], [b]) => a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' }))
      .forEach(([eng, items]) => {
        bodyHtml += renderTunGroup(eng.toUpperCase(), '', '', engBadgeColor(eng), items);
      });
  } else {
    bodyHtml = `<div class="tx-grid-2">${list.map(tu => renderTunnelCard(tu)).join('')}</div>`;
  }

  return engineDock + statusChips + bodyHtml;
}

window.patchTunnelsLiveDOM = function (liveOnly) {
  const host = $('tx-tun-body');
  if (!host) return false;
  if ($('tx-tun-live-ts') && TX.lastTunPingAt) {
    const dt = new Date(TX.lastTunPingAt);
    const ts = dt.toTimeString().slice(0, 8);
    $('tx-tun-live-ts').innerHTML = `<span class="tx-dot ok pulse"></span>LIVE · <span class="mono">${ts}</span>`;
  }
  if (liveOnly) {
    const cards = host.querySelectorAll('.tx-tun-card[data-tid]');
    if (cards.length > 0 && NET_UI.tunFilter === 'all') {
      cards.forEach(card => {
        const tid = card.dataset.tid;
        const tu = (TX.tunnels || []).find(x => String(x.id) === tid);
        if (!tu) return;
        const lp = TX.tunPings[tid] || null;
        const isAct = tu.status === 'active';
        const hasLive = !!(lp && typeof lp.connected === 'boolean');
        const conn = isAct && (hasLive ? !!lp.connected : true);
        const rxTxt = (lp && lp.rx_rate) ? lp.rx_rate : (lp && lp.rx_bps ? fmtBytes(lp.rx_bps) + '/s' : '0 B/s');
        const txTxt = (lp && lp.tx_rate) ? lp.tx_rate : (lp && lp.tx_bps ? fmtBytes(lp.tx_bps) + '/s' : '0 B/s');
        const stLbl = !isAct ? String(tu.status || 'STOPPED').toUpperCase() : (hasLive ? (conn ? 'CONNECTED' : 'DOWN') : (isFa() ? 'بررسی...' : 'CHECKING'));

        const elDot = card.querySelector('[data-f="dot"]');
        if (elDot) elDot.className = 'tx-dot ' + (isAct ? (conn ? 'ok pulse' : 'bad') : '');
        const elSt = card.querySelector('[data-f="st"]');
        if (elSt) {
          elSt.className = 'tx-pill ' + (isAct ? (hasLive ? (conn ? 'ok' : 'bad') : 'warn') : '') + ' mono';
          elSt.textContent = stLbl;
          elSt.title = (lp && lp.conn_detail) || '';
        }
        const elPing = card.querySelector('[data-f="ping"]');
        if (elPing) {
          elPing.textContent = (lp && lp.ping_ms) || '—';
          elPing.style.color = conn ? 'var(--ok)' : 'var(--bad)';
        }
        const elRx = card.querySelector('[data-f="rx"]');
        if (elRx) elRx.textContent = '↓ ' + rxTxt;
        const elTx = card.querySelector('[data-f="tx"]');
        if (elTx) elTx.textContent = '↑ ' + txTxt;
        const elTot = card.querySelector('[data-f="tot"]');
        if (elTot) elTot.textContent = (lp && lp.total_traffic) || '0 B';
        const elUp = card.querySelector('[data-f="up"]');
        if (elUp) elUp.textContent = (lp && lp.uptime) || '—';
      });
      return true;
    }
  }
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
        <button type="button" class="tx-btn sm ok" onclick="openHealerDrawer()">${ic('shield', 13)}<span>${isFa() ? (c.telegram_alert !== false ? 'هشدار تانل: فعال' : 'هشدار تانل: خاموش') : (c.telegram_alert !== false ? 'Alerts: ON' : 'Alerts: OFF')}</span></button>
        <span class="tx-live-pulse" id="tx-tun-live-ts"><span class="tx-dot ok pulse"></span>LIVE</span>
        <button type="button" class="tx-btn sm" onclick="openEdgeScanModalUI()" title="Cloudflare / Arvan Clean IP Scanner"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg></span> Clean IP</button>
        <button type="button" class="tx-btn sm" id="btn-rebuild-all-tuns" onclick="rebuildAllTunnelsStable()" title="${isFa() ? 'پاکسازی sysctlهای قدیمی و بازسازی همه تانل‌های فعال با معماری پایدار جدید' : 'Clean legacy sysctls and rebuild all active tunnels with stable settings'}">${ic('rotate', 13)}<span>${isFa() ? 'بازسازی همه' : 'Rebuild All'}</span></button>
        <button type="button" class="tx-btn sm ok" onclick="openTunnelModal(0, 'smart')">${ic('spark', 13)}<span>Smart Tunnel</span></button>
        <button type="button" class="tx-btn sm pri" onclick="openTunnelModal(0, 'manual')">${ic('plus', 13)}<span>${isFa() ? 'تانل جدید' : 'New Tunnel'}</span></button>
      </div>
    </div>

    <div id="tx-tun-confirm-banner" class="tx-banner ${NET_UI.tunConfirm ? '' : 'hidden'}">
      <span id="tx-tun-confirm-msg" style="font-size:0.8rem; font-weight:700;"></span>
      <button type="button" class="tx-btn sm ok" onclick="confirmTunnelEdit()"><span class="tx-vi is-ok" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg></span> ${isFa() ? 'تایید تغییرات' : 'Confirm Keep'}</button>
    </div>

    <div class="tx-between" style="margin-bottom:12px; flex-wrap:wrap; gap:10px;">
      <div class="tx-row" style="gap:8px;">
        <input id="tx-tun-search" class="tx-inp" style="width:230px; padding:6px 11px;" value="${esc(NET_UI.tunQuery)}" placeholder="${esc(t('search'))}" oninput="NET_UI.tunQuery=this.value; patchTunnelsLiveDOM();">
        <select class="tx-sel" style="width:auto; padding:6px 11px;" onchange="NET_UI.tunGroupBy=this.value; ls.set('mc_test_tun_grpby_v2', this.value); patchTunnelsLiveDOM(false);">
          <option value="flat" ${NET_UI.tunGroupBy === 'flat' ? 'selected' : ''}>${isFa() ? 'نمایش مستقیم تانل‌ها (پیشنهادی)' : 'Direct Grid (Default)'}</option>
          <option value="iran" ${NET_UI.tunGroupBy === 'iran' ? 'selected' : ''}>${isFa() ? 'دسته‌بندی: سرور ایران' : 'Group: By Iran Node'}</option>
          <option value="foreign" ${NET_UI.tunGroupBy === 'foreign' ? 'selected' : ''}>${isFa() ? 'دسته‌بندی: سرور خارج' : 'Group: By Foreign Node'}</option>
          <option value="engine" ${NET_UI.tunGroupBy === 'engine' ? 'selected' : ''}>${isFa() ? 'دسته‌بندی: موتور تانل' : 'Group: By Engine'}</option>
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
  const trLow = String(tr || '').toLowerCase();
  const canRot = (eng === 'mpulse' ? !['pulse-l3', 'pulse-ipip', 'pulse-icmp'].includes(trLow) : (eng === 'wattun' ? trLow !== 'icmp' : ['backhaul', 'rathole', 'paqet', 'vxlan'].includes(eng))) || (['gre', 'ipip'].includes(eng) && ex.kernel_encap === 'fou');
  const irSrv = TX.servers.find(x => +x.id === +tu.iran_server_id);
  const frSrv = TX.servers.find(x => +x.id === +tu.foreign_server_id);
  const rxTxt = (lp && lp.rx_rate) ? lp.rx_rate : (lp && lp.rx_bps ? fmtBytes(lp.rx_bps) + '/s' : '0 B/s');
  const txTxt = (lp && lp.tx_rate) ? lp.tx_rate : (lp && lp.tx_bps ? fmtBytes(lp.tx_bps) + '/s' : '0 B/s');
  const stLbl = !isAct ? String(tu.status || 'STOPPED').toUpperCase() : (hasLive ? (conn ? 'CONNECTED' : 'DOWN') : (isFa() ? 'بررسی...' : 'CHECKING'));

  const ePair = engBadgePair(eng, tr, ex);
  const pillInfo = txEngPillInfo(eng, tr, ipm, ex);
  return `<div class="tx-tun-card" data-tid="${tu.id}" style="--stripe-d:${ePair[0]};--stripe-l:${ePair[1]};">
    <div class="tx-between">
      <div class="tx-row" style="gap:7px;">
        <span class="tx-dot ${isAct ? (conn ? 'ok pulse' : 'bad') : ''}" data-f="dot"></span>
        <strong style="font-size:0.95rem;">${esc(tu.name)}</strong>
        <span class="tx-pill tx-tun-eng-pill mono" style="--tc-d:${ePair[0]};--tc-l:${ePair[1]};" title="${esc(pillInfo.title)}">${esc(pillInfo.text)}</span>
        ${isSmart ? `<span class="tx-pill ${pol && !pol.enabled ? '' : 'purple'}" style="cursor:pointer;" onclick="toggleSmartFailover(${tu.id})" title="Toggle Smart Auto-Failover"><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m12 3-1.9 5.8a2 2 0 0 1-1.3 1.3L3 12l5.8 1.9a2 2 0 0 1 1.3 1.3L12 21l1.9-5.8a2 2 0 0 1 1.3-1.3L21 12l-5.8-1.9a2 2 0 0 1-1.3-1.3Z"/></svg></span> SMART${pol && !pol.enabled ? '·OFF' : ''}</span>` : ''}
      </div>
      <span class="tx-pill ${isAct ? (hasLive ? (conn ? 'ok' : 'bad') : 'warn') : ''} mono" data-f="st" title="${esc((lp && lp.conn_detail) || '')}">${esc(stLbl)}</span>
    </div>

    <div class="tx-between" style="font-size:0.78rem; color:var(--text-2);">
      <span style="display:inline-flex;align-items:center;gap:5px;flex-wrap:wrap;">${flagSVG((irSrv && irSrv.country_code) || 'IR')} <span>${esc(tu.iran_name || ('#' + tu.iran_server_id))}</span> <span style="opacity:.6;">⇄</span> ${flagSVG((frSrv && frSrv.country_code) || '')} <span>${esc(tu.foreign_name || ('#' + tu.foreign_server_id))}</span></span>
      <span class="mono" style="color:var(--accent);">Ctrl :${tu.tunnel_port || '—'}</span>
    </div>

    <div class="tx-tun-metrics">
      <div><div class="tx-tm-lbl">RTT / Ping</div><div class="tx-tm-val" data-f="ping" style="color:${conn ? 'var(--ok)' : 'var(--bad)'};">${esc((lp && lp.ping_ms) || '—')}</div></div>
      <div><div class="tx-tm-lbl">RX / TX</div><div class="tx-tm-rxtx"><span data-f="rx" style="color:var(--ok);">↓ ${esc(rxTxt)}</span><span data-f="tx" style="color:var(--accent);">↑ ${esc(txTxt)}</span></div></div>
      <div><div class="tx-tm-lbl">Total</div><div class="tx-tm-val" data-f="tot">${esc((lp && lp.total_traffic) || '0 B')}</div></div>
      <div><div class="tx-tm-lbl">Uptime</div><div class="tx-tm-val" data-f="up">${esc((lp && lp.uptime) || '—')}</div></div>
    </div>

    <div class="tx-between" style="font-size:0.73rem; color:var(--muted); min-height:20px;">
      <span class="mono" style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">Ports: ${esc(tu.ports || '—')}</span>
      ${tu.lb_mode && tu.lb_mode !== 'none' ? `<span class="tx-pill">LB: ${esc(tu.lb_mode)}</span>` : ''}
    </div>

    <div class="tx-tun-actions">
      <button type="button" class="tx-btn xs ok" onclick="tunnelAction(${tu.id},'restart')">↻ ${isFa() ? 'ریستارت' : 'Restart'}</button>
      <button type="button" class="tx-btn xs ${isAct ? 'warn' : 'pri'}" onclick="tunnelAction(${tu.id},'${isAct ? 'stop' : 'start'}')">${isAct ? '■ ' + (isFa() ? 'توقف' : 'Stop') : '' + (isFa() ? 'شروع' : 'Start')}</button>
      ${canRot ? `<button type="button" class="tx-btn xs purple" onclick="rotateTunnelPort(${tu.id})" title="Rotate Port Now"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="16 3 21 3 21 8"/><line x1="4" y1="20" x2="21" y2="3"/><polyline points="21 16 21 21 16 21"/><line x1="15" y1="15" x2="21" y2="21"/></svg></span> ${isFa() ? 'چرخش پورت' : 'Rotate'}</button>` : ''}
      <button type="button" class="tx-btn xs" onclick="tunnelSpeedtest(${tu.id})"><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg></span> Speed</button>
      <button type="button" class="tx-btn xs" data-tname="${esc(tu.name)}" onclick="tunnelLogs(${tu.id}, this.dataset.tname)"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg></span> Logs</button>
      ${['gre', 'ip6gre', 'ipip', 'vxlan'].includes(eng) ? `<button type="button" class="tx-btn xs" onclick="tunnelPMTU(${tu.id})">PMTU</button>` : ''}
      ${['gre', 'ip6gre', 'ipip'].includes(eng) ? `<button type="button" class="tx-btn xs" onclick="tunnelMikrotik(${tu.id})">MikroTik</button>` : ''}
      <button type="button" class="tx-btn xs" onclick="resetTunnelTraffic(${tu.id})" title="Reset Traffic">0B</button>
      <button type="button" class="tx-btn xs sky" onclick="openTunnelInfoModal(${tu.id})" title="${isFa() ? 'مشخصات کامل تانل' : 'Full Tunnel Info'}">ℹ ${isFa() ? 'اینفو' : 'Info'}</button>
      <button type="button" class="tx-btn xs pri" onclick="openTunnelModal(${tu.id})"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.83 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/></svg></span> ${esc(t('edit'))}</button>
      <button type="button" class="tx-btn xs bad" data-tname="${esc(tu.name)}" onclick="deleteTunnel(${tu.id}, this.dataset.tname)"><span class="tx-vi is-err" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></span></button>
    </div>
  </div>`;
}

/* ── Helpers: Creation Time, Relative Age & IP Mode Labels ── */
function fmtTunCreatedAt(ts) {
  const n = Number(ts) || 0;
  if (n <= 0) return { abs: isFa() ? 'نامشخص' : 'Unknown', rel: '' };
  const ms = n > 1e12 ? n : n * 1000;
  const d = new Date(ms);
  if (isNaN(d.getTime())) return { abs: isFa() ? 'نامشخص' : 'Unknown', rel: '' };
  let abs = '';
  try {
    abs = d.toLocaleString(isFa() ? 'fa-IR' : 'en-GB', {
      year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', hour12: false
    });
  } catch (e) {
    abs = d.toISOString().replace('T', ' ').slice(0, 16);
  }
  const diffSec = Math.max(0, Math.floor((Date.now() - ms) / 1000));
  let rel = '';
  if (diffSec < 60) rel = isFa() ? 'همین الان' : 'just now';
  else if (diffSec < 3600) {
    const m = Math.floor(diffSec / 60);
    rel = isFa() ? `${m} دقیقه پیش` : `${m}m ago`;
  } else if (diffSec < 86400) {
    const h = Math.floor(diffSec / 3600);
    const m = Math.floor((diffSec % 3600) / 60);
    rel = isFa() ? `${h} ساعت${m ? ' و ' + m + ' دقیقه' : ''} پیش` : `${h}h ${m}m ago`;
  } else {
    const days = Math.floor(diffSec / 86400);
    const h = Math.floor((diffSec % 86400) / 3600);
    rel = isFa() ? `${days} روز${h ? ' و ' + h + ' ساعت' : ''} پیش` : `${days}d ${h}h ago`;
  }
  return { abs, rel };
}

function fmtTunIPModeInfo(eng, ipm) {
  const e = String(eng || '').toLowerCase();
  const m = String(ipm || '').toLowerCase();
  if (e === 'ip6gre' && m !== '6to4') {
    return { badge: 'IPv6 ⇄ IPv6', desc: isFa() ? 'IPv6 خالص (بستر IPv6)' : 'Pure IPv6 (IPv6 carrier)' };
  }
  switch (m) {
    case 'v6':
    case '6to6':
      return { badge: 'IPv6 ⇄ IPv6', desc: isFa() ? 'هر دو سمت IPv6' : 'IPv6 on both sides' };
    case 'v64':
      return { badge: 'IPv6 → IPv4', desc: isFa() ? 'ورودی ایران IPv6 · مقصد خارج IPv4' : 'Iran IPv6 → Foreign IPv4' };
    case 'v46':
      return { badge: 'IPv4 → IPv6', desc: isFa() ? 'ورودی ایران IPv4 · مقصد خارج IPv6' : 'Iran IPv4 → Foreign IPv6' };
    case '6to4':
      return { badge: '6to4 (IP6 over IPv4)', desc: isFa() ? 'تونل IPv6 روی بستر IPv4 (SIT)' : 'IPv6-over-IPv4 SIT underlay' };
    case 'dual':
      return { badge: 'Dual-Stack (v4 + v6)', desc: isFa() ? 'دوپشته هم‌زمان IPv4 و IPv6' : 'Simultaneous IPv4 & IPv6' };
    default:
      return { badge: 'IPv4 ⇄ IPv4', desc: isFa() ? 'IPv4 مستقیم' : 'Direct IPv4' };
  }
}

function openTunnelInfoModal(id) {
  const tu = (TX.tunnels || []).find(x => +x.id === +id);
  if (!tu) return;
  const eng = String(tu.engine || 'backhaul').toLowerCase();
  const [rawTr, rawIpm] = String(tu.transport || '').split('@');
  const tr = (rawTr || (['gre', 'ip6gre', 'ipip', 'vxlan'].includes(eng) ? 'raw' : 'tcp')).toUpperCase();
  const ipInfo = fmtTunIPModeInfo(eng, rawIpm);
  const lp = TX.tunPings[String(tu.id)] || null;
  const isAct = tu.status === 'active';
  const hasLive = !!(lp && typeof lp.connected === 'boolean');
  const conn = isAct && (hasLive ? !!lp.connected : true);
  let ex = {};
  try { ex = tu.extra_json ? JSON.parse(tu.extra_json) : {}; } catch (e) {}

  const irSrv = TX.servers.find(x => +x.id === +tu.iran_server_id);
  const frSrv = TX.servers.find(x => +x.id === +tu.foreign_server_id);
  const isKernel = ['gre', 'ip6gre', 'ipip', 'vxlan'].includes(eng);
  const rawTrLow = String(rawTr || '').toLowerCase();
  const canRot = (eng === 'mpulse' ? !['pulse-l3', 'pulse-ipip', 'pulse-icmp'].includes(rawTrLow) : (eng === 'wattun' ? rawTrLow !== 'icmp' : ['backhaul', 'rathole', 'paqet', 'vxlan'].includes(eng))) || (['gre', 'ipip'].includes(eng) && ex.kernel_encap === 'fou');
  const created = fmtTunCreatedAt(tu.created_at);
  const unitName = `mcontrol-tun-${tu.id}.service`;
  const ifName = isKernel ? `mctun${tu.id}` : '';
  const portItems = String(tu.ports || '').split(',').map(s => s.trim()).filter(Boolean);
  const rxTxt = (lp && lp.rx_rate) ? lp.rx_rate : (lp && lp.rx_bps ? fmtBytes(lp.rx_bps) + '/s' : '0 B/s');
  const txTxt = (lp && lp.tx_rate) ? lp.tx_rate : (lp && lp.tx_bps ? fmtBytes(lp.tx_bps) + '/s' : '0 B/s');
  const irIP = ex.iran_ip_override || (irSrv && (irSrv.ipv4 || irSrv.host)) || tu.iran_host || '—';
  const frIP = ex.foreign_ip_override || (frSrv && (frSrv.ipv4 || frSrv.host)) || tu.foreign_host || '—';
  const irV6 = (irSrv && irSrv.ipv6 && irSrv.ipv6 !== 'N/A') ? irSrv.ipv6 : (tu.iran_ipv6 || '');
  const frV6 = (frSrv && frSrv.ipv6 && frSrv.ipv6 !== 'N/A') ? frSrv.ipv6 : (tu.foreign_ipv6 || '');
  const tokStr = String(tu.token || '');
  const tokMask = tokStr ? (tokStr.length > 8 ? tokStr.slice(0, 4) + '••••' + tokStr.slice(-4) : '••••••••') : '—';
  const stBadge = !isAct ? `<span class="tx-pill">${esc(String(tu.status || 'STOPPED').toUpperCase())}</span>`
    : `<span class="tx-pill ${hasLive ? (conn ? 'ok' : 'bad') : 'warn'}">${hasLive ? (conn ? 'CONNECTED' : 'DOWN') : (isFa() ? 'در حال بررسی' : 'CHECKING')}</span>`;

  const extraRows = [];
  if (ex.preset) extraRows.push([isFa() ? 'پروفایل عملکرد' : 'Preset', `<span class="tx-pill sky mono">${esc(ex.preset)}</span>`]);
  if (ex.sni) extraRows.push(['SNI', `<span class="mono">${esc(ex.sni)}</span>`]);
  if (ex.utls_fingerprint) extraRows.push(['uTLS Fingerprint', `<span class="mono">${esc(ex.utls_fingerprint)}</span>`]);
  if (ex.tls_fragment === true) extraRows.push(['TLS Fragment', `<span class="tx-pill ok">ON</span>`]);
  if (ex.edge_ip) extraRows.push(['Edge IP', `<span class="mono">${esc(ex.edge_ip)}</span>`]);
  if (ex.xhttp_path) extraRows.push(['XHTTP Path / Mode', `<span class="mono">${esc(ex.xhttp_path)} (${esc(ex.xhttp_mode || 'auto')})</span>`]);
  if (ex.reality_dest) extraRows.push(['Reality Dest', `<span class="mono">${esc(ex.reality_dest)}</span>`]);
  if (ex.kcp_mode) extraRows.push(['KCP Mode / Crypt', `<span class="mono">${esc(ex.kcp_mode)} / ${esc(ex.kcp_crypt || 'aes')}</span>`]);
  if (ex.mtu) extraRows.push(['MTU', `<span class="mono">${esc(ex.mtu)} bytes</span>`]);
  if (ex.kernel_encap) extraRows.push([isFa() ? 'کپسوله‌سازی' : 'Encapsulation', `<span class="mono">${esc(String(ex.kernel_encap).toUpperCase())}</span>`]);
  if (ex.kernel_ipsec) extraRows.push(['IPsec', `<span class="tx-pill purple mono">${esc(ex.kernel_ipsec)}</span>`]);
  if (ex.rate_limit_mbps) extraRows.push([isFa() ? 'محدودیت سرعت' : 'Rate Limit', `<span class="mono">${esc(ex.rate_limit_mbps)} Mbps</span>`]);
  if (ex.port_hop_range) extraRows.push(['Port Hopping', `<span class="mono">${esc(ex.port_hop_range)} (${ex.port_hop_interval || 30}s)</span>`]);
  if (tu.lb_mode && tu.lb_mode !== 'none') extraRows.push([isFa() ? 'توزیع بار (LB)' : 'Load Balance', `<span class="mono">${esc(tu.lb_mode)}</span>`]);
  if (tu.vip_targets) extraRows.push(['VIP Targets', `<span class="mono">${esc(tu.vip_targets)}</span>`]);
  if (eng === 'mpulse') {
    extraRows.push(['MPulse Engine', `<span class="tx-pill sky mono">MControl Native · Auto 8-vIP</span>`]);
    if (ex.preset) extraRows.push(['Profile', `<span class="mono">${esc(ex.preset)}</span>`]);
  }

  const body = `
    <div class="tx-between" style="margin-bottom:12px; flex-wrap:wrap; gap:8px;">
      <div class="tx-row" style="gap:7px;">
        <span class="tx-pill mono">#${tu.id}</span>
        <strong style="font-size:1rem;">${esc(tu.name)}</strong>
        ${stBadge}
        ${ex.smart_tunnel ? '<span class="tx-pill purple"><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m12 3-1.9 5.8a2 2 0 0 1-1.3 1.3L3 12l5.8 1.9a2 2 0 0 1 1.3 1.3L12 21l1.9-5.8a2 2 0 0 1 1.3-1.3L21 12l-5.8-1.9a2 2 0 0 1-1.3-1.3Z"/></svg></span> SMART</span>' : ''}
      </div>
      <span class="mono" style="font-size:0.74rem; color:var(--muted); cursor:pointer;" onclick="copyText('${esc(unitName)}','Unit')" title="${isFa() ? 'کپی نام سرویس' : 'Copy systemd unit'}">${esc(unitName)}</span>
    </div>

    <div class="tx-info-sec">
      <div class="tx-info-sec-h"><span>${isFa() ? 'مشخصات پایه و زمان ساخت' : 'Identity & Creation Time'}</span></div>
      <div class="tx-info-grid">
        <div class="tx-info-kv">
          <div class="tx-info-k">${isFa() ? 'زمان ساخت تانل' : 'Created At'}</div>
          <div class="tx-info-v"><span class="mono">${esc(created.abs)}</span>${created.rel ? `<span class="tx-pill">${esc(created.rel)}</span>` : ''}</div>
        </div>
        <div class="tx-info-kv">
          <div class="tx-info-k">${isFa() ? 'آپتایم سرویس' : 'Service Uptime'}</div>
          <div class="tx-info-v"><span class="mono" style="color:var(--ok);">${esc((lp && lp.uptime) || '—')}</span>${lp && lp.conn_detail ? `<span style="font-size:0.71rem;color:var(--muted);">(${esc(lp.conn_detail)})</span>` : ''}</div>
        </div>
        <div class="tx-info-kv">
          <div class="tx-info-k">${isFa() ? 'نوع تانل (موتور و پروتکل)' : 'Tunnel Type (Engine & Transport)'}</div>
          <div class="tx-info-v"><span class="tx-pill sky mono">${esc(eng.toUpperCase())}</span><span class="tx-pill mono">${esc(tr)}</span><span style="font-size:0.71rem;color:var(--muted);">${esc(tu.forwarder || 'internal')}</span></div>
        </div>
        <div class="tx-info-kv">
          <div class="tx-info-k">${isFa() ? 'نوع آیپی (IP Mode)' : 'IP Stack / Mode'}</div>
          <div class="tx-info-v"><span class="tx-pill ok mono">${esc(ipInfo.badge)}</span><span style="font-size:0.71rem;color:var(--muted);">${esc(ipInfo.desc)}</span></div>
        </div>
      </div>
    </div>

    <div class="tx-info-sec">
      <div class="tx-info-sec-h"><span>${isFa() ? 'پورت‌ها و دسترسی' : 'Ports & Control Channel'}</span></div>
      <div class="tx-info-grid">
        <div class="tx-info-kv">
          <div class="tx-info-k">${isFa() ? 'پورت خود تانل (Control Port)' : 'Tunnel Control Port'}</div>
          <div class="tx-info-v">
            ${tu.tunnel_port ? `<span class="tx-pill sky mono" style="cursor:pointer;" onclick="copyText('${tu.tunnel_port}','Control Port')">:${tu.tunnel_port}</span>` : `<span style="color:var(--muted);">${isFa() ? 'ندارد (تانل لایه ۳ کرنل)' : 'N/A (Kernel L3)'}</span>`}
          </div>
        </div>
        <div class="tx-info-kv">
          <div class="tx-info-k">${isFa() ? 'توکن احراز هویت تانل' : 'Tunnel Token'}</div>
          <div class="tx-info-v">
            <span class="mono" id="ti-tok-val" data-raw="${esc(tokStr)}" data-shown="0">${esc(tokMask)}</span>
            ${tokStr ? `<button type="button" class="tx-btn xs" onclick="const el=$('ti-tok-val');const s=el.dataset.shown==='1';el.textContent=s?'${esc(tokMask)}':el.dataset.raw;el.dataset.shown=s?'0':'1';"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg></span></button><button type="button" class="tx-btn xs" onclick="copyText($('ti-tok-val').dataset.raw,'Token')"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg></span></button>` : ''}
          </div>
        </div>
        <div class="tx-info-kv full">
          <div class="tx-between">
            <span class="tx-info-k">${isFa() ? `پورت‌های فورواردشده (${portItems.length} پورت)` : `Forwarded Ports (${portItems.length})`}</span>
            ${tu.ports ? `<button type="button" class="tx-btn xs" onclick="copyText('${esc(tu.ports)}','Ports')"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg></span> ${isFa() ? 'کپی همه' : 'Copy All'}</button>` : ''}
          </div>
          <div class="tx-port-chips">
            ${portItems.map(p => `<span class="tx-port-chip">${esc(p)}</span>`).join('') || '<span style="color:var(--muted);">—</span>'}
          </div>
        </div>
      </div>
    </div>

    <div class="tx-info-sec">
      <div class="tx-info-sec-h"><span>${isFa() ? 'مسیر سرورها و آدرس‌های آیپی' : 'Route & Server Endpoints'}</span></div>
      <div class="tx-info-grid">
        <div class="tx-info-kv">
          <div class="tx-info-k">${isFa() ? 'سرور ورودی (ایران)' : 'Entry Server (Iran)'}</div>
          <div class="tx-info-v">${flagSVG((irSrv && irSrv.country_code) || 'IR')} <span>${esc(tu.iran_name || ('#' + tu.iran_server_id))}</span></div>
          <div class="mono" style="font-size:0.72rem; color:var(--text-2); cursor:pointer;" onclick="copyText('${esc(irIP)}','Iran IP')">v4: ${esc(irIP)}${ex.iran_ip_override ? ' (override)' : ''}</div>
          ${irV6 ? `<div class="mono" style="font-size:0.69rem; color:var(--muted); cursor:pointer;" onclick="copyText('${esc(irV6)}','Iran IPv6')">v6: ${esc(irV6)}</div>` : ''}
        </div>
        <div class="tx-info-kv">
          <div class="tx-info-k">${isFa() ? 'سرور مقصد (خارج)' : 'Exit Server (Foreign)'}</div>
          <div class="tx-info-v">${flagSVG((frSrv && frSrv.country_code) || '')} <span>${esc(tu.foreign_name || ('#' + tu.foreign_server_id))}</span></div>
          <div class="mono" style="font-size:0.72rem; color:var(--text-2); cursor:pointer;" onclick="copyText('${esc(frIP)}','Foreign IP')">v4: ${esc(frIP)}${ex.foreign_ip_override ? ' (override)' : ''}</div>
          ${frV6 ? `<div class="mono" style="font-size:0.69rem; color:var(--muted); cursor:pointer;" onclick="copyText('${esc(frV6)}','Foreign IPv6')">v6: ${esc(frV6)}</div>` : ''}
        </div>
        ${isKernel ? `
          <div class="tx-info-kv">
            <div class="tx-info-k">${isFa() ? 'اینترفیس کرنل' : 'Kernel Interface'}</div>
            <div class="tx-info-v mono">${esc(ifName)}</div>
          </div>
          <div class="tx-info-kv">
            <div class="tx-info-k">${isFa() ? 'ساب‌نت داخلی تانل' : 'Inner Subnet'}</div>
            <div class="tx-info-v mono">${tu.subnet ? `${esc(tu.subnet)}.1 ⇄ ${esc(tu.subnet)}.2/30` : '—'}</div>
          </div>` : ''}
      </div>
    </div>

    <div class="tx-info-sec">
      <div class="tx-info-sec-h"><span>${isFa() ? 'تله‌متری و مصرف لحظه‌ای' : 'Live Telemetry & Traffic'}</span></div>
      <div class="tx-info-grid">
        <div class="tx-info-kv">
          <div class="tx-info-k">RTT / Ping</div>
          <div class="tx-info-v mono" style="color:${conn ? 'var(--ok)' : 'var(--bad)'};">${esc((lp && lp.ping_ms) || '—')}</div>
        </div>
        <div class="tx-info-kv">
          <div class="tx-info-k">${isFa() ? 'سرعت لحظه‌ای (RX / TX)' : 'Live Rate (RX / TX)'}</div>
          <div class="tx-info-v mono"><span style="color:var(--ok);">↓ ${esc(rxTxt)}</span> <span style="opacity:.45;">·</span> <span style="color:var(--accent);">↑ ${esc(txTxt)}</span></div>
        </div>
        <div class="tx-info-kv">
          <div class="tx-info-k">${isFa() ? 'حجم دریافت / ارسال' : 'Total RX / TX'}</div>
          <div class="tx-info-v mono">↓ ${esc((lp && lp.rx_total) || '0 B')} · ↑ ${esc((lp && lp.tx_total) || '0 B')}</div>
        </div>
        <div class="tx-info-kv">
          <div class="tx-info-k">${isFa() ? 'کل ترافیک مصرفی' : 'Combined Traffic'}</div>
          <div class="tx-info-v mono">${esc((lp && lp.total_traffic) || '0 B')}</div>
        </div>
      </div>
    </div>

    ${extraRows.length ? `
      <div class="tx-info-sec">
        <div class="tx-info-sec-h"><span>${isFa() ? 'تنظیمات تخصصی' : 'Advanced Parameters'}</span></div>
        <div class="tx-info-grid">
          ${extraRows.map(([k, v]) => `<div class="tx-info-kv"><div class="tx-info-k">${esc(k)}</div><div class="tx-info-v">${v}</div></div>`).join('')}
        </div>
      </div>` : ''}

    ${tu.last_error ? `<div class="tx-pill bad" style="width:100%; justify-content:flex-start; padding:8px 11px; border-radius:10px; white-space:normal;"><span class="tx-vi is-err" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></span> ${esc(tu.last_error)}</div>` : ''}
  `;

  const foot = `
    <div class="tx-row" style="gap:6px;">
      <button type="button" class="tx-btn sm ok" onclick="rebuildSingleTunnelUI(${tu.id}, ${canRot ? 'true' : 'false'})">↻ ${isFa() ? (canRot ? 'ریبیلد + تغییر پورت' : 'ریبیلد تانل') : (canRot ? 'Rebuild + Rotate Port' : 'Rebuild Tunnel')}</button>
      <button type="button" class="tx-btn sm" onclick="copyTunnelInfoSummary(${tu.id})"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg></span> ${isFa() ? 'کپی خلاصه' : 'Copy Summary'}</button>
      <button type="button" class="tx-btn sm" onclick="closeModal(); openTunnelModal(${tu.id})"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.83 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/></svg></span> ${esc(t('edit'))}</button>
    </div>
    <button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('close'))}</button>
  `;
  openModal((isFa() ? 'اطلاعات کامل تانل — ' : 'Tunnel Info — ') + tu.name, body, foot, 'lg');
}

function copyTunnelInfoSummary(id) {
  const tu = (TX.tunnels || []).find(x => +x.id === +id);
  if (!tu) return;
  const [rawTr, rawIpm] = String(tu.transport || '').split('@');
  const ipInfo = fmtTunIPModeInfo(tu.engine, rawIpm);
  const created = fmtTunCreatedAt(tu.created_at);
  const lp = TX.tunPings[String(tu.id)] || {};
  const lines = [
    `Tunnel: ${tu.name} (#${tu.id})`,
    `Engine: ${String(tu.engine || '').toUpperCase()} / ${(rawTr || 'raw').toUpperCase()}`,
    `IP Mode: ${ipInfo.badge}`,
    `Route: ${tu.iran_name || tu.iran_host} (${tu.iran_host || ''}) <-> ${tu.foreign_name || tu.foreign_host} (${tu.foreign_host || ''})`,
    `Control Port: ${tu.tunnel_port || 'N/A'}`,
    `Forwarded Ports: ${tu.ports || '—'}`,
    `Created: ${created.abs}${created.rel ? ' (' + created.rel + ')' : ''}`,
    `Ping / Traffic: ${lp.ping_ms || '—'} | ${lp.total_traffic || '0 B'} | Uptime: ${lp.uptime || '—'}`
  ];
  copyText(lines.join('\n'), isFa() ? 'خلاصه تانل' : 'Tunnel Summary');
}

async function rebuildSingleTunnelUI(id, rotatePort) {
  toast(isFa() ? 'در حال بازسازی تانل و تغییر پورت...' : 'Rebuilding tunnel...');
  const r = await api('api/tunnels/' + id + '/rebuild', 'POST', { rotate_port: !!rotatePort }, 90000);
  if (r && r.ok) {
    toast(r.rotated
      ? (isFa() ? `بازسازی شد · پورت کنترل: ${r.old_port} → ${r.new_port}` : `Rebuilt · Control port: ${r.old_port} → ${r.new_port}`)
      : (r.message || (isFa() ? 'تانل با موفقیت بازسازی شد' : 'Tunnel rebuilt')), 'ok');
    await fetchTunnels();
    await fetchTunnelLivePings(true);
    if ($('tx-modal')?.classList.contains('open')) openTunnelInfoModal(id);
  } else {
    toast((r && r.error) || 'Rebuild failed', 'bad');
  }
}

let _mcSeqRebuildRunning = false;
function rebuildAllTunnelsStable() {
  const targets = (TX.tunnels || [])
    .filter(tu => tu.status === 'active')
    .slice()
    .sort((a, b) => (+a.id || 0) - (+b.id || 0));
  if (!targets.length) {
    toast(isFa() ? 'هیچ تانل فعالی برای بازسازی وجود ندارد' : 'No active tunnels to rebuild', 'bad');
    return;
  }

  const rowsHtml = targets.map((tu, idx) => {
    const eng = String(tu.engine || '').toUpperCase();
    return `<div class="tx-rb-row" id="rb-row-${tu.id}">
      <div style="min-width:0;">
        <span class="mono" style="color:var(--muted); margin-inline-end:6px;">#${idx + 1}</span>
        <b>${esc(tu.name)}</b>
        <span class="tx-pill sky mono" style="margin-inline-start:5px;">${esc(eng)}</span>
        ${tu.tunnel_port ? `<span class="mono" style="font-size:0.71rem; color:var(--muted); margin-inline-start:5px;">:${tu.tunnel_port}</span>` : ''}
      </div>
      <span class="mono" id="rb-st-${tu.id}" style="font-size:0.74rem; color:var(--muted);">${isFa() ? 'در صف انتظار' : 'Pending'}</span>
    </div>`;
  }).join('');

  const body = `
    <div style="font-size:0.8rem; color:var(--text-2); margin-bottom:10px; line-height:1.6;">
      ${isFa()
        ? `تعداد <b>${targets.length} تانل فعال</b> به‌صورت <b>ترتیبی (دانه به دانه)</b> بازسازی می‌شوند، تنظیمات قدیمی sysctl پاکسازی شده و پورت کنترل هر تانل (در صورت پشتیبانی موتور) به یک پورت آزاد جدید تغییر پیدا می‌کند.`
        : `<b>${targets.length} active tunnel(s)</b> will be rebuilt <b>one by one in order</b> with legacy sysctls cleaned and each tunnel's control port rotated to a fresh free port.`}
    </div>
    <label class="tx-check-row" style="margin-bottom:10px;">
      <span><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="16 3 21 3 21 8"/><line x1="4" y1="20" x2="21" y2="3"/><polyline points="21 16 21 21 16 21"/><line x1="15" y1="15" x2="21" y2="21"/></svg></span> ${isFa() ? 'تغییر خودکار پورت کنترل هر تانل هنگام بازسازی' : 'Rotate each tunnel control port during rebuild'}</span>
      <input type="checkbox" id="rb-rot-chk" checked>
    </label>
    <div id="rb-prog-wrap" class="hidden" style="margin-bottom:8px;">
      <div class="tx-between" style="font-size:0.76rem; font-weight:800;">
        <span id="rb-prog-lbl">0 / ${targets.length}</span>
        <span id="rb-prog-pct" class="mono">0%</span>
      </div>
      <div class="upd-bar-wrap"><div id="rb-prog-bar" class="upd-bar-fill"></div></div>
    </div>
    <div class="tx-rb-list">${rowsHtml}</div>
  `;
  const foot = `
    <button type="button" class="tx-btn sm pri" id="rb-start-btn" onclick="runSequentialRebuildQueue()">↻ ${isFa() ? 'شروع بازسازی ترتیبی' : 'Start Sequential Rebuild'}</button>
    <button type="button" class="tx-btn sm" id="rb-close-btn" onclick="closeModal()">${esc(t('close'))}</button>
  `;
  openModal(isFa() ? 'بازسازی ترتیبی همه تانل‌ها + تغییر پورت' : 'Sequential Rebuild All + Port Rotation', body, foot, 'lg');
}

async function runSequentialRebuildQueue() {
  if (_mcSeqRebuildRunning) return;
  const targets = (TX.tunnels || [])
    .filter(tu => tu.status === 'active')
    .slice()
    .sort((a, b) => (+a.id || 0) - (+b.id || 0));
  if (!targets.length) return;

  _mcSeqRebuildRunning = true;
  const rotatePort = $('rb-rot-chk') ? !!$('rb-rot-chk').checked : true;
  if ($('rb-rot-chk')) $('rb-rot-chk').disabled = true;
  if ($('rb-start-btn')) $('rb-start-btn').disabled = true;
  $('rb-prog-wrap')?.classList.remove('hidden');

  let okCnt = 0, failCnt = 0;
  try {
    for (let i = 0; i < targets.length; i++) {
      const tu = targets[i];
      const row = $('rb-row-' + tu.id);
      const st = $('rb-st-' + tu.id);
      if (row) { row.classList.remove('is-ok', 'is-err'); row.classList.add('is-run'); row.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); }
      if (st) { st.style.color = 'var(--accent)'; st.textContent = isFa() ? 'در حال بازسازی...' : 'Rebuilding...'; }
      if ($('rb-prog-lbl')) $('rb-prog-lbl').textContent = `${i + 1} / ${targets.length} — ${tu.name}`;
      const pctStart = Math.round((i / targets.length) * 100);
      if ($('rb-prog-pct')) $('rb-prog-pct').textContent = pctStart + '%';
      if ($('rb-prog-bar')) $('rb-prog-bar').style.width = pctStart + '%';

      const r = await api('api/tunnels/' + tu.id + '/rebuild', 'POST', { rotate_port: rotatePort }, 90000);
      if (row) row.classList.remove('is-run');
      if (r && r.ok) {
        okCnt++;
        if (row) row.classList.add('is-ok');
        if (st) {
          st.style.color = 'var(--ok)';
          st.textContent = r.rotated
            ? `:${r.old_port} → :${r.new_port}`
            : (isFa() ? 'بازسازی شد' : 'Rebuilt');
        }
        if (r.new_port) tu.tunnel_port = r.new_port;
      } else {
        failCnt++;
        if (row) row.classList.add('is-err');
        if (st) {
          st.style.color = 'var(--bad)';
          st.textContent = '' + String((r && r.error) || 'Failed').slice(0, 60);
        }
      }
      const pctDone = Math.round(((i + 1) / targets.length) * 100);
      if ($('rb-prog-pct')) $('rb-prog-pct').textContent = pctDone + '%';
      if ($('rb-prog-bar')) $('rb-prog-bar').style.width = pctDone + '%';
    }

    if ($('rb-prog-lbl')) {
      $('rb-prog-lbl').textContent = isFa()
        ? `پایان یافت: ${okCnt} موفق${failCnt ? ` · ${failCnt} ناموفق` : ''}`
        : `Completed: ${okCnt} OK${failCnt ? ` · ${failCnt} failed` : ''}`;
    }
    toast(isFa() ? `بازسازی ترتیبی کامل شد (${okCnt}/${targets.length})` : `Sequential rebuild done (${okCnt}/${targets.length})`, failCnt ? 'bad' : 'ok');
    await fetchTunnels();
    await fetchTunnelLivePings(true);
  } finally {
    _mcSeqRebuildRunning = false;
    if ($('rb-rot-chk')) $('rb-rot-chk').disabled = false;
    if ($('rb-start-btn')) {
      $('rb-start-btn').disabled = false;
      $('rb-start-btn').textContent = isFa() ? '↻ اجرای مجدد' : '↻ Run Again';
    }
  }
}

async function tunnelAction(id, action) {
  toast('' + action + '...');
  const r = await api('api/tunnels/' + id + '/action', 'POST', { action }, 45000);
  toast((r && (r.message || r.error)) || 'Done', r && r.ok ? 'ok' : 'bad');
  await fetchTunnels();
  fetchTunnelLivePings();
}

async function rotateTunnelPort(id) {
  toast(isFa() ? 'در حال تغییر پورت کنترل تانل...' : 'Rotating control port...');
  const r = await api('api/tunnels/' + id + '/rotate-port', 'POST', {}, 60000);
  toast((r && (r.message || r.error)) || 'Rotated', r && r.ok ? 'ok' : 'bad');
  await fetchTunnels();
  fetchTunnelLivePings();
}

/* ── Reusable Prerequisite-Style Animated Progress Bar Controller ── */
function renderTxProgBox(prefix, initLabel) {
  return `<div class="tx-prog-box" id="${prefix}-box">
    <div class="tx-prog-head">
      <span class="tx-prog-lbl" id="${prefix}-lbl">${esc(initLabel || (isFa() ? 'در حال آماده‌سازی...' : 'Preparing...'))}</span>
      <span class="tx-pill sky mono" id="${prefix}-pct">0%</span>
    </div>
    <div class="tx-prog-track"><div class="tx-prog-fill is-busy" id="${prefix}-fill" style="width:4%;"></div></div>
  </div>`;
}

function startTxProgress(prefix, stages, stepMs = 260) {
  let pct = 4;
  let stopped = false;
  const apply = (p, lbl, state) => {
    const cl = Math.max(0, Math.min(100, Math.round(p)));
    const f = $(prefix + '-fill');
    const pc = $(prefix + '-pct');
    const lb = $(prefix + '-lbl');
    if (f) {
      f.style.width = cl + '%';
      f.classList.toggle('is-busy', !state);
      f.classList.toggle('is-ok', state === 'ok');
      f.classList.toggle('is-err', state === 'err');
    }
    if (pc) {
      pc.textContent = cl + '%';
      if (state === 'ok') pc.className = 'tx-pill ok mono';
      else if (state === 'err') pc.className = 'tx-pill bad mono';
      else pc.className = 'tx-pill sky mono';
    }
    if (lb && lbl) {
      lb.textContent = lbl;
      if (state === 'ok') lb.style.color = 'var(--ok)';
      else if (state === 'err') lb.style.color = 'var(--bad)';
      else lb.style.color = 'var(--accent)';
    }
  };
  apply(4, stages[0] ? stages[0][1] : '');
  const tmr = setInterval(() => {
    if (stopped) return;
    if (!$(prefix + '-fill')) { clearInterval(tmr); stopped = true; return; }
    // Smooth eased fill up to 94% while waiting for backend completion
    const inc = pct < 35 ? 3.2 : (pct < 70 ? 2.1 : (pct < 88 ? 1.1 : 0.45));
    pct = Math.min(94, pct + inc);
    let activeLbl = '';
    for (let i = 0; i < stages.length; i++) {
      if (pct >= stages[i][0]) activeLbl = stages[i][1];
    }
    apply(pct, activeLbl);
  }, stepMs);

  return {
    async finish(ok, finalLbl) {
      stopped = true;
      clearInterval(tmr);
      apply(100, finalLbl || (ok ? (isFa() ? 'تکمیل شد' : 'Completed') : (isFa() ? 'خطا در اجرا' : 'Failed')), ok ? 'ok' : 'err');
      await new Promise(res => setTimeout(res, 220));
    },
    cancel() {
      stopped = true;
      clearInterval(tmr);
    }
  };
}

function parseTunnelSpeedMetrics(raw) {
  const txt = String(raw || '');
  const mDl = txt.match(/Download[^:]*:\s*([0-9]+(?:\.[0-9]+)?)\s*Mbps/i);
  const mUl = txt.match(/Upload[^:]*:\s*([0-9]+(?:\.[0-9]+)?)\s*Mbps/i);
  const mTh = txt.match(/Throughput[^:]*:\s*([0-9]+(?:\.[0-9]+)?)\s*Mbps/i);
  const mRtt = txt.match(/RTT[^:]*:\s*([0-9]+(?:\.[0-9]+)?(?:\s*ms)?\s*\/\s*[0-9]+(?:\.[0-9]+)?(?:\s*ms)?(?:\s*\/\s*[0-9]+(?:\.[0-9]+)?(?:\s*ms)?)?)/i);
  return {
    dl: mDl ? Number(mDl[1]) : (mTh ? Number(mTh[1]) : null),
    ul: mUl ? Number(mUl[1]) : null,
    rtt: mRtt ? mRtt[1].trim() : ''
  };
}

async function tunnelSpeedtest(id) {
  const tu = (TX.tunnels || []).find(x => +x.id === +id);
  const tTitle = tu ? `${isFa() ? 'تست سرعت تانل — ' : 'Tunnel Speedtest — '}${tu.name}` : 'Tunnel Speedtest';
  const bodyHtml = `
    ${renderTxProgBox('ts-prog', isFa() ? 'اتصال به سرورها و بررسی پورت تست...' : 'Connecting to nodes & checking test port...')}
    <div id="ts-res-wrap"></div>`;
  const footHtml = `
    <button type="button" class="tx-btn sm pri" id="ts-retest-btn" disabled onclick="tunnelSpeedtest(${id})">↻ ${isFa() ? 'تست مجدد' : 'Run Again'}</button>
    <button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('close'))}</button>`;
  openModal(tTitle, bodyHtml, footHtml, 'lg');

  const prog = startTxProgress('ts-prog', isFa() ? [
    [0,  'اتصال به سرورهای ایران و خارج...'],
    [18, 'آماده‌سازی مسیر تست ایزوله داخل تانل...'],
    [35, 'سنجش پینگ (RTT) رفت‌وبرگشت...'],
    [52, 'در حال تست سرعت دانلود (خارج ← ایران · ۶ استریم)...'],
    [76, 'در حال تست سرعت آپلود (ایران ← خارج · ۴ استریم)...'],
    [90, 'جمع‌بندی و محاسبه نهایی نتایج...']
  ] : [
    [0,  'Connecting to Iran & Foreign nodes...'],
    [18, 'Preparing isolated in-tunnel test channel...'],
    [35, 'Measuring end-to-end RTT latency...'],
    [52, 'Testing Download speed (Foreign → Iran, 6 streams)...'],
    [76, 'Testing Upload speed (Iran → Foreign, 4 streams)...'],
    [90, 'Finalizing speedtest results...']
  ], 320);

  let r;
  try {
    r = await api('api/tunnels/' + id + '/speedtest', 'POST', {}, 65000);
  } catch (e) {
    r = { ok: false, error: e.message || 'Speedtest error' };
  }
  const ok = !!(r && r.ok);
  const rawOut = (r && (r.output || r.message || r.error)) || 'Done';
  await prog.finish(ok, ok
    ? (isFa() ? 'تست سرعت با موفقیت انجام شد' : 'Speedtest Completed')
    : (isFa() ? 'خطا در انجام تست سرعت' : 'Speedtest Failed'));

  if ($('ts-retest-btn')) $('ts-retest-btn').disabled = false;
  const wrap = $('ts-res-wrap');
  if (!wrap) return;

  const met = parseTunnelSpeedMetrics(rawOut);
  const tilesHtml = (met.dl !== null || met.ul !== null || met.rtt) ? `
    <div class="tx-spd-grid">
      <div class="tx-spd-tile" style="--tile-col:var(--ok);">
        <small>${isFa() ? 'سرعت دانلود (خارج ← ایران)' : 'Download (Foreign → Iran)'}</small>
        <strong style="color:var(--ok);">${met.dl !== null ? (met.dl.toFixed(1) + ' Mbps') : '—'}</strong>
      </div>
      <div class="tx-spd-tile" style="--tile-col:var(--accent);">
        <small>${isFa() ? 'سرعت آپلود (ایران ← خارج)' : 'Upload (Iran → Foreign)'}</small>
        <strong style="color:var(--accent);">${met.ul !== null ? (met.ul.toFixed(1) + ' Mbps') : '—'}</strong>
      </div>
      <div class="tx-spd-tile" style="--tile-col:var(--warn);">
        <small>${isFa() ? 'پینگ (Min / Avg)' : 'RTT (Min / Avg)'}</small>
        <strong>${esc(met.rtt || '—')}</strong>
      </div>
    </div>` : '';

  wrap.innerHTML = tilesHtml + `<pre class="tx-pre">${esc(rawOut)}</pre>`;
}

async function tunnelLogs(id, name) {
  openModal('Logs — ' + name, '<pre class="tx-pre">Loading logs...</pre>', '', 'lg');
  const r = await api('api/tunnels/' + id + '/action', 'POST', { action: 'logs' });
  if ($('md-body')) $('md-body').innerHTML = `<pre class="tx-pre">${esc((r && (r.output || r.error)) || 'No logs')}</pre>`;
}

async function tunnelPMTU(id) {
  toast('Probing Path MTU...');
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
  const pol = TX.smartPolicies && TX.smartPolicies[String(id)];
  const nextEnabled = pol ? !pol.enabled : true;
  const r = await api('api/tunnels/smart/autofailover', 'POST', { tunnel_id: id, enabled: nextEnabled });
  toast((r && (r.message || r.error)) || 'Toggled', r && r.ok ? 'ok' : 'bad');
  await fetchSmartPolicies();
  renderCurrentView();
}

async function deleteTunnel(id, name) {
  if (!confirm((isFa() ? 'حذف تانل ' : 'Delete tunnel ') + name + '?')) return;
  const r = await api('api/tunnels/' + id, 'DELETE', undefined, 45000);
  if (r && r.ok) {
    const hasW = Array.isArray(r.warnings) && r.warnings.length > 0;
    toast(hasW ? ('' + r.message) : 'Deleted', hasW ? 'bad' : 'ok');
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
  const [trCur, ipCur] = String(tu ? tu.transport : 'pulse-reality@v4').split('@');
  const engines = ['mpulse_direct', 'mpulse_gaming', 'mpulse_rev', 'mpulse_mux', 'wattun', 'backhaul', 'paqet', 'rathole'];
  if (tu && tu.engine) {
    const legEng = tu.engine === 'ip6gre' ? 'gre' : tu.engine;
    if (legEng !== 'mpulse' && !engines.includes(legEng)) engines.push(legEng);
  }
  const irOpts = ir.map(s => `<option value="${s.id}" ${tu && +tu.iran_server_id === +s.id ? 'selected' : ''}>${ccFlag(s.country_code)} ${esc(s.name)} (${esc(s.host)})</option>`).join('') || '<option value="0">No Iran node</option>';
  const frOpts = fr.map(s => `<option value="${s.id}" ${tu && +tu.foreign_server_id === +s.id ? 'selected' : ''}>${ccFlag(s.country_code)} ${esc(s.name)} (${esc(s.host)})</option>`).join('') || '<option value="0">No Foreign node</option>';

  const body = `
    <input type="hidden" id="tm-id" value="${id || 0}">
    ${!tu ? `
      <div class="tx-tabs" style="margin-bottom:12px;">
        <button type="button" class="tx-tab ${mode === 'manual' ? 'active' : ''}" onclick="openTunnelModal(0,'manual')"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z"/></svg></span> Manual</button>
        <button type="button" class="tx-tab ${mode === 'smart' ? 'active' : ''}" onclick="openTunnelModal(0,'smart')"><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m12 3-1.9 5.8a2 2 0 0 1-1.3 1.3L3 12l5.8 1.9a2 2 0 0 1 1.3 1.3L12 21l1.9-5.8a2 2 0 0 1 1.3-1.3L21 12l-5.8-1.9a2 2 0 0 1-1.3-1.3Z"/></svg></span> Smart Tunnel</button>
      </div>` : ''}

    <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
      <div class="tx-field"><label>${isFa() ? 'نام تانل' : 'Tunnel Name'}</label><input id="tm-name" class="tx-inp" value="${esc(tu ? tu.name : ('tun-' + Math.floor(1000 + Math.random() * 8999)))}"></div>
      <div class="tx-field"><label>${isFa() ? 'پورت کنترل' : 'Control Port'}</label>
        <div class="tx-row" style="flex-wrap:nowrap;">
          <input id="tm-cport" type="number" class="tx-inp mono" value="${tu ? (tu.tunnel_port || 24080) : Math.floor(20000 + Math.random() * 32000)}" oninput="scheduleTestPortCheck()">
          <button type="button" class="tx-btn sm" onclick="pickFreeControlPort()" title="Find Free Port"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="16 3 21 3 21 8"/><line x1="4" y1="20" x2="21" y2="3"/><polyline points="21 16 21 21 16 21"/><line x1="15" y1="15" x2="21" y2="21"/></svg></span></button>
        </div>
      </div>
    </div>

    <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
      <div class="tx-field"><label><svg class="flag-svg" style="width:18px;height:12px;vertical-align:-1px;border-radius:2px;" viewBox="0 0 30 20"><rect width="30" height="6.67" fill="#239f40"/><rect y="6.67" width="30" height="6.67" fill="#fff"/><rect y="13.33" width="30" height="6.67" fill="#da0000"/><circle cx="15" cy="10" r="2.2" fill="#da0000"/></svg> ${isFa() ? 'سرور ایران (ورودی)' : 'Iran Server (Entry)'}</label><select id="tm-ir" class="tx-sel" onchange="scheduleTestPortCheck()">${irOpts}</select></div>
      <div class="tx-field"><label><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg></span> ${isFa() ? 'سرور خارج (خروجی)' : 'Foreign Server (Exit)'}</label><select id="tm-fr" class="tx-sel">${frOpts}</select></div>
    </div>

    <div class="tx-field">
      <label>${isFa() ? 'پورت‌های فوروارد (با کاما جدا کنید)' : 'Forward Ports (comma-separated)'}</label>
      <div class="tx-row" style="flex-wrap:nowrap;">
        <input id="tm-ports" class="tx-inp mono" value="${esc(tu ? tu.ports : '443, 8443')}" placeholder="443, 2053, 8443" oninput="scheduleTestPortCheck()">
        <button type="button" class="tx-btn sm" onclick="checkTunnelPortConflict()"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg></span> ${isFa() ? 'بررسی پورت' : 'Check'}</button>
      </div>
      <div id="tm-port-warn" class="tx-row" style="margin-top:8px; gap:6px; flex-wrap:wrap;"></div>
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
            ${engines.map(e => {
              const curMpCat = (tu && tu.engine === 'mpulse') ? mpulseCatOf(trCur, ex) : '';
              const isCur = tu ? (tu.engine === e || (e === 'gre' && tu.engine === 'ip6gre') || (tu.engine === 'mpulse' && curMpCat === e)) : (e === 'mpulse_rev');
              const lbl = isFa()
                ? ({ mpulse_direct: 'پالس مستقیم (MPulse Direct)', mpulse_gaming: 'پالس گیمینگ (MPulse Gaming)', mpulse_rev: 'پالس ریورس (MPulse Reverse)', mpulse_mux: 'پالس ماکس (MPulse MUX)', wattun: 'WatTunnel' }[e] || e.toUpperCase())
                : ({ mpulse_direct: 'MPulse Direct', mpulse_gaming: 'MPulse Gaming', mpulse_rev: 'MPulse Reverse', mpulse_mux: 'MPulse MUX', wattun: 'WatTunnel' }[e] || e.toUpperCase());
              const sep = e === 'mpulse_mux' ? '<option disabled data-sep="1">──────────</option>' : '';
              return `<option value="${e}" ${isCur ? 'selected' : ''}>${lbl}</option>${sep}`;
            }).join('')}
          </select>
        </div>
        <div class="tx-field"><label>Transport</label><select id="tm-tr" class="tx-sel" data-cur="${esc(trCur || 'pulse-reality')}"></select></div>
        <div class="tx-field"><label>IP Mode</label>
          <select id="tm-ipm" class="tx-sel">
            ${['v4', 'v6', 'v64', 'v46', '6to4', '6to6'].map(m => `<option value="${m}" ${(ipCur || (tu && tu.engine === 'ip6gre' ? 'v6' : 'v4')) === m ? 'selected' : ''}>${m.toUpperCase()}</option>`).join('')}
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
        <label class="tx-check-row"><span>${isFa() ? 'فرگمنت TLS ضد DPI' : 'TLS Fragment (Anti-DPI)'}</span><input type="checkbox" id="tm-frag" ${ex.tls_fragment === true ? 'checked' : ''}></label>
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

      ${tu ? `<label class="tx-check-row" style="margin-top:10px;"><span>${isFa() ? 'تغییر امن ۶۰ ثانیه‌ای (Commit-Confirmed)' : 'Safe 60s Commit-Confirmed Rollback'}</span><input type="checkbox" id="tm-cc"></label>` : ''}
      <div id="tm-proto-test-box" class="tx-prog-inline"></div>`}
  `;

  const foot = mode === 'smart'
    ? `<button type="button" class="tx-btn sm bad hidden" id="tm-smt-stop" onclick="stopSmartDeploy()">${esc(t('close'))} / Stop</button>
       <button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('cancel'))}</button>
       <button type="button" class="tx-btn sm pri" id="tm-smt-go" onclick="startSmartDeploy()"><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m12 3-1.9 5.8a2 2 0 0 1-1.3 1.3L3 12l5.8 1.9a2 2 0 0 1 1.3 1.3L12 21l1.9-5.8a2 2 0 0 1 1.3-1.3L21 12l-5.8-1.9a2 2 0 0 1-1.3-1.3Z"/></svg></span> ${isFa() ? 'شروع بنچمارک و ساخت' : 'Start Smart Tunnel'}</button>`
    : `<button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('cancel'))}</button>
       <button type="button" class="tx-btn sm ok" id="tm-proto-test-btn" onclick="testProtocolInModal(${tu ? tu.id : 0})"><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg></span> ${isFa() ? 'تست پروتکل' : 'Test Protocol'}</button>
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
    mpulse_direct: ['pulse-ipip', 'pulse-l3', 'pulse-mtls', 'pulse-mesh', 'pulse-grpc', 'pulse-ws', 'pulse-stealth', 'pulse-dns', 'pulse-icmp'],
    mpulse_gaming: ['hybrid', 'udp-game', 'udpsmux', 'udp', 'pulse-udp'],
    mpulse_rev: ['pulse-reality', 'pulse-xhttps', 'pulse-tls', 'pulse-kcp', 'pulse-xhttp', 'tcp-direct', 'pulse-splice'],
    mpulse_mux: ['pulse-realitymux', 'pulse-xhttpsmux', 'pulse-tlsmux', 'udpmux', 'pulse-kcpmux', 'pulse-xhttpmux', 'tcp-mux', 'tls-mux'],
    wattun: ['tls', 'tcp', 'wss', 'h2', 'grpc', 'tls-rev', 'tcp-rev', 'wss-rev', 'udp-hop', 'udp', 'udp-dns', 'ws', 'icmp', 'tls+udp', 'tcp+udp'],
    backhaul: ['tcp', 'tcpmux', 'ws', 'wsmux', 'wss', 'wssmux', 'udp'],
    paqet: ['kcp'],
    rathole: ['noise', 'tcp', 'tls', 'udp', 'websocket', 'wss'],
    gost: ['tls', 'wss', 'mtls', 'mwss', 'grpc', 'quic'],
    gre: ['raw'],
    ipip: ['raw'],
    vxlan: ['raw'],
  };
  const arr = [...(optsMap[eng] || ['tcp'])];
  const isEdit = parseInt($('tm-id')?.value || '0', 10) > 0;
  if (isEdit && cur && !arr.includes(cur)) arr.unshift(cur);
  const defTr = { mpulse_direct: 'pulse-l3', mpulse_gaming: 'hybrid', mpulse_rev: 'pulse-reality', mpulse_mux: 'pulse-realitymux', wattun: 'tcp', backhaul: 'tcpmux', rathole: 'tcp', paqet: 'kcp' }[eng] || arr[0];
  const pick = arr.includes(cur) ? cur : defTr;
  sel.innerHTML = arr.map(tr => `<option value="${tr}" ${tr === pick ? 'selected' : ''}>${tr}</option>`).join('');
  sel.removeAttribute('data-cur');
  if ($('tm-preset')) {
    if (eng === 'mpulse_gaming') $('tm-preset').value = 'gaming';
    else if (eng.startsWith('mpulse_') && $('tm-preset').value === 'gaming' && !isEdit) $('tm-preset').value = 'balanced';
  }
}

async function pickFreeControlPort() {
  const irId = $('tm-ir')?.value || 0;
  const r = await api(`api/tunnels/free-port?iran_id=${irId}&foreign_id=${$('tm-fr')?.value || 0}&preferred=${$('tm-cport')?.value || 3080}`);
  if (r && r.ok && r.port && $('tm-cport')) {
    $('tm-cport').value = r.port;
    toast('Free port: ' + r.port, 'ok');
  }
}

let _txPortChkTimer = null;
function scheduleTestPortCheck() {
  if (_txPortChkTimer) clearTimeout(_txPortChkTimer);
  _txPortChkTimer = setTimeout(() => { checkTunnelPortConflict(true); }, 550);
}

async function checkTunnelPortConflict(quiet) {
  const irId = parseInt($('tm-ir')?.value || '0', 10);
  const exTid = parseInt($('tm-id')?.value || '0', 10) || 0;
  const box = $('tm-port-warn');
  if (!irId) return;
  if (box) box.innerHTML = `<span class="tx-pill"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg></span> ${isFa() ? 'در حال بررسی زنده پورت‌ها...' : 'Checking live ports...'}</span>`;
  const r = await api('api/tunnels/check-ports', 'POST', {
    iran_server_id: irId,
    foreign_server_id: parseInt($('tm-fr')?.value || '0', 10),
    exclude_tunnel_id: exTid,
    engine: $('tm-eng')?.value || '',
    transport: $('tm-tr')?.value || '',
    tunnel_port: parseInt($('tm-cport')?.value || '0', 10),
    ports: $('tm-ports')?.value.trim() || '',
    check_live: true
  });
  if (r && r.ok) {
    const list = Array.isArray(r.conflicts) ? r.conflicts : [];
    if (box) {
      if (list.length) {
        const busyPorts = Array.from(new Set(list.map(c => +c.port).filter(p => p > 0)));
        const fkBtn = (irId > 0 && busyPorts.length)
          ? `<button type="button" class="tx-btn xs bad" data-sid="${irId}" data-ports="${esc(busyPorts.join(','))}" onclick="forceKillModalPorts(+this.dataset.sid, this.dataset.ports, this)"><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg></span> ${isFa() ? 'فورس کیل پورت‌های درگیر' : 'Force Kill Busy Ports'}</button>`
          : '';
        box.innerHTML = list.map(c => `<span class="tx-pill bad mono"><span class="tx-vi is-warn" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg></span> :${c.port} (${esc(c.detail)})</span>`).join('') + fkBtn;
      } else {
        box.innerHTML = `<span class="tx-pill ok"><span class="tx-vi is-ok" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg></span> ${isFa() ? 'تمام پورت‌ها آزاد هستند' : 'All ports are free'}</span>`;
      }
    }
    if (!quiet) toast(r.has_conflict ? ('' + list.map(c => c.port + ':' + c.detail).join(', ')) : 'No port conflicts', r.has_conflict ? 'bad' : 'ok');
  }
}

async function forceKillModalPorts(serverId, portsCsv, btnEl) {
  const ports = String(portsCsv || '').split(',').map(x => parseInt(x.trim(), 10)).filter(p => p >= 1 && p <= 65535);
  if (!serverId || !ports.length) return;
  const msg = isFa()
    ? `آیا مطمئن هستید که تمام پروسه‌ها و سرویس‌های پس‌زمینه پورت‌های (${ports.join(', ')}) با Force Kill بسته شوند؟\n(پورت‌های SSH، ایجنت و پنل ایمن می‌مانند)`
    : `Force-kill all background processes & lingering tunnel services occupying ports (${ports.join(', ')})?\n(SSH, Agent & Panel ports are protected)`;
  if (!confirm(msg)) return;
  const prev = btnEl ? btnEl.textContent : '';
  if (btnEl) { btnEl.disabled = true; btnEl.textContent = isFa() ? 'در حال بستن...' : 'Killing...'; }
  try {
    const r = await api('api/tunnels/force-kill-ports', 'POST', { server_id: serverId, ports });
    toast((r && (r.message || r.error)) || 'Done', r && r.ok ? 'ok' : 'bad');
    fetchTunnels();
    await checkTunnelPortConflict();
  } finally {
    if (btnEl) { btnEl.disabled = false; btnEl.textContent = prev; }
  }
}

async function submitTunnelModal(id, mode) {
  const btn = $('tm-deploy-btn');
  if (btn) btn.disabled = true;
  try {
    const _rawEngVal = $('tm-eng').value;
    const engVal = (_rawEngVal === 'mpulse_direct' || _rawEngVal === 'mpulse_gaming' || _rawEngVal === 'mpulse_rev' || _rawEngVal === 'mpulse_mux') ? 'mpulse' : _rawEngVal;
    const _presetVal = _rawEngVal === 'mpulse_gaming' ? 'gaming' : (($('tm-preset').value === 'gaming' && _rawEngVal.startsWith('mpulse_')) ? 'balanced' : $('tm-preset').value);
    const payload = {
      name: $('tm-name').value.trim(),
      engine: engVal,
      transport: $('tm-tr').value,
      ip_mode: $('tm-ipm').value,
      iran_server_id: parseInt($('tm-ir').value || '0', 10),
      foreign_server_id: parseInt($('tm-fr').value || '0', 10),
      tunnel_port: parseInt($('tm-cport').value || '24080', 10),
      ports: $('tm-ports').value.trim(),
      token: $('tm-tok').value.trim(),
      preset: _presetVal,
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
    const origTu = id > 0 ? (TX.tunnels || []).find(x => +x.id === +id) : null;
    if (!payload.iran_server_id || !payload.foreign_server_id || payload.iran_server_id === payload.foreign_server_id) {
      toast(isFa() ? 'دو سرور مجزا (ایران و خارج) انتخاب کنید' : 'Select two distinct servers (Iran & Foreign)', 'bad');
      return;
    }
    if (!payload.ports) {
      toast(isFa() ? 'پورت‌های فوروارد را وارد کنید' : 'Forwarded ports are required', 'bad');
      return;
    }
    const origEngNorm = origTu ? (String(origTu.engine || '').toLowerCase() === 'ip6gre' ? 'gre' : String(origTu.engine || '').toLowerCase()) : '';
    const newEngNorm = String(engVal || '').toLowerCase() === 'ip6gre' ? 'gre' : String(engVal || '').toLowerCase();
    if (id > 0 && origTu && origEngNorm !== newEngNorm) {
      const delR = await api('api/tunnels/' + id, 'DELETE', undefined, 30000);
      if (!delR || !delR.ok) {
        toast((delR && delR.error) || 'Failed to remove previous tunnel before switching engine', 'bad');
        return;
      }
      r = await api('api/tunnels', 'POST', payload, 60000);
    } else if (id > 0) {
      r = await api('api/tunnels/' + id, 'PUT', payload, 60000);
    } else {
      r = await api('api/tunnels', 'POST', payload, 60000);
    }
    if (r && r.ok) {
      toast(r.message || (isFa() ? 'تانل با موفقیت اعمال شد' : 'Tunnel applied'), 'ok');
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
    if ($('tx-tun-confirm-msg')) $('tx-tun-confirm-msg').textContent = `Commit-Confirmed rollback in ${NET_UI.tunConfirm.left}s unless confirmed`;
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
        toast('Smart Tunnel deployed!', 'ok');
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
  const rotTuns = actTuns.filter(t => {
    const e = String(t.engine || '').toLowerCase();
    const tr = String(t.transport || '').split('@')[0].trim().toLowerCase();
    if (e === 'mpulse') return !['pulse-l3', 'pulse-ipip', 'pulse-icmp'].includes(tr);
    if (e === 'wattun') return tr !== 'icmp';
    return ['backhaul', 'rathole', 'paqet', 'vxlan'].includes(e);
  });

  const html = `
    <div class="tx-card" style="margin-bottom:12px;">
      <div class="tx-pill ok" style="width:100%;justify-content:center;padding:7px 10px;margin-bottom:10px;">${isFa() ? 'حالت فقط هشدار (بدون ریستارت یا چرخش پورت خودکار)' : 'Alert-Only Mode (Zero auto-restarts or port rotation)'}</div>
      <label class="tx-check-row" style="opacity:.55;"><span>${isFa() ? 'ریستارت خودکار (غیرفعال)' : 'Auto-Restart (Disabled)'}</span><input type="checkbox" id="hl-en" disabled></label>
      <label class="tx-check-row" style="opacity:.55;"><span>${isFa() ? 'تعویض خودکار پروتکل (غیرفعال)' : 'MSmart Auto-Switch (Disabled)'}</span><input type="checkbox" id="hl-ms" disabled></label>
      <label class="tx-check-row" style="opacity:.55;"><span>${isFa() ? 'چرخش خودکار پورت (غیرفعال)' : 'Auto-Rotate Port (Disabled)'}</span><input type="checkbox" id="hl-rot" disabled></label>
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
        <button type="button" class="tx-btn sm warn" onclick="runHealerNow()"><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg></span> ${isFa() ? 'اجرای فوری هیلر' : 'Heal Disconnected Now'}</button>
        <button type="button" class="tx-btn sm pri" onclick="saveHealerDrawer()"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><polyline points="17 21 17 13 7 13 7 21"/><polyline points="7 3 7 8 15 8"/></svg></span> ${esc(t('save'))}</button>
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
  openDrawer(isFa() ? 'هیلر هوشمند و چرخش خودکار پورت' : 'Auto-Healer & Port Rotation', isFa() ? 'چرخش خودکار پورت هر ۱ ساعت + بازیابی قطعی' : 'Hourly control port rotation + automatic recovery', html);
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
    toast(isFa() ? 'تنظیمات ذخیره شد' : 'Settings saved', 'ok');
    renderTopbarTelemetry();
    if (TX.view === 'tunnels' || TX.view === 'dashboard') renderCurrentView();
    closeDrawer();
  } else toast((r && r.error) || 'Failed', 'bad');
}

async function runHealerNow() {
  toast('Running Auto-Healer...');
  const r = await api('api/tunnels/healer/run', 'POST', {}, 45000);
  toast((r && (r.message || r.error)) || 'Done', r && r.ok ? 'ok' : 'bad');
  openHealerDrawer();
}

/* ════════════════════ 4. BENCHMARK LAB & REACHABILITY MATRIX ════════════════════ */
window.renderBenchmarkView = function (root) {
  if (NET_UI.topoTab !== 'matrix' && NET_UI.topoTab !== 'bench') NET_UI.topoTab = 'bench';
  const ir = TX.servers.filter(s => s.role === 'iran');
  const fr = TX.servers.filter(s => s.role !== 'iran');
  root.innerHTML = `
    <div class="tx-hdr">
      <div>
        <h2>${esc(t('v_benchmark'))}</h2>
        <div class="tx-sub">${isFa() ? 'آزمایشگاه بنچمارک MSmart و ماتریس دسترسی IPv4/IPv6 گره‌ها' : 'MSmart protocol benchmark lab & cross-node IPv4/IPv6 reachability matrix'}</div>
      </div>
      <div class="tx-tabs">
        <button type="button" class="tx-tab ${NET_UI.topoTab === 'bench' ? 'active' : ''}" onclick="NET_UI.topoTab='bench'; renderCurrentView(); refreshBenchmarkLab();">${isFa() ? 'بنچمارک MSmart' : 'MSmart Benchmark'}</button>
        <button type="button" class="tx-tab ${NET_UI.topoTab === 'matrix' ? 'active' : ''}" onclick="NET_UI.topoTab='matrix'; renderCurrentView();">${isFa() ? 'ماتریس دسترسی' : 'Reachability Matrix'}</button>
      </div>
    </div>

    ${NET_UI.topoTab === 'matrix' ? `
      <div class="tx-card">
        <div class="tx-card-hdr"><b>${isFa() ? 'اسکن دسترسی IPv4 و IPv6 بین همه گره‌ها' : 'Cross-Node IPv4 & IPv6 Reachability Matrix'}</b>
          <button type="button" class="tx-btn sm pri" id="mtx-go" onclick="runReachMatrix()"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="6 4 20 12 6 20 6 4"/></svg></span> ${isFa() ? 'شروع اسکن ماتریس' : 'Run Matrix Scan'}</button>
        </div>
        <div id="mtx-body"><div class="tx-empty">${isFa() ? 'برای تست ارتباط پینگ و مسیر بین تمام سرورها روی دکمه بالا بزنید.' : 'Click Run Matrix Scan to test IPv4 & IPv6 reachability between nodes.'}</div></div>
      </div>` : ''}

    ${NET_UI.topoTab === 'bench' ? `
      <div class="tx-card" style="margin-bottom:14px;">
        <div style="display:grid; grid-template-columns:1fr 1fr 1fr 120px auto; gap:10px; align-items:end;">
          <div class="tx-field" style="margin:0;"><label><svg class="flag-svg" style="width:18px;height:12px;vertical-align:-1px;border-radius:2px;" viewBox="0 0 30 20"><rect width="30" height="6.67" fill="#239f40"/><rect y="6.67" width="30" height="6.67" fill="#fff"/><rect y="13.33" width="30" height="6.67" fill="#da0000"/><circle cx="15" cy="10" r="2.2" fill="#da0000"/></svg> Iran</label><select id="bn-ir" class="tx-sel">${ir.map(s => `<option value="${s.id}">${esc(s.name)}</option>`).join('')}</select></div>
          <div class="tx-field" style="margin:0;"><label><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg></span> Foreign</label><select id="bn-fr" class="tx-sel">${fr.map(s => `<option value="${s.id}">${esc(s.name)}</option>`).join('')}</select></div>
          <div class="tx-field" style="margin:0;"><label>Profile</label><select id="bn-prof" class="tx-sel"><option value="balanced">Balanced (Anti-DPI)</option><option value="speed">Max Speed</option><option value="ping">Lowest Ping</option></select></div>
          <div class="tx-field" style="margin:0;"><label>Ctrl Port</label><input id="bn-port" type="number" class="tx-inp mono" value="24080"></div>
          <div class="tx-row">
            <button type="button" class="tx-btn sm pri" id="bn-go" onclick="startBenchmarkLab()"><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg></span> ${isFa() ? 'تست' : 'Start'}</button>
            <button type="button" class="tx-btn sm bad" onclick="stopBenchmarkLab()">■</button>
            <button type="button" class="tx-btn sm" onclick="runBenchPing8()" title="8-Ping Test"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4.9 19.1C1 15.2 1 8.8 4.9 4.9"/><path d="M7.8 16.2c-2.3-2.3-2.3-6.1 0-8.5"/><circle cx="12" cy="12" r="2"/><path d="M16.2 7.8c2.3 2.3 2.3 6.1 0 8.5"/><path d="M19.1 4.9C23 8.8 23 15.2 19.1 19.1"/></svg></span> 8-Ping</button>
            <button type="button" class="tx-btn sm" onclick="runBenchLinkTest()" title="Raw Link Speedtest"><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4.5 16.5c-1.5 1.26-2 5-2 5s3.74-.5 5-2c.71-.84.7-2.13-.09-2.91a2.18 2.18 0 0 0-2.91-.09z"/><path d="m12 15-3-3a22 22 0 0 1 2-3.95A12.88 12.88 0 0 1 22 2c0 2.72-.78 7.5-6 11a22.35 22.35 0 0 1-4 2z"/></svg></span> LinkTest</button>
          </div>
        </div>
        <div id="bn-prog-wrap" class="tx-prog-box" style="margin-top:12px; margin-bottom:0;">
          <div class="tx-prog-head">
            <span class="tx-prog-lbl" id="bn-prog" style="color:var(--muted);">${isFa() ? 'آماده برای شروع تست' : 'Ready'}</span>
            <span class="tx-pill sky mono" id="bn-prog-pct">0%</span>
          </div>
          <div class="tx-prog-track"><div class="tx-prog-fill" id="bn-prog-fill" style="width:0%;"></div></div>
        </div>
      </div>
      <div id="bn-results" class="tx-card" style="margin-bottom:14px;"></div>
      <div id="bn-history" class="tx-card"></div>` : ''}`;
};

window.refreshBenchmarkWorkspace = async function () {
  await Promise.all([fetchServers(), fetchTunnels()]);
  if (NET_UI.topoTab === 'bench') refreshBenchmarkLab();
};

async function inspectTunnelMetrics(id, name) {
  openModal('Tunnel Metrics — ' + name, '<pre class="tx-pre">Loading telemetry...</pre>');
  const r = await api('api/tunnels/' + id + '/metrics');
  if ($('md-body')) $('md-body').innerHTML = `<pre class="tx-pre">${esc(JSON.stringify(r, null, 2))}</pre>`;
}

async function runReachMatrix() {
  const btn = $('mtx-go'), box = $('mtx-body');
  if (btn) btn.disabled = true;
  if (box) box.innerHTML = renderTxProgBox('mtx-prog', isFa() ? 'در حال اسکن ماتریس IPv4/IPv6 بین همه سرورها...' : 'Scanning IPv4/IPv6 reachability across all nodes...') + '<div id="mtx-res-wrap"></div>';
  const prog = startTxProgress('mtx-prog', isFa() ? [
    [0, 'آماده‌سازی لیست جفت‌سرورها...'],
    [30, 'در حال تست مسیر IPv4 بین سرورها...'],
    [65, 'در حال تست مسیر IPv6 بین سرورها...'],
    [88, 'جمع‌بندی ماتریس دسترسی...']
  ] : [
    [0, 'Preparing node pairs...'],
    [30, 'Probing IPv4 reachability...'],
    [65, 'Probing IPv6 reachability...'],
    [88, 'Compiling matrix results...']
  ], 300);
  try {
    const r = await api('api/pro/matrix', 'POST', {}, 60000);
    const cells = (r && r.cells) || [];
    await prog.finish(!!(r && r.ok), r && r.ok ? (isFa() ? 'اسکن ماتریس کامل شد' : 'Matrix Scan Complete') : (isFa() ? 'خطا در اسکن' : 'Scan Failed'));
    const tgt = $('mtx-res-wrap') || box;
    if (!tgt) return;
    tgt.innerHTML = cells.length ? `
      <div class="tx-table-wrap"><table class="tx-table">
        <thead><tr><th>From</th><th>To</th><th>IPv4</th><th>IPv6</th></tr></thead>
        <tbody>${cells.map(c => `<tr><td><b>${esc(c.src_name)}</b></td><td><b>${esc(c.dst_name)}</b></td><td class="mono">${esc(c.v4)}</td><td class="mono">${esc(c.v6)}</td></tr>`).join('')}</tbody>
      </table></div>` : `<div class="tx-empty">${esc((r && r.error) || t('no_data'))}</div>`;
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function startBenchmarkLab() {
  const goBtn = $('bn-go');
  if (goBtn) goBtn.disabled = true;
  if ($('bn-prog')) { $('bn-prog').textContent = isFa() ? 'در حال شروع تست و آماده‌سازی محیط ایزوله...' : 'Initializing isolated benchmark lab...'; $('bn-prog').style.color = 'var(--accent)'; }
  if ($('bn-prog-pct')) { $('bn-prog-pct').textContent = '5%'; $('bn-prog-pct').className = 'tx-pill sky mono'; }
  if ($('bn-prog-fill')) { $('bn-prog-fill').style.width = '5%'; $('bn-prog-fill').className = 'tx-prog-fill is-busy'; }
  const r = await api('api/tunnels/benchmark', 'POST', {
    iran_server_id: parseInt($('bn-ir')?.value || '0', 10),
    foreign_server_id: parseInt($('bn-fr')?.value || '0', 10),
    profile: $('bn-prof')?.value || 'balanced',
    ctrl_port: parseInt($('bn-port')?.value || '24080', 10) || 24080
  }, 30000);
  if (!r || !r.ok) {
    if (goBtn) goBtn.disabled = false;
    if ($('bn-prog-fill')) { $('bn-prog-fill').style.width = '100%'; $('bn-prog-fill').className = 'tx-prog-fill is-err'; }
    toast((r && r.error) || 'Failed', 'bad');
    return;
  }
  if (NET_UI.benchPoll) clearInterval(NET_UI.benchPoll);
  NET_UI.benchPoll = setInterval(() => {
    if (!TX.token || document.hidden) return;
    refreshBenchmarkLab(false);
  }, 1500);
  refreshBenchmarkLab(true);
}

async function stopBenchmarkLab() {
  await api('api/tunnels/benchmark/stop', 'POST');
  if (NET_UI.benchPoll) { clearInterval(NET_UI.benchPoll); NET_UI.benchPoll = null; }
  refreshBenchmarkLab(true);
}

async function refreshBenchmarkLab(loadHistory = true) {
  if (!TX.token || NET_UI._benchBusy) return;
  NET_UI._benchBusy = true;
  try {
    const st = await api('api/tunnels/benchmark/status');
    const j = (st && st.job) || {};
    const running = !!j.running;
    const res = j.results || [];
    let pct = Number(j.percent) || 0;
    if (running && pct < 6) pct = 6;
    if (!running && res.length > 0 && pct === 0) pct = 100;
    const fill = $('bn-prog-fill'), pctEl = $('bn-prog-pct'), lblEl = $('bn-prog'), goBtn = $('bn-go');
    if (goBtn) goBtn.disabled = running;
    if (fill) {
      fill.style.width = Math.max(0, Math.min(100, pct)) + '%';
      fill.className = 'tx-prog-fill ' + (running ? 'is-busy' : (res.length ? 'is-ok' : ''));
    }
    if (pctEl) {
      pctEl.textContent = Math.max(0, Math.min(100, Math.round(pct))) + '%';
      pctEl.className = 'tx-pill ' + (running ? 'sky' : (res.length ? 'ok' : '')) + ' mono';
    }
    if (lblEl) {
      lblEl.textContent = running
        ? (j.current || (isFa() ? 'در حال تست پروتکل‌ها...' : 'Running benchmark...'))
        : (res.length ? (j.current || (isFa() ? 'تست کامل شد — نتایج آماده است' : 'Benchmark Completed')) : (j.current || (isFa() ? 'آماده برای شروع تست' : 'Ready')));
      lblEl.style.color = running ? 'var(--accent)' : (res.length ? 'var(--ok)' : 'var(--muted)');
    }
    const justFinished = !running && !!NET_UI.benchPoll;
    if (!running && NET_UI.benchPoll) { clearInterval(NET_UI.benchPoll); NET_UI.benchPoll = null; }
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
    if (loadHistory || justFinished) {
      const hs = await api('api/tunnels/benchmark/history');
      const hist = ((hs && (hs.runs || hs.history)) || []).map(h => {
        let w = null;
        try { const arr = JSON.parse(h.results_json || '[]'); w = (Array.isArray(arr) ? arr : []).filter(x => x && x.ok).sort((a, b) => (b.mbps || 0) - (a.mbps || 0))[0] || null; } catch (e) {}
        return Object.assign({}, h, { winner_label: w ? (w.label + ' · ' + Number(w.mbps || 0).toFixed(1) + ' Mbps') : '' });
      });
      if ($('bn-history')) {
        $('bn-history').innerHTML = `<div class="tx-card-hdr"><b>${isFa() ? 'تاریخچه تست‌ها' : 'Benchmark History'}</b><button type="button" class="tx-btn xs bad" onclick="clearBenchmarkHistoryUI()"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg></span> ${isFa() ? 'پاک کردن' : 'Clear'}</button></div>` + (hist.slice(0, 6).map(h => `
          <div class="tx-between" style="padding:6px 0; border-bottom:1px solid var(--border); font-size:0.76rem;">
            <span>${esc(h.iran_name)} ⇄ ${esc(h.foreign_name)} (${esc(h.profile)})</span>
            <span class="tx-pill sky">${esc(h.winner_label || '-')}</span>
          </div>`).join('') || `<div class="tx-sub">${esc(t('no_data'))}</div>`);
      }
    }
  } finally {
    NET_UI._benchBusy = false;
  }
}

let _txProtoTestRunId = 0;
async function testProtocolInModal(id) {
  const rawEng = $('tm-eng')?.value || 'backhaul';
  const eng = (rawEng === 'mpulse_direct' || rawEng === 'mpulse_gaming' || rawEng === 'mpulse_rev' || rawEng === 'mpulse_mux')
    ? 'mpulse'
    : (rawEng === 'backhaul_mux' ? 'backhaul' : rawEng);
  const tr = $('tm-tr')?.value || (eng === 'mpulse' ? 'pulse-reality' : 'tcp');
  const ipm = $('tm-ipm')?.value || 'v4';
  const irId = parseInt($('tm-ir')?.value || '0', 10);
  const frId = parseInt($('tm-fr')?.value || '0', 10);
  if (!irId || !frId || irId === frId) {
    toast(isFa() ? 'دو سرور مجزای ورودی و خروجی انتخاب کنید' : 'Select two distinct Entry & Exit servers', 'bad');
    return;
  }
  const box = $('tm-proto-test-box');
  const btn = $('tm-proto-test-btn');
  if (!box) return;
  const myRun = ++_txProtoTestRunId;
  if (btn) btn.disabled = true;
  const pLbl = `${eng.toUpperCase()}:${tr.toUpperCase()} (${ipm.toUpperCase()})`;
  box.innerHTML = renderTxProgBox('tp-prog', isFa() ? `مرحله ۱/۲: تست پینگ ${pLbl}...` : `Stage 1/2: Testing ping (${pLbl})...`) + '<div id="tp-res-grid"></div>';

  const prog = startTxProgress('tp-prog', isFa() ? [
    [0,  `مرحله ۱/۲: راه‌اندازی پورت موقت و تست پینگ ${pLbl}...`],
    [32, `انتظار برای پاسخ پینگ دوطرفه...`]
  ] : [
    [0,  `Stage 1/2: Setting up temp test port (${pLbl})...`],
    [32, `Waiting for two-way ping...`]
  ], 260);

  try {
    const useSingleEp = !id;
    const ep = useSingleEp ? 'api/tunnels/msmart-test' : ('api/tunnels/' + id + '/test-protocol');
    const p1 = await api(ep, 'POST', useSingleEp ? {
      phase: 'ping', engine: eng, transport: tr, ip_mode: ipm,
      iran_server_id: irId, foreign_server_id: frId,
      tunnel_port: parseInt($('tm-cport')?.value || '0', 10) || 0
    } : {
      phase: 'ping', engine: eng, transport: tr, ip_mode: ipm,
      iran_server_id: irId, foreign_server_id: frId,
      iran_ip_override: $('tm-irovr')?.value.trim() || '',
      foreign_ip_override: $('tm-frovr')?.value.trim() || ''
    }, 65000);
    if (myRun !== _txProtoTestRunId) { prog.cancel(); return; }

    const p1Ok = useSingleEp ? !!(p1 && p1.ok && p1.passed) : !!(p1 && p1.ok);
    if (!p1Ok) {
      await prog.finish(false, isFa() ? `پینگ ناموفق: ${(p1 && p1.error) || 'اتصال برقرار نشد'}` : `Ping failed: ${(p1 && p1.error) || 'Unreachable'}`);
      return;
    }

    const pingMs = (p1.ping_ms !== undefined && p1.ping_ms !== null && p1.ping_ms !== '')
      ? (typeof p1.ping_ms === 'number' ? (p1.ping_ms + ' ms') : String(p1.ping_ms))
      : 'OK';
    prog.cancel();
    const prog2 = startTxProgress('tp-prog', isFa() ? [
      [0,  `مرحله ۲/۲: پینگ OK (${pingMs}) — در حال تست سرعت داخل تانل...`],
      [55, `در حال محاسبه سرعت واقعی (Mbps)...`]
    ] : [
      [0,  `Stage 2/2: Ping OK (${pingMs}) — measuring in-tunnel speed...`],
      [55, `Computing real throughput (Mbps)...`]
    ], 260);

    let spdLbl = '—', spdVal = 0;
    if (p1.session_id) {
      try {
        const p2 = await api(ep, 'POST', { phase: 'speed', session_id: p1.session_id }, 65000);
        if (myRun !== _txProtoTestRunId) { prog2.cancel(); return; }
        if (p2) {
          if (useSingleEp) {
            spdVal = Number(p2.mbps || 0);
            spdLbl = spdVal > 0 ? (spdVal.toFixed(1) + ' Mbps') : '—';
          } else {
            spdLbl = p2.speed_mbps || '—';
            spdVal = Number(p2.speed_val || 0);
          }
        }
      } catch (e) {}
    }
    await prog2.finish(true, isFa() ? `تست ${pLbl} موفق بود` : `${pLbl} passed`);
    const mbs = spdVal > 0 ? ` (${(spdVal / 8).toFixed(spdVal >= 80 ? 1 : 2)} MB/s)` : '';
    const rg = $('tp-res-grid');
    if (rg) {
      rg.innerHTML = `<div class="tx-spd-grid" style="grid-template-columns:1fr 1fr; margin-top:8px;">
        <div class="tx-spd-tile" style="--tile-col:var(--ok);"><small>Ping (${esc(pLbl)})</small><strong style="color:var(--ok);">${esc(pingMs)}</strong></div>
        <div class="tx-spd-tile" style="--tile-col:var(--accent);"><small>${isFa() ? 'سرعت داخل تانل' : 'In-Tunnel Speed'}</small><strong style="color:var(--accent);">${esc(spdLbl + mbs)}</strong></div>
      </div>`;
    }
    toast(isFa() ? `تست ${pLbl} موفق — پینگ: ${pingMs}${spdVal > 0 ? ' · سرعت: ' + spdLbl : ''}` : `${pLbl} OK — Ping: ${pingMs}`, 'ok');
  } finally {
    if (myRun === _txProtoTestRunId && btn) btn.disabled = false;
  }
}

async function resolveNodeIPv6() {
  const host = $('nd-host')?.value.trim();
  if (!host) { toast(isFa() ? 'آدرس سرور را وارد کنید' : 'Enter host first', 'bad'); return; }
  toast(isFa() ? 'در حال بررسی IPv6...' : 'Resolving IPv6...');
  const r = await api('api/servers/resolve-ipv6?host=' + encodeURIComponent(host));
  if (r && r.ok && r.ipv6) toast('IPv6: ' + r.ipv6, 'ok');
  else toast(isFa() ? 'آدرس IPv6 یافت نشد' : 'No IPv6 found', 'bad');
}

function openEdgeScanModalUI() {
  const irOpts = `<option value="0">${isFa() ? 'سرور مستر (Master)' : 'Master Host'}</option>` +
    TX.servers.filter(s => s.role === 'iran').map(s => `<option value="${s.id}">${esc(s.name)} (${esc(s.host)})</option>`).join('');
  openModal(isFa() ? 'اسکنر IP تمیز (Cloudflare / Arvan)' : 'Clean Edge IP Scanner', `
    <div style="display:grid; grid-template-columns:1fr 1fr 100px; gap:10px;">
      <div class="tx-field"><label>${isFa() ? 'اسکن از سرور' : 'Scan From'}</label><select id="es-srv" class="tx-sel">${irOpts}</select></div>
      <div class="tx-field"><label>Provider</label><select id="es-prov" class="tx-sel"><option value="cloudflare">Cloudflare</option><option value="arvan">ArvanCloud</option><option value="custom">Custom IPs</option></select></div>
      <div class="tx-field"><label>Port</label><input id="es-port" type="number" class="tx-inp mono" value="443"></div>
    </div>
    <div class="tx-field"><label>Custom IPs (optional)</label><textarea id="es-cust" class="tx-ta mono" rows="2" placeholder="104.16.132.229, 172.64.229.1"></textarea></div>
    <div id="es-out"></div>`,
    `<button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('close'))}</button><button type="button" class="tx-btn sm pri" id="es-go" onclick="runEdgeScanUI()"><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg></span> ${isFa() ? 'شروع اسکن' : 'Start Scan'}</button>`, 'lg');
}

async function runEdgeScanUI() {
  const btn = $('es-go'), out = $('es-out');
  if (btn) btn.disabled = true;
  if (out) out.innerHTML = renderTxProgBox('es-prog', isFa() ? 'در حال اسکن پینگ IPهای کلودفلر / آروان...' : 'Scanning Edge IPs...') + '<div id="es-tbl"></div>';
  const prog = startTxProgress('es-prog', [[0, isFa() ? 'تست تاخیر و پاسخگویی IPها...' : 'Probing Edge IPs...']], 320);
  try {
    const r = await api('api/pro/edge-scan', 'POST', {
      server_id: parseInt($('es-srv')?.value || '0', 10),
      provider: $('es-prov')?.value || 'cloudflare',
      port: parseInt($('es-port')?.value || '443', 10) || 443,
      custom: $('es-cust')?.value.trim() || ''
    }, 65000);
    await prog.finish(!!(r && r.ok), r && r.ok ? (isFa() ? 'اسکن تکمیل شد' : 'Scan Done') : 'Failed');
    const rows = (r && r.results) || [];
    if ($('es-tbl')) {
      $('es-tbl').innerHTML = rows.length ? `<div class="tx-table-wrap"><table class="tx-table"><thead><tr><th>IP</th><th>RTT</th><th>Status</th><th></th></tr></thead><tbody>
        ${rows.slice(0, 20).map(x => `<tr><td class="mono"><b>${esc(x.ip)}</b></td><td class="mono">${esc(x.latency_ms || x.rtt_ms || '—')} ms</td><td><span class="tx-pill ${x.ok !== false ? 'ok' : 'bad'}">${x.ok !== false ? 'OK' : 'FAIL'}</span></td><td><button type="button" class="tx-btn xs" onclick="copyText('${esc(x.ip)}','IP')"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg></span></button></td></tr>`).join('')}
      </tbody></table></div>` : `<div class="tx-sub">${esc((r && r.error) || t('no_data'))}</div>`;
    }
  } finally { if (btn) btn.disabled = false; }
}

async function runBenchPing8() {
  const irId = parseInt($('bn-ir')?.value || '0', 10);
  const frId = parseInt($('bn-fr')?.value || '0', 10);
  if (!irId || !frId) return;
  openModal(isFa() ? 'تست پینگ ۸تایی بین دو سرور' : '8-Packet Ping Test', renderTxProgBox('p8-prog', isFa() ? 'ارسال ۸ پکت ICMP بین ایران و خارج...' : 'Sending 8 ICMP packets...') + '<div id="p8-res"></div>');
  const prog = startTxProgress('p8-prog', [[0, isFa() ? 'اندازه‌گیری پینگ و پکت‌لاس...' : 'Measuring latency & packet loss...']], 260);
  const r = await api('api/tunnels/ping8', 'POST', { iran_server_id: irId, foreign_server_id: frId }, 30000);
  await prog.finish(!!(r && r.ok), r && r.ok ? `${r.ip_ver || 'IPv4'} — ${r.avg_ms || 0} ms · Loss ${r.loss_pct || 0}%` : 'Failed');
  if ($('p8-res')) $('p8-res').innerHTML = r && r.ok ? `<div class="tx-spd-grid">
    <div class="tx-spd-tile" style="--tile-col:var(--ok);"><small>Avg RTT</small><strong>${esc(r.avg_ms)} ms</strong></div>
    <div class="tx-spd-tile" style="--tile-col:var(--accent);"><small>Received</small><strong>${r.received}/${r.sent}</strong></div>
    <div class="tx-spd-tile" style="--tile-col:${r.loss_pct > 0 ? 'var(--bad)' : 'var(--ok)'};"><small>Loss</small><strong>${esc(r.loss_pct)}%</strong></div>
  </div><pre class="tx-pre">${esc((r.samples || []).join('\n'))}</pre>` : `<pre class="tx-pre">${esc((r && r.error) || 'Failed')}</pre>`;
}

async function runBenchLinkTest() {
  const irId = parseInt($('bn-ir')?.value || '0', 10);
  const frId = parseInt($('bn-fr')?.value || '0', 10);
  if (!irId || !frId) return;
  openModal(isFa() ? 'تست سرعت لینک خام (LinkTest)' : 'Raw Link Speedtest', renderTxProgBox('lt-prog', isFa() ? 'تست سرعت مستقیم بین سرور ایران و خارج...' : 'Testing raw throughput between nodes...') + '<div id="lt-res"></div>', '', 'lg');
  const prog = startTxProgress('lt-prog', [[0, isFa() ? 'اجرای iperf3 / تست سرعت لینک...' : 'Running raw link speedtest...']], 320);
  const r = await api('api/tunnels/linktest', 'POST', { iran_server_id: irId, foreign_server_id: frId }, 65000);
  await prog.finish(!!(r && r.ok), r && r.ok ? (isFa() ? 'تست لینک کامل شد' : 'LinkTest Done') : 'Failed');
  if ($('lt-res')) $('lt-res').innerHTML = `<pre class="tx-pre">${esc((r && (r.output || r.error)) || 'Done')}</pre>`;
}

async function clearBenchmarkHistoryUI() {
  if (!confirm(isFa() ? 'تاریخچه بنچمارک پاک شود؟' : 'Clear benchmark history?')) return;
  await api('api/tunnels/benchmark/clear', 'POST', {});
  refreshBenchmarkLab();
}
