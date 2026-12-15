/* MControl — "تست / Test" Edge, Terminal, Files, Automation & Settings Workspaces */
'use strict';

let OPS_UI = {
  obTab: 'nodes',
  obProbeMode: 'real_delay',
  termTarget: 'local',
  termTab: 'pty', // pty | exec | files | vault | custom
  termWS: null,
  termSeq: 0,
  termBuf: '',
  termSid: '',
  customHosts: [],
  fmPath: '/root',
  fmItems: [],
  fmEditFile: '',
  vaultScripts: [],
  schedJobs: [],
  opsCfg: {},
  storageFiles: [],
  auditLogs: [],
  setTab: 'general', // general | themes | security | telegram | profiles | system | pro
  sshProfs: [],
  portProfs: [],
  cacheFiles: [],
  licStatus: {},
  updInfo: null,
  tgStatus: {},
  certPoll: null,
  domSearch: '',
  domZone: '',
  domSel: new Set(),
  domExpiry: []
};

/* ════════════════════ 5. UPTIME MONITORS ════════════════════ */
window.fetchMonitors = async function (quiet) {
  const [rm, ri, rc] = await Promise.all([api('api/monitors'), api('api/monitors/incidents'), api('api/monitors/config')]);
  if (rm && rm.ok) TX.monitors = rm.monitors || [];
  if (ri && ri.ok) TX.incidents = ri.incidents || [];
  if (rc && rc.ok && rc.config) TX.monCfg = rc.config;
  renderNav();
  if (!quiet && TX.view === 'monitors') renderCurrentView();
};

window.renderMonitorsView = function (root) {
  const up = TX.monitors.filter(m => m.status === 'up').length;
  const dn = TX.monitors.filter(m => m.status === 'down').length;
  root.innerHTML = `
    <div class="tx-hdr">
      <div>
        <h2>${esc(t('v_monitors'))}</h2>
        <div class="tx-sub">${isFa() ? 'پایش پیوسته HTTP، TCP و Ping با هشداردهی هوشمند' : 'Continuous HTTP, TCP & ICMP monitoring with Telegram notifications & Auto-Heal'}</div>
      </div>
      <div class="tx-row">
        <button type="button" class="tx-btn sm" onclick="openMonConfigDrawer()">⚙ ${isFa() ? 'تنظیمات هشدار' : 'Alerts Config'}</button>
        <button type="button" class="tx-btn sm" onclick="openMonImportModal()">⬇ ${isFa() ? 'ایمپورت گروهی' : 'Bulk Import'}</button>
        <button type="button" class="tx-btn sm pri" onclick="openMonitorModal(0)">${ic('plus', 13)}<span>${isFa() ? 'مانیتور جدید' : 'Add Monitor'}</span></button>
      </div>
    </div>

    <div class="tx-grid-3" style="margin-bottom:14px;">
      <div class="tx-kpi"><div><div class="tx-kpi-lbl">${isFa() ? 'کل مانیتورها' : 'Total'}</div><div class="tx-kpi-val">${TX.monitors.length}</div></div><span class="tx-pill sky">MON</span></div>
      <div class="tx-kpi"><div><div class="tx-kpi-lbl">${isFa() ? 'آنلاین (UP)' : 'Online (UP)'}</div><div class="tx-kpi-val" style="color:var(--ok);">${up}</div></div><span class="tx-pill ok">UP</span></div>
      <div class="tx-kpi"><div><div class="tx-kpi-lbl">${isFa() ? 'داون (DOWN)' : 'Down'}</div><div class="tx-kpi-val" style="color:${dn ? 'var(--bad)' : 'var(--muted)'};">${dn}</div></div><span class="tx-pill ${dn ? 'bad' : ''}">DOWN</span></div>
    </div>

    <div class="tx-grid-asymm">
      <div class="tx-card">
        <div class="tx-card-hdr"><b>${isFa() ? 'لیست مانیتورها' : 'Configured Monitors'}</b><button type="button" class="tx-btn xs" onclick="fetchMonitors()">↻</button></div>
        ${TX.monitors.length ? TX.monitors.map(m => {
          const isUp = m.status === 'up';
          const en = m.enabled !== false;
          return `<div class="tx-between" style="padding:9px 0; border-bottom:1px solid var(--border); gap:10px; flex-wrap:wrap;">
            <div style="min-width:0; flex:1;">
              <div class="tx-row" style="gap:7px;">
                <span class="tx-dot ${!en ? '' : (isUp ? 'ok pulse' : 'bad')}"></span>
                <b>${esc(m.name)}</b>
                <span class="tx-pill mono">${esc(String(m.type || 'http').toUpperCase())}</span>
                <span class="tx-pill ${isUp ? 'ok' : 'bad'} mono">${m.last_latency_ms ? m.last_latency_ms + 'ms' : esc(String(m.status || 'WAIT').toUpperCase())}</span>
              </div>
              <div class="mono" style="font-size:0.72rem; color:var(--muted); margin-top:3px;">${esc(m.target)} · ${m.interval_sec || 15}s</div>
            </div>
            <div class="tx-row" style="gap:4px;">
              <button type="button" class="tx-btn xs" onclick="checkMonNow(${m.id})" title="Check Now">↻</button>
              <button type="button" class="tx-btn xs" onclick="toggleMonEnabled(${m.id})">${en ? '⏸' : '▶'}</button>
              <button type="button" class="tx-btn xs" onclick="openMonitorModal(${m.id})">✏️</button>
              <button type="button" class="tx-btn xs bad" onclick="deleteMon(${m.id})">✕</button>
            </div>
          </div>`;
        }).join('') : `<div class="tx-empty">${esc(t('no_data'))}</div>`}
      </div>

      <div class="tx-card">
        <div class="tx-card-hdr"><b>${isFa() ? 'تاریخچه رخدادها' : 'Recent Incidents'}</b></div>
        ${TX.incidents.length ? TX.incidents.slice(0, 14).map(i => `
          <div style="padding:7px 0; border-bottom:1px solid var(--border); font-size:0.75rem;">
            <div class="tx-between"><b>${esc(i.monitor_name || 'Monitor')}</b><span class="tx-pill ${String(i.kind || '').includes('up') ? 'ok' : 'warn'}">${esc(i.kind || '')}</span></div>
            <div style="color:var(--muted); font-size:0.7rem;">${esc(i.message || '')}</div>
          </div>`).join('') : `<div class="tx-empty">${esc(t('no_data'))}</div>`}
      </div>
    </div>`;
};

function openMonitorModal(id = 0) {
  const m = id ? TX.monitors.find(x => +x.id === +id) : null;
  const body = `
    <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
      <div class="tx-field"><label>${isFa() ? 'نام مانیتور' : 'Name'}</label><input id="mn-name" class="tx-inp" value="${esc(m ? m.name : '')}" placeholder="Germany Server"></div>
      <div class="tx-field"><label>${isFa() ? 'نوع' : 'Type'}</label>
        <select id="mn-type" class="tx-sel">
          ${['http', 'tcp', 'ping'].map(tp => `<option value="${tp}" ${m && m.type === tp ? 'selected' : ''}>${tp.toUpperCase()}</option>`).join('')}
        </select>
      </div>
    </div>
    <div class="tx-field"><label>Target (URL / IP:Port / IP)</label><input id="mn-tgt" class="tx-inp mono" value="${esc(m ? m.target : 'http://')}"></div>
    <div style="display:grid; grid-template-columns:1fr 1fr 1fr; gap:10px;">
      <div class="tx-field"><label>Interval (sec)</label><input id="mn-int" type="number" class="tx-inp mono" value="${m ? (m.interval_sec || 15) : 15}"></div>
      <div class="tx-field"><label>Retries</label><input id="mn-ret" type="number" class="tx-inp mono" value="${m ? (m.retries || 3) : 3}"></div>
      <div class="tx-field"><label>Repeat Alert (min)</label><input id="mn-rep" type="number" class="tx-inp mono" value="${m ? (m.repeat_alert_min ?? 3) : 3}"></div>
    </div>
    <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
      <div class="tx-field"><label>Probe From</label>
        <select id="mn-probe" class="tx-sel">
          <option value="master" ${!m || m.probe_from === 'master' ? 'selected' : ''}>Master</option>
          <option value="outbound" ${m && m.probe_from === 'outbound' ? 'selected' : ''}>Master Outbound</option>
          ${TX.servers.map(s => `<option value="server:${s.id}" ${m && m.probe_from === ('server:' + s.id) ? 'selected' : ''}>${esc(s.name)}</option>`).join('')}
        </select>
      </div>
      <div class="tx-field"><label>Auto-Heal</label>
        <select id="mn-ah" class="tx-sel">
          <option value="none" ${!m || m.auto_heal !== 'restart_tunnel' ? 'selected' : ''}>Off</option>
          <option value="restart_tunnel" ${m && m.auto_heal === 'restart_tunnel' ? 'selected' : ''}>Restart Linked Tunnel</option>
        </select>
      </div>
    </div>`;
  const foot = `<button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('cancel'))}</button><button type="button" class="tx-btn sm pri" onclick="saveMonitorModal(${id || 0})">${esc(t('save'))}</button>`;
  openModal(m ? 'Edit Monitor' : 'New Monitor', body, foot);
}

async function saveMonitorModal(id) {
  const prev = id ? TX.monitors.find(x => +x.id === +id) : null;
  const payload = {
    name: $('mn-name').value.trim(),
    type: $('mn-type').value,
    target: $('mn-tgt').value.trim(),
    interval_sec: Math.max(3, parseInt($('mn-int').value || '15', 10) || 15),
    timeout_sec: (prev && prev.timeout_sec) || 10,
    retries: Math.max(1, parseInt($('mn-ret').value || '3', 10) || 3),
    repeat_alert_min: parseInt($('mn-rep').value || '3', 10) || 0,
    probe_from: $('mn-probe').value || 'master',
    auto_heal: $('mn-ah').value || 'none',
    is_public: prev ? prev.is_public !== false : true,
    enabled: prev ? prev.enabled !== false : true
  };
  const r = id ? await api('api/monitors/' + id, 'PUT', payload) : await api('api/monitors', 'POST', payload);
  if (r && r.ok) { toast('✔ Monitor saved', 'ok'); closeModal(); fetchMonitors(); } else toast((r && r.error) || 'Failed', 'bad');
}

function openMonImportModal() {
  openModal('Bulk Import Monitors', `
    <div class="tx-field"><label>Source</label><select id="mni-k" class="tx-sel"><option value="servers">All Servers</option><option value="tunnels">All Tunnels</option></select></div>
    <div class="tx-field"><label>Check Type</label><select id="mni-t" class="tx-sel"><option value="ping">Ping</option><option value="tcp">TCP Port</option><option value="http">HTTP</option></select></div>
    <div class="tx-field"><label>Port (for TCP)</label><input id="mni-p" type="number" class="tx-inp mono" placeholder="22"></div>`,
    `<button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('cancel'))}</button><button type="button" class="tx-btn sm pri" onclick="runMonImport()">Import</button>`, 'sm');
}

async function runMonImport() {
  const r = await api('api/monitors/import', 'POST', { kind: $('mni-k').value, check_type: $('mni-t').value, port: parseInt($('mni-p').value || '0', 10) || 0, probe_from: 'master' });
  toast((r && (r.message || r.error)) || 'Done', r && r.ok ? 'ok' : 'bad');
  closeModal();
  fetchMonitors();
}

function openMonConfigDrawer() {
  const c = TX.monCfg || {};
  openDrawer('Monitor Alert Config', 'Telegram & Public Status Settings', `
    <label class="tx-check-row"><span>Telegram Alerts Enabled</span><input type="checkbox" id="mc-tg" ${c.enabled !== false ? 'checked' : ''}></label>
    <label class="tx-check-row"><span>Public Status Page (/status)</span><input type="checkbox" id="mc-pub" ${c.public_status_enabled !== false ? 'checked' : ''}></label>
    <div class="tx-field"><label>Bot Token (Optional override)</label><input id="mc-tok" class="tx-inp mono" value="${esc(c.bot_token || '')}"></div>
    <div class="tx-field"><label>Chat ID</label><input id="mc-cid" class="tx-inp mono" value="${esc(c.chat_id || '')}"></div>
    <div class="tx-row">
      <button type="button" class="tx-btn sm warn" onclick="api('api/monitors/test-notify','POST').then(r=>toast(r&&r.ok?'✔ Sent':'Failed',r&&r.ok?'ok':'bad'))">Test Alert</button>
      <button type="button" class="tx-btn sm pri" onclick="saveMonConfig()">${esc(t('save'))}</button>
    </div>`);
}

async function saveMonConfig() {
  const r = await api('api/monitors/config', 'POST', {
    enabled: !!$('mc-tg')?.checked, public_status_enabled: !!$('mc-pub')?.checked,
    bot_token: $('mc-tok')?.value.trim() || '', chat_id: $('mc-cid')?.value.trim() || ''
  });
  toast(r && r.ok ? '✔ Saved' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  fetchMonitors();
}

async function checkMonNow(id) { await api('api/monitors/' + id + '/check', 'POST'); fetchMonitors(); }
async function toggleMonEnabled(id) { const m = TX.monitors.find(x => +x.id === +id); if (!m) return; await api('api/monitors/' + id, 'PUT', { ...m, enabled: !m.enabled }); fetchMonitors(); }
async function deleteMon(id) { if (!confirm('Delete monitor?')) return; await api('api/monitors/' + id, 'DELETE'); fetchMonitors(); }

/* ════════════════════ 6. OUTBOUND (XRAY CORE) ════════════════════ */
window.fetchOutbound = async function (quiet) {
  const r = await api('api/outbound/status');
  if (r && r.ok) {
    TX.outbound = r.config || { nodes: [], subs: [] };
    TX.outbound.xray_installed = !!r.xray_installed;
    TX.outbound.xray_version = r.xray_version || '';
    TX.outboundRun = !!r.running;
  }
  if (!quiet && TX.view === 'outbound') renderCurrentView();
};

window.renderOutboundView = function (root) {
  const ob = TX.outbound || {};
  const nodes = ob.nodes || [];
  const subs = ob.subs || [];
  root.innerHTML = `
    <div class="tx-hdr">
      <div>
        <h2>${esc(t('v_outbound'))}</h2>
        <div class="tx-sub">${isFa() ? 'مدیریت هسته Xray برای عبور امن ترافیک گیت‌هاب، تلگرام، دیتاسنتر و سرورها' : 'Outbound Xray proxy core for GitHub, Telegram, Datacenters & remote nodes'}</div>
      </div>
      <div class="tx-row">
        <span class="tx-pill ${TX.outboundRun ? 'ok' : 'bad'} mono">${TX.outboundRun ? 'RUNNING' : 'STOPPED'} · ${esc(ob.xray_installed ? ('Xray ' + ob.xray_version) : 'No Core')}</span>
        <button type="button" class="tx-btn sm ok" onclick="obSaveAndStart(true)">▶ ${isFa() ? 'شروع و ذخیره' : 'Start & Save'}</button>
        <button type="button" class="tx-btn sm bad" onclick="obStop()">■ ${isFa() ? 'توقف' : 'Stop'}</button>
        <button type="button" class="tx-btn sm" onclick="obTestConn()">⚡ ${isFa() ? 'تست' : 'Test'}</button>
      </div>
    </div>

    <div class="tx-grid-asymm" style="margin-bottom:14px;">
      <div class="tx-card">
        <div class="tx-card-hdr"><b>${isFa() ? 'کانفیگ‌های Outbound' : 'Proxy Nodes'} (${nodes.length})</b>
          <div class="tx-row" style="gap:5px;">
            <select class="tx-sel" style="width:auto; padding:3px 7px; font-size:0.7rem;" onchange="OPS_UI.obProbeMode=this.value;">
              <option value="real_delay" ${OPS_UI.obProbeMode === 'real_delay' ? 'selected' : ''}>Real Delay</option>
              <option value="tcp" ${OPS_UI.obProbeMode === 'tcp' ? 'selected' : ''}>TCP</option>
              <option value="http" ${OPS_UI.obProbeMode === 'http' ? 'selected' : ''}>HTTP</option>
            </select>
            <button type="button" class="tx-btn xs" onclick="obPingNode('')">⚡ ${isFa() ? 'تست همه' : 'Ping All'}</button>
            <button type="button" class="tx-btn xs" onclick="obDisableDead()">⏸ Dead</button>
            <button type="button" class="tx-btn xs" onclick="openObSubModal()">☁ Subs (${subs.length})</button>
            <button type="button" class="tx-btn xs pri" onclick="openObAddModal()">+ URI</button>
          </div>
        </div>
        ${nodes.length ? nodes.map((n, idx) => {
          const act = n.id === ob.active_node_id;
          const d = n.last_delay_ms || 0;
          return `<div class="tx-between" style="padding:8px 0; border-bottom:1px solid var(--border); gap:8px;">
            <label class="tx-row" style="cursor:pointer; flex:1; min-width:0;">
              <input type="radio" name="ob-act" ${act ? 'checked' : ''} onchange="obSelectNode(${idx})">
              <div style="min-width:0;">
                <div style="font-weight:700; font-size:0.84rem;">${esc(n.name)}</div>
                <div class="mono" style="font-size:0.7rem; color:var(--muted);">${esc(n.proto || '')} · ${esc(n.address || '')}</div>
              </div>
            </label>
            <div class="tx-row" style="gap:5px;">
              <span class="tx-pill ${d > 0 ? 'ok' : (d < 0 ? 'bad' : '')} mono">${d > 0 ? d + 'ms' : (d < 0 ? 'TIMEOUT' : '—')}</span>
              <button type="button" class="tx-btn xs" data-node-id="${esc(n.id)}" onclick="obPingNode(this.dataset.nodeId)">⚡</button>
              <button type="button" class="tx-btn xs bad" onclick="obDeleteNode(${idx})">✕</button>
            </div>
          </div>`;
        }).join('') : `<div class="tx-empty">${esc(t('no_data'))}</div>`}
      </div>

      <div class="tx-card">
        <div class="tx-card-hdr"><b>${isFa() ? 'مسیرهای روتینگ و هسته Xray' : 'Routing & Xray Core'}</b></div>
        <label class="tx-check-row"><span>GitHub & Releases</span><input type="checkbox" id="ob-gh" ${ob.use_github !== false ? 'checked' : ''}></label>
        <label class="tx-check-row"><span>Telegram Bot API</span><input type="checkbox" id="ob-tg" ${ob.use_telegram !== false ? 'checked' : ''}></label>
        <label class="tx-check-row"><span>Foreign Nodes</span><input type="checkbox" id="ob-fr" ${ob.use_foreign ? 'checked' : ''}></label>
        <label class="tx-check-row"><span>Cloudflare / ArvanDNS</span><input type="checkbox" id="ob-cf" ${ob.use_cloudflare ? 'checked' : ''}></label>
        <label class="tx-check-row"><span>Cloud Datacenters</span><input type="checkbox" id="ob-dc" ${ob.use_datacenter ? 'checked' : ''}></label>
        <label class="tx-check-row"><span>GeoIP Lookup</span><input type="checkbox" id="ob-geo" ${ob.use_geoip ? 'checked' : ''}></label>
        <div style="margin:10px 0; padding-top:10px; border-top:1px solid var(--border);">
          <label class="tx-check-row"><span>${isFa() ? 'لودبالانس و فیل‌اور خودکار (Load Balance)' : 'Load Balance & Auto-Failover'}</span><input type="checkbox" id="ob-lb-en" ${ob.mode === 'loadbalance' ? 'checked' : ''}></label>
          <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px;">
            <div class="tx-field" style="margin:0;"><label>Strategy</label>
              <select id="ob-lb-st" class="tx-sel">
                ${[['leastPing', 'Least Ping'], ['leastLoad', 'Least Load'], ['roundRobin', 'Round-Robin'], ['random', 'Random']].map(([v, l]) => `<option value="${v}" ${(ob.lb_strategy || 'leastPing') === v ? 'selected' : ''}>${l}</option>`).join('')}
              </select>
            </div>
            <div class="tx-field" style="margin:0;"><label>Health Interval</label>
              <select id="ob-lb-int" class="tx-sel">
                ${['15s', '30s', '60s'].map(v => `<option value="${v}" ${(ob.probe_interval || '30s') === v ? 'selected' : ''}>${v}</option>`).join('')}
              </select>
            </div>
          </div>
        </div>
        <div class="tx-row" style="margin-top:10px;">
          <button type="button" class="tx-btn xs pri" onclick="obSaveAndStart(false)">💾 ${esc(t('save'))}</button>
          <button type="button" class="tx-btn xs ok" onclick="obCoreAct('install')">⬇ Install</button>
          <button type="button" class="tx-btn xs warn" onclick="obCoreAct('reinstall')">↺ Reinstall</button>
          <button type="button" class="tx-btn xs bad" onclick="obCoreAct('uninstall')">🗑</button>
          <button type="button" class="tx-btn xs" onclick="obShowLogs()">📜 Logs</button>
        </div>
        <pre class="tx-pre" id="ob-out" style="margin-top:10px; max-height:130px;">127.0.0.1:10808</pre>
      </div>
    </div>`;
};

async function obSaveAndStart(startNow) {
  const ob = { ...TX.outbound };
  ob.enabled = startNow ? true : !!ob.enabled;
  ob.use_github = !!$('ob-gh')?.checked;
  ob.use_telegram = !!$('ob-tg')?.checked;
  ob.use_foreign = !!$('ob-fr')?.checked;
  ob.use_cloudflare = !!$('ob-cf')?.checked;
  ob.use_datacenter = !!$('ob-dc')?.checked;
  ob.use_geoip = !!$('ob-geo')?.checked;
  ob.mode = $('ob-lb-en')?.checked ? 'loadbalance' : 'single';
  if ($('ob-lb-st')) ob.lb_strategy = $('ob-lb-st').value || 'leastPing';
  if ($('ob-lb-int')) ob.probe_interval = $('ob-lb-int').value || '30s';
  const r = await api('api/outbound/save', 'POST', { ...ob, save_only: !startNow });
  toast((r && (r.message || r.error)) || 'Saved', r && r.ok ? 'ok' : 'bad');
  fetchOutbound();
}
async function obSelectNode(idx) {
  TX.outbound.active_node_id = TX.outbound.nodes[idx]?.id || '';
  await obSaveAndStart(TX.outboundRun);
}
async function obDeleteNode(idx) { TX.outbound.nodes.splice(idx, 1); await obSaveAndStart(false); }
async function obStop() { const r = await api('api/outbound/stop', 'POST'); toast(r && r.ok ? 'Stopped' : 'Failed', r && r.ok ? 'ok' : 'bad'); fetchOutbound(); }
async function obTestConn() {
  if ($('ob-out')) $('ob-out').textContent = 'Testing...';
  const r = await api('api/outbound/test', 'POST');
  if ($('ob-out')) $('ob-out').textContent = (r && (r.output || r.error)) || 'Done';
}
async function obShowLogs() {
  const r = await api('api/outbound/logs');
  openModal('Xray Core Logs', `<pre class="tx-pre">${esc((r && (r.logs || r.error)) || 'Empty')}</pre>`, '', 'lg');
}
async function obPingNode(nodeId) {
  toast('⚡ Measuring (' + (OPS_UI.obProbeMode || 'real_delay') + ')...');
  const r = await api('api/outbound/realdelay', 'POST', { node_id: nodeId || '', mode: OPS_UI.obProbeMode || 'real_delay' }, 90000);
  if (r && r.ok) { TX.outbound = r.config || TX.outbound; toast(`✔ OK: ${r.ok_count}, Fail: ${r.failed_count}`, 'ok'); renderCurrentView(); }
  else toast((r && r.error) || 'Failed', 'bad');
}
async function obDisableDead() {
  const nodes = (TX.outbound && TX.outbound.nodes) || [];
  let cnt = 0;
  nodes.forEach(n => { if ((n.last_delay_ms || 0) < 0) { n.enabled = false; cnt++; } });
  if (!cnt) { toast(isFa() ? 'کانفیگ قطع‌شده‌ای یافت نشد' : 'No dead nodes found'); return; }
  await obSaveAndStart(false);
  toast(`✔ Disabled ${cnt} dead node(s)`, 'ok');
}
async function obCoreAct(act) {
  if (act !== 'install' && !confirm('Proceed with Xray ' + act + '?')) return;
  toast('⏳ ' + act + ' Xray...');
  const r = await api('api/outbound/' + act, 'POST', {}, 120000);
  toast((r && (r.message || r.error)) || 'Done', r && r.ok ? 'ok' : 'bad');
  fetchOutbound();
}
function openObAddModal() {
  openModal('Add Outbound URI', `<div class="tx-field"><label>URI (vless://, vmess://, trojan://, ss://, socks5://)</label><textarea id="oba-uri" class="tx-ta mono"></textarea></div>`,
    `<button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('cancel'))}</button><button type="button" class="tx-btn sm pri" onclick="submitObUri()">Add & Start</button>`);
}
async function submitObUri() {
  const uri = $('oba-uri').value.trim();
  if (!uri.includes('://')) { toast('Invalid URI', 'bad'); return; }
  const id = 'tx-' + Date.now();
  let name = uri.split('://')[0].toUpperCase() + ' Node';
  try { const u = new URL(uri); if (u.hash) name = decodeURIComponent(u.hash.slice(1)); } catch (e) {}
  TX.outbound.nodes = TX.outbound.nodes || [];
  TX.outbound.nodes.unshift({ id, name, uri, proto: uri.split('://')[0], enabled: true });
  TX.outbound.active_node_id = id;
  closeModal();
  await obSaveAndStart(true);
}
function openObSubModal() {
  const subs = TX.outbound.subs || [];
  openModal('Subscriptions', `
    <div style="display:grid; grid-template-columns:1fr 2fr auto; gap:8px; margin-bottom:12px;">
      <input id="obs-n" class="tx-inp" placeholder="Name"><input id="obs-u" class="tx-inp mono" placeholder="https://...">
      <button type="button" class="tx-btn sm pri" onclick="fetchObSub()">+ Fetch</button>
    </div>
    ${subs.map((s, i) => `<div class="tx-between" style="padding:7px 0; border-bottom:1px solid var(--border);"><b>${esc(s.name)}</b><span class="tx-pill">${s.node_count || 0}</span><button type="button" class="tx-btn xs bad" onclick="delObSub(${i})">✕</button></div>`).join('') || '<div class="tx-sub">No subscriptions</div>'}`);
}
async function fetchObSub() {
  const r = await api('api/outbound/sub/fetch', 'POST', { name: $('obs-n').value.trim(), url: $('obs-u').value.trim() });
  toast(r && r.ok ? '✔ Fetched' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  await fetchOutbound();
  closeModal();
}
async function delObSub(i) { TX.outbound.subs.splice(i, 1); await obSaveAndStart(false); closeModal(); }

/* ════════════════════ 7. DOMAINS, CLOUD DNS & SSL ════════════════════ */
window.fetchDomains = async function () {
  const [r, re] = await Promise.all([api('api/cloudflare/status'), api('api/cloudflare/expiry').catch(() => null)]);
  if (r && r.ok) TX.domains = { zones: r.zones || [], records: r.records || [], config: r.config || {} };
  if (re && re.ok && re.expiry) OPS_UI.domExpiry = re.list || Object.values(re.expiry);
  if (TX.view === 'domains') renderCurrentView();
};

window.renderDomainsView = function (root) {
  const { zones, records, config } = TX.domains;
  if (!OPS_UI.domZone && zones.length) OPS_UI.domZone = zones[0].id;
  const q = OPS_UI.domSearch.trim().toLowerCase();
  const list = records.filter(r => (!OPS_UI.domZone || r.zone_id === OPS_UI.domZone) && (!q || (`${r.name} ${r.content} ${r.type}`).toLowerCase().includes(q)));
  const selCnt = OPS_UI.domSel.size;

  root.innerHTML = `
    <div class="tx-hdr">
      <div>
        <h2>${esc(t('v_domains'))}</h2>
        <div class="tx-sub">${isFa() ? 'مدیریت Cloudflare و آروان، عملیات گروهی Proxy/حذف، پایش انقضای دامنه و صدور گواهی SSL' : 'Cloudflare & ArvanCloud DNS, Bulk Proxy/Delete, Domain Expiry WHOIS & Let\'s Encrypt SSL'}</div>
      </div>
      <div class="tx-row">
        <button type="button" class="tx-btn sm" onclick="refreshDomExpiryNow()">📅 ${isFa() ? 'انقضای دامنه‌ها' : 'Expiry WHOIS'}</button>
        <button type="button" class="tx-btn sm" onclick="openDnsCfgDrawer()">⚙ API Keys</button>
        <button type="button" class="tx-btn sm" onclick="syncAllDns()">↻ ${isFa() ? 'همگام‌سازی' : 'Sync DNS'}</button>
        <button type="button" class="tx-btn sm ok" onclick="openCertModal()">🔐 ${isFa() ? 'صدور SSL' : 'Issue SSL'}</button>
        <button type="button" class="tx-btn sm pri" onclick="openDnsRecModal()">${ic('plus', 13)}<span>${isFa() ? 'رکورد جدید' : 'Add Record'}</span></button>
      </div>
    </div>

    ${OPS_UI.domExpiry && OPS_UI.domExpiry.length ? `
      <div class="tx-group-dock" style="margin-bottom:10px;">
        <span style="font-size:0.74rem; font-weight:800; color:var(--muted);">📅 WHOIS:</span>
        ${OPS_UI.domExpiry.slice(0, 8).map(ex => {
          const days = Number(ex.days_left);
          const cls = !isNaN(days) ? (days <= 15 ? 'bad' : (days <= 45 ? 'warn' : 'ok')) : '';
          return `<span class="tx-pill ${cls} mono">${esc(ex.domain || ex.zone || '')}: ${!isNaN(days) ? (days + 'd') : esc(ex.expires_at || '—')}</span>`;
        }).join('')}
      </div>` : ''}

    <div class="tx-between" style="margin-bottom:12px; flex-wrap:wrap; gap:8px;">
      <div class="tx-chips">
        <button type="button" class="tx-chip ${!OPS_UI.domZone ? 'active' : ''}" onclick="OPS_UI.domZone=''; renderCurrentView();">${esc(t('all'))} (${records.length})</button>
        ${zones.map(z => `<button type="button" class="tx-chip ${OPS_UI.domZone === z.id ? 'active' : ''}" data-zone-id="${esc(z.id)}" onclick="OPS_UI.domZone=this.dataset.zoneId; renderCurrentView();">${esc(z.name)} <span style="opacity:.65;">(${esc(z.provider || 'cf')})</span></button>`).join('')}
      </div>
      <div class="tx-row" style="gap:6px;">
        ${selCnt ? `
          <span class="tx-pill sky mono">${selCnt} selected</span>
          <button type="button" class="tx-btn xs warn" onclick="domBulkProxy(true)">☁ Proxy ON</button>
          <button type="button" class="tx-btn xs" onclick="domBulkProxy(false)">Direct OFF</button>
          <button type="button" class="tx-btn xs bad" onclick="domBulkDelete()">🗑 Delete (${selCnt})</button>` : ''}
        <input class="tx-inp" style="width:210px; padding:6px 10px;" value="${esc(OPS_UI.domSearch)}" placeholder="${esc(t('search'))}" oninput="OPS_UI.domSearch=this.value; renderCurrentView();">
      </div>
    </div>

    <div class="tx-table-wrap"><table class="tx-table">
      <thead><tr><th style="width:32px;"><input type="checkbox" onchange="domToggleSelectAll(this.checked)"></th><th>Name</th><th>Type</th><th>Value</th><th>Proxy</th><th></th></tr></thead>
      <tbody>
        ${list.length ? list.slice(0, 100).map(rec => `<tr>
          <td><input type="checkbox" ${OPS_UI.domSel.has(rec.id) ? 'checked' : ''} data-rid="${esc(rec.id)}" onchange="domToggleSel(this.dataset.rid, this.checked)"></td>
          <td class="mono"><b>${esc(rec.name)}</b></td>
          <td><span class="tx-pill sky mono">${esc(rec.type)}</span></td>
          <td class="mono" style="cursor:pointer;" data-copy="${esc(rec.content)}" data-copy-lbl="Value">${esc(rec.content)}</td>
          <td><span class="tx-pill ${rec.proxied ? 'warn' : ''}">${rec.proxied ? '☁ Proxied' : 'Direct'}</span></td>
          <td><button type="button" class="tx-btn xs bad" data-zone-id="${esc(rec.zone_id)}" data-rec-id="${esc(rec.id)}" onclick="deleteDnsRec(this.dataset.zoneId, this.dataset.recId)">✕</button></td>
        </tr>`).join('') : `<tr><td colspan="6" style="text-align:center; color:var(--muted); padding:24px;">${esc(config.enabled || config.arvan_enabled ? t('no_data') : 'Configure Cloudflare or ArvanCloud API keys first')}</td></tr>`}
      </tbody>
    </table></div>`;
};

function domToggleSel(id, checked) {
  if (checked) OPS_UI.domSel.add(id); else OPS_UI.domSel.delete(id);
  renderCurrentView();
}
function domToggleSelectAll(checked) {
  const { records } = TX.domains;
  const q = OPS_UI.domSearch.trim().toLowerCase();
  const list = records.filter(r => (!OPS_UI.domZone || r.zone_id === OPS_UI.domZone) && (!q || (`${r.name} ${r.content} ${r.type}`).toLowerCase().includes(q)));
  if (checked) list.slice(0, 100).forEach(r => OPS_UI.domSel.add(r.id));
  else OPS_UI.domSel.clear();
  renderCurrentView();
}
async function domBulkProxy(proxied) {
  const targets = (TX.domains.records || []).filter(r => OPS_UI.domSel.has(r.id));
  if (!targets.length) return;
  toast('⏳ Updating proxy...');
  const r = await api('api/cloudflare/bulk-proxy', 'POST', {
    proxied: !!proxied,
    items: targets.map(rec => ({ zone_id: rec.zone_id, record_id: rec.id, type: rec.type, name: rec.name, content: rec.content, ttl: rec.ttl || 1 }))
  }, 45000);
  if (r && r.ok) { OPS_UI.domSel.clear(); toast(r.message || '✔ Updated', 'ok'); fetchDomains(); }
  else toast((r && r.error) || 'Failed', 'bad');
}
async function domBulkDelete() {
  const targets = (TX.domains.records || []).filter(r => OPS_UI.domSel.has(r.id));
  if (!targets.length || !confirm(`Delete ${targets.length} selected DNS records?`)) return;
  const r = await api('api/cloudflare/bulk-delete', 'POST', {
    items: targets.map(rec => ({ zone_id: rec.zone_id, record_id: rec.id }))
  }, 45000);
  if (r && r.ok) { OPS_UI.domSel.clear(); toast(r.message || '✔ Deleted', 'ok'); fetchDomains(); }
  else toast((r && r.error) || 'Failed', 'bad');
}
async function refreshDomExpiryNow() {
  toast('📅 Checking WHOIS domain expiry...');
  const r = await api('api/cloudflare/expiry?refresh=1', 'GET', undefined, 30000);
  if (r && r.ok && r.expiry) { OPS_UI.domExpiry = r.list || Object.values(r.expiry); toast('✔ Expiry updated', 'ok'); renderCurrentView(); }
  else toast((r && r.error) || 'Failed', 'bad');
}

function openDnsCfgDrawer() {
  const c = TX.domains.config || {};
  openDrawer('Cloud DNS API Settings', 'Cloudflare & ArvanCloud', `
    <div class="tx-card">
      <label class="tx-check-row"><span>Enable Cloudflare</span><input type="checkbox" id="dc-cf" ${c.enabled ? 'checked' : ''}></label>
      <div class="tx-field"><label>Auth Mode</label>
        <select id="dc-mode" class="tx-sel" onchange="$('dc-tok-w').classList.toggle('hidden',this.value==='global'); $('dc-glb-w').classList.toggle('hidden',this.value!=='global');">
          <option value="token" ${c.auth_mode !== 'global' ? 'selected' : ''}>API Token</option>
          <option value="global" ${c.auth_mode === 'global' ? 'selected' : ''}>Global API Key</option>
        </select>
      </div>
      <div id="dc-tok-w" class="tx-field ${c.auth_mode === 'global' ? 'hidden' : ''}"><label>Cloudflare API Token</label><input id="dc-cft" type="password" class="tx-inp mono" placeholder="Enter new token to change"></div>
      <div id="dc-glb-w" class="${c.auth_mode === 'global' ? '' : 'hidden'}">
        <div class="tx-field"><label>Account Email</label><input id="dc-cfem" class="tx-inp mono" value="${esc(c.email || '')}"></div>
        <div class="tx-field"><label>Global API Key</label><input id="dc-cfak" type="password" class="tx-inp mono" placeholder="Global API Key"></div>
      </div>
      <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px; margin-bottom:10px;">
        <label class="tx-check-row" style="margin:0;"><span>CF Auto-Sync</span><input type="checkbox" id="dc-cfas" ${c.auto_sync ? 'checked' : ''}></label>
        <input id="dc-cfint" type="number" class="tx-inp mono" value="${c.sync_interval_min || 60}" placeholder="Min">
      </div>
      <label class="tx-check-row"><span>Enable ArvanCloud</span><input type="checkbox" id="dc-ar" ${c.arvan_enabled ? 'checked' : ''}></label>
      <div class="tx-field"><label>ArvanCloud API Key</label><input id="dc-art" type="password" class="tx-inp mono" placeholder="Apikey ..."></div>
      <button type="button" class="tx-btn sm pri" onclick="saveDnsCfg()">💾 ${esc(t('save'))}</button>
    </div>`);
}

async function saveDnsCfg() {
  const r = await api('api/cloudflare/save', 'POST', {
    provider: 'all', enabled: !!$('dc-cf')?.checked,
    auth_mode: $('dc-mode')?.value || 'token',
    api_token: $('dc-cft')?.value.trim() || '',
    email: $('dc-cfem')?.value.trim() || '',
    api_key: $('dc-cfak')?.value.trim() || '',
    auto_sync: !!$('dc-cfas')?.checked,
    sync_interval_min: parseInt($('dc-cfint')?.value || '60', 10) || 60,
    arvan_enabled: !!$('dc-ar')?.checked, arvan_api_key: $('dc-art')?.value.trim() || ''
  });
  toast(r && r.ok ? '✔ Saved' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  closeDrawer();
  syncAllDns();
}

async function syncAllDns() {
  toast('↻ Syncing DNS...');
  const r = await api('api/cloudflare/sync', 'POST', {}, 45000);
  toast(r && r.ok ? '✔ Synced' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  fetchDomains();
}

function openDnsRecModal() {
  const zones = TX.domains.zones || [];
  if (!zones.length) { toast('Sync DNS zones first', 'bad'); return; }
  openModal('Add DNS Record', `
    <div class="tx-field"><label>Zone</label><select id="dr-z" class="tx-sel">${zones.map(z => `<option value="${esc(z.id)}">${esc(z.name)}</option>`).join('')}</select></div>
    <div style="display:grid; grid-template-columns:110px 1fr; gap:10px;">
      <div class="tx-field"><label>Type</label><select id="dr-t" class="tx-sel"><option>A</option><option>AAAA</option><option>CNAME</option><option>TXT</option></select></div>
      <div class="tx-field"><label>Name</label><input id="dr-n" class="tx-inp mono" placeholder="sub"></div>
    </div>
    <div class="tx-field"><label>Content</label><input id="dr-v" class="tx-inp mono" placeholder="1.2.3.4"></div>
    <label class="tx-check-row"><span>Cloudflare Proxy (Orange Cloud)</span><input type="checkbox" id="dr-p"></label>`,
    `<button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('cancel'))}</button><button type="button" class="tx-btn sm pri" onclick="saveDnsRec()">${esc(t('create'))}</button>`);
}

async function saveDnsRec() {
  const r = await api('api/cloudflare/record', 'POST', {
    zone_id: $('dr-z').value, type: $('dr-t').value, name: $('dr-n').value.trim(),
    content: $('dr-v').value.trim(), ttl: 1, proxied: !!$('dr-p')?.checked
  });
  if (r && r.ok) { toast('✔ Created', 'ok'); closeModal(); fetchDomains(); } else toast((r && r.error) || 'Failed', 'bad');
}

async function deleteDnsRec(zoneId, recId) {
  if (!confirm('Delete DNS record?')) return;
  const r = await api('api/cloudflare/record', 'DELETE', { zone_id: zoneId, record_id: recId });
  toast(r && r.ok ? '✔ Deleted' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  fetchDomains();
}

function openCertModal() {
  openModal('🔐 Issue SSL Certificate', `
    <div class="tx-field"><label>Domain</label><input id="cr-dom" class="tx-inp mono" placeholder="panel.example.com"></div>
    <div class="tx-field"><label>Challenge</label><select id="cr-m" class="tx-sel"><option value="auto">Auto (DNS-01 / HTTP-01)</option><option value="dns">Cloud DNS-01</option><option value="http">HTTP-01</option></select></div>
    <div id="cr-st" class="tx-sub" style="margin-top:8px;">Ready</div>`,
    `<button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('close'))}</button><button type="button" class="tx-btn sm pri" id="cr-go" onclick="startCertIssue()">Issue SSL</button>`, 'sm');
}

async function startCertIssue() {
  const dom = $('cr-dom').value.trim();
  if (!dom) return;
  $('cr-go').disabled = true;
  const r = await api('api/cloudflare/cert/issue', 'POST', { domain: dom, challenge: $('cr-m').value });
  if (!r || !r.ok) { $('cr-st').textContent = (r && r.error) || 'Failed'; $('cr-go').disabled = false; return; }
  if (OPS_UI.certPoll) clearInterval(OPS_UI.certPoll);
  OPS_UI.certPoll = setInterval(async () => {
    const st = await api('api/cloudflare/cert/status');
    const j = st && st.job;
    if (!j) return;
    if ($('cr-st')) $('cr-st').textContent = j.message || j.phase || '...';
    if (!j.running) {
      clearInterval(OPS_UI.certPoll);
      if ($('cr-go')) $('cr-go').disabled = false;
      if (!j.error) { toast('✔ SSL Issued!', 'ok'); apiDownload('api/cloudflare/cert/download?domain=' + encodeURIComponent(j.domain || dom), dom + '-ssl.zip'); }
      else toast(j.error, 'bad');
    }
  }, 2000);
}

/* ════════════════════ 8. CLOUD DATACENTERS ════════════════════ */
window.fetchDatacenters = async function () {
  const [st, sr] = await Promise.all([api('api/datacenters/status'), api('api/datacenters/servers', 'GET', undefined, 30000)]);
  TX.dcStatus = { config: (st && st.config) || {}, servers: (sr && sr.servers) || [] };
  if (TX.view === 'datacenters') renderCurrentView();
};

window.renderDatacentersView = function (root) {
  const srvs = TX.dcStatus.servers || [];
  root.innerHTML = `
    <div class="tx-hdr">
      <div>
        <h2>${esc(t('v_datacenters'))}</h2>
        <div class="tx-sub">${isFa() ? 'مدیریت سرورهای ابری Hetzner، DigitalOcean و Linode + ایمپورت مستقیم' : 'Hetzner, DigitalOcean & Linode VM management, power controls & 1-click import'}</div>
      </div>
      <div class="tx-row">
        <button type="button" class="tx-btn sm" onclick="openDCCfgDrawer()">⚙ API Keys</button>
        <button type="button" class="tx-btn sm" onclick="fetchDatacenters()">↻ ${esc(t('refresh'))}</button>
        <button type="button" class="tx-btn sm pri" onclick="openDCCreateModal()">${ic('plus', 13)}<span>${isFa() ? 'ساخت سرور ابری' : 'Create VM'}</span></button>
      </div>
    </div>
    ${srvs.length ? `<div class="tx-grid-3">${srvs.map(s => `
      <div class="tx-card">
        <div class="tx-between" style="margin-bottom:8px;">
          <span class="tx-pill sky mono">${esc(String(s.provider || '').toUpperCase())}</span>
          <span class="tx-pill ${['running', 'active'].includes(String(s.status).toLowerCase()) ? 'ok' : 'warn'} mono">${esc(s.status)}</span>
        </div>
        <strong style="font-size:0.95rem;">${esc(s.name)}</strong>
        <div class="mono" style="font-size:0.74rem; color:var(--muted); margin:5px 0 10px;">${esc(s.ipv4 || '—')} · ${esc(s.region || '')} · ${esc(s.plan || '')}</div>
        <div class="tx-row" style="gap:5px;" data-provider="${esc(s.provider)}" data-srv-id="${esc(s.id)}" data-srv-name="${esc(s.name)}" data-ipv4="${esc(s.ipv4 || '')}" data-region="${esc(s.region || '')}">
          <button type="button" class="tx-btn xs ok" onclick="const d=this.parentElement.dataset; dcPower(d.provider, d.srvId, 'poweron')">▶ On</button>
          <button type="button" class="tx-btn xs warn" onclick="const d=this.parentElement.dataset; dcPower(d.provider, d.srvId, 'reboot')">↻</button>
          <button type="button" class="tx-btn xs bad" onclick="const d=this.parentElement.dataset; dcPower(d.provider, d.srvId, 'poweroff')">■ Off</button>
          ${s.ipv4 ? `<button type="button" class="tx-btn xs pri" onclick="const d=this.parentElement.dataset; dcImportNode(d.provider, d.srvName, d.ipv4, d.region)">+ Import</button>` : ''}
        </div>
      </div>`).join('')}</div>` : `<div class="tx-empty">No cloud VMs found. Configure Datacenter API Keys or refresh.</div>`}`;
};

function openDCCfgDrawer() {
  const c = TX.dcStatus.config || {};
  openDrawer('Datacenter API Keys', 'Hetzner · DigitalOcean · Linode', `
    <div class="tx-card">
      <label class="tx-check-row"><span>Route via Master Outbound Xray</span><input type="checkbox" id="dck-ob" ${c.use_outbound ? 'checked' : ''}></label>
      <label class="tx-check-row"><span>Hetzner Cloud</span><input type="checkbox" id="dck-hze" ${c.hetzner?.enabled ? 'checked' : ''}></label>
      <div class="tx-field"><input id="dck-hzt" type="password" class="tx-inp mono" placeholder="Hetzner API Token"></div>
      <label class="tx-check-row"><span>DigitalOcean</span><input type="checkbox" id="dck-doe" ${c.digitalocean?.enabled ? 'checked' : ''}></label>
      <div class="tx-field"><input id="dck-dot" type="password" class="tx-inp mono" placeholder="DigitalOcean Token"></div>
      <label class="tx-check-row"><span>Linode / Akamai</span><input type="checkbox" id="dck-lne" ${c.linode?.enabled ? 'checked' : ''}></label>
      <div class="tx-field"><input id="dck-lnt" type="password" class="tx-inp mono" placeholder="Linode Token"></div>
      <button type="button" class="tx-btn sm pri" onclick="saveDCCfg()">💾 ${esc(t('save'))}</button>
    </div>`);
}
async function saveDCCfg() {
  const r = await api('api/datacenters/config', 'POST', {
    use_outbound: !!$('dck-ob')?.checked,
    hetzner: { enabled: !!$('dck-hze')?.checked, token: $('dck-hzt')?.value.trim() || '' },
    digitalocean: { enabled: !!$('dck-doe')?.checked, token: $('dck-dot')?.value.trim() || '' },
    linode: { enabled: !!$('dck-lne')?.checked, token: $('dck-lnt')?.value.trim() || '' }
  });
  toast(r && r.ok ? '✔ Saved' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  closeDrawer();
  fetchDatacenters();
}
async function dcPower(provider, server_id, action) {
  const r = await api('api/datacenters/action', 'POST', { provider, server_id, action }, 30000);
  toast((r && (r.message || r.error)) || 'Done', r && r.ok ? 'ok' : 'bad');
  setTimeout(fetchDatacenters, 2000);
}
async function dcImportNode(provider, name, host, region) {
  const password = prompt('SSH Root Password for ' + name + ' (' + host + '):');
  if (!password) return;
  const r = await api('api/datacenters/import', 'POST', { provider, name, host, port: 22, username: 'root', password, region, role: 'foreign' });
  toast(r && r.ok ? '✔ Imported to Nodes' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  fetchServers();
}
async function openDCCreateModal() {
  const opt = await api('api/datacenters/options');
  openModal('Create Cloud VM', `
    <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
      <div class="tx-field"><label>Provider</label><select id="dcc-p" class="tx-sel"><option value="hetzner">Hetzner</option><option value="digitalocean">DigitalOcean</option><option value="linode">Linode</option></select></div>
      <div class="tx-field"><label>VM Name</label><input id="dcc-n" class="tx-inp" placeholder="mc-edge-1"></div>
      <div class="tx-field"><label>Region</label><input id="dcc-r" class="tx-inp mono" placeholder="fsn1 / fra1 / eu-central"></div>
      <div class="tx-field"><label>Plan / Size</label><input id="dcc-s" class="tx-inp mono" placeholder="cx22 / s-1vcpu-1gb"></div>
    </div>
    <div class="tx-field"><label>Image</label><input id="dcc-i" class="tx-inp mono" value="ubuntu-24.04"></div>
    <div class="tx-sub">${esc((opt && opt.note) || 'Select enabled cloud provider parameters.')}</div>`,
    `<button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('cancel'))}</button><button type="button" class="tx-btn sm pri" onclick="submitDCCreate()">Create VM</button>`);
}
async function submitDCCreate() {
  const r = await api('api/datacenters/create', 'POST', {
    provider: $('dcc-p').value, name: $('dcc-n').value.trim(), region: $('dcc-r').value.trim(),
    plan: $('dcc-s').value.trim(), image: $('dcc-i').value.trim()
  }, 45000);
  toast((r && (r.message || r.error)) || 'Requested', r && r.ok ? 'ok' : 'bad');
  closeModal();
  fetchDatacenters();
}

/* ════════════════════ 9. TERMINAL, FLEET, FILES & SCRIPT VAULT ════════════════════ */
function openTerminalFor(srvId) {
  OPS_UI.termTarget = String(srvId);
  goView('terminal');
}

window.refreshTermVault = async function () {
  const [r, rh] = await Promise.all([api('api/pro/scripts'), api('api/terminal/hosts').catch(() => null)]);
  if (r && r.ok) OPS_UI.vaultScripts = r.scripts || [];
  if (rh && rh.ok && Array.isArray(rh.hosts)) OPS_UI.customHosts = rh.hosts;
  if (TX.view === 'terminal') renderCurrentView();
};

window.renderTerminalView = function (root) {
  const tgtOpts = `
    <option value="local" ${OPS_UI.termTarget === 'local' ? 'selected' : ''}>[Master] Master Host (Local)</option>
    <option value="fleet:all" ${OPS_UI.termTarget === 'fleet:all' ? 'selected' : ''}>[Fleet] Broadcast: All</option>
    <option value="fleet:iran" ${OPS_UI.termTarget === 'fleet:iran' ? 'selected' : ''}>[Fleet] Broadcast: Iran</option>
    <option value="fleet:foreign" ${OPS_UI.termTarget === 'fleet:foreign' ? 'selected' : ''}>[Fleet] Broadcast: Foreign</option>
    ${TX.servers.map(s => `<option value="${s.id}" ${OPS_UI.termTarget === String(s.id) ? 'selected' : ''}>[${esc(s.country_code || (s.role === 'iran' ? 'IR' : 'FR'))}] ${esc(s.name)} (${esc(s.host)})</option>`).join('')}`;
  const isFleet = OPS_UI.termTarget.startsWith('fleet:');

  root.innerHTML = `
    <div class="tx-hdr">
      <div>
        <h2>${esc(t('v_terminal'))}</h2>
        <div class="tx-sub">${isFa() ? 'شِل زنده WebSocket، اتصال سریع SSH سفارشی، اجرای دسته‌ای Fleet، انتقال فایل بین سرورها (S2S) و خزانه اسکریپت' : 'Live WebSocket PTY, Custom SSH Quick-Connect, Fleet Broadcast, S2S File Transfer & Script Vault'}</div>
      </div>
      <div class="tx-row">
        <select id="tm-tgt" class="tx-sel" style="width:230px;" onchange="OPS_UI.termTarget=this.value; closePtyWS(); renderCurrentView();">${tgtOpts}</select>
        <div class="tx-tabs">
          <button type="button" class="tx-tab ${OPS_UI.termTab === 'pty' ? 'active' : ''}" onclick="OPS_UI.termTab='pty'; renderCurrentView();">Live PTY</button>
          <button type="button" class="tx-tab ${OPS_UI.termTab === 'custom' ? 'active' : ''}" onclick="OPS_UI.termTab='custom'; renderCurrentView();">Custom SSH</button>
          <button type="button" class="tx-tab ${OPS_UI.termTab === 'exec' ? 'active' : ''}" onclick="OPS_UI.termTab='exec'; renderCurrentView();">Exec / Fleet</button>
          <button type="button" class="tx-tab ${OPS_UI.termTab === 'files' ? 'active' : ''}" onclick="OPS_UI.termTab='files'; renderCurrentView(); fmListFiles();">Files & S2S</button>
          <button type="button" class="tx-tab ${OPS_UI.termTab === 'vault' ? 'active' : ''}" onclick="OPS_UI.termTab='vault'; renderCurrentView();">Vault (${OPS_UI.vaultScripts.length})</button>
        </div>
      </div>
    </div>

    ${OPS_UI.termTab === 'custom' ? `
      <div class="tx-grid-asymm">
        <div class="tx-card">
          <div class="tx-card-hdr"><b>🔌 ${isFa() ? 'اتصال سریع به هر سرور SSH دلخواه' : 'Quick-Connect Any External SSH Host'}</b></div>
          <div style="display:grid; grid-template-columns:2fr 90px; gap:10px;">
            <div class="tx-field"><label>Host / IP</label><input id="csh-h" class="tx-inp mono" placeholder="1.2.3.4"></div>
            <div class="tx-field"><label>Port</label><input id="csh-p" type="number" class="tx-inp mono" value="22"></div>
          </div>
          <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
            <div class="tx-field"><label>Username</label><input id="csh-u" class="tx-inp mono" value="root"></div>
            <div class="tx-field"><label>Password</label><input id="csh-pw" type="password" class="tx-inp" placeholder="••••••••"></div>
          </div>
          <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
            <label class="tx-check-row"><span>Route via Outbound Xray</span><input type="checkbox" id="csh-ob"></label>
            <label class="tx-check-row"><span>Save Host Credentials</span><input type="checkbox" id="csh-sv" checked></label>
          </div>
          <button type="button" class="tx-btn sm pri" onclick="connectCustomSSHNow()">⚡ Connect Live PTY</button>
        </div>
        <div class="tx-card">
          <div class="tx-card-hdr"><b>📌 ${isFa() ? 'هاست‌های SSH ذخیره‌شده' : 'Saved Custom Hosts'} (${OPS_UI.customHosts.length})</b></div>
          ${OPS_UI.customHosts.map((h, i) => `
            <div class="tx-between" style="padding:7px 0; border-bottom:1px solid var(--border); font-size:0.78rem;">
              <div class="mono"><b>${esc(h.host)}</b>:${h.port || 22} <span style="color:var(--muted);">(${esc(h.username || 'root')})</span></div>
              <button type="button" class="tx-btn xs pri" onclick="connectSavedCustomSSH(${i})">▶ Connect</button>
            </div>`).join('') || `<div class="tx-sub">${esc(t('no_data'))}</div>`}
        </div>
      </div>` : ''}

    ${OPS_UI.termTab === 'pty' ? `
      <div class="tx-card">
        <div class="tx-between" style="margin-bottom:8px;">
          <div class="tx-row" style="gap:6px;">
            <span class="tx-pill ${OPS_UI.termWS && OPS_UI.termWS.readyState === 1 ? 'ok' : ''}" id="pty-st">${OPS_UI.termWS && OPS_UI.termWS.readyState === 1 ? 'LIVE' : 'IDLE'}</span>
            ${isFleet ? '<span class="tx-pill warn">Select a single server for Live PTY (or use Exec tab for Fleet)</span>' : ''}
          </div>
          <div class="tx-row" style="gap:5px;">
            <button type="button" class="tx-btn xs pri" onclick="connectLivePTY()">⚡ Connect</button>
            <button type="button" class="tx-btn xs warn" onclick="sendPTYKey('\\x03')">Ctrl+C</button>
            <button type="button" class="tx-btn xs" onclick="OPS_UI.termBuf=''; if($('pty-scr')) $('pty-scr').textContent='';">Clear</button>
            <button type="button" class="tx-btn xs bad" onclick="closePtyWS()">Disconnect</button>
          </div>
        </div>
        <div id="pty-scr" class="tx-term-screen" tabindex="0" onkeydown="onPTYKeyDown(event)">${ansiToHtml(OPS_UI.termBuf || 'Click "Connect" to open an interactive PTY session...\n')}</div>
        <div class="tx-row" style="margin-top:8px; flex-wrap:nowrap;">
          <input id="pty-line" class="tx-inp mono" placeholder="Type command & Enter (or type directly inside terminal)..." onkeydown="if(event.key==='Enter'){event.preventDefault(); sendPTYLine();}">
          <button type="button" class="tx-btn sm pri" onclick="sendPTYLine()">Send</button>
        </div>
      </div>` : ''}

    ${OPS_UI.termTab === 'exec' ? `
      <div class="tx-card">
        <div class="tx-row" style="margin-bottom:8px;">
          ${['uptime && free -h', 'ss -tulnp', 'systemctl --failed', 'df -h'].map(cmd => `<button type="button" class="tx-btn xs" onclick="$('ex-cmd').value='${cmd}'; runExecCmd();">${esc(cmd)}</button>`).join('')}
        </div>
        <div class="tx-row" style="flex-wrap:nowrap; margin-bottom:10px;">
          <input id="ex-cmd" class="tx-inp mono" placeholder="uname -a && ip -br a" onkeydown="if(event.key==='Enter') runExecCmd();">
          <button type="button" class="tx-btn sm pri" id="ex-go" onclick="runExecCmd()">▶ ${esc(t('run'))}</button>
        </div>
        <pre class="tx-pre" id="ex-out" style="min-height:280px; max-height:460px;">Output will appear here...</pre>
      </div>` : ''}

    ${OPS_UI.termTab === 'files' ? `
      <div class="tx-card">
        <div class="tx-row" style="margin-bottom:10px; flex-wrap:nowrap;">
          <button type="button" class="tx-btn sm" onclick="fmUpDir()">⬆ Up</button>
          <input id="fm-dir" class="tx-inp mono" value="${esc(OPS_UI.fmPath)}" onkeydown="if(event.key==='Enter'){OPS_UI.fmPath=this.value; fmListFiles();}">
          <button type="button" class="tx-btn sm pri" onclick="OPS_UI.fmPath=$('fm-dir').value; fmListFiles();">Go</button>
          <button type="button" class="tx-btn sm" onclick="fmCreateItem('mkdir')">+ Dir</button>
          <button type="button" class="tx-btn sm" onclick="fmCreateItem('file')">+ File</button>
          <button type="button" class="tx-btn sm purple" onclick="openS2SFileCopyModal('')">⇄ S2S Copy</button>
          <label class="tx-btn sm ok" style="cursor:pointer;">Upload<input type="file" hidden onchange="fmUploadOne(this)"></label>
        </div>
        ${isFleet ? '<div class="tx-empty">Select a specific server or Master Host to browse files.</div>' : `
          <div style="border:1px solid var(--border); border-radius:9px; overflow:hidden; margin-bottom:10px;">
            ${OPS_UI.fmItems.map(it => {
              const isDir = !!(it.is_dir || it.type === 'dir');
              const fPath = it.path || ((OPS_UI.fmPath.replace(/\/+$/, '') || '') + '/' + it.name);
              return `
              <div class="tx-fm-row" data-path="${esc(fPath)}" data-name="${esc(it.name)}">
                <span class="mono" style="cursor:pointer; font-weight:700;" onclick="const p=this.parentElement.dataset.path; ${isDir ? 'OPS_UI.fmPath=p; fmListFiles();' : 'fmReadEdit(p)'}">${isDir ? '📁' : '📄'} ${esc(it.name)}</span>
                <div class="tx-row" style="gap:4px;">
                  <span class="mono" style="color:var(--muted); font-size:0.7rem;">${isDir ? '' : fmtBytes(it.size)}</span>
                  ${!isDir ? `<button type="button" class="tx-btn xs purple" onclick="openS2SFileCopyModal(this.closest('.tx-fm-row').dataset.path)" title="Copy to another server">⇄</button>` : ''}
                  ${!isDir ? `<button type="button" class="tx-btn xs" onclick="const d=this.closest('.tx-fm-row').dataset; fmDownloadOne(d.path, d.name)">⬇</button>` : ''}
                  <button type="button" class="tx-btn xs bad" onclick="fmDeleteOne(this.closest('.tx-fm-row').dataset.path)">✕</button>
                </div>
              </div>`;
            }).join('') || '<div class="tx-empty" style="padding:18px;">Click Go to load directory...</div>'}
          </div>`}
        <div id="fm-ed-box" class="${OPS_UI.fmEditFile ? '' : 'hidden'}">
          <div class="tx-between" style="margin-bottom:6px;"><b class="mono">${esc(OPS_UI.fmEditFile)}</b>
            <div class="tx-row" style="gap:5px;"><button type="button" class="tx-btn xs pri" onclick="fmSaveEdit()">💾 Save</button><button type="button" class="tx-btn xs" onclick="OPS_UI.fmEditFile=''; renderCurrentView();">Close</button></div>
          </div>
          <textarea id="fm-ed-ta" class="tx-ta mono" style="min-height:220px;"></textarea>
        </div>
      </div>` : ''}

    ${OPS_UI.termTab === 'vault' ? `
      <div class="tx-card">
        <div style="display:grid; grid-template-columns:1fr 2fr auto; gap:8px; margin-bottom:12px;">
          <input id="vl-name" class="tx-inp" placeholder="Script name">
          <input id="vl-cmd" class="tx-inp mono" placeholder="systemctl status ...">
          <button type="button" class="tx-btn sm pri" onclick="saveVaultScript()">+ Save</button>
        </div>
        ${OPS_UI.vaultScripts.map(sc => `
          <div class="tx-between" style="padding:8px 0; border-bottom:1px solid var(--border); gap:8px;">
            <div style="min-width:0; flex:1;"><b>${esc(sc.name)}</b><div class="mono" style="font-size:0.72rem; color:var(--muted);">${esc(sc.command)}</div></div>
            <div class="tx-row" style="gap:5px;">
              <button type="button" class="tx-btn xs ok" onclick="runVaultScript(${sc.id})">▶ Run</button>
              <button type="button" class="tx-btn xs bad" onclick="delVaultScript(${sc.id})">✕</button>
            </div>
          </div>`).join('') || `<div class="tx-empty">${esc(t('no_data'))}</div>`}
      </div>` : ''}`;
};

function closePtyWS() {
  OPS_UI.termSeq++;
  if (OPS_UI.termWS) {
    try { OPS_UI.termWS.close(); } catch (e) {}
    OPS_UI.termWS = null;
  }
  if (OPS_UI.termSid && TX.token) {
    api('api/ws-term/close', 'POST', { sid: OPS_UI.termSid }).catch(() => {});
    OPS_UI.termSid = '';
  }
  if ($('pty-st')) { $('pty-st').textContent = 'IDLE'; $('pty-st').className = 'tx-pill'; }
}

async function connectLivePTY() {
  if (OPS_UI.termTarget.startsWith('fleet:')) { toast('Pick a single server for Live PTY', 'bad'); return; }
  closePtyWS();
  const seq = OPS_UI.termSeq;
  let authParam = 'token=' + encodeURIComponent(TX.token);
  if (!String(TX.token || '').startsWith('sa.')) {
    const tr = await api('api/ws-ticket', 'POST');
    if (seq !== OPS_UI.termSeq) return;
    if (tr && tr.ok && tr.ticket) authParam = 'ticket=' + encodeURIComponent(tr.ticket);
  }
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const base = location.pathname.replace(/\/[^/]*$/, '/');
  OPS_UI.termSid = 'tx_' + Date.now().toString(36);
  const ep = OPS_UI.termTarget === 'local'
    ? `api/local/ws-term?${authParam}&sid=${OPS_UI.termSid}&cols=110&rows=28`
    : `api/servers/${OPS_UI.termTarget}/ws-term?${authParam}&sid=${OPS_UI.termSid}&cols=110&rows=28`;
  const ws = new WebSocket(proto + '//' + location.host + base + ep);
  OPS_UI.termWS = ws;
  OPS_UI.termBuf = '';
  ws.onopen = () => {
    if ($('pty-st')) { $('pty-st').textContent = 'LIVE PTY'; $('pty-st').className = 'tx-pill ok'; }
    $('pty-scr')?.focus();
  };
  ws.onmessage = ev => {
    if (typeof ev.data === 'string') {
      OPS_UI.termBuf = (OPS_UI.termBuf + ev.data).slice(-48000);
      const scr = $('pty-scr');
      if (scr) { scr.innerHTML = ansiToHtml(OPS_UI.termBuf); scr.scrollTop = scr.scrollHeight; }
    }
  };
  ws.onclose = () => {
    if (OPS_UI.termWS === ws) OPS_UI.termWS = null;
    if ($('pty-st')) { $('pty-st').textContent = 'CLOSED'; $('pty-st').className = 'tx-pill bad'; }
  };
}

async function connectCustomSSHNow() {
  const host = $('csh-h')?.value.trim();
  if (!host) { toast('Host required', 'bad'); return; }
  await openCustomSSHPty({
    host, port: parseInt($('csh-p')?.value || '22', 10) || 22,
    username: $('csh-u')?.value.trim() || 'root',
    password: $('csh-pw')?.value || '',
    use_outbound: !!$('csh-ob')?.checked, save_cred: !!$('csh-sv')?.checked
  });
}

async function connectSavedCustomSSH(idx) {
  const h = OPS_UI.customHosts[idx];
  if (!h) return;
  await openCustomSSHPty({
    host: h.host, port: h.port || 22, username: h.username || 'root',
    password: '', ssh_profile_id: h.ssh_profile_id || 0,
    use_outbound: !!h.use_outbound, save_cred: true
  });
}

async function openCustomSSHPty(cfg) {
  const r = await api('api/ws-custom-ticket', 'POST', cfg, 25000);
  if (!r || !r.ok || !r.ticket) { toast((r && r.error) || 'Failed to connect', 'bad'); return; }
  closePtyWS();
  OPS_UI.termTab = 'pty';
  renderCurrentView();
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const base = location.pathname.replace(/\/[^/]*$/, '/');
  OPS_UI.termSid = 'txc_' + Date.now().toString(36);
  const ws = new WebSocket(`${proto}//${location.host}${base}api/custom/ws-term?ticket=${encodeURIComponent(r.ticket)}&sid=${OPS_UI.termSid}&cols=110&rows=28`);
  OPS_UI.termWS = ws;
  OPS_UI.termBuf = '';
  ws.onopen = () => {
    if ($('pty-st')) { $('pty-st').textContent = 'SSH: ' + cfg.host; $('pty-st').className = 'tx-pill ok'; }
    $('pty-scr')?.focus();
  };
  ws.onmessage = ev => {
    if (typeof ev.data === 'string') {
      OPS_UI.termBuf = (OPS_UI.termBuf + ev.data).slice(-48000);
      const scr = $('pty-scr');
      if (scr) { scr.innerHTML = ansiToHtml(OPS_UI.termBuf); scr.scrollTop = scr.scrollHeight; }
    }
  };
  ws.onclose = () => {
    if (OPS_UI.termWS === ws) OPS_UI.termWS = null;
    if ($('pty-st')) { $('pty-st').textContent = 'CLOSED'; $('pty-st').className = 'tx-pill bad'; }
  };
}

function openS2SFileCopyModal(srcPath) {
  const srvOpts = `<option value="local">Master Host (Local)</option>` + TX.servers.map(s => `<option value="${s.id}">${esc(s.name)} (${esc(s.host)})</option>`).join('');
  openModal(isFa() ? '⇄ انتقال مستقیم فایل بین دو سرور (S2S Copy)' : '⇄ Server-to-Server File Transfer (S2S)', `
    <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
      <div class="tx-field"><label>Source Server</label><select id="s2s-src" class="tx-sel">${srvOpts}</select></div>
      <div class="tx-field"><label>Destination Server</label><select id="s2s-dst" class="tx-sel">${srvOpts}</select></div>
    </div>
    <div class="tx-field"><label>Source File Path</label><input id="s2s-sp" class="tx-inp mono" value="${esc(srcPath || (OPS_UI.fmPath + '/'))}"></div>
    <div class="tx-field"><label>Destination Path</label><input id="s2s-dp" class="tx-inp mono" value="${esc(srcPath || '/root/')}"></div>`,
    `<button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('cancel'))}</button><button type="button" class="tx-btn sm pri" id="s2s-go" onclick="runS2SFileCopyNow()">⇄ Copy File</button>`);
  if ($('s2s-src') && !OPS_UI.termTarget.startsWith('fleet:')) $('s2s-src').value = OPS_UI.termTarget;
}

async function runS2SFileCopyNow() {
  const btn = $('s2s-go'); if (btn) btn.disabled = true;
  try {
    const r = await api('api/files/copy-between', 'POST', {
      src_server: $('s2s-src').value, src_path: $('s2s-sp').value.trim(),
      dst_server: $('s2s-dst').value, dst_path: $('s2s-dp').value.trim()
    }, 60000);
    toast((r && (r.message || r.error)) || 'Done', r && r.ok ? 'ok' : 'bad');
    if (r && r.ok) closeModal();
  } finally { if (btn) btn.disabled = false; }
}

function sendPTYKey(data) {
  if (OPS_UI.termWS && OPS_UI.termWS.readyState === 1 && data) {
    OPS_UI.termWS.send(JSON.stringify({ type: 'input', data }));
  }
}

function onPTYKeyDown(e) {
  if (!OPS_UI.termWS || OPS_UI.termWS.readyState !== 1) return;
  if (e.ctrlKey && e.key.toLowerCase() === 'c') { e.preventDefault(); sendPTYKey('\x03'); return; }
  if (e.ctrlKey && e.key.toLowerCase() === 'l') { e.preventDefault(); sendPTYKey('\x0c'); return; }
  if (e.ctrlKey || e.metaKey || e.altKey) return;
  e.preventDefault();
  const map = { Enter: '\r', Backspace: '\x7f', Tab: '\t', Escape: '\x1b', ArrowUp: '\x1b[A', ArrowDown: '\x1b[B', ArrowRight: '\x1b[C', ArrowLeft: '\x1b[D' };
  if (map[e.key]) sendPTYKey(map[e.key]);
  else if (e.key.length === 1) sendPTYKey(e.key);
}

function sendPTYLine() {
  const inp = $('pty-line');
  if (!inp) return;
  sendPTYKey(inp.value + '\r');
  inp.value = '';
}

async function runExecCmd() {
  const cmd = ($('ex-cmd')?.value || '').trim();
  if (!cmd) return;
  const out = $('ex-out'), go = $('ex-go');
  if (go) go.disabled = true;
  if (out) out.textContent = '$ ' + cmd + '\nRunning...';
  try {
    if (OPS_UI.termTarget.startsWith('fleet:')) {
      const role = OPS_UI.termTarget.split(':')[1];
      const ids = TX.servers.filter(s => role === 'all' || s.role === role).map(s => s.id);
      const r = await api('api/fleet/exec', 'POST', { server_ids: ids, command: cmd }, 60000);
      const res = (r && r.results) || [];
      if (out) out.textContent = res.map(x => `=== ${x.server_name} (${x.ok ? 'OK' : 'ERR'}) ===\n${x.output || x.error || ''}`).join('\n\n') || ((r && r.error) || 'Empty');
    } else {
      const ep = OPS_UI.termTarget === 'local' ? 'api/local/exec' : ('api/servers/' + OPS_UI.termTarget + '/exec');
      const r = await api(ep, 'POST', { command: cmd }, 35000);
      if (out) out.textContent = '$ ' + cmd + '\n\n' + ((r && (r.output || r.error)) || '(empty)');
    }
  } finally {
    if (go) go.disabled = false;
  }
}

function fmBaseEp() { return OPS_UI.termTarget === 'local' ? 'api/local/files' : ('api/servers/' + OPS_UI.termTarget + '/files'); }
async function fmListFiles() {
  if (OPS_UI.termTarget.startsWith('fleet:')) return;
  const r = await api(fmBaseEp(), 'POST', { action: 'list', path: OPS_UI.fmPath || '/root' });
  if (r && r.ok) { OPS_UI.fmItems = r.items || r.files || []; renderCurrentView(); }
  else toast((r && r.error) || 'Failed to list files', 'bad');
}
function fmUpDir() {
  const parts = (OPS_UI.fmPath || '/').replace(/\/+$/, '').split('/');
  parts.pop();
  OPS_UI.fmPath = parts.join('/') || '/';
  fmListFiles();
}
async function fmReadEdit(path) {
  const r = await api(fmBaseEp(), 'POST', { action: 'read', path });
  if (r && r.ok) {
    OPS_UI.fmEditFile = path;
    renderCurrentView();
    if ($('fm-ed-ta')) $('fm-ed-ta').value = r.content || '';
  } else toast((r && r.error) || 'Read failed', 'bad');
}
async function fmSaveEdit() {
  const r = await api(fmBaseEp(), 'POST', { action: 'write', path: OPS_UI.fmEditFile, content: $('fm-ed-ta').value });
  toast(r && r.ok ? '✔ Saved' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
}
async function fmCreateItem(kind) {
  const nm = prompt(kind === 'mkdir' ? 'New folder name:' : 'New file name:');
  if (!nm) return;
  const full = (OPS_UI.fmPath.replace(/\/+$/, '') || '') + '/' + nm.trim();
  const r = await api(fmBaseEp(), 'POST', kind === 'mkdir' ? { action: 'mkdir', path: full } : { action: 'write', path: full, content: '' });
  toast(r && r.ok ? '✔ Created' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  fmListFiles();
}
async function fmDeleteOne(path) {
  if (!confirm('Delete ' + path + '?')) return;
  const r = await api(fmBaseEp(), 'POST', { action: 'delete', path });
  toast(r && r.ok ? '✔ Deleted' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  fmListFiles();
}
async function fmUploadOne(inp) {
  if (!inp.files || !inp.files[0]) return;
  const fd = new FormData();
  fd.append('path', OPS_UI.fmPath || '/root');
  fd.append('file', inp.files[0]);
  const r = await apiForm(fmBaseEp() + '/upload', fd);
  inp.value = '';
  toast(r && r.ok ? '✔ Uploaded' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  fmListFiles();
}
function fmDownloadOne(path, name) { apiDownload(fmBaseEp() + '/download?path=' + encodeURIComponent(path), name); }

async function saveVaultScript() {
  const r = await api('api/pro/scripts', 'POST', { name: $('vl-name').value.trim(), command: $('vl-cmd').value.trim(), description: '' });
  toast(r && r.ok ? '✔ Saved' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  refreshTermVault();
}
async function delVaultScript(id) { await api('api/pro/scripts?id=' + id, 'DELETE'); refreshTermVault(); }

/* ════════════════════ 10. STORAGE, CRON SCHEDULER & AUDIT LOG ════════════════════ */
window.fetchAutomationData = async function () {
  const [rs, rj, ra, rl] = await Promise.all([api('api/storage-box/list'), api('api/scheduler'), api('api/ops/automation'), api('api/audit')]);
  OPS_UI.storageFiles = (rs && rs.files) || [];
  OPS_UI.schedJobs = (rj && rj.jobs) || [];
  OPS_UI.opsCfg = (ra && ra.config) || {};
  OPS_UI.auditLogs = (rl && rl.logs) || [];
  if (TX.view === 'automation') renderCurrentView();
};

window.renderAutomationView = function (root) {
  const c = OPS_UI.opsCfg || {};
  root.innerHTML = `
    <div class="tx-hdr">
      <div>
        <h2>${esc(t('v_automation'))}</h2>
        <div class="tx-sub">${isFa() ? 'استوریج باکس مرکزی، زمان‌بند دستورات، هشدار منابع سرور و لاگ حسابرسی' : 'Central Storage Box, Cron Job Scheduler, Resource Threshold Alerts & Audit Trail'}</div>
      </div>
      <button type="button" class="tx-btn sm" onclick="fetchAutomationData()">↻ ${esc(t('refresh'))}</button>
    </div>

    <div class="tx-grid-2" style="margin-bottom:14px;">
      <div class="tx-card">
        <div class="tx-card-hdr"><b>📦 ${isFa() ? 'استوریج باکس مستر' : 'Master Storage Box'}</b>
          <label class="tx-btn xs pri" style="cursor:pointer;">+ Upload<input type="file" hidden onchange="sbUploadFile(this)"></label>
        </div>
        ${OPS_UI.storageFiles.map(f => `
          <div class="tx-between" style="padding:6px 0; border-bottom:1px solid var(--border); font-size:0.78rem;">
            <span class="mono">${f.is_dir ? '📁' : '📄'} <b>${esc(f.name)}</b> <span style="color:var(--muted);">(${fmtBytes(f.size)})</span></span>
            <div class="tx-row" style="gap:4px;" data-fname="${esc(f.name)}">
              <button type="button" class="tx-btn xs ok" onclick="sbPushModal(this.parentElement.dataset.fname)">📤 Push</button>
              <button type="button" class="tx-btn xs" onclick="const n=this.parentElement.dataset.fname; apiDownload('api/storage-box/download?name='+encodeURIComponent(n), n)">⬇</button>
              <button type="button" class="tx-btn xs bad" onclick="sbDeleteFile(this.parentElement.dataset.fname)">✕</button>
            </div>
          </div>`).join('') || `<div class="tx-empty">${esc(t('no_data'))}</div>`}
      </div>

      <div class="tx-card">
        <div class="tx-card-hdr"><b>⏱ ${isFa() ? 'زمان‌بند و هشدار منابع' : 'Cron Scheduler & Resource Alerts'}</b></div>
        <div style="display:grid; grid-template-columns:1fr 1fr auto; gap:7px; margin-bottom:10px;">
          <input id="sc-n" class="tx-inp" placeholder="Job Name">
          <input id="sc-c" class="tx-inp mono" placeholder="Command">
          <button type="button" class="tx-btn sm pri" onclick="addCronJob()">+ Add</button>
        </div>
        ${OPS_UI.schedJobs.map(j => `
          <div class="tx-between" style="padding:6px 0; border-bottom:1px solid var(--border); font-size:0.76rem;">
            <span><b>${esc(j.name)}</b> <span class="tx-pill mono">${esc(j.task)} · ${j.interval_min}m</span></span>
            <button type="button" class="tx-btn xs bad" onclick="api('api/scheduler?id=${j.id}','DELETE').then(fetchAutomationData)">✕</button>
          </div>`).join('') || '<div class="tx-sub">No scheduled jobs.</div>'}
        <div style="margin-top:12px; padding-top:10px; border-top:1px solid var(--border);">
          <label class="tx-check-row"><span>CPU/RAM Overload Telegram Alerts</span><input type="checkbox" id="op-al" ${c.alert_enabled ? 'checked' : ''}></label>
          <div style="display:grid; grid-template-columns:1fr 1fr auto; gap:8px;">
            <input id="op-cpu" type="number" class="tx-inp mono" value="${c.cpu_threshold || 90}" placeholder="CPU %">
            <input id="op-ram" type="number" class="tx-inp mono" value="${c.ram_threshold || 90}" placeholder="RAM %">
            <button type="button" class="tx-btn sm ok" onclick="saveOpsAlerts()">${esc(t('save'))}</button>
          </div>
        </div>
      </div>
    </div>

    <div class="tx-card">
      <div class="tx-card-hdr"><b>🛡 Audit Log</b></div>
      <div class="tx-table-wrap"><table class="tx-table">
        <thead><tr><th>Time</th><th>User</th><th>Method</th><th>Endpoint</th><th>Detail</th></tr></thead>
        <tbody>${OPS_UI.auditLogs.slice(0, 25).map(l => `<tr>
          <td class="mono">${esc(l.time || '')}</td><td>${esc(l.user || '')}</td>
          <td class="mono"><span class="tx-pill">${esc(l.method || '')}</span></td>
          <td class="mono">${esc(l.path || '')}</td><td>${esc(l.detail || '')}</td>
        </tr>`).join('') || `<tr><td colspan="5" style="text-align:center; padding:18px; color:var(--muted);">${esc(t('no_data'))}</td></tr>`}</tbody>
      </table></div>
    </div>`;
};

async function sbUploadFile(inp) {
  if (!inp.files || !inp.files[0]) return;
  const fd = new FormData(); fd.append('file', inp.files[0]);
  const r = await apiForm('api/storage-box/upload', fd);
  inp.value = '';
  toast(r && r.ok ? '✔ Uploaded' : 'Failed', r && r.ok ? 'ok' : 'bad');
  fetchAutomationData();
}
async function sbDeleteFile(name) { if (!confirm('Delete ' + name + '?')) return; await api('api/storage-box/file?name=' + encodeURIComponent(name), 'DELETE'); fetchAutomationData(); }
function sbPushModal(file) {
  openModal('Push File to Node', `
    <div class="tx-field"><label>Server</label><select id="sbp-s" class="tx-sel">${TX.servers.map(s => `<option value="${s.id}">${esc(s.name)}</option>`).join('')}</select></div>
    <div class="tx-field"><label>Dest Dir</label><input id="sbp-d" class="tx-inp mono" value="/root"></div>`,
    `<button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('cancel'))}</button><button type="button" class="tx-btn sm pri" data-fname="${esc(file)}" onclick="doSbPush(this.dataset.fname)">Push</button>`, 'sm');
}
async function doSbPush(file) {
  const r = await api('api/storage-box/push', 'POST', { files: [file], server_ids: [parseInt($('sbp-s').value || '0', 10)], dest_dir: $('sbp-d').value.trim() || '/root' }, 60000);
  toast((r && (r.message || r.error)) || 'Pushed', r && r.ok ? 'ok' : 'bad');
  closeModal();
}
async function addCronJob() {
  const r = await api('api/scheduler', 'POST', { name: $('sc-n').value.trim() || 'Task', target_id: 0, task: 'exec', command: $('sc-c').value.trim(), interval_min: 360 });
  toast(r && r.ok ? '✔ Job added' : 'Failed', r && r.ok ? 'ok' : 'bad');
  fetchAutomationData();
}
async function saveOpsAlerts() {
  const cfg = { ...OPS_UI.opsCfg, alert_enabled: !!$('op-al')?.checked, cpu_threshold: parseInt($('op-cpu').value || '90', 10), ram_threshold: parseInt($('op-ram').value || '90', 10) };
  const r = await api('api/ops/automation', 'POST', cfg);
  toast(r && r.ok ? '✔ Saved' : 'Failed', r && r.ok ? 'ok' : 'bad');
}

/* ════════════════════ 11. SETTINGS, THEME STUDIO, SECURITY, TELEGRAM, PROFILES & PRO OPS ════════════════════ */
window.openThemeStudio = function () {
  OPS_UI.setTab = 'themes';
  goView('settings');
};

window.fetchSettingsData = async function () {
  const [rs, rt, rtg, rv, rp1, rp2, rca, rlic, rtag, rqt] = await Promise.all([
    api('api/settings'), api('api/settings/tls'), api('api/telegram/status'),
    api('api/users/viewer'), api('api/profiles/ssh'), api('api/profiles/ports'),
    api('api/cache/list'), api('api/license/status'),
    api('api/pro/tags').catch(() => null), api('api/pro/quotas').catch(() => null)
  ]);
  OPS_UI.panelCfg = (rs && rs.settings) || {};
  TX.panelSettings = OPS_UI.panelCfg;
  OPS_UI.tlsCfg = rt || {};
  OPS_UI.tgStatus = rtg || {};
  OPS_UI.viewerCfg = rv || {};
  OPS_UI.sshProfs = (rp1 && rp1.profiles) || [];
  OPS_UI.portProfs = (rp2 && rp2.profiles) || [];
  OPS_UI.cacheFiles = (rca && rca.items) || [];
  OPS_UI.licStatus = rlic || {};
  if (rtag && rtag.ok && rtag.tags) TX.srvTags = rtag.tags;
  if (rqt && rqt.ok && rqt.quotas) TX.srvQuotas = rqt.quotas;
  if (TX.view === 'settings') renderCurrentView();
};

function renderThemeStudioTab() {
  const effPal = TX_PALETTES.find(p => p.id === TX.themePalette) || TX_PALETTES[0];
  const curCols = TX.theme === 'dark' ? effPal.d : effPal.l;
  const curAcc = TX.themeAccent || curCols[2];
  const curAcc2 = TX.themeAccent2 || curCols[3];
  const hiddenSet = new Set(TX.navHidden || []);
  const allNavItems = [];
  NAV_GROUPS.forEach(g => g.items.forEach(it => {
    if (it.id !== 'dashboard' && it.id !== 'settings') allNavItems.push(it);
  }));

  return `
    <div class="tx-card" style="margin-bottom:14px;">
      <div class="tx-card-hdr">
        <div class="tx-card-title">${ic('palette', 16)}<span>${isFa() ? 'استودیوی تم و ظاهر (Auto / Dark / Light + نئون و استایل‌ها)' : 'Theme Studio (Auto / Dark / Light + Neon & Styles)'}</span></div>
        <div class="tx-row" style="gap:6px;">
          <button type="button" class="tx-btn xs" onclick="exportTestThemeJson()">⬇ ${isFa() ? 'خروجی JSON' : 'Export'}</button>
          <label class="tx-btn xs" style="cursor:pointer;">⬆ ${isFa() ? 'ورودی JSON' : 'Import'}<input type="file" accept=".json" hidden onchange="importTestThemeJson(this)"></label>
          <button type="button" class="tx-btn xs warn" onclick="resetTestTheme()">↺ ${isFa() ? 'بازنشانی' : 'Reset'}</button>
        </div>
      </div>

      <div style="display:grid; grid-template-columns:1fr auto; gap:12px; align-items:center; margin-bottom:16px; flex-wrap:wrap;">
        <div class="tx-mode-seg" style="max-width:340px;">
          <button type="button" class="tx-mode-btn ${TX.themeMode === 'auto' ? 'active' : ''}" onclick="setThemeMode('auto')">${ic('monitor', 14)}<span>${isFa() ? 'خودکار (Auto)' : 'Auto (OS)'}</span></button>
          <button type="button" class="tx-mode-btn ${TX.themeMode === 'dark' ? 'active' : ''}" onclick="setThemeMode('dark')">${ic('moon', 14)}<span>${isFa() ? 'تیره (Dark)' : 'Dark'}</span></button>
          <button type="button" class="tx-mode-btn ${TX.themeMode === 'light' ? 'active' : ''}" onclick="setThemeMode('light')">${ic('sun', 14)}<span>${isFa() ? 'روشن (Light)' : 'Light'}</span></button>
        </div>
        <div class="tx-row" style="gap:8px;">
          <button type="button" class="tx-btn sm ${TX.ecoMode ? 'ok' : ''}" onclick="toggleEcoMode()">⚡ ${isFa() ? 'حالت اکو (کم‌مصرف)' : 'Eco Mode'}: ${TX.ecoMode ? 'ON' : 'OFF'}</button>
          <button type="button" class="tx-btn sm ${TX.railCompact ? 'sky' : ''}" onclick="toggleRail(); renderCurrentView();">${ic('sidebar', 14)}<span>${isFa() ? 'سایدبار فشرده' : 'Compact Sidebar'}</span></button>
        </div>
      </div>

      <div style="font-size:0.76rem; font-weight:800; color:var(--text-2); margin-bottom:8px;">${isFa() ? '۱. خانواده و استایل رابط کاربری' : '1. Visual Theme Family'}</div>
      <div class="tx-style-grid" style="margin-bottom:16px;">
        ${TX_STYLES.map(st => `
          <button type="button" class="tx-style-card ${TX.themeStyle === st.id ? 'active' : ''}" onclick="setThemeStyle('${st.id}')">
            <div class="tx-style-pv" style="background:${st.bg}; ${st.id === 'neon' ? `box-shadow:inset 0 0 18px ${st.acc}44; border-color:${st.acc};` : ''}">
              <i style="width:45%; background:${st.acc}; ${st.id === 'neon' || st.id === 'cyber' ? `box-shadow:0 0 8px ${st.acc};` : ''}"></i>
              <i style="width:28%; background:${st.acc2};"></i>
            </div>
            <strong style="font-size:0.82rem;">${esc(isFa() ? st.fa : st.en)}</strong>
            <span style="font-size:0.69rem; color:var(--muted);">${esc(isFa() ? st.descFa : st.descEn)}</span>
          </button>`).join('')}
      </div>

      <div style="font-size:0.76rem; font-weight:800; color:var(--text-2); margin-bottom:8px;">${isFa() ? '۲. پالت‌های رنگی آماده (۱۵ پالت)' : '2. Curated Color Palettes (15 Presets)'}</div>
      <div class="tx-pal-grid" style="margin-bottom:16px;">
        ${TX_PALETTES.map(p => {
          const c = TX.theme === 'dark' ? p.d : p.l;
          return `<button type="button" class="tx-pal-chip ${TX.themePalette === p.id ? 'active' : ''}" onclick="setThemePalette('${p.id}')">
            <span class="tx-pal-dots"><i style="background:${c[0]};"></i><i style="background:${c[2]};"></i><i style="background:${c[3]};"></i></span>
            <span>${esc(isFa() ? p.fa : p.en)}</span>
          </button>`;
        }).join('')}
      </div>

      <div style="font-size:0.76rem; font-weight:800; color:var(--text-2); margin-bottom:8px;">${isFa() ? '۳. شخصی‌سازی دقیق (رنگ اکسنت، پس‌زمینه و گردی کارت)' : '3. Fine-Tuning (Custom Accents, Background & Radius)'}</div>
      <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(175px, 1fr)); gap:10px;">
        <div class="tx-field"><label>${isFa() ? 'رنگ اکسنت اصلی' : 'Primary Accent'}</label>
          <input type="color" class="tx-inp" style="height:38px; padding:3px 6px;" value="${esc(curAcc)}" oninput="setCustomAccent(1, this.value)">
        </div>
        <div class="tx-field"><label>${isFa() ? 'رنگ اکسنت دوم' : 'Secondary Accent'}</label>
          <input type="color" class="tx-inp" style="height:38px; padding:3px 6px;" value="${esc(curAcc2)}" oninput="setCustomAccent(2, this.value)">
        </div>
        <div class="tx-field"><label>${isFa() ? 'الگوی پس‌زمینه' : 'Background Pattern'}</label>
          <select class="tx-sel" onchange="setThemeBg(this.value)">
            ${[['auto', isFa() ? 'پیش‌فرض استایل' : 'Style Default'], ['solid', isFa() ? 'ساده (Solid)' : 'Solid'], ['aurora', isFa() ? 'شفق (Aurora)' : 'Aurora Glow'], ['mesh', isFa() ? 'مش گرادیان (Mesh)' : 'Mesh Gradient'], ['grid', isFa() ? 'شبکه سایبری (Grid)' : 'Cyber Grid'], ['dots', isFa() ? 'نقطه‌ای (Dots)' : 'Dot Matrix']].map(([v, l]) => `<option value="${v}" ${TX.themeBg === v ? 'selected' : ''}>${esc(l)}</option>`).join('')}
          </select>
        </div>
        <div class="tx-field"><label>${isFa() ? 'گردی گوشه کارت‌ها' : 'Card Radius'} (${TX.themeRadius || 'Auto'}px)</label>
          <input type="range" min="0" max="26" value="${TX.themeRadius || 0}" style="width:100%; accent-color:var(--accent);" oninput="setThemeRadius(this.value)">
        </div>
      </div>
    </div>

    <div class="tx-card">
      <div class="tx-card-hdr">
        <div class="tx-card-title">${ic('sidebar', 16)}<span>${isFa() ? 'مدیریت نمایش بخش‌های منوی کناری' : 'Sidebar Navigation Visibility'}</span></div>
        <button type="button" class="tx-btn xs" onclick="TX.navHidden=[]; ls.set('mc_test_nav_hide','[]'); renderNav(); renderCurrentView();">↻ ${isFa() ? 'نمایش همه' : 'Show All'}</button>
      </div>
      <div style="display:grid; grid-template-columns:repeat(auto-fill, minmax(210px, 1fr)); gap:8px;">
        ${allNavItems.map(it => `
          <label class="tx-check-row" style="margin:0;">
            <span style="display:inline-flex; align-items:center; gap:7px;">${ic(it.ico, 15)}<span>${esc(t(it.lblKey))}</span></span>
            <input type="checkbox" ${!hiddenSet.has(it.id) ? 'checked' : ''} onchange="toggleTestNavItem('${it.id}', this.checked)">
          </label>`).join('')}
      </div>
    </div>`;
}

function toggleTestNavItem(id, visible) {
  const set = new Set(TX.navHidden || []);
  if (visible) set.delete(id); else set.add(id);
  TX.navHidden = Array.from(set);
  ls.set('mc_test_nav_hide', JSON.stringify(TX.navHidden));
  renderNav();
}

function exportTestThemeJson() {
  const data = {
    mode: TX.themeMode, style: TX.themeStyle, palette: TX.themePalette,
    bg: TX.themeBg, radius: TX.themeRadius, accent: TX.themeAccent, accent2: TX.themeAccent2, eco: TX.ecoMode
  };
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a'); a.href = url; a.download = 'mcontrol-test-theme.json';
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

function importTestThemeJson(inp) {
  if (!inp.files || !inp.files[0]) return;
  const r = new FileReader();
  r.onload = () => {
    try {
      const d = JSON.parse(String(r.result || '{}'));
      if (d.mode) TX.themeMode = d.mode;
      if (d.style) TX.themeStyle = d.style;
      if (d.palette) TX.themePalette = d.palette;
      if (d.bg) TX.themeBg = d.bg;
      if (Number.isFinite(d.radius)) TX.themeRadius = d.radius;
      TX.themeAccent = d.accent || '';
      TX.themeAccent2 = d.accent2 || '';
      TX.ecoMode = !!d.eco;
      applyTheme();
      persistThemePrefs(true);
      toast('✔ Theme imported', 'ok');
      renderCurrentView();
    } catch (e) { toast('Invalid theme JSON', 'bad'); }
  };
  r.readAsText(inp.files[0]);
  inp.value = '';
}

window.renderSettingsView = function (root) {
  const s = OPS_UI.panelCfg || {}, tls = OPS_UI.tlsCfg || {}, tg = (OPS_UI.tgStatus && OPS_UI.tgStatus.config) || {}, vw = OPS_UI.viewerCfg || {}, lic = (OPS_UI.licStatus && OPS_UI.licStatus.license) || OPS_UI.licStatus || {};
  const isHttps = !!(tls.enabled || tls.https);
  root.innerHTML = `
    <div class="tx-hdr">
      <div>
        <h2>${esc(t('v_settings'))}</h2>
        <div class="tx-sub">${isFa() ? 'استودیوی تم (نئون/خودکار)، آدرس و TLS، منابع دانلود، 2FA و امنیت، ربات تلگرام، پروفایل‌ها، بکاپ، لایسنس و ابزارهای Pro' : 'Theme Studio (Neon/Auto), Identity & TLS, Sources, 2FA/RBAC, Telegram Bot, Profiles, Backup, License & Pro Ops'}</div>
      </div>
      <div class="tx-tabs">
        ${[
          ['general', isFa() ? 'عمومی و TLS' : 'General & TLS'],
          ['themes', isFa() ? '🎨 تم و نئون' : '🎨 Themes & Neon'],
          ['security', isFa() ? 'امنیت و 2FA' : 'Security & 2FA'],
          ['telegram', 'Telegram Bot'],
          ['profiles', isFa() ? 'پروفایل و کش' : 'Profiles & Cache'],
          ['system', isFa() ? 'بکاپ، لایسنس و آپدیت' : 'Backup & Updates'],
          ['pro', isFa() ? 'ابزارهای Pro' : 'Pro Ops']
        ].map(([id, l]) => `<button type="button" class="tx-tab ${OPS_UI.setTab === id ? 'active' : ''}" onclick="OPS_UI.setTab='${id}'; renderCurrentView();">${esc(l)}</button>`).join('')}
      </div>
    </div>

    <!-- Interface Switcher Banner (Always visible in Settings) -->
    <div class="tx-card hi" style="margin-bottom:14px;">
      <div class="tx-between" style="flex-wrap:wrap; gap:12px;">
        <div>
          <strong style="color:var(--accent);">${isFa() ? 'انتخاب ظاهر و رابط کاربری پنل' : 'Panel Interface Mode'}</strong>
          <div class="tx-sub">${isFa() ? 'هم‌اکنون روی رابط جدید «تست» با تمام قابلیت‌های نسخه پیشرفته هستید.' : 'Running the upgraded "Test" NOC interface with full Advanced parity.'}</div>
        </div>
        <div class="tx-row">
          <button type="button" class="tx-btn sm pri" disabled>🧪 ${esc(t('sw_test'))} ✔</button>
          <button type="button" class="tx-btn sm" onclick="switchUIMode('advanced')">🖥️ ${esc(t('sw_adv'))}</button>
          <button type="button" class="tx-btn sm" onclick="switchUIMode('simple')">📱 ${esc(t('sw_mob'))}</button>
        </div>
      </div>
    </div>

    ${OPS_UI.setTab === 'themes' ? renderThemeStudioTab() : ''}

    ${OPS_UI.setTab === 'general' ? `
      <div class="tx-grid-2" style="margin-bottom:14px;">
        <div class="tx-card">
          <div class="tx-card-hdr"><b>${isFa() ? 'آدرس، پورت، مسیر مخفی و نام پنل' : 'Panel Identity & Network Binding'}</b></div>
          <div class="tx-field"><label>${isFa() ? 'نام نمایشی پنل' : 'Panel Display Name'}</label>
            <div class="tx-row" style="flex-wrap:nowrap;">
              <input id="st-pname" class="tx-inp" value="${esc(s.panel_name || TX.panelName)}">
              <button type="button" class="tx-btn sm pri" onclick="savePanelName()">${esc(t('save'))}</button>
            </div>
          </div>
          <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
            <div class="tx-field"><label>${isFa() ? 'پورت پنل' : 'Panel Port'}</label><input id="st-port" type="number" class="tx-inp mono" value="${esc(s.panel_port || s.port || '')}"></div>
            <div class="tx-field"><label>${isFa() ? 'دامنه شنود (اختیاری)' : 'Listen Domain'}</label><input id="st-dom" class="tx-inp mono" value="${esc(s.listen_domain || '')}" placeholder="panel.example.com"></div>
          </div>
          <div class="tx-field"><label>${isFa() ? 'مسیر مخفی وب (ضد پروب)' : 'Secret Web Path (Anti-Probing)'}</label>
            <div class="tx-row" style="flex-wrap:nowrap;">
              <input id="st-path" class="tx-inp mono" value="${esc(s.web_path || '')}" placeholder="mc_a8f9k2x1">
              <button type="button" class="tx-btn sm" onclick="$('st-path').value='mc_'+Math.random().toString(36).slice(2,10)">🎲</button>
            </div>
          </div>
          <label class="tx-check-row"><span>${isFa() ? 'حالت دامنه سخت‌گیرانه (مسدودسازی IP مستقیم)' : 'Strict Domain Mode (block raw IP access)'}</span><input type="checkbox" id="st-sdom" ${s.strict_domain ? 'checked' : ''}></label>
          <button type="button" class="tx-btn sm pri" onclick="savePanelAddress()">💾 ${isFa() ? 'ذخیره آدرس و ریستارت پنل' : 'Save Address & Restart'}</button>
        </div>

        <div class="tx-card">
          <div class="tx-card-hdr"><b>🔐 ${isFa() ? 'گواهی SSL و HTTPS پنل' : 'Panel SSL / HTTPS'}</b>
            <span class="tx-pill ${isHttps ? 'ok' : 'warn'} mono">${isHttps ? 'HTTPS ACTIVE' : 'HTTP'}</span>
          </div>
          <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
            <div class="tx-field"><label>Domain (Let's Encrypt)</label><input id="st-acmedom" class="tx-inp mono" value="${esc(s.listen_domain || '')}" placeholder="panel.example.com"></div>
            <div class="tx-field"><label>Email (Optional)</label><input id="st-acmeem" class="tx-inp" placeholder="admin@example.com"></div>
          </div>
          <div class="tx-row" style="margin-bottom:12px;">
            <button type="button" class="tx-btn sm pri" onclick="issuePanelACME()">🔐 ${isFa() ? 'صدور رایگان ACME' : 'Issue Free ACME SSL'}</button>
            <button type="button" class="tx-btn sm" onclick="api('api/settings/tls','POST',{mode:'selfsigned',host:location.hostname}).then(r=>toast(r&&r.ok?'✔ Self-signed set':'Failed',r&&r.ok?'ok':'bad'))">Self-Signed</button>
            ${isHttps ? `<button type="button" class="tx-btn xs bad" onclick="if(confirm('Disable HTTPS?')) api('api/settings/tls','DELETE').then(r=>{toast(r&&r.ok?'Removed':'Err'); if(r&&r.ok) setTimeout(()=>location.href='http://'+location.host+location.pathname,2500);})">Disable HTTPS</button>` : ''}
          </div>
          <details>
            <summary style="cursor:pointer; font-size:0.78rem; color:var(--accent); font-weight:700;">${isFa() ? 'آپلود / ورود دستی گواهی سفارشی (tls.crt و tls.key)' : 'Manual Custom Certificate (tls.crt & tls.key PEM)'}</summary>
            <div style="padding-top:10px;">
              <div class="tx-field"><label>Certificate PEM (tls.crt) <label class="tx-btn xs" style="cursor:pointer; margin-inline-start:6px;">📂 .crt<input type="file" accept=".crt,.pem,.cer" hidden onchange="readTextFileInto(this,'st-tlscert')"></label></label>
                <textarea id="st-tlscert" class="tx-ta mono" style="min-height:60px;" placeholder="-----BEGIN CERTIFICATE-----"></textarea>
              </div>
              <div class="tx-field"><label>Private Key PEM (tls.key) <label class="tx-btn xs" style="cursor:pointer; margin-inline-start:6px;">📂 .key<input type="file" accept=".key,.pem" hidden onchange="readTextFileInto(this,'st-tlskey')"></label></label>
                <textarea id="st-tlskey" class="tx-ta mono" style="min-height:60px;" placeholder="-----BEGIN PRIVATE KEY-----"></textarea>
              </div>
              <button type="button" class="tx-btn sm ok" onclick="saveCustomPanelTLS()">💾 Save Custom SSL & Restart</button>
            </div>
          </details>
        </div>
      </div>

      <div class="tx-card">
        <div class="tx-card-hdr">
          <b>🌐 ${isFa() ? 'منابع دانلود موتورهای تانل و پنل' : 'Tunnel Engines & Panel Download Sources'}</b>
          <button type="button" class="tx-btn xs" onclick="masterLogsModal()">📜 ${isFa() ? 'لاگ زنده سرویس پنل' : 'Live Panel Logs'}</button>
        </div>
        <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
          <div class="tx-field"><label>Tunnel Engines GitHub URL</label><input id="src-gh" class="tx-inp mono" value="${esc(s.github_repo_url || '')}"></div>
          <div class="tx-field"><label>Tunnel Engines Iran Mirror URL</label><input id="src-ir" class="tx-inp mono" value="${esc(s.iran_mirror_url || '')}"></div>
          <div class="tx-field"><label>Panel GitHub Releases URL</label><input id="src-pgh" class="tx-inp mono" value="${esc(s.panel_github_url || '')}"></div>
          <div class="tx-field"><label>Panel Iran Mirror URL</label><input id="src-pir" class="tx-inp mono" value="${esc(s.panel_mirror_url || '')}"></div>
          <div class="tx-field"><label>Agent Service Name</label><input id="src-svc" class="tx-inp mono" value="${esc(s.service_name || 'mcontrol-agent')}"></div>
          <div class="tx-field"><label>${isFa() ? 'پروب خودکار هر N دقیقه (۰=خاموش)' : 'Auto-probe every N minutes (0=off)'}</label><input id="src-prb" type="number" class="tx-inp mono" value="${esc(s.probe_interval || 0)}"></div>
        </div>
        <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
          <label class="tx-check-row"><span>${isFa() ? 'فعال‌سازی بیلدهای بتای روزانه (Rolling Beta)' : 'Enable Rolling Beta Builds'}</span><input type="checkbox" id="src-beta" ${s.beta_builds ? 'checked' : ''}></label>
          <label class="tx-check-row"><span>${isFa() ? 'اجازه آپدیت بدون فایل .sha256' : 'Allow unverified updates (no .sha256)'}</span><input type="checkbox" id="src-unv" ${s.allow_unverified ? 'checked' : ''}></label>
        </div>
        <button type="button" class="tx-btn sm pri" onclick="savePanelSources()">💾 ${isFa() ? 'ذخیره تنظیمات منابع' : 'Save Source Settings'}</button>
      </div>` : ''}

    ${OPS_UI.setTab === 'security' ? `
      <div class="tx-grid-2">
        <div class="tx-card">
          <div class="tx-card-hdr"><b>🔐 ${isFa() ? 'نام کاربری مدیر و تایید دو مرحله‌ای (2FA / TOTP)' : 'Admin Credentials & Two-Factor Auth (2FA)'}</b></div>
          <div class="tx-field"><label>${isFa() ? 'نام کاربری مدیر' : 'Admin Username'}</label><input id="sec-uname" class="tx-inp mono" value="${esc(s.admin_username || 'admin')}"></div>
          <label class="tx-check-row"><span>${isFa() ? 'فعال‌سازی احراز هویت دو مرحله‌ای (2FA / TOTP)' : 'Enable Two-Factor Authentication (2FA)'}</span><input type="checkbox" id="sec-2fa-en" ${s.twofa_enabled ? 'checked' : ''}></label>
          <div class="tx-kv"><span>${isFa() ? 'کلید مخفی 2FA' : '2FA TOTP Secret Key'}</span><span id="sec-2fa-sec" class="mono" style="cursor:pointer; color:var(--accent);" data-copy="${esc(s.twofa_secret || '')}" data-copy-lbl="2FA Secret">${esc(s.twofa_secret || '---')}</span></div>
          <button type="button" class="tx-btn sm pri" onclick="saveAdminSecurity2FA()">💾 ${isFa() ? 'ذخیره امنیت و 2FA' : 'Save Security & 2FA'}</button>
          <div style="margin-top:14px; padding-top:12px; border-top:1px solid var(--border);">
            <strong style="font-size:0.84rem; display:block; margin-bottom:8px;">${isFa() ? 'تغییر رمز عبور مدیر' : 'Change Admin Password'}</strong>
            <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
              <div class="tx-field"><label>${isFa() ? 'رمز فعلی' : 'Current Password'}</label><input id="pw-cur" type="password" class="tx-inp"></div>
              <div class="tx-field"><label>${isFa() ? 'رمز جدید (حداقل ۸ کاراکتر)' : 'New Password (min 8)'}</label><input id="pw-new" type="password" class="tx-inp"></div>
            </div>
            <button type="button" class="tx-btn sm warn" onclick="changeAdminPass()">${isFa() ? 'بروزرسانی رمز عبور' : 'Update Password'}</button>
          </div>
        </div>

        <div class="tx-card">
          <div class="tx-card-hdr"><b>👁️ ${isFa() ? 'حساب محدود Viewer / Operator (RBAC)' : 'Viewer / Operator Limited Account (RBAC)'}</b></div>
          <div class="tx-sub" style="margin-bottom:10px;">${isFa() ? 'حساب فقط-خواندنی (Viewer) یا اپراتور محدود (Operator) برای همکاران بدون دسترسی کامل.' : 'Create a read-only Viewer or restricted Operator account.'}</div>
          <label class="tx-check-row"><span>${isFa() ? 'فعال‌سازی حساب محدود' : 'Enable Limited Account'}</span><input type="checkbox" id="vw-en" ${vw.enabled ? 'checked' : ''}></label>
          <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
            <div class="tx-field"><label>Role</label><select id="vw-role" class="tx-sel"><option value="viewer" ${vw.role === 'viewer' ? 'selected' : ''}>Viewer (Read-Only)</option><option value="operator" ${vw.role === 'operator' ? 'selected' : ''}>Operator (Restart/Ping/Rotate)</option></select></div>
            <div class="tx-field"><label>Username</label><input id="vw-user" class="tx-inp mono" value="${esc(vw.username || '')}" placeholder="viewer"></div>
          </div>
          <div class="tx-field"><label>${isFa() ? 'رمز عبور (برای حفظ قبلی خالی بگذارید)' : 'Password (leave blank to keep)'}</label><input id="vw-pass" type="password" class="tx-inp" placeholder="••••••••"></div>
          <button type="button" class="tx-btn sm pri" onclick="saveViewerAcc()">💾 ${esc(t('save'))}</button>
        </div>
      </div>` : ''}

    ${OPS_UI.setTab === 'telegram' ? `
      <div class="tx-grid-2">
        <div class="tx-card">
          <div class="tx-card-hdr"><b>🤖 ${isFa() ? 'اتصال ربات تلگرام و ادمین‌ها' : 'Telegram Bot Credentials'}</b>
            <span class="tx-pill ${OPS_UI.tgStatus.connected ? 'ok' : ''} mono">${OPS_UI.tgStatus.connected ? ('@' + (OPS_UI.tgStatus.bot_username || 'CONNECTED')) : 'DISCONNECTED'}</span>
          </div>
          <label class="tx-check-row"><span>${isFa() ? 'فعال‌سازی ربات تلگرام' : 'Enable Telegram Bot'}</span><input type="checkbox" id="tg-en" ${tg.enabled ? 'checked' : ''}></label>
          <div class="tx-field"><label>Bot Token (@BotFather)</label><input id="tg-tok" type="password" class="tx-inp mono" value="${esc(tg.bot_token || '')}" placeholder="123456:AAH..."></div>
          <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
            <div class="tx-field"><label>Admin Chat IDs (comma-separated)</label><input id="tg-adm" class="tx-inp mono" value="${esc(tg.admin_ids || '')}"></div>
            <div class="tx-field"><label>Backup Channel / Chat ID</label><input id="tg-bkid" class="tx-inp mono" value="${esc(tg.backup_chat_id || '')}"></div>
          </div>
          <div class="tx-row">
            <button type="button" class="tx-btn sm pri" onclick="saveTgCfg()">💾 ${isFa() ? 'ذخیره و اتصال' : 'Save & Connect'}</button>
            <button type="button" class="tx-btn sm warn" onclick="api('api/telegram/test','POST').then(r=>toast(r&&r.ok?'✔ Sent':'Failed',r&&r.ok?'ok':'bad'))">Test Message</button>
          </div>
        </div>

        <div class="tx-card">
          <div class="tx-card-hdr"><b>📦 ${isFa() ? 'بکاپ خودکار، هشدار هوشمند و گزارش روزانه' : 'Auto-Backuper, Smart Alerts & Daily Digest'}</b>
            <span class="tx-pill ok mono">${esc(OPS_UI.tgStatus.last_backup || 'Never')}</span>
          </div>
          <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
            <div class="tx-field"><label>${isFa() ? 'بازه بکاپ خودکار' : 'Auto-Backup Interval'}</label>
              <select id="tg-bkhrs" class="tx-sel">
                ${[[0, 'Off (Manual)'], [6, 'Every 6 Hours'], [12, 'Every 12 Hours'], [24, 'Every 24 Hours'], [48, 'Every 48 Hours']].map(([v, l]) => `<option value="${v}" ${+(tg.auto_backup_hours || 0) === v ? 'selected' : ''}>${l}</option>`).join('')}
              </select>
            </div>
            <div class="tx-field"><label>${isFa() ? 'ساعت گزارش روزانه (IRST 0-23)' : 'Daily Digest Hour (IRST 0-23)'}</label>
              <input id="tg-dhr" type="number" min="0" max="23" class="tx-inp mono" value="${tg.digest_hour || 0}">
            </div>
          </div>
          <label class="tx-check-row"><span>${isFa() ? 'بکاپ خودکار قبل از آپدیت پنل' : 'Auto-backup before Panel Updates'}</span><input type="checkbox" id="tg-bkupd" ${tg.backup_before_update !== false ? 'checked' : ''}></label>
          <label class="tx-check-row"><span>${isFa() ? 'هشدار آفلاین شدن و مصرف بالای سرورها (>90%)' : 'Server Offline & High Resource Alerts'}</span><input type="checkbox" id="tg-alsrv" ${tg.alert_servers !== false ? 'checked' : ''}></label>
          <label class="tx-check-row"><span>${isFa() ? 'هشدار قطعی تانل‌ها (همراه با دکمه ریستارت)' : 'Tunnel Down Alerts (with Restart buttons)'}</span><input type="checkbox" id="tg-altun" ${tg.alert_tunnels !== false ? 'checked' : ''}></label>
          <label class="tx-check-row"><span>${isFa() ? 'گزارش خلاصه روزانه (وقت ایران)' : 'Daily Summary Digest (UTC+3:30)'}</span><input type="checkbox" id="tg-dig" ${tg.daily_digest ? 'checked' : ''}></label>
          <div class="tx-row">
            <button type="button" class="tx-btn sm pri" onclick="saveTgCfg()">💾 ${esc(t('save'))}</button>
            <button type="button" class="tx-btn sm ok" onclick="api('api/telegram/backup','POST',{},60000).then(r=>toast(r&&r.ok?'✔ Backup sent':'Failed',r&&r.ok?'ok':'bad'))">📤 ${isFa() ? 'ارسال بکاپ همین الان' : 'Send Backup Now'}</button>
          </div>
        </div>
      </div>` : ''}

    ${OPS_UI.setTab === 'profiles' ? `
      <div class="tx-grid-2" style="margin-bottom:14px;">
        <div class="tx-card">
          <div class="tx-card-hdr"><b>🔑 ${isFa() ? 'پروفایل‌های SSH ذخیره' : 'SSH Credential Profiles'} (${OPS_UI.sshProfs.length})</b></div>
          <div style="display:grid; grid-template-columns:1fr 80px; gap:8px;">
            <div class="tx-field"><label>Name</label><input id="pssh-n" class="tx-inp" placeholder="Hetzner Root"></div>
            <div class="tx-field"><label>Port</label><input id="pssh-p" type="number" class="tx-inp mono" value="22"></div>
          </div>
          <div style="display:grid; grid-template-columns:1fr 1fr auto; gap:8px; align-items:end; margin-bottom:10px;">
            <div class="tx-field" style="margin:0;"><label>User</label><input id="pssh-u" class="tx-inp mono" value="root"></div>
            <div class="tx-field" style="margin:0;"><label>Password</label><input id="pssh-pw" type="password" class="tx-inp" placeholder="AES-256"></div>
            <button type="button" class="tx-btn sm pri" onclick="addSSHProfileTest()">+ Add</button>
          </div>
          ${OPS_UI.sshProfs.map(p => `<div class="tx-between" style="padding:6px 0; border-bottom:1px solid var(--border);"><b>${esc(p.name)}</b><span class="mono">${esc(p.username)}:${p.port}</span><button type="button" class="tx-btn xs bad" onclick="api('api/profiles/ssh/${p.id}','DELETE').then(fetchSettingsData)">✕</button></div>`).join('') || `<div class="tx-sub">${esc(t('no_data'))}</div>`}
        </div>

        <div class="tx-card">
          <div class="tx-card-hdr"><b>🔌 ${isFa() ? 'پروفایل‌های پورت' : 'Port Profiles'} (${OPS_UI.portProfs.length})</b></div>
          <div class="tx-field"><label>Profile Name</label><input id="pprt-n" class="tx-inp" placeholder="Web TLS Ports"></div>
          <div class="tx-row" style="flex-wrap:nowrap; margin-bottom:10px;">
            <input id="pprt-v" class="tx-inp mono" placeholder="443, 8443, 2053, 2083">
            <button type="button" class="tx-btn sm pri" onclick="addPortProfileTest()">+ Add</button>
          </div>
          ${OPS_UI.portProfs.map(p => `<div class="tx-between" style="padding:6px 0; border-bottom:1px solid var(--border); gap:8px;"><div><b>${esc(p.name)}</b><div class="mono" style="font-size:0.7rem; color:var(--muted);">${esc(p.ports)}</div></div><button type="button" class="tx-btn xs bad" onclick="api('api/profiles/ports/${p.id}','DELETE').then(fetchSettingsData)">✕</button></div>`).join('') || `<div class="tx-sub">${esc(t('no_data'))}</div>`}
        </div>
      </div>

      <div class="tx-card">
        <div class="tx-card-hdr">
          <b>📦 ${isFa() ? 'کش محلی بسته‌ها و باینری‌ها روی مستر' : 'Master Local Package Cache (Direct Distribution)'} (${OPS_UI.cacheFiles.length})</b>
          <button type="button" class="tx-btn xs pri" onclick="toast('⏳ Syncing bundle...'); api('api/setup/sync-master','POST',{},120000).then(r=>{toast(r&&r.ok?'✔ Synced':'Failed',r&&r.ok?'ok':'bad'); fetchSettingsData();})">↻ Sync Master Bundle</button>
        </div>
        <div style="display:grid; grid-template-columns:1fr 1fr auto; gap:8px; align-items:end; margin-bottom:12px;">
          <div class="tx-field" style="margin:0;"><label>Package Target</label>
            <select id="ca-tgt" class="tx-sel">
              <option value="bundle">mcontrol-bundle-linux-amd64.tar.gz</option>
              <option value="bh">bh (Backhaul)</option><option value="rathole">rathole</option>
              <option value="paqet">paqet</option><option value="realm">realm</option><option value="gost">gost</option>
            </select>
          </div>
          <div class="tx-field" style="margin:0;"><label>Binary / Archive File</label><input type="file" id="ca-file" class="tx-inp" style="padding:5px;"></div>
          <button type="button" class="tx-btn sm pri" onclick="uploadMasterCacheTest()">⬆ Upload</button>
        </div>
        ${OPS_UI.cacheFiles.map(f => {
          const pth = typeof f === 'string' ? f : (f.path || f.name || '');
          return `<div class="tx-between" style="padding:6px 0; border-bottom:1px solid var(--border); font-size:0.78rem;">
            <span class="mono">${esc(pth)} ${f.size ? `<span style="color:var(--muted);">(${fmtBytes(f.size)})</span>` : ''}</span>
            <button type="button" class="tx-btn xs bad" data-pth="${esc(pth)}" onclick="delMasterCacheTest(this.dataset.pth)">✕</button>
          </div>`;
        }).join('') || `<div class="tx-sub">${esc(t('no_data'))}</div>`}
      </div>` : ''}

    ${OPS_UI.setTab === 'system' ? `
      <div class="tx-grid-2">
        <div class="tx-card">
          <div class="tx-card-hdr"><b>📦 ${isFa() ? 'پشتیبان‌گیری و بازیابی هوشمند' : 'Full Backup & Smart Restore'}</b><span class="tx-pill ok mono">DB + KEY + SSL</span></div>
          <div class="tx-warnbox">${isFa() ? 'فایل بکاپ شامل کلید رمزنگاری و تمام اعتبارنامه‌های SSH است؛ آن را محرمانه نگه دارید.' : 'Backup includes master encryption key, SQLite DB, and SSL certificates. Keep it private.'}</div>
          <div class="tx-row" style="margin-bottom:12px;">
            <button type="button" class="tx-btn sm pri" onclick="apiDownload('api/backup/db','mcontrol-backup.zip')">⬇ ${isFa() ? 'دانلود بکاپ کامل (.zip)' : 'Download Backup (.zip)'}</button>
            <button type="button" class="tx-btn sm bad" onclick="if(confirm('Restart panel?')) api('api/local/restart','POST').then(()=>setTimeout(()=>location.reload(),4000))">↻ ${isFa() ? 'ریستارت پنل' : 'Restart Panel'}</button>
          </div>
          <div class="tx-field"><label>${isFa() ? 'انتخاب فایل بکاپ برای بررسی و بازیابی (.zip / .db)' : 'Pick Backup File to Inspect & Restore (.zip / .db)'}</label>
            <input type="file" id="bk-inp" accept=".zip,.db,.sqlite,.sqlite3" class="tx-inp" style="padding:5px;" onchange="inspectBackupZipTest(this)">
          </div>
          <div id="bk-insp-res" class="tx-sub" style="margin-bottom:8px;"></div>
          <button type="button" class="tx-btn sm warn" onclick="restorePanelZip($('bk-inp'))">⬆ ${isFa() ? 'آپلود و بازیابی کامل' : 'Upload & Restore'}</button>
        </div>

        <div class="tx-card">
          <div class="tx-card-hdr"><b>🔑 ${isFa() ? 'لایسنس و مرکز بروزرسانی' : 'License & Panel Update Center'}</b>
            <span class="tx-pill ${lic.locked ? 'bad' : 'ok'} mono">${esc((lic.locked ? 'LOCKED' : (lic.plan_name || lic.tier || 'FREE')).toString().toUpperCase())}</span>
          </div>
          ${lic.expires_at ? `<div class="tx-kv"><span>Expires</span><span class="mono">${esc(lic.expires_at)}</span></div>` : ''}
          ${lic.hwid ? `<div class="tx-kv"><span>HWID</span><span class="mono" style="cursor:pointer;" data-copy="${esc(lic.hwid)}" data-copy-lbl="HWID">${esc(lic.hwid)}</span></div>` : ''}
          <div class="tx-row" style="flex-wrap:nowrap; margin:10px 0;">
            <input id="lic-in" class="tx-inp mono" placeholder="License token...">
            <button type="button" class="tx-btn sm pri" onclick="api('api/license/activate','POST',{token:$('lic-in').value.trim()}).then(r=>{toast(r&&r.ok?'✔ Activated':((r&&r.error)||'Failed'),r&&r.ok?'ok':'bad'); fetchSettingsData();})">Activate</button>
          </div>
          <div class="tx-row" style="margin-bottom:14px;">
            <button type="button" class="tx-btn xs ok" onclick="api('api/license/sync','POST').then(r=>{toast((r&&(r.message||r.error))||'Synced',r&&r.ok?'ok':'bad'); fetchSettingsData();})">↻ Sync License</button>
            <button type="button" class="tx-btn xs bad" onclick="if(confirm('Clear license token?')) api('api/license/clear','POST').then(r=>{toast(r&&r.ok?'Cleared':'Failed'); fetchSettingsData();})">🗑 Clear Token</button>
          </div>
          <div style="padding-top:12px; border-top:1px solid var(--border);">
            <div class="tx-between" style="margin-bottom:8px;">
              <strong>⬆ ${isFa() ? 'بروزرسانی پنل' : 'Panel Updates'}</strong>
              <span class="tx-pill ${TX.updAvail ? 'warn' : 'ok'} mono">${esc(TX.version)}</span>
            </div>
            <div class="tx-row">
              <button type="button" class="tx-btn sm pri" onclick="openUpdateCenterModal()">⬆ ${isFa() ? 'باز کردن مرکز کامل آپدیت (GitHub / Mirror / Beta / ZIP)' : 'Open Full Update Center (GitHub / Mirror / Beta / ZIP)'}</button>
              <button type="button" class="tx-btn sm" onclick="checkUpdatesLive(true)">🔍 ${isFa() ? 'بررسی سریع' : 'Quick Check'}</button>
            </div>
          </div>
        </div>
      </div>` : ''}

    ${OPS_UI.setTab === 'pro' ? `
      <div class="tx-grid-2">
        <div class="tx-card">
          <div class="tx-card-hdr"><b>📊 ${isFa() ? 'نگهبان سهمیه ترافیک ماهانه و تگ سرورها' : 'Bandwidth Quota Guard & Server Tags'}</b></div>
          <div class="tx-field"><label>${isFa() ? 'سرور' : 'Server'}</label>
            <select id="qt-srv" class="tx-sel" onchange="syncProQuotaFields()">
              ${TX.servers.map(sr => `<option value="${sr.id}">${esc(sr.name)} (${esc(sr.host)})</option>`).join('')}
            </select>
          </div>
          <div class="tx-field"><label>${isFa() ? 'تگ‌ها (با کاما جدا کنید)' : 'Tags (comma-separated)'}</label><input id="qt-tags" class="tx-inp" placeholder="Iran-Main, Backup, EU"></div>
          <div style="display:grid; grid-template-columns:1fr 1fr 1fr; gap:8px;">
            <div class="tx-field"><label>Limit (GB)</label><input id="qt-lim" type="number" class="tx-inp mono" value="20000"></div>
            <div class="tx-field"><label>Used (GB)</label><input id="qt-used" type="number" class="tx-inp mono" value="0"></div>
            <div class="tx-field"><label>Reset Day</label><input id="qt-day" type="number" class="tx-inp mono" value="1" min="1" max="28"></div>
          </div>
          <div class="tx-row">
            <button type="button" class="tx-btn sm pri" onclick="saveProQuotaFromSet()">💾 Save Quota</button>
            <button type="button" class="tx-btn sm warn" onclick="saveProTagsFromSet()">🏷 Save Tags</button>
          </div>
        </div>

        <div class="tx-card">
          <div class="tx-card-hdr"><b>⚡ ${isFa() ? 'ابزارهای حرفه‌ای ناوگان (Pro Ops Suite)' : 'Pro Fleet Operations Suite'}</b></div>
          <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px;">
            <button type="button" class="tx-tb-btn" onclick="openSSLSyncModal()">🔐 ${isFa() ? 'همگام‌سازی SSL' : 'Bulk SSL Sync'}</button>
            <button type="button" class="tx-tb-btn" onclick="openEdgeScanModal()">🌐 ${isFa() ? 'اسکنر IP تمیز لبه' : 'Edge IP Scanner'}</button>
            <button type="button" class="tx-tb-btn" onclick="openBinariesStatusModal()">🧩 ${isFa() ? 'وضعیت باینری‌ها' : 'Binaries Status'}</button>
            <button type="button" class="tx-tb-btn" onclick="runCanaryRollout()">🐤 ${isFa() ? 'آپدیت Canary ایجنت' : 'Canary Rollout'}</button>
            <button type="button" class="tx-tb-btn" onclick="openLinktestModal()">⚡ ${isFa() ? 'تست لینک iperf3' : 'Linktest (iperf3)'}</button>
            <button type="button" class="tx-tb-btn" onclick="openPanelPortSyncModal('')">🔄 ${isFa() ? 'دریافت پورت از پنل' : 'Panel Port Sync'}</button>
            <button type="button" class="tx-tb-btn" onclick="openMasterTweakModal()">⚙️ ${isFa() ? 'تنظیمات هسته مستر' : 'Master Tweaks'}</button>
            <button type="button" class="tx-tb-btn" onclick="openUpdateCenterModal()">⬆ ${isFa() ? 'مرکز آپدیت پنل' : 'Update Center'}</button>
          </div>
        </div>
      </div>` : ''}`;

  if (OPS_UI.setTab === 'pro') syncProQuotaFields();
};

function readTextFileInto(inp, targetId) {
  if (!inp.files || !inp.files[0]) return;
  const r = new FileReader();
  r.onload = () => { if ($(targetId)) $(targetId).value = String(r.result || ''); };
  r.readAsText(inp.files[0]);
}

async function saveCustomPanelTLS() {
  const cert = ($('st-tlscert')?.value || '').trim(), key = ($('st-tlskey')?.value || '').trim();
  if (!cert || !key) { toast('Paste both certificate and private key', 'bad'); return; }
  const r = await api('api/settings/tls', 'POST', { mode: 'custom', cert, key });
  toast((r && (r.message || r.error)) || 'Saved', r && r.ok ? 'ok' : 'bad');
  if (r && r.ok) setTimeout(() => { location.href = 'https://' + location.host + location.pathname; }, 2500);
}

async function savePanelSources() {
  const base = OPS_UI.panelCfg || {};
  const payload = Object.assign({}, base, {
    github_repo_url: $('src-gh')?.value.trim() || '',
    iran_mirror_url: $('src-ir')?.value.trim() || '',
    panel_github_url: $('src-pgh')?.value.trim() || '',
    panel_mirror_url: $('src-pir')?.value.trim() || '',
    service_name: $('src-svc')?.value.trim() || 'mcontrol-agent',
    probe_interval: parseInt($('src-prb')?.value || '0', 10) || 0,
    beta_builds: !!$('src-beta')?.checked,
    allow_unverified: !!$('src-unv')?.checked
  });
  const r = await api('api/settings', 'POST', payload);
  toast(r && r.ok ? '✔ Settings saved' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  if (r && r.ok) fetchSettingsData();
}

async function saveAdminSecurity2FA() {
  const username = ($('sec-uname')?.value || '').trim();
  const twofa_enabled = !!$('sec-2fa-en')?.checked;
  const r = await api('api/settings/security', 'POST', { username, twofa_enabled });
  if (r && r.ok) {
    if (r.token) { TX.token = r.token; ls.set('mc_token', TX.token); }
    if (r.twofa_secret && $('sec-2fa-sec')) $('sec-2fa-sec').textContent = r.twofa_secret;
    toast('✔ Security & 2FA saved', 'ok');
    fetchSettingsData();
  } else toast((r && r.error) || 'Failed', 'bad');
}

async function addSSHProfileTest() {
  const name = $('pssh-n')?.value.trim(), username = $('pssh-u')?.value.trim() || 'root',
        password = $('pssh-pw')?.value || '', port = parseInt($('pssh-p')?.value || '22', 10) || 22;
  if (!name || !password) { toast('Name and password required', 'bad'); return; }
  const r = await api('api/profiles/ssh', 'POST', { name, username, password, port });
  toast(r && r.ok ? '✔ SSH profile added' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  if (r && r.ok) fetchSettingsData();
}

async function addPortProfileTest() {
  const name = $('pprt-n')?.value.trim(), ports = $('pprt-v')?.value.trim();
  if (!name || !ports) { toast('Name and ports required', 'bad'); return; }
  const r = await api('api/profiles/ports', 'POST', { name, ports });
  toast(r && r.ok ? '✔ Port profile added' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  if (r && r.ok) fetchSettingsData();
}

async function uploadMasterCacheTest() {
  const inp = $('ca-file'), tgt = $('ca-tgt')?.value || 'bundle';
  if (!inp || !inp.files || !inp.files[0]) { toast('Choose a file first', 'bad'); return; }
  const fd = new FormData(); fd.append('target', tgt); fd.append('file', inp.files[0]);
  toast('⏳ Uploading to Master cache...');
  const r = await apiForm('api/cache/upload', fd, 120000);
  inp.value = '';
  toast(r && r.ok ? ('✔ Cached: ' + (r.path || '')) : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  if (r && r.ok) fetchSettingsData();
}

async function delMasterCacheTest(pth) {
  if (!confirm('Delete ' + pth + '?')) return;
  const r = await api('api/cache/delete', 'POST', { path: pth });
  toast(r && r.ok ? '✔ Removed' : 'Failed', r && r.ok ? 'ok' : 'bad');
  fetchSettingsData();
}

async function inspectBackupZipTest(inp) {
  if (!inp || !inp.files || !inp.files[0]) return;
  if ($('bk-insp-res')) $('bk-insp-res').textContent = '🔍 Inspecting backup...';
  const fd = new FormData(); fd.append('file', inp.files[0]);
  const r = await apiForm('api/backup/inspect', fd, 30000);
  if (!$('bk-insp-res')) return;
  if (r && r.ok) {
    const sm = r.summary || {};
    const parts = [];
    if (sm.servers) parts.push(sm.servers + ' Servers');
    if (sm.tunnels) parts.push(sm.tunnels + ' Tunnels');
    if (sm.monitors) parts.push(sm.monitors + ' Monitors');
    $('bk-insp-res').innerHTML = `<span class="tx-pill ok">✔ Valid Backup: ${esc(parts.join(' · ') || 'Database OK')}</span>`;
  } else {
    $('bk-insp-res').innerHTML = `<span class="tx-pill bad">✖ ${esc((r && r.error) || 'Invalid backup')}</span>`;
  }
}

function syncProQuotaFields() {
  const sid = $('qt-srv')?.value || '';
  if (!sid) return;
  const tags = (TX.srvTags && TX.srvTags[sid]) || [];
  const q = (TX.srvQuotas && TX.srvQuotas[sid]) || {};
  if ($('qt-tags')) $('qt-tags').value = tags.join(', ');
  if ($('qt-lim')) $('qt-lim').value = q.limit_gb || 0;
  if ($('qt-used')) $('qt-used').value = q.used_gb || 0;
  if ($('qt-day')) $('qt-day').value = q.reset_day || 1;
}

async function saveProQuotaFromSet() {
  const sid = parseInt($('qt-srv')?.value || '0', 10);
  if (!sid) return;
  const payload = {
    server_id: sid, limit_gb: parseInt($('qt-lim')?.value || '0', 10) || 0,
    used_gb: parseFloat($('qt-used')?.value || '0') || 0, reset_day: parseInt($('qt-day')?.value || '1', 10) || 1
  };
  const r = await api('api/pro/quotas', 'POST', payload);
  if (r && r.ok) TX.srvQuotas[String(sid)] = payload;
  toast(r && r.ok ? '✔ Quota saved' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
}

async function saveProTagsFromSet() {
  const sid = parseInt($('qt-srv')?.value || '0', 10);
  if (!sid) return;
  const tags = ($('qt-tags')?.value || '').split(',').map(x => x.trim()).filter(Boolean);
  const r = await api('api/pro/tags', 'POST', { server_id: sid, tags });
  if (r && r.ok) TX.srvTags[String(sid)] = tags;
  toast(r && r.ok ? '✔ Tags saved' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
}

async function savePanelName() {
  const r = await api('api/settings/panel-name', 'POST', { panel_name: $('st-pname').value.trim() });
  toast(r && r.ok ? '✔ Saved' : 'Failed', r && r.ok ? 'ok' : 'bad');
  loadPanelMeta();
}
async function savePanelAddress() {
  const r = await api('api/settings/address', 'POST', {
    port: parseInt($('st-port').value || '2053', 10), web_path: $('st-path').value.trim(),
    listen_domain: $('st-dom').value.trim(), strict_domain: !!$('st-sdom')?.checked
  });
  toast((r && (r.message || r.error)) || 'Saved', r && r.ok ? 'ok' : 'bad');
}
async function issuePanelACME() {
  const r = await api('api/settings/tls/acme', 'POST', { domain: $('st-acmedom').value.trim(), email: $('st-acmeem').value.trim() }, 90000);
  toast((r && (r.message || r.error)) || 'Done', r && r.ok ? 'ok' : 'bad');
}
function runVaultScript(id) {
  const sc = (OPS_UI.vaultScripts || []).find(x => +x.id === +id);
  if (!sc) return;
  OPS_UI.termTab = 'exec';
  renderCurrentView();
  if ($('ex-cmd')) $('ex-cmd').value = sc.command || '';
  runExecCmd();
}
async function changeAdminPass() {
  const r = await api('api/password', 'POST', { current_password: $('pw-cur').value, new_password: $('pw-new').value }); if (r && r.ok && r.token) { TX.token = r.token; ls.set('mc_token', r.token); }
  toast(r && r.ok ? '✔ Password updated' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
}
async function saveViewerAcc() {
  const r = await api('api/users/viewer', 'POST', { enabled: !!$('vw-en')?.checked, role: $('vw-role').value, username: $('vw-user').value.trim(), password: $('vw-pass').value });
  toast(r && r.ok ? '✔ Saved' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
}
async function saveTgCfg() {
  const r = await api('api/telegram/save', 'POST', {
    enabled: !!$('tg-en')?.checked,
    bot_token: $('tg-tok')?.value.trim() || '',
    admin_ids: $('tg-adm')?.value.trim() || '',
    backup_chat_id: $('tg-bkid')?.value.trim() || '',
    auto_backup_hours: parseInt($('tg-bkhrs')?.value || '0', 10) || 0,
    backup_before_update: $('tg-bkupd') ? !!$('tg-bkupd').checked : true,
    alert_servers: $('tg-alsrv') ? !!$('tg-alsrv').checked : true,
    alert_tunnels: $('tg-altun') ? !!$('tg-altun').checked : true,
    daily_digest: !!$('tg-dig')?.checked,
    digest_hour: parseInt($('tg-dhr')?.value || '0', 10) || 0
  });
  toast(r && r.ok ? '✔ Telegram saved' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  fetchSettingsData();
}
async function restorePanelZip(inp) {
  if (!inp.files || !inp.files[0] || !confirm('Restore full backup & restart panel?')) return;
  const fd = new FormData(); fd.append('file', inp.files[0]);
  const r = await apiForm('api/backup/restore', fd);
  toast(r && r.ok ? '✔ Restoring...' : 'Restore failed', r && r.ok ? 'ok' : 'bad');
  if (r && r.ok) setTimeout(() => location.reload(), 4000);
}
async function checkPanelUpd() {
  if ($('upd-msg')) $('upd-msg').textContent = 'Checking...';
  const r = await api('api/update/check');
  const c = (r && r.check) || {}; let src = '', ver = '';
  if (c.github && c.github.available) { src = 'github'; ver = c.github.version; }
  else if (c.mirror && c.mirror.available) { src = 'mirror'; ver = c.mirror.version; }
  else if (c.beta && c.beta.enabled && c.beta.available) { src = 'beta'; ver = c.beta.tag; }
  else if (c.beta_mirror && c.beta_mirror.available) { src = 'beta_mirror'; ver = c.beta_mirror.tag; }
  OPS_UI.updInfo = { source: src };
  if (r && r.ok && src) {
    if ($('upd-msg')) $('upd-msg').textContent = 'New version: v' + ver;
    $('upd-go')?.classList.remove('hidden');
  } else {
    if ($('upd-msg')) $('upd-msg').textContent = (r && r.error) || '✔ Up to date';
  }
}
async function applyPanelUpd() {
  if (!OPS_UI.updInfo || !OPS_UI.updInfo.source) return;
  const r = await api('api/update/remote', 'POST', { source: OPS_UI.updInfo.source });
  toast(r && r.ok ? '✔ Updating panel...' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  if (r && r.ok) setTimeout(() => location.reload(), 6000);
}
