/* MControl — "تست / Test" Edge, Terminal, Files, Automation & Settings Workspaces */
'use strict';

let OPS_UI = {
  obTab: 'nodes',
  termTarget: 'local',
  termTab: 'pty', // pty | exec | files | vault
  termWS: null,
  termSeq: 0,
  termBuf: '',
  termSid: '',
  fmPath: '/root',
  fmItems: [],
  fmEditFile: '',
  vaultScripts: [],
  schedJobs: [],
  opsCfg: {},
  storageFiles: [],
  sbPath: '',
  sbParent: '',
  auditLogs: [],
  setTab: 'general', // general | security | telegram | profiles | system
  sshProfs: [],
  portProfs: [],
  cacheFiles: [],
  licStatus: {},
  updInfo: null,
  tgStatus: {},
  certPoll: null,
  domSearch: '',
  domSideQ: '',
  domZone: '',
  domType: '',
  domSort: 'manual',
  domProvCol: {},
  domZoneExp: {},
  domSel: {},
  domExpiry: {},
  domErr: '',
  monErr: ''
};

/* ════════════════════ 5. UPTIME MONITORS ════════════════════ */
window.fetchMonitors = async function (quiet) {
  const [rm, ri, rc] = await Promise.all([api('api/monitors'), api('api/monitors/incidents'), api('api/monitors/config')]);
  if (rm && rm.ok) { TX.monitors = rm.monitors || []; OPS_UI.monErr = ''; }
  else OPS_UI.monErr = (rm && rm.error) || (isFa() ? 'خطا در دریافت لیست مانیتورها' : 'Failed to load monitors');
  if (ri && ri.ok) TX.incidents = ri.incidents || [];
  if (rc && rc.ok && rc.config) TX.monCfg = rc.config;
  renderNav();
  if (!quiet && TX.view === 'monitors') {
    const ae = document.activeElement;
    if (!(ae && (ae.tagName === 'INPUT' || ae.tagName === 'TEXTAREA' || ae.tagName === 'SELECT'))) {
      renderCurrentView();
    }
  }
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
        <button type="button" class="tx-btn sm" onclick="copyText(location.origin + '/status', 'Status URL')"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg></span> ${isFa() ? 'لینک وضعیت عمومی' : 'Status URL'}</button>
        <button type="button" class="tx-btn sm" onclick="openMonConfigDrawer()"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z"/></svg></span> ${isFa() ? 'تنظیمات هشدار' : 'Alerts Config'}</button>
        <button type="button" class="tx-btn sm" onclick="openMonImportModal()">⬇ ${isFa() ? 'ایمپورت گروهی' : 'Bulk Import'}</button>
        <button type="button" class="tx-btn sm pri" onclick="openMonitorModal(0)">${ic('plus', 13)}<span>${isFa() ? 'مانیتور جدید' : 'Add Monitor'}</span></button>
      </div>
    </div>

    ${OPS_UI.monErr ? `<div class="tx-err-banner"><span><span class="tx-vi is-err" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></span> ${esc(OPS_UI.monErr)}</span><button type="button" class="tx-btn xs" onclick="fetchMonitors()">↻ Retry</button></div>` : ''}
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
          const u24 = typeof m.uptime_24h === 'number' ? m.uptime_24h.toFixed(1) + '%' : '';
          const beats = Array.isArray(m.beats) ? m.beats.slice(-18) : [];
          const hbHtml = beats.length ? `<div class="tx-hb-bars" title="Last ${beats.length} checks">${beats.map(b => {
            const cls = b.status === 'up' ? (b.latency_ms > 1500 ? 'warn' : 'up') : 'down';
            return `<span class="tx-hb-bar ${cls}"></span>`;
          }).join('')}</div>` : '';
          return `<div class="tx-between" style="padding:10px 0; border-bottom:1px solid var(--border); gap:10px; flex-wrap:wrap;">
            <div style="min-width:0; flex:1;">
              <div class="tx-row" style="gap:7px;">
                <span class="tx-dot ${!en ? '' : (isUp ? 'ok pulse' : 'bad')}"></span>
                ${u24 ? `<span class="tx-pill ${isUp ? 'ok' : 'bad'} mono">${u24}</span>` : ''}
                <b>${esc(m.name)}</b>
                <span class="tx-pill mono">${esc(String(m.type || 'http').toUpperCase())}</span>
                <span class="tx-pill ${isUp ? 'ok' : 'bad'} mono">${m.last_latency_ms ? m.last_latency_ms + 'ms' : esc(String(m.status || 'WAIT').toUpperCase())}</span>
              </div>
              <div class="mono" style="font-size:0.72rem; color:var(--muted); margin-top:3px;">${esc(m.target)} · ${m.interval_sec || 15}s</div>
            </div>
            <div class="tx-row" style="gap:6px;">
              ${hbHtml}
              <button type="button" class="tx-btn xs" onclick="checkMonNow(${m.id})" title="Check Now">↻</button>
              <button type="button" class="tx-btn xs" onclick="toggleMonEnabled(${m.id})">${en ? '' : ''}</button>
              <button type="button" class="tx-btn xs" onclick="openMonitorModal(${m.id})"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.83 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/></svg></span></button>
              <button type="button" class="tx-btn xs bad" onclick="deleteMon(${m.id})"><span class="tx-vi is-err" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></span></button>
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
  if (r && r.ok) { toast('Monitor saved', 'ok'); closeModal(); fetchMonitors(); } else toast((r && r.error) || 'Failed', 'bad');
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
      <button type="button" class="tx-btn sm warn" onclick="api('api/monitors/test-notify','POST').then(r=>toast(r&&r.ok?' Sent':'Failed',r&&r.ok?'ok':'bad'))">Test Alert</button>
      <button type="button" class="tx-btn sm pri" onclick="saveMonConfig()">${esc(t('save'))}</button>
    </div>`);
}

async function saveMonConfig() {
  const r = await api('api/monitors/config', 'POST', {
    ...(TX.monCfg || {}),
    enabled: !!$('mc-tg')?.checked, public_status_enabled: !!$('mc-pub')?.checked,
    bot_token: $('mc-tok')?.value.trim() || '', chat_id: $('mc-cid')?.value.trim() || ''
  });
  toast(r && r.ok ? 'Saved' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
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
        <button type="button" class="tx-btn sm ok" onclick="obSaveAndStart(true)"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="6 4 20 12 6 20 6 4"/></svg></span> ${isFa() ? 'شروع و ذخیره' : 'Start & Save'}</button>
        <button type="button" class="tx-btn sm bad" onclick="obStop()">■ ${isFa() ? 'توقف' : 'Stop'}</button>
        <button type="button" class="tx-btn sm" onclick="obTestConn()"><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg></span> ${isFa() ? 'تست' : 'Test'}</button>
      </div>
    </div>

    <div class="tx-grid-asymm" style="margin-bottom:14px;">
      <div class="tx-card">
        <div class="tx-card-hdr"><b>${isFa() ? 'کانفیگ‌های Outbound' : 'Proxy Nodes'} (${nodes.length})</b>
          <div class="tx-row" style="gap:5px;">
            <button type="button" class="tx-btn xs" onclick="obPingNode('')"><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg></span> ${isFa() ? 'تست تاخیر همه' : 'Ping All'}</button>
            <button type="button" class="tx-btn xs" onclick="openObSubModal()"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z"/></svg></span> Subs (${subs.length})</button>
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
              <button type="button" class="tx-btn xs" data-node-id="${esc(n.id)}" onclick="obPingNode(this.dataset.nodeId)"><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg></span></button>
              <button type="button" class="tx-btn xs bad" onclick="obDeleteNode(${idx})"><span class="tx-vi is-err" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></span></button>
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
        <div class="tx-row" style="margin-top:10px;">
          <button type="button" class="tx-btn xs pri" onclick="obSaveAndStart(false)"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><polyline points="17 21 17 13 7 13 7 21"/><polyline points="7 3 7 8 15 8"/></svg></span> ${esc(t('save'))}</button>
          <button type="button" class="tx-btn xs ok" onclick="obCoreAct('install')">⬇ Install</button>
          <button type="button" class="tx-btn xs warn" onclick="obCoreAct('reinstall')">↺ Reinstall</button>
          <button type="button" class="tx-btn xs bad" onclick="obCoreAct('uninstall')"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg></span></button>
          <button type="button" class="tx-btn xs" onclick="obShowLogs()"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg></span> Logs</button>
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
  const r = await api('api/outbound/save', 'POST', { ...ob, save_only: !startNow });
  toast((r && (r.message || r.error)) || 'Saved', r && r.ok ? 'ok' : 'bad');
  fetchOutbound();
}
async function obSelectNode(idx) {
  TX.outbound.active_node_id = TX.outbound.nodes[idx]?.id || '';
  await obSaveAndStart(TX.outboundRun);
}
async function obDeleteNode(idx) {
  const rem = (TX.outbound.nodes || []).splice(idx, 1)[0];
  const wasActive = !!(rem && TX.outbound.active_node_id === rem.id);
  if (wasActive) {
    TX.outbound.active_node_id = (TX.outbound.nodes[0] && TX.outbound.nodes[0].id) || '';
  }
  if (TX.outboundRun && !TX.outbound.nodes.length) {
    await obStop();
    await obSaveAndStart(false);
  } else {
    await obSaveAndStart(TX.outboundRun && (wasActive || TX.outbound.mode === 'loadbalance'));
  }
}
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
  toast('Measuring real delay...');
  const r = await api('api/outbound/realdelay', 'POST', { node_id: nodeId || '', mode: 'real_delay' }, 90000);
  if (r && r.ok) { TX.outbound = r.config || TX.outbound; toast(`OK: ${r.ok_count}, Fail: ${r.failed_count}`, 'ok'); renderCurrentView(); }
  else toast((r && r.error) || 'Failed', 'bad');
}
async function obCoreAct(act) {
  if (act !== 'install' && !confirm('Proceed with Xray ' + act + '?')) return;
  const outEl = $('ob-out');
  if (outEl && typeof renderTxProgBox === 'function') {
    $('ob-core-prog')?.remove();
    outEl.insertAdjacentHTML('beforebegin', `<div id="ob-core-prog">${renderTxProgBox('obc-p', isFa() ? `در حال ${act} هسته Xray...` : `Running Xray ${act}...`)}</div>`);
  }
  const prog = typeof startTxProgress === 'function'
    ? startTxProgress('obc-p', [[0, isFa() ? `اجرای عملیات ${act} روی Xray...` : `Executing Xray ${act}...`], [55, isFa() ? 'بررسی نهایی سرویس Xray...' : 'Verifying Xray core...']], 380)
    : null;
  const r = await api('api/outbound/' + act, 'POST', {}, 120000);
  if (prog) await prog.finish(!!(r && r.ok), r && r.ok ? 'Done' : 'Failed');
  $('ob-core-prog')?.remove();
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
  const ob = TX.outbound || {};
  const subs = ob.subs || [];
  openModal(isFa() ? 'سابسکریپشن‌های اوتباند' : 'Subscriptions', `
    <div style="display:grid; grid-template-columns:1fr 2fr auto; gap:8px; margin-bottom:10px;">
      <input id="obs-n" class="tx-inp" placeholder="Name"><input id="obs-u" class="tx-inp mono" placeholder="https://...">
      <button type="button" class="tx-btn sm pri" onclick="fetchObSub()">+ Fetch</button>
    </div>
    <div class="tx-between" style="padding:8px 10px; margin-bottom:10px; border-radius:10px; background:var(--well); border:1px solid var(--border); gap:8px; flex-wrap:wrap;">
      <label class="tx-check-row" style="margin:0; padding:0; border:none; background:none;"><span><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg></span> ${isFa() ? 'سینک خودکار' : 'Auto-Sync'}</span><input type="checkbox" id="obs-as" ${ob.sub_auto_sync ? 'checked' : ''} onchange="saveTxObSubAutoSync()"></label>
      <div class="tx-row" style="gap:6px;">
        <select id="obs-min" class="tx-sel" style="width:auto; padding:4px 8px;" onchange="saveTxObSubAutoSync()">
          ${[[30,'30m'],[60,'1h'],[180,'3h'],[360,'6h'],[720,'12h'],[1440,'24h']].map(([v,l]) => `<option value="${v}" ${(ob.sub_sync_min || 60) === v ? 'selected' : ''}>${l}</option>`).join('')}
        </select>
        <button type="button" class="tx-btn xs" onclick="syncAllTxObSubs()">↻ ${isFa() ? 'سینک همه' : 'Sync All'}</button>
      </div>
    </div>
    ${subs.map((s, i) => `<div class="tx-between" style="padding:7px 0; border-bottom:1px solid var(--border);"><b>${esc(s.name)}</b><span class="tx-pill">${s.node_count || 0}</span><button type="button" class="tx-btn xs bad" onclick="delObSub(${i})"><span class="tx-vi is-err" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></span></button></div>`).join('') || '<div class="tx-sub">No subscriptions</div>'}`);
}
async function saveTxObSubAutoSync() {
  TX.outbound.sub_auto_sync = !!$('obs-as')?.checked;
  TX.outbound.sub_sync_min = parseInt($('obs-min')?.value || '60', 10) || 60;
  await obSaveAndStart(false);
}
async function syncAllTxObSubs() {
  const subs = (TX.outbound && TX.outbound.subs) || [];
  if (!subs.length) return;
  toast(isFa() ? 'در حال سینک همه سابسکریپشن‌ها...' : 'Syncing all subscriptions...');
  for (const s of subs) { await api('api/outbound/sub/fetch', 'POST', { id: s.id, name: s.name, url: s.url }); }
  await fetchOutbound();
  closeModal();
  toast(isFa() ? 'همه سابسکریپشن‌ها سینک شدند' : 'All subscriptions synced', 'ok');
}
async function fetchObSub() {
  const r = await api('api/outbound/sub/fetch', 'POST', { name: $('obs-n').value.trim(), url: $('obs-u').value.trim() });
  toast(r && r.ok ? 'Fetched' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  await fetchOutbound();
  closeModal();
}
async function delObSub(i) {
  const s = (TX.outbound.subs || [])[i];
  if (!s) return;
  const wasActive = (TX.outbound.nodes || []).some(n => n.source === s.id && n.id === TX.outbound.active_node_id);
  TX.outbound.subs.splice(i, 1);
  TX.outbound.nodes = (TX.outbound.nodes || []).filter(n => n.source !== s.id);
  if (wasActive || (TX.outbound.active_node_id && !TX.outbound.nodes.some(n => n.id === TX.outbound.active_node_id))) {
    TX.outbound.active_node_id = (TX.outbound.nodes[0] && TX.outbound.nodes[0].id) || '';
  }
  if (TX.outboundRun && !TX.outbound.nodes.length) {
    await obStop();
    await obSaveAndStart(false);
  } else {
    await obSaveAndStart(TX.outboundRun && (wasActive || TX.outbound.mode === 'loadbalance'));
  }
  closeModal();
}

/* ════════════════════ 7. DOMAINS, CLOUD DNS & SSL ════════════════════ */
window.fetchDomains = async function (quiet) {
  const r = await api('api/cloudflare/status');
  if (r && r.ok) {
    TX.domains = { zones: r.zones || [], records: r.records || [], config: r.config || {} };
    OPS_UI.domErr = '';
  } else {
    OPS_UI.domErr = (r && r.error) || (isFa() ? 'خطا در دریافت لیست دامنه‌ها' : 'Failed to load domains');
  }
  renderNav();
  if (!quiet && TX.view === 'domains') renderCurrentView();
};

window.renderDomainsView = function (root) {
  const { zones, records, config } = TX.domains;
  const q = OPS_UI.domSearch.trim().toLowerCase();
  const sq = OPS_UI.domSideQ.trim().toLowerCase();
  let list = records.filter(r =>
    (!OPS_UI.domZone || r.zone_id === OPS_UI.domZone) &&
    (!OPS_UI.domType || r.type === OPS_UI.domType) &&
    (!q || (`${r.name} ${r.content} ${r.type} ${r.server_name || ''}`).toLowerCase().includes(q))
  );
  if (OPS_UI.domSort === 'name') list.sort((a, b) => String(a.name || '').localeCompare(String(b.name || '')));
  else if (OPS_UI.domSort === 'name_desc') list.sort((a, b) => String(b.name || '').localeCompare(String(a.name || '')));
  else if (OPS_UI.domSort === 'matched') list.sort((a, b) => (b.server_id ? 1 : 0) - (a.server_id ? 1 : 0));

  const cfZ = zones.filter(z => z.provider !== 'arvan');
  const arZ = zones.filter(z => z.provider === 'arvan');
  const sortZ = arr => {
    const cp = arr.slice();
    if (OPS_UI.domSort === 'name') cp.sort((a, b) => String(a.name).localeCompare(String(b.name)));
    else if (OPS_UI.domSort === 'name_desc') cp.sort((a, b) => String(b.name).localeCompare(String(a.name)));
    return cp;
  };
  const renderProv = (pk, title, badgeCls, arr) => {
    if (!arr.length) return '';
    const zHtml = sortZ(arr).map(z => {
      const zr = records.filter(r => r.zone_id === z.id);
      if (sq && !String(z.name).toLowerCase().includes(sq) && !zr.some(r => String(r.name).toLowerCase().includes(sq) || String(r.server_name || '').toLowerCase().includes(sq))) return '';
      const isAct = OPS_UI.domZone === z.id;
      const isExp = !!OPS_UI.domZoneExp[z.id];
      const types = new Map();
      zr.forEach(r => types.set(r.type, (types.get(r.type) || 0) + 1));
      return `<div class="tx-dom-zitem ${isAct ? 'active' : ''} ${isExp ? 'is-exp' : ''}">
        <div class="tx-dom-zrow" data-zid="${esc(z.id)}" onclick="OPS_UI.domZone=this.dataset.zid; renderCurrentView();">
          <div class="tx-row" style="gap:5px; min-width:0; flex:1; flex-wrap:nowrap;">
            <button type="button" class="tx-btn xs ghost" style="padding:1px 4px;" data-zid="${esc(z.id)}" onclick="event.stopPropagation(); OPS_UI.domZoneExp[this.dataset.zid]=!OPS_UI.domZoneExp[this.dataset.zid]; renderCurrentView();">${isExp ? '▾' : '▸'}</button>
            <b class="mono" style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${esc(z.name)}</b>
          </div>
          ${(() => { const ex = OPS_UI.domExpiry && OPS_UI.domExpiry[String(z.name || '').toLowerCase()]; if (!ex || typeof ex.days_left !== 'number') return ''; const cls = ex.days_left <= 14 ? 'is-bad' : (ex.days_left <= 45 ? 'is-warn' : 'is-ok'); return `<span class="tx-dom-exp ${cls}">${ex.days_left}d</span>`; })()}
          <span class="tx-nav-cnt">${zr.length}</span>
        </div>
        <div class="tx-dom-zsub">
          ${Array.from(types.entries()).map(([tp, cnt]) => `<button type="button" class="tx-btn xs" data-zid="${esc(z.id)}" data-tp="${esc(tp)}" onclick="OPS_UI.domZone=this.dataset.zid; OPS_UI.domType=this.dataset.tp; renderCurrentView();">${esc(tp)}: ${cnt}</button>`).join('') || '<span class="tx-sub">Empty</span>'}
        </div>
      </div>`;
    }).filter(Boolean).join('');
    if (sq && !zHtml) return '';
    const isCol = !!OPS_UI.domProvCol[pk] && !sq;
    return `<div class="tx-dom-prov ${isCol ? 'is-col' : ''}">
      <div class="tx-dom-prov-hdr" onclick="OPS_UI.domProvCol['${pk}']=!OPS_UI.domProvCol['${pk}']; renderCurrentView();">
        <span class="tx-row" style="gap:6px;"><span class="tx-dom-chev">⌄</span><span class="tx-pill ${badgeCls}">${esc(title)}</span></span>
        <span class="tx-nav-cnt">${arr.length}</span>
      </div>
      <div class="tx-dom-prov-list">${zHtml}</div>
    </div>`;
  };

  root.innerHTML = `
    <div class="tx-hdr">
      <div>
        <h2>${esc(t('v_domains'))}</h2>
        <div class="tx-sub">${isFa() ? 'مدیریت دسته‌بندی‌شده Cloudflare و آروان، رکوردهای DNS و صدور SSL' : 'Grouped Cloudflare & ArvanCloud DNS management + SSL issuer'}</div>
      </div>
      <div class="tx-row">
        <button type="button" class="tx-btn sm" onclick="checkDomainsExpiryUI()" title="${isFa() ? 'بررسی تاریخ انقضای دامنه‌ها' : 'Check Domain Expiry'}"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="18" rx="2"/><line x1="16" y1="2" x2="16" y2="6"/><line x1="8" y1="2" x2="8" y2="6"/><line x1="3" y1="10" x2="21" y2="10"/></svg></span> ${isFa() ? 'انقضا' : 'Expiry'}</button>
        <button type="button" class="tx-btn sm ok" onclick="openCertModal()"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg></span> ${isFa() ? 'صدور SSL' : 'Issue SSL'}</button>
        <button type="button" class="tx-btn sm pri" onclick="openDnsRecModal()">${ic('plus', 13)}<span>${isFa() ? 'رکورد جدید' : 'Add Record'}</span></button>
        <div class="tx-more-wrap">
          <button type="button" class="tx-ico-btn" title="More (Sync, Sort, API Keys)" onclick="event.stopPropagation(); $('tx-dom-more-pop')?.classList.toggle('open');">⋯</button>
          <div class="tx-more-pop" id="tx-dom-more-pop" onclick="event.stopPropagation();">
            <button type="button" class="tx-more-it" onclick="$('tx-dom-more-pop').classList.remove('open'); syncAllDns();"><span>↻ ${isFa() ? 'همگام‌سازی همه' : 'Sync All DNS'}</span></button>
            <button type="button" class="tx-more-it" onclick="OPS_UI.domSort=OPS_UI.domSort==='name'?'name_desc':(OPS_UI.domSort==='name_desc'?'matched':'name'); $('tx-dom-more-pop').classList.remove('open'); renderCurrentView();"><span>↕ ${isFa() ? 'مرتب‌سازی' : 'Sort'}: ${esc(OPS_UI.domSort)}</span></button>
            <button type="button" class="tx-more-it" onclick="$('tx-dom-more-pop').classList.remove('open'); openDnsCfgDrawer();"><span><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z"/></svg></span> ${isFa() ? 'تنظیمات API' : 'DNS API Keys'}</span></button>
          </div>
        </div>
      </div>
    </div>

    ${OPS_UI.domErr ? `<div class="tx-err-banner"><span><span class="tx-vi is-err" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></span> ${esc(OPS_UI.domErr)}</span><button type="button" class="tx-btn xs" onclick="fetchDomains()">↻ Retry</button></div>` : ''}
    <div class="tx-dom-shell">
      <aside class="tx-dom-side">
        <input class="tx-inp" style="padding:6px 10px;" value="${esc(OPS_UI.domSideQ)}" placeholder="${isFa() ? 'جستجوی دامنه...' : 'Filter domains...'}" oninput="OPS_UI.domSideQ=this.value; renderCurrentView();">
        <button type="button" class="tx-nav-btn ${!OPS_UI.domZone ? 'active' : ''}" onclick="OPS_UI.domZone=''; OPS_UI.domType=''; renderCurrentView();">
          <span><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg></span> ${isFa() ? 'همه دامنه‌ها' : 'All Domains'}</span><span class="tx-nav-cnt">${records.length}</span>
        </button>
        ${renderProv('cloudflare', 'Cloudflare', 'warn', cfZ)}
        ${renderProv('arvan', 'ArvanCloud', 'sky', arZ)}
      </aside>

      <div>
        <div class="tx-between" style="margin-bottom:10px; flex-wrap:wrap; gap:8px;">
          <div class="tx-row" style="gap:6px;">
            <select class="tx-sel" style="width:auto; padding:6px 10px;" onchange="OPS_UI.domType=this.value; renderCurrentView();">
              <option value="" ${!OPS_UI.domType ? 'selected' : ''}>All Types</option>
              ${['A', 'AAAA', 'CNAME', 'TXT'].map(tp => `<option value="${tp}" ${OPS_UI.domType === tp ? 'selected' : ''}>${tp}</option>`).join('')}
            </select>
            <input class="tx-inp" style="width:220px; padding:6px 10px;" value="${esc(OPS_UI.domSearch)}" placeholder="${esc(t('search'))}" oninput="OPS_UI.domSearch=this.value; renderCurrentView();">
          </div>
          <span class="tx-pill sky mono">${list.length} records</span>
        </div>

        ${(() => { const sc = Object.values(OPS_UI.domSel || {}).filter(Boolean).length; return sc ? `<div class="tx-bulk-bar"><span>${sc} ${isFa() ? 'رکورد انتخاب شده' : 'selected'}</span><div class="tx-row" style="gap:5px;"><button type="button" class="tx-btn xs warn" onclick="bulkDnsProxyUI(true)"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z"/></svg></span> Proxy ON</button><button type="button" class="tx-btn xs" onclick="bulkDnsProxyUI(false)">Direct (OFF)</button><button type="button" class="tx-btn xs bad" onclick="bulkDnsDeleteUI()"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg></span> ${isFa() ? 'حذف گروهی' : 'Delete'}</button><button type="button" class="tx-btn xs ghost" onclick="OPS_UI.domSel={}; renderCurrentView();"><span class="tx-vi is-err" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></span></button></div></div>` : ''; })()}
        <div class="tx-table-wrap"><table class="tx-table">
          <thead><tr><th style="width:30px;"><input type="checkbox" onchange="toggleAllDnsSel(this.checked)"></th><th>Name</th><th>Type</th><th>Value</th><th>Proxy</th><th></th></tr></thead>
          <tbody>
            ${list.length ? list.slice(0, 120).map(rec => `<tr>
              <td><input type="checkbox" data-rk="${esc(rec.zone_id + '|' + rec.id)}" ${OPS_UI.domSel[rec.zone_id + '|' + rec.id] ? 'checked' : ''} onchange="OPS_UI.domSel[this.dataset.rk]=this.checked; renderCurrentView();"></td>
              <td class="mono" style="cursor:pointer;" data-copy="${esc(rec.name)}" data-copy-lbl="Domain"><b>${esc(rec.name)}</b></td>
              <td><span class="tx-pill sky mono">${esc(rec.type)}</span></td>
              <td class="mono" style="cursor:pointer;" data-copy="${esc(rec.content)}" data-copy-lbl="Value">${esc(rec.content)}</td>
              <td><span class="tx-pill ${rec.proxied ? 'warn' : ''}">${rec.proxied ? 'Proxied' : 'Direct'}</span></td>
              <td><div class="tx-row" style="gap:4px; justify-content:flex-end;">
                ${['A', 'AAAA', 'CNAME'].includes(String(rec.type || '').toUpperCase()) ? `<button type="button" class="tx-btn xs ok" data-dom="${esc(rec.name)}" onclick="openCertModal(this.dataset.dom)" title="Issue SSL"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg></span> SSL</button>` : ''}
                <button type="button" class="tx-btn xs" data-zone-id="${esc(rec.zone_id)}" data-rec-id="${esc(rec.id)}" onclick="openEditDnsRecModal(this.dataset.zoneId, this.dataset.recId)" title="Edit"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.83 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/></svg></span></button>
                <button type="button" class="tx-btn xs bad" data-zone-id="${esc(rec.zone_id)}" data-rec-id="${esc(rec.id)}" onclick="deleteDnsRec(this.dataset.zoneId, this.dataset.recId)"><span class="tx-vi is-err" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></span></button>
              </div></td>
            </tr>`).join('') : `<tr><td colspan="6" style="text-align:center; color:var(--muted); padding:24px;">${esc(config.enabled || config.arvan_enabled ? t('no_data') : 'Configure Cloudflare or ArvanCloud API keys first')}</td></tr>`}
          </tbody>
        </table></div>
      </div>
    </div>`;
};

function openDnsCfgDrawer() {
  const c = TX.domains.config || {};
  openDrawer('Cloud DNS API Settings', 'Cloudflare & ArvanCloud', `
    <div class="tx-card">
      <label class="tx-check-row"><span>Enable Cloudflare</span><input type="checkbox" id="dc-cf" ${c.enabled ? 'checked' : ''}></label>
      <div class="tx-field"><label>Cloudflare API Token</label><input id="dc-cft" type="password" class="tx-inp mono" placeholder="Enter new token to change"></div>
      <label class="tx-check-row"><span>Enable ArvanCloud</span><input type="checkbox" id="dc-ar" ${c.arvan_enabled ? 'checked' : ''}></label>
      <div class="tx-field"><label>ArvanCloud API Key</label><input id="dc-art" type="password" class="tx-inp mono" placeholder="Apikey ..."></div>
      <button type="button" class="tx-btn sm pri" onclick="saveDnsCfg()"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><polyline points="17 21 17 13 7 13 7 21"/><polyline points="7 3 7 8 15 8"/></svg></span> ${esc(t('save'))}</button>
    </div>`);
}

async function saveDnsCfg() {
  const r = await api('api/cloudflare/save', 'POST', {
    provider: 'all', enabled: !!$('dc-cf')?.checked, auth_mode: 'token', api_token: $('dc-cft')?.value.trim() || '',
    arvan_enabled: !!$('dc-ar')?.checked, arvan_api_key: $('dc-art')?.value.trim() || ''
  });
  toast(r && r.ok ? 'Saved' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  closeDrawer();
  syncAllDns();
}

async function syncAllDns() {
  toast('↻ Syncing DNS...');
  const r = await api('api/cloudflare/sync', 'POST', {}, 45000);
  toast(r && r.ok ? 'Synced' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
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
  if (r && r.ok) { toast('Created', 'ok'); closeModal(); fetchDomains(); } else toast((r && r.error) || 'Failed', 'bad');
}

async function deleteDnsRec(zoneId, recId) {
  if (!confirm('Delete DNS record?')) return;
  const r = await api('api/cloudflare/record', 'DELETE', { zone_id: zoneId, record_id: recId });
  toast(r && r.ok ? 'Deleted' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  fetchDomains();
}

function openCertModal(prefillDom) {
  openModal('<span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg></span> Issue SSL Certificate', `
    <div class="tx-field"><label>Domain</label><input id="cr-dom" class="tx-inp mono" value="${esc(prefillDom || '')}" placeholder="panel.example.com"></div>
    <div class="tx-field"><label>Challenge</label><select id="cr-m" class="tx-sel"><option value="auto">Auto (DNS-01 / HTTP-01)</option><option value="dns">Cloud DNS-01</option><option value="http">HTTP-01</option></select></div>
    <pre id="cr-st" class="tx-pre" style="max-height:170px; margin-top:8px;">Ready</pre>`,
    `<button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('close'))}</button>
     <button type="button" class="tx-btn sm ok hidden" id="cr-dl" onclick="downloadIssuedCertZip()">⬇ ${isFa() ? 'دانلود ZIP' : 'Download Cert (.zip)'}</button>
     <button type="button" class="tx-btn sm pri" id="cr-go" onclick="startCertIssue()">${isFa() ? 'صدور گواهی SSL' : 'Issue SSL'}</button>`);
}

function downloadIssuedCertZip(domOverride) {
  const dom = (domOverride || ($('cr-dom') && $('cr-dom').value.trim()) || '').trim();
  if (!dom) return;
  apiDownload('api/cloudflare/cert/download?domain=' + encodeURIComponent(dom), dom + '-cert.zip');
}

async function startCertIssue() {
  const dom = $('cr-dom').value.trim();
  if (!dom) return;
  $('cr-go').disabled = true;
  if ($('cr-dl')) $('cr-dl').classList.add('hidden');
  if ($('cr-st')) $('cr-st').textContent = 'Starting SSL issuance for ' + dom + '...';
  const r = await api('api/cloudflare/cert/issue', 'POST', { domain: dom, challenge: $('cr-m').value });
  if (!r || !r.ok) { if ($('cr-st')) $('cr-st').textContent = (r && r.error) || 'Failed'; $('cr-go').disabled = false; return; }
  if (OPS_UI.certPoll) clearInterval(OPS_UI.certPoll);
  OPS_UI._certPollBusy = false;
  OPS_UI.certPoll = setInterval(async () => {
    if (!TX.token) { clearInterval(OPS_UI.certPoll); OPS_UI.certPoll = null; return; }
    if (OPS_UI._certPollBusy) return;
    OPS_UI._certPollBusy = true;
    try {
      const st = await api('api/cloudflare/cert/status');
      const j = st && st.job;
      if (!j) return;
      if ($('cr-st')) {
        $('cr-st').textContent = (j.log || (j.running ? 'Running...' : 'Done')) + (j.error ? '\n[error] ' + j.error : '');
        $('cr-st').scrollTop = $('cr-st').scrollHeight;
      }
      if (!j.running) {
        clearInterval(OPS_UI.certPoll);
        OPS_UI.certPoll = null;
        if ($('cr-go')) $('cr-go').disabled = false;
        if (j.done && j.ok) {
          const finalDom = j.domain || dom;
          if ($('cr-dom') && j.domain) $('cr-dom').value = j.domain;
          if ($('cr-dl')) $('cr-dl').classList.remove('hidden');
          toast((isFa() ? 'گواهی صادر شد و در استوریج باکس (cert/' : 'SSL issued & saved to Storage Box (cert/') + finalDom + ')', 'ok');
          downloadIssuedCertZip(finalDom);
        } else {
          toast(j.error || 'SSL issuance failed', 'bad');
        }
      }
    } finally {
      OPS_UI._certPollBusy = false;
    }
  }, 1500);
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
        <button type="button" class="tx-btn sm" onclick="openDCCfgDrawer()"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z"/></svg></span> API Keys</button>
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
          <button type="button" class="tx-btn xs ok" onclick="const d=this.parentElement.dataset; dcPower(d.provider, d.srvId, 'poweron')"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="6 4 20 12 6 20 6 4"/></svg></span> On</button>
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
      <button type="button" class="tx-btn sm pri" onclick="saveDCCfg()"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><polyline points="17 21 17 13 7 13 7 21"/><polyline points="7 3 7 8 15 8"/></svg></span> ${esc(t('save'))}</button>
    </div>`);
}
async function saveDCCfg() {
  const r = await api('api/datacenters/config', 'POST', {
    use_outbound: !!$('dck-ob')?.checked,
    hetzner: { enabled: !!$('dck-hze')?.checked, token: $('dck-hzt')?.value.trim() || '' },
    digitalocean: { enabled: !!$('dck-doe')?.checked, token: $('dck-dot')?.value.trim() || '' },
    linode: { enabled: !!$('dck-lne')?.checked, token: $('dck-lnt')?.value.trim() || '' }
  });
  toast(r && r.ok ? 'Saved' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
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
  toast(r && r.ok ? 'Imported to Nodes' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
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
  const r = await api('api/pro/scripts');
  if (r && r.ok) OPS_UI.vaultScripts = r.scripts || [];
  if (TX.view === 'terminal') renderCurrentView();
};

window.renderTerminalView = function (root) {
  const tgtOpts = `
    <option value="local" ${OPS_UI.termTarget === 'local' ? 'selected' : ''}><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="8" rx="2"/><rect x="2" y="13" width="20" height="8" rx="2"/><line x1="6" y1="7" x2="6.01" y2="7"/><line x1="6" y1="17" x2="6.01" y2="17"/></svg></span> Master Host (Local)</option>
    <option value="fleet:all" ${OPS_UI.termTarget === 'fleet:all' ? 'selected' : ''}><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg></span> Fleet Broadcast: All</option>
    <option value="fleet:iran" ${OPS_UI.termTarget === 'fleet:iran' ? 'selected' : ''}><svg class="flag-svg" style="width:18px;height:12px;vertical-align:-1px;border-radius:2px;" viewBox="0 0 30 20"><rect width="30" height="6.67" fill="#239f40"/><rect y="6.67" width="30" height="6.67" fill="#fff"/><rect y="13.33" width="30" height="6.67" fill="#da0000"/><circle cx="15" cy="10" r="2.2" fill="#da0000"/></svg> Fleet Broadcast: Iran</option>
    <option value="fleet:foreign" ${OPS_UI.termTarget === 'fleet:foreign' ? 'selected' : ''}><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg></span> Fleet Broadcast: Foreign</option>
    ${TX.servers.map(s => `<option value="${s.id}" ${OPS_UI.termTarget === String(s.id) ? 'selected' : ''}>${ccFlag(s.country_code)} ${esc(s.name)} (${esc(s.host)})</option>`).join('')}`;
  const isFleet = OPS_UI.termTarget.startsWith('fleet:');

  root.innerHTML = `
    <div class="tx-hdr">
      <div>
        <h2>${esc(t('v_terminal'))}</h2>
        <div class="tx-sub">${isFa() ? 'شِل زنده WebSocket، اجرای دسته‌ای دستورات (Fleet)، فایل‌منیجر وب و خزانه اسکریپت' : 'Live WebSocket PTY Shell, Fleet Broadcast Exec, Web File Manager & Script Vault'}</div>
      </div>
      <div class="tx-row">
        <select id="tm-tgt" class="tx-sel" style="width:240px;" onchange="OPS_UI.termTarget=this.value; closePtyWS(); renderCurrentView();">${tgtOpts}</select>
        <div class="tx-tabs">
          <button type="button" class="tx-tab ${OPS_UI.termTab === 'pty' ? 'active' : ''}" onclick="OPS_UI.termTab='pty'; renderCurrentView();">Live PTY</button>
          <button type="button" class="tx-tab ${OPS_UI.termTab === 'exec' ? 'active' : ''}" onclick="OPS_UI.termTab='exec'; renderCurrentView();">Exec / Fleet</button>
          <button type="button" class="tx-tab ${OPS_UI.termTab === 'files' ? 'active' : ''}" onclick="OPS_UI.termTab='files'; renderCurrentView(); fmListFiles();">Files</button>
          <button type="button" class="tx-tab ${OPS_UI.termTab === 'vault' ? 'active' : ''}" onclick="OPS_UI.termTab='vault'; renderCurrentView();">Vault (${OPS_UI.vaultScripts.length})</button>
        </div>
      </div>
    </div>

    ${OPS_UI.termTab === 'pty' ? `
      <div class="tx-card">
        <div class="tx-between" style="margin-bottom:8px;">
          <div class="tx-row" style="gap:6px;">
            <span class="tx-pill ${OPS_UI.termWS && OPS_UI.termWS.readyState === 1 ? 'ok' : ''}" id="pty-st">${OPS_UI.termWS && OPS_UI.termWS.readyState === 1 ? 'LIVE' : 'IDLE'}</span>
            ${isFleet ? '<span class="tx-pill warn">Select a single server for Live PTY (or use Exec tab for Fleet)</span>' : ''}
          </div>
          <div class="tx-row" style="gap:5px;">
            <button type="button" class="tx-btn xs pri" onclick="connectLivePTY()"><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg></span> Connect</button>
            <button type="button" class="tx-btn xs warn" onclick="sendPTYKey('\\x03')">Ctrl+C</button>
            <button type="button" class="tx-btn xs" onclick="OPS_UI.termBuf=''; if($('pty-scr')) $('pty-scr').textContent='';">Clear</button>
            <button type="button" class="tx-btn xs bad" onclick="closePtyWS()">Disconnect</button>
          </div>
        </div>
        <div class="tx-between" style="font-size:0.72rem; color:var(--muted); margin-bottom:7px; flex-wrap:wrap; gap:6px;">
          <span>${isFa() ? 'برای برنامه‌های تمام‌صفحه (htop / nano / vim) از ترمینال xterm نسخه کامل دسکتاپ استفاده کنید.' : 'For full-screen TUI apps (htop / nano / vim), use Full Desktop xterm.js terminal.'}</span>
          <button type="button" class="tx-btn xs" onclick="switchUIMode('advanced')"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="8" rx="2"/><rect x="2" y="13" width="20" height="8" rx="2"/><line x1="6" y1="7" x2="6.01" y2="7"/><line x1="6" y1="17" x2="6.01" y2="17"/></svg></span> ${isFa() ? 'نسخه کامل' : 'Full Desktop'}</button>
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
          <button type="button" class="tx-btn sm pri" id="ex-go" onclick="runExecCmd()"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="6 4 20 12 6 20 6 4"/></svg></span> ${esc(t('run'))}</button>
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
          <button type="button" class="tx-btn sm ok" onclick="openDualSftpModal(OPS_UI.termTarget==='local'?'local':OPS_UI.termTarget, OPS_UI.fmPath)">◫ Dual SFTP</button>
          <label class="tx-btn sm ok" style="cursor:pointer;">Upload<input type="file" hidden onchange="fmUploadOne(this)"></label>
        </div>
        ${isFleet ? '<div class="tx-empty">Select a specific server or Master Host to browse files.</div>' : `
          <div style="border:1px solid var(--border); border-radius:9px; overflow:hidden; margin-bottom:10px;">
            ${OPS_UI.fmItems.map(it => {
              const isDir = !!(it.is_dir || it.type === 'dir');
              const fPath = it.path || ((OPS_UI.fmPath.replace(/\/+$/, '') || '') + '/' + it.name);
              return `
              <div class="tx-fm-row" data-path="${esc(fPath)}" data-name="${esc(it.name)}">
                <span class="mono" style="cursor:pointer; font-weight:700;" onclick="const p=this.parentElement.dataset.path; ${isDir ? 'OPS_UI.fmPath=p; fmListFiles();' : 'fmReadEdit(p)'}">${isDir ? '' : ''} ${esc(it.name)}</span>
                <div class="tx-row" style="gap:4px;">
                  <span class="mono" style="color:var(--muted); font-size:0.7rem;">${isDir ? '' : fmtBytes(it.size)}</span>
                  ${!isDir ? `<button type="button" class="tx-btn xs" onclick="const d=this.closest('.tx-fm-row').dataset; fmDownloadOne(d.path, d.name)">⬇</button>` : ''}
                  <button type="button" class="tx-btn xs bad" onclick="fmDeleteOne(this.closest('.tx-fm-row').dataset.path)"><span class="tx-vi is-err" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></span></button>
                </div>
              </div>`;
            }).join('') || '<div class="tx-empty" style="padding:18px;">Click Go to load directory...</div>'}
          </div>`}
        <div id="fm-ed-box" class="${OPS_UI.fmEditFile ? '' : 'hidden'}">
          <div class="tx-between" style="margin-bottom:6px;"><b class="mono">${esc(OPS_UI.fmEditFile)}</b>
            <div class="tx-row" style="gap:5px;"><button type="button" class="tx-btn xs pri" onclick="fmSaveEdit()"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><polyline points="17 21 17 13 7 13 7 21"/><polyline points="7 3 7 8 15 8"/></svg></span> Save</button><button type="button" class="tx-btn xs" onclick="OPS_UI.fmEditFile=''; renderCurrentView();">Close</button></div>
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
              <button type="button" class="tx-btn xs ok" onclick="runVaultScript(${sc.id})"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="6 4 20 12 6 20 6 4"/></svg></span> Run</button>
              <button type="button" class="tx-btn xs bad" onclick="delVaultScript(${sc.id})"><span class="tx-vi is-err" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></span></button>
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
  toast(r && r.ok ? 'Saved' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
}
async function fmCreateItem(kind) {
  const nm = prompt(kind === 'mkdir' ? 'New folder name:' : 'New file name:');
  if (!nm) return;
  const full = (OPS_UI.fmPath.replace(/\/+$/, '') || '') + '/' + nm.trim();
  const r = await api(fmBaseEp(), 'POST', kind === 'mkdir' ? { action: 'mkdir', path: full } : { action: 'write', path: full, content: '' });
  toast(r && r.ok ? 'Created' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  fmListFiles();
}
async function fmDeleteOne(path) {
  if (!confirm('Delete ' + path + '?')) return;
  const r = await api(fmBaseEp(), 'POST', { action: 'delete', path });
  toast(r && r.ok ? 'Deleted' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  fmListFiles();
}
async function fmUploadOne(inp) {
  if (!inp.files || !inp.files[0]) return;
  const fd = new FormData();
  fd.append('path', OPS_UI.fmPath || '/root');
  fd.append('file', inp.files[0]);
  const r = await apiForm(fmBaseEp() + '/upload', fd);
  inp.value = '';
  toast(r && r.ok ? 'Uploaded' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  fmListFiles();
}
function fmDownloadOne(path, name) { apiDownload(fmBaseEp() + '/download?path=' + encodeURIComponent(path), name); }

async function saveVaultScript() {
  const r = await api('api/pro/scripts', 'POST', { name: $('vl-name').value.trim(), command: $('vl-cmd').value.trim(), description: '' });
  toast(r && r.ok ? 'Saved' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  refreshTermVault();
}
async function delVaultScript(id) { await api('api/pro/scripts?id=' + id, 'DELETE'); refreshTermVault(); }

/* ════════════════════ 10. STORAGE, CRON SCHEDULER & AUDIT LOG ════════════════════ */
window.fetchAutomationData = async function () {
  const sbQs = OPS_UI.sbPath ? ('?path=' + encodeURIComponent(OPS_UI.sbPath)) : '';
  const [rs, rj, ra, rl] = await Promise.all([api('api/storage-box/list' + sbQs), api('api/scheduler'), api('api/ops/automation'), api('api/audit')]);
  if (rs && rs.ok) {
    OPS_UI.storageFiles = rs.files || [];
    OPS_UI.sbPath = rs.path || '';
    OPS_UI.sbParent = rs.parent || '';
  } else if (OPS_UI.sbPath) {
    OPS_UI.sbPath = '';
    OPS_UI.sbParent = '';
  }
  OPS_UI.schedJobs = (rj && rj.jobs) || [];
  OPS_UI.opsCfg = (ra && ra.config) || {};
  OPS_UI.auditLogs = (rl && rl.logs) || [];
  if (TX.view === 'automation') renderCurrentView();
};
function sbOpenDir(p) {
  OPS_UI.sbPath = String(p || '');
  fetchAutomationData();
}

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
        <div class="tx-card-hdr"><b><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg></span> ${isFa() ? 'استوریج باکس مستر' : 'Master Storage Box'}</b>
          <div class="tx-row" style="gap:5px;">
            <button type="button" class="tx-btn xs ok" onclick="openDualSftpModal('local', '/var/lib/mcontrol/cache/storage-box')">◫ Dual SFTP</button>
            <label class="tx-btn xs pri" style="cursor:pointer;">+ Upload<input type="file" hidden onchange="sbUploadFile(this)"></label>
          </div>
        </div>
        ${OPS_UI.sbPath ? `
          <div class="tx-between" style="padding:6px 8px; margin-bottom:6px; border-radius:8px; background:var(--well); font-size:0.76rem;">
            <div class="tx-row" style="gap:6px;">
              <button type="button" class="tx-btn xs" data-parent="${esc(OPS_UI.sbParent)}" onclick="sbOpenDir(this.dataset.parent)">⬅ ${isFa() ? 'بازگشت' : 'Back'}</button>
              <button type="button" class="tx-btn xs" onclick="sbOpenDir('')"><span class="tx-vi is-accent" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m12 3-1.9 5.8a2 2 0 0 1-1.3 1.3L3 12l5.8 1.9a2 2 0 0 1 1.3 1.3L12 21l1.9-5.8a2 2 0 0 1 1.3-1.3L21 12l-5.8-1.9a2 2 0 0 1-1.3-1.3Z"/></svg></span> Root</button>
              <span class="mono" style="color:var(--accent); font-weight:700;">/${esc(OPS_UI.sbPath)}/</span>
            </div>
          </div>` : ''}
        ${OPS_UI.storageFiles.map(f => {
          const fullP = f.path || (OPS_UI.sbPath ? (OPS_UI.sbPath + '/' + f.name) : f.name);
          const dlNm = f.is_dir ? (f.name + '.tar.gz') : f.name;
          return `
          <div class="tx-between" style="padding:6px 0; border-bottom:1px solid var(--border); font-size:0.78rem;">
            <span class="mono" ${f.is_dir ? `style="cursor:pointer; color:var(--accent);" data-dir="${esc(fullP)}" onclick="sbOpenDir(this.dataset.dir)"` : ''}>${f.is_dir ? '' : ''} <b>${esc(f.name)}${f.is_dir ? '/' : ''}</b> <span style="color:var(--muted);">(${fmtBytes(f.size)}${f.is_dir ? ' · ' + (f.file_count || 0) + ' files' : ''})</span></span>
            <div class="tx-row" style="gap:4px;" data-fname="${esc(fullP)}" data-dlnm="${esc(dlNm)}">
              ${f.is_dir ? `<button type="button" class="tx-btn xs" onclick="sbOpenDir(this.parentElement.dataset.fname)" title="Open"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg></span></button>` : ''}
              <button type="button" class="tx-btn xs ok" onclick="sbPushModal(this.parentElement.dataset.fname)"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg></span> Push</button>
              <button type="button" class="tx-btn xs" onclick="const d=this.parentElement.dataset; apiDownload('api/storage-box/download?name='+encodeURIComponent(d.fname), d.dlnm)">⬇</button>
              <button type="button" class="tx-btn xs bad" onclick="sbDeleteFile(this.parentElement.dataset.fname)"><span class="tx-vi is-err" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></span></button>
            </div>
          </div>`;
        }).join('') || `<div class="tx-empty">${esc(t('no_data'))}</div>`}
      </div>

      <div class="tx-card">
        <div class="tx-card-hdr"><b><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg></span> ${isFa() ? 'زمان‌بند و هشدار منابع' : 'Cron Scheduler & Resource Alerts'}</b></div>
        <div style="display:grid; grid-template-columns:1fr 1fr auto; gap:7px; margin-bottom:10px;">
          <input id="sc-n" class="tx-inp" placeholder="Job Name">
          <input id="sc-c" class="tx-inp mono" placeholder="Command">
          <button type="button" class="tx-btn sm pri" onclick="addCronJob()">+ Add</button>
        </div>
        ${OPS_UI.schedJobs.map(j => `
          <div class="tx-between" style="padding:6px 0; border-bottom:1px solid var(--border); font-size:0.76rem;">
            <span><b>${esc(j.name)}</b> <span class="tx-pill mono">${esc(j.task)} · ${j.interval_min}m</span></span>
            <button type="button" class="tx-btn xs bad" onclick="api('api/scheduler?id=${j.id}','DELETE').then(fetchAutomationData)"><span class="tx-vi is-err" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></span></button>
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
      <div class="tx-card-hdr"><b><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg></span> Audit Log</b></div>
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
  const f = inp.files[0];
  const fd = new FormData();
  fd.append('files', f);
  const pref = OPS_UI.sbPath ? (OPS_UI.sbPath.replace(/^\/+|\/+$/g, '') + '/') : '';
  fd.append('rel_paths', pref + f.name);
  const r = await apiForm('api/storage-box/upload', fd);
  inp.value = '';
  toast(r && r.ok ? 'Uploaded' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  fetchAutomationData();
}
async function sbDeleteFile(name) { if (!confirm('Delete ' + name + '?')) return; await api('api/storage-box/file?name=' + encodeURIComponent(name), 'DELETE'); fetchAutomationData(); }
let _txDualSftp = { aSrv: 'local', aPath: '/var/lib/mcontrol/cache/storage-box', bSrv: 'local', bPath: '/root' };

async function openDualSftpModal(initASrv, initAPath) {
  let realBoxDir = '/var/lib/mcontrol/cache/storage-box';
  try {
    const sbR = await api('api/storage-box/list');
    if (sbR && sbR.ok && sbR.dir && !sbR.path) realBoxDir = sbR.dir;
  } catch (e) {}
  window._TX_SB_DIR = realBoxDir;
  const srvs = (TX.servers || []);
  _txDualSftp.aSrv = (!initASrv || String(initASrv).startsWith('fleet:')) ? 'local' : String(initASrv);
  _txDualSftp.aPath = (initAPath && initAPath !== '/var/lib/mcontrol/cache/storage-box') ? initAPath : realBoxDir;
  const other = srvs.find(s => String(s.id) !== _txDualSftp.aSrv);
  _txDualSftp.bSrv = other ? String(other.id) : 'local';
  _txDualSftp.bPath = '/root';
  const opts = `<option value="local">Master (Local)</option>` + srvs.map(s => `<option value="${s.id}">${esc(s.name)} (${esc(s.host)})</option>`).join('');
  const mkPane = (side) => `
    <div class="tx-card" style="padding:10px; display:flex; flex-direction:column; gap:8px; height:430px;">
      <div class="tx-row" style="gap:5px;">
        <select id="ds-srv-${side}" class="tx-sel" style="width:155px; padding:5px 8px; font-size:0.75rem;" onchange="txDualSftpLoad('${side}', this.value==='local'?(window._TX_SB_DIR||'/var/lib/mcontrol/cache/storage-box'):'/root')">${opts}</select>
        <button type="button" class="tx-btn xs" onclick="$('ds-srv-${side}').value='local'; txDualSftpLoad('${side}', window._TX_SB_DIR||'/var/lib/mcontrol/cache/storage-box')"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg></span></button>
        <button type="button" class="tx-btn xs" onclick="txDualSftpLoad('${side}','/root')">~</button>
        <button type="button" class="tx-btn xs" onclick="txDualSftpUp('${side}')">⬆..</button>
        <input id="ds-p-${side}" class="tx-inp mono" style="flex:1; min-width:90px; padding:5px 8px; font-size:0.74rem;" onkeydown="if(event.key==='Enter') txDualSftpLoad('${side}')">
        <button type="button" class="tx-btn xs" onclick="txDualSftpLoad('${side}')">↻</button>
      </div>
      <div id="ds-l-${side}" style="flex:1; overflow-y:auto; border:1px solid var(--border); border-radius:10px; padding:4px;"></div>
    </div>`;
  openModal(isFa() ? '◫ فایل‌منیجر دوپنجره‌ای (Dual SFTP)' : '◫ Dual-Pane SFTP File Manager',
    `<div class="tx-grid-2">${mkPane('a')}${mkPane('b')}</div>`,
    `<button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('close'))}</button>`, 'lg');
  if ($('ds-srv-a')) $('ds-srv-a').value = _txDualSftp.aSrv;
  if ($('ds-p-a')) $('ds-p-a').value = _txDualSftp.aPath;
  if ($('ds-srv-b')) $('ds-srv-b').value = _txDualSftp.bSrv;
  if ($('ds-p-b')) $('ds-p-b').value = _txDualSftp.bPath;
  txDualSftpLoad('a');
  txDualSftpLoad('b');
}

function txDualSftpUp(side) {
  const cur = ($('ds-p-' + side)?.value.trim() || '/').replace(/\/+$/, '') || '/';
  const i = cur.lastIndexOf('/');
  txDualSftpLoad(side, i <= 0 ? '/' : cur.slice(0, i));
}

async function txDualSftpLoad(side, pathOvr) {
  const pEl = $('ds-p-' + side), lEl = $('ds-l-' + side), sVal = $('ds-srv-' + side)?.value || 'local';
  if (pathOvr && pEl) pEl.value = pathOvr;
  const p = (pEl && pEl.value.trim()) || '/';
  if (!lEl) return;
  lEl.innerHTML = '<div class="tx-sub" style="padding:10px;">Loading...</div>';
  const ep = sVal === 'local' ? 'api/local/files' : ('api/servers/' + sVal + '/files');
  const r = await api(ep, 'POST', { action: 'list', path: p });
  if (!r || !r.ok) { lEl.innerHTML = `<div class="tx-sub" style="color:var(--bad); padding:10px;">${esc((r && r.error) || 'Failed')}</div>`; return; }
  const arr = side === 'a' ? '→' : '←';
  lEl.innerHTML = (r.items || []).map(it => {
    const isDir = !!(it.is_dir || it.type === 'dir');
    const full = (p.endsWith('/') ? p : p + '/') + it.name;
    return `<div class="tx-fm-row" data-path="${esc(full)}">
      <span class="mono" style="cursor:pointer; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" onclick="${isDir ? `txDualSftpLoad('${side}', this.parentElement.dataset.path)` : ''}">${isDir ? '' : ''} <b>${esc(it.name)}</b></span>
      <div class="tx-row" style="gap:4px; flex-shrink:0;">
        <span class="mono" style="font-size:0.68rem; color:var(--muted);">${isDir ? 'DIR' : fmtBytes(it.size)}</span>
        <button type="button" class="tx-btn xs pri" onclick="txDualSftpCopy('${side}', this.closest('.tx-fm-row').dataset.path)">${arr}</button>
      </div>
    </div>`;
  }).join('') || '<div class="tx-empty" style="padding:14px;">Empty</div>';
}

async function txDualSftpCopy(fromSide, srcPath) {
  const toSide = fromSide === 'a' ? 'b' : 'a';
  const srcSrv = $('ds-srv-' + fromSide)?.value || 'local';
  const dstSrv = $('ds-srv-' + toSide)?.value || 'local';
  const dstDir = ($('ds-p-' + toSide)?.value.trim() || '/root').replace(/\/+$/, '');
  const base = srcPath.replace(/\/+$/, '').split('/').pop() || 'item';
  toast('Copying ' + base + '...');
  const r = await api('api/files/copy-between', 'POST', {
    src_server: srcSrv, src_path: srcPath, dst_server: dstSrv, dst_path: dstDir + '/' + base
  }, 90000);
  toast((r && (r.message || r.error)) || 'Done', r && r.ok ? 'ok' : 'bad');
  if (r && r.ok) txDualSftpLoad(toSide);
}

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
  toast(r && r.ok ? 'Job added' : 'Failed', r && r.ok ? 'ok' : 'bad');
  fetchAutomationData();
}
async function saveOpsAlerts() {
  const cfg = { ...OPS_UI.opsCfg, alert_enabled: !!$('op-al')?.checked, cpu_threshold: parseInt($('op-cpu').value || '90', 10), ram_threshold: parseInt($('op-ram').value || '90', 10) };
  const r = await api('api/ops/automation', 'POST', cfg);
  toast(r && r.ok ? 'Saved' : 'Failed', r && r.ok ? 'ok' : 'bad');
}

/* ════════════════════ 11. SETTINGS, SECURITY, TELEGRAM & UI SWITCHER ════════════════════ */
window.fetchSettingsData = async function () {
  const [rs, rt, rtg, rv, rp1, rp2, rca, rlic] = await Promise.all([
    api('api/settings'), api('api/settings/tls'), api('api/telegram/status'),
    api('api/users/viewer'), api('api/profiles/ssh'), api('api/profiles/ports'),
    api('api/cache/list'), api('api/license/status')
  ]);
  OPS_UI.panelCfg = (rs && rs.settings) || {};
  OPS_UI.tlsCfg = rt || {};
  OPS_UI.tgStatus = rtg || {};
  OPS_UI.viewerCfg = rv || {};
  OPS_UI.sshProfs = (rp1 && rp1.profiles) || [];
  OPS_UI.portProfs = (rp2 && rp2.profiles) || [];
  OPS_UI.cacheFiles = (rca && rca.items) || [];
  OPS_UI.licStatus = rlic || {};
  if (TX.view === 'settings') renderCurrentView();
};

window.renderSettingsView = function (root) {
  const s = OPS_UI.panelCfg || {}, tg = (OPS_UI.tgStatus && OPS_UI.tgStatus.config) || {}, vw = OPS_UI.viewerCfg || {}, lic = OPS_UI.licStatus || {};
  root.innerHTML = `
    <div class="tx-hdr">
      <div>
        <h2>${esc(t('v_settings'))}</h2>
        <div class="tx-sub">${isFa() ? 'تغییر رابط کاربری، امنیت و TLS، ربات تلگرام، پروفایل‌ها، بکاپ و بروزرسانی' : 'Interface mode switcher, TLS/2FA security, Telegram bot, profiles, backup & updates'}</div>
      </div>
      <div class="tx-tabs">
        ${[
          ['appearance', isFa() ? 'ظاهر و تم (MBot)' : 'Appearance & Theme'],
          ['general', isFa() ? 'عمومی و TLS' : 'General & TLS'],
          ['security', isFa() ? 'امنیت و RBAC' : 'Security & RBAC'],
          ['telegram', 'Telegram Bot'],
          ['profiles', isFa() ? 'پروفایل و کش' : 'Profiles & Cache'],
          ['system', isFa() ? 'بکاپ، لایسنس و آپدیت' : 'Backup & Updates']
        ].map(([id, l]) => `<button type="button" class="tx-tab ${OPS_UI.setTab === id ? 'active' : ''}" onclick="OPS_UI.setTab='${id}'; renderCurrentView();">${esc(l)}</button>`).join('')}
      </div>
    </div>

    <!-- Interface Switcher Banner (Always visible in Settings) -->
    <div class="tx-card hi" style="margin-bottom:14px;">
      <div class="tx-between" style="flex-wrap:wrap; gap:12px;">
        <div>
          <strong style="color:var(--accent);">${isFa() ? 'انتخاب ظاهر و رابط کاربری پنل' : 'Panel Interface Mode'}</strong>
          <div class="tx-sub">${isFa() ? 'هم‌اکنون روی رابط جدید «تست» هستید. هر زمان می‌توانید با یک کلیک به نسخه کامل یا موبایل برگردید.' : 'Currently running the new "Test" NOC interface. Switch anytime cleanly.'}</div>
        </div>
        <div class="tx-row">
          <button type="button" class="tx-btn sm pri" disabled><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 3h6"/><path d="M10 3v6.5L4.5 19a1.5 1.5 0 0 0 1.3 2.25h12.4a1.5 1.5 0 0 0 1.3-2.25L14 9.5V3"/></svg></span> ${esc(t('sw_test'))} <span class="tx-vi is-ok" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg></span></button>
          <button type="button" class="tx-btn sm" onclick="switchUIMode('advanced')"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="8" rx="2"/><rect x="2" y="13" width="20" height="8" rx="2"/><line x1="6" y1="7" x2="6.01" y2="7"/><line x1="6" y1="17" x2="6.01" y2="17"/></svg></span> ${esc(t('sw_adv'))}</button>
          <button type="button" class="tx-btn sm" onclick="switchUIMode('simple')"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="2" width="14" height="20" rx="2"/><line x1="12" y1="18" x2="12.01" y2="18"/></svg></span> ${esc(t('sw_mob'))}</button>
        </div>
      </div>
    </div>


    ${OPS_UI.setTab === 'appearance' ? `
      <div class="tx-card" style="margin-bottom:14px;">
        <div class="tx-card-hdr"><b>${isFa() ? 'تم رنگی پنل (سبک MBot)' : 'Panel Color Theme (MBot Studio)'}</b></div>
        <div class="ui-theme-grid">
          ${[
            ['auto',     isFa() ? 'خودکار (سیستم)' : 'Auto (OS)',   'linear-gradient(135deg,#0b1020 50%,#f4f7fb 50%)', '#38bdf8'],
            ['dark',     isFa() ? 'تاریک (پیش‌فرض)' : 'Dark NOC',   '#0b1020', '#fbbf24'],
            ['midnight', isFa() ? 'نیمه‌شب OLED' : 'Midnight OLED', '#050810', '#f97316'],
            ['light',    isFa() ? 'روشن' : 'Light',                 '#f4f7fb', '#d97706']
          ].map(([k, lbl, bg, dot]) => `
            <button type="button" class="ui-theme-card ${TX.theme === k ? 'active' : ''}" onclick="setTestUIPref('theme','${k}')">
              <div class="ui-theme-prev" style="background:${bg};">
                <span style="width:26px;height:7px;border-radius:4px;background:${dot};display:block;"></span>
                <span style="width:10px;height:10px;border-radius:50%;background:${dot};display:block;"></span>
              </div>
              <div style="font-weight:800;font-size:12.5px;">${esc(lbl)}</div>
            </button>`).join('')}
        </div>

        <div style="font-weight:800;font-size:12.5px;margin:6px 0 4px;">${isFa() ? 'رنگ تاکیدی (Accent Color)' : 'Accent Color'}</div>
        <div class="ui-swatch-row">
          ${Object.entries(MC_TEST_ACCENTS).map(([k, v]) => `
            <button type="button" class="ui-swatch ${TX.accent === k ? 'active' : ''}" onclick="setTestUIPref('accent','${k}')">
              <span class="dot" style="background:linear-gradient(135deg,${v.dark[0]},${v.dark[1]});"></span>
              <span>${esc(isFa() ? v.fa : v.en)}</span>
            </button>`).join('')}
        </div>
      </div>

      <div class="tx-card">
        <div class="tx-card-hdr"><b>${isFa() ? 'چیدمان، تراکم و رفتار منوی کناری' : 'Layout, Density & Sidebar Behavior'}</b></div>
        <div class="tx-grid-2">
          <div class="tx-field">
            <label>${isFa() ? 'تراکم کارت‌ها و جدول‌ها' : 'UI Density'}</label>
            <select class="tx-sel" onchange="setTestUIPref('density', this.value)">
              <option value="normal" ${TX.density !== 'compact' ? 'selected' : ''}>${isFa() ? 'استاندارد (راحت)' : 'Normal'}</option>
              <option value="compact" ${TX.density === 'compact' ? 'selected' : ''}>${isFa() ? 'فشرده' : 'Compact'}</option>
            </select>
          </div>
          <div class="tx-field">
            <label>${isFa() ? 'میزان گردی گوشه‌ها' : 'Corner Radius'}</label>
            <select class="tx-sel" onchange="setTestUIPref('radius', this.value)">
              <option value="10" ${TX.radius === 10 ? 'selected' : ''}>${isFa() ? 'تیز و مدرن (10px)' : 'Sharp (10px)'}</option>
              <option value="14" ${TX.radius === 14 ? 'selected' : ''}>${isFa() ? 'استاندارد (14px)' : 'Standard (14px)'}</option>
              <option value="18" ${TX.radius === 18 ? 'selected' : ''}>${isFa() ? 'نرم و گرد (18px)' : 'Rounded (18px)'}</option>
            </select>
          </div>
        </div>
        <label class="tx-check-row">
          <span>${isFa() ? 'حالت آکاردئونی منوی کناری (باز شدن یک دسته، بقیه را ببندد)' : 'Sidebar Accordion Mode (auto-close other groups)'}</span>
          <input type="checkbox" ${TX.accordion ? 'checked' : ''} onchange="setTestUIPref('accordion', this.checked)">
        </label>
        <div class="tx-row" style="margin-top:10px;">
          <button type="button" class="tx-btn sm" onclick="setAllNavGroups(true)">${isFa() ? 'باز کردن همه دسته‌ها' : 'Expand All Groups'}</button>
          <button type="button" class="tx-btn sm" onclick="setAllNavGroups(false)">${isFa() ? 'بستن همه دسته‌ها' : 'Collapse All Groups'}</button>
        </div>
      </div>` : ''}

    ${OPS_UI.setTab === 'general' ? `
      <div class="tx-grid-2">
        <div class="tx-card">
          <div class="tx-card-hdr"><b>${isFa() ? 'آدرس، پورت و نام پنل' : 'Panel Identity & Network Binding'}</b></div>
          <div class="tx-field"><label>Panel Name</label><div class="tx-row" style="flex-wrap:nowrap;"><input id="st-pname" class="tx-inp" value="${esc(TX.panelName)}"><button type="button" class="tx-btn sm pri" onclick="savePanelName()">${esc(t('save'))}</button></div></div>
          <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
            <div class="tx-field"><label>Port</label><input id="st-port" type="number" class="tx-inp mono" value="${esc(s.panel_port || s.port || '')}"></div>
            <div class="tx-field"><label>Web Path</label><input id="st-path" class="tx-inp mono" value="${esc(s.web_path || '')}"></div>
          </div>
          <div class="tx-field"><label>Listen Domain</label><input id="st-dom" class="tx-inp mono" value="${esc(s.listen_domain || '')}"></div>
          <label class="tx-check-row"><span>Strict Domain Only</span><input type="checkbox" id="st-sdom" ${s.strict_domain ? 'checked' : ''}></label>
          <button type="button" class="tx-btn sm pri" onclick="savePanelAddress()"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><polyline points="17 21 17 13 7 13 7 21"/><polyline points="7 3 7 8 15 8"/></svg></span> Save Address & Restart</button>
        </div>
        <div class="tx-card">
          <div class="tx-card-hdr"><b><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg></span> Panel SSL / TLS</b></div>
          <div class="tx-field"><label>Domain for ACME TLS</label><input id="st-acmedom" class="tx-inp mono" placeholder="panel.example.com"></div>
          <div class="tx-field"><label>Email</label><input id="st-acmeem" class="tx-inp" placeholder="admin@example.com"></div>
          <div class="tx-row">
            <button type="button" class="tx-btn sm pri" onclick="issuePanelACME()"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg></span> Issue ACME SSL</button>
            <button type="button" class="tx-btn sm" onclick="api('api/settings/tls','POST',{mode:'selfsigned',host:location.hostname}).then(r=>toast(r&&r.ok?' Self-signed set':'Failed',r&&r.ok?'ok':'bad'))">Self-Signed</button>
            <button type="button" class="tx-btn xs bad" onclick="api('api/settings/tls','DELETE').then(r=>toast(r&&r.ok?'Removed':'Err'))">Remove</button>
          </div>
        </div>
      </div>` : ''}

    ${OPS_UI.setTab === 'security' ? `
      <div class="tx-grid-2">
        <div class="tx-card">
          <div class="tx-card-hdr"><b>${isFa() ? 'تغییر رمز عبور' : 'Change Admin Password'}</b></div>
          <div class="tx-field"><label>Current Password</label><input id="pw-cur" type="password" class="tx-inp"></div>
          <div class="tx-field"><label>New Password (min 8 chars)</label><input id="pw-new" type="password" class="tx-inp"></div>
          <button type="button" class="tx-btn sm warn" onclick="changeAdminPass()">Update Password</button>
        </div>
        <div class="tx-card">
          <div class="tx-card-hdr"><b>Viewer / Operator Limited Account</b></div>
          <label class="tx-check-row"><span>Enable Limited Account</span><input type="checkbox" id="vw-en" ${vw.enabled ? 'checked' : ''}></label>
          <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
            <div class="tx-field"><label>Role</label><select id="vw-role" class="tx-sel"><option value="viewer" ${vw.role === 'viewer' ? 'selected' : ''}>Viewer</option><option value="operator" ${vw.role === 'operator' ? 'selected' : ''}>Operator</option></select></div>
            <div class="tx-field"><label>Username</label><input id="vw-user" class="tx-inp mono" value="${esc(vw.username || '')}"></div>
          </div>
          <div class="tx-field"><label>Password</label><input id="vw-pass" type="password" class="tx-inp"></div>
          <button type="button" class="tx-btn sm pri" onclick="saveViewerAcc()">${esc(t('save'))}</button>
        </div>
      </div>` : ''}

    ${OPS_UI.setTab === 'telegram' ? `
      <div class="tx-card">
        <div class="tx-card-hdr"><b>${ic('zap', 15)} Telegram Control Bot v2</b><span class="tx-pill ${OPS_UI.tgStatus.connected ? 'ok' : ''} mono">${OPS_UI.tgStatus.connected ? ('@' + (OPS_UI.tgStatus.bot_username || 'CONNECTED')) : 'OFF'}</span></div>
        <label class="tx-check-row"><span>Enable Telegram Bot</span><input type="checkbox" id="tg-en" ${tg.enabled ? 'checked' : ''}></label>
        <div style="display:grid; grid-template-columns:1fr 1fr 1fr; gap:10px;">
          <div class="tx-field"><label>Bot Token</label><input id="tg-tok" type="password" class="tx-inp mono" value="${esc(tg.bot_token || '')}"></div>
          <div class="tx-field"><label>Admin IDs</label><input id="tg-adm" class="tx-inp mono" value="${esc(tg.admin_ids || '')}"></div>
          <div class="tx-field"><label>Backup Chat ID</label><input id="tg-bkid" class="tx-inp mono" value="${esc(tg.backup_chat_id || '')}"></div>
        </div>
        <div style="display:grid; grid-template-columns:1fr 1fr 1fr; gap:10px; margin-bottom:8px;">
          <div class="tx-field"><label>Bot Language</label><select id="tg-lang" class="tx-sel"><option value="fa" ${(tg.language || 'fa') === 'fa' ? 'selected' : ''}>فارسی (FA)</option><option value="en" ${tg.language === 'en' ? 'selected' : ''}>English (EN)</option></select></div>
          <div class="tx-field"><label>Items / Page</label><select id="tg-ps" class="tx-sel">${[4,6,8,10].map(n => `<option value="${n}" ${(tg.page_size || 6) === n ? 'selected' : ''}>${n} items</option>`).join('')}</select></div>
          <div class="tx-field"><label>Auto-Backup</label><select id="tg-bhrs" class="tx-sel">${[[0,'Off'],[6,'6h'],[12,'12h'],[24,'24h'],[48,'48h'],[168,'7d']].map(([v,l]) => `<option value="${v}" ${(tg.auto_backup_hours || 0) === v ? 'selected' : ''}>${l}</option>`).join('')}</select></div>
        </div>
        <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(180px, 1fr)); gap:6px; margin-bottom:10px;">
          <label class="tx-check-row"><span>Single-Message UI</span><input type="checkbox" id="tg-smsg" ${tg.single_message_mode !== false ? 'checked' : ''}></label>
          <label class="tx-check-row"><span>Auto-Delete Secrets</span><input type="checkbox" id="tg-dsec" ${tg.auto_delete_secrets !== false ? 'checked' : ''}></label>
          <label class="tx-check-row"><span>2-Step Confirm Delete</span><input type="checkbox" id="tg-cdest" ${tg.confirm_destructive !== false ? 'checked' : ''}></label>
          <label class="tx-check-row"><span>Backup Before Update</span><input type="checkbox" id="tg-bupd" ${tg.backup_before_update !== false ? 'checked' : ''}></label>
          <label class="tx-check-row"><span>Server Alerts</span><input type="checkbox" id="tg-alsrv" ${tg.alert_servers !== false ? 'checked' : ''}></label>
          <label class="tx-check-row"><span>Tunnel Alerts</span><input type="checkbox" id="tg-altun" ${tg.alert_tunnels !== false ? 'checked' : ''}></label>
          <label class="tx-check-row"><span>Domain Expiry Alerts</span><input type="checkbox" id="tg-aldom" ${tg.alert_domain_expiry !== false ? 'checked' : ''}></label>
          <label class="tx-check-row"><span>Daily Digest (IRST)</span><input type="checkbox" id="tg-ddig" ${tg.daily_digest ? 'checked' : ''}></label>
          <label class="tx-check-row"><span>Servers Module</span><input type="checkbox" id="tg-msrv" ${tg.allow_servers !== false ? 'checked' : ''}></label>
          <label class="tx-check-row"><span>Tunnels Module</span><input type="checkbox" id="tg-mtun" ${tg.allow_tunnels !== false ? 'checked' : ''}></label>
          <label class="tx-check-row"><span>Monitors Module</span><input type="checkbox" id="tg-mmon" ${tg.allow_monitors !== false ? 'checked' : ''}></label>
          <label class="tx-check-row"><span>Domains &amp; SSL</span><input type="checkbox" id="tg-mdom" ${tg.allow_domains !== false ? 'checked' : ''}></label>
          <label class="tx-check-row"><span>Backup &amp; Storage Box</span><input type="checkbox" id="tg-mbak" ${tg.allow_backup !== false ? 'checked' : ''}></label>
          <label class="tx-check-row"><span>System &amp; Updates</span><input type="checkbox" id="tg-msys" ${tg.allow_system !== false ? 'checked' : ''}></label>
        </div>
        <div class="tx-row">
          <button type="button" class="tx-btn sm pri" onclick="saveTgCfg()">${esc(t('save'))}</button>
          <button type="button" class="tx-btn sm" onclick="api('api/telegram/sync-commands','POST').then(r=>toast(r&&r.ok?' Synced':'Failed',r&&r.ok?'ok':'bad'))">${ic('terminal', 13)} Sync Commands</button>
          <button type="button" class="tx-btn sm warn" onclick="api('api/telegram/test','POST').then(r=>toast(r&&r.ok?' Sent':'Failed',r&&r.ok?'ok':'bad'))">Send Test Menu</button>
          <button type="button" class="tx-btn sm ok" onclick="api('api/telegram/backup','POST',{},60000).then(r=>toast(r&&r.ok?' Backup sent':'Failed',r&&r.ok?'ok':'bad'))">${ic('download', 13)} Backup Now</button>
        </div>
      </div>` : ''}

    ${OPS_UI.setTab === 'profiles' ? `
      <div class="tx-grid-2">
        <div class="tx-card">
          <div class="tx-card-hdr"><b>SSH Profiles (${OPS_UI.sshProfs.length})</b></div>
          ${OPS_UI.sshProfs.map(p => `<div class="tx-between" style="padding:6px 0; border-bottom:1px solid var(--border);"><b>${esc(p.name)}</b><span class="mono">${esc(p.username)}:${p.port}</span><button type="button" class="tx-btn xs bad" onclick="api('api/profiles/ssh/${p.id}','DELETE').then(fetchSettingsData)"><span class="tx-vi is-err" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></span></button></div>`).join('') || `<div class="tx-sub">${esc(t('no_data'))}</div>`}
        </div>
        <div class="tx-card">
          <div class="tx-card-hdr"><b>Master Bundle Cache (${OPS_UI.cacheFiles.length})</b><button type="button" class="tx-btn xs pri" onclick="api('api/setup/sync-master','POST',{},90000).then(r=>{toast(r&&r.ok?' Synced':'Failed',r&&r.ok?'ok':'bad'); fetchSettingsData();})">Sync Master Bundle</button></div>
          ${OPS_UI.cacheFiles.map(f => `<div class="tx-between" style="padding:6px 0; border-bottom:1px solid var(--border);"><span class="mono">${esc(f.path || f.name || f)}</span></div>`).join('') || `<div class="tx-sub">${esc(t('no_data'))}</div>`}
        </div>
      </div>` : ''}

    ${OPS_UI.setTab === 'system' ? `
      <div class="tx-grid-2">
        <div class="tx-card">
          <div class="tx-card-hdr"><b><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg></span> Full Backup & Restore</b></div>
          <div class="tx-row" style="margin-bottom:12px;">
            <button type="button" class="tx-btn sm pri" onclick="apiDownload('api/backup/db','mcontrol-backup.zip')">⬇ Download Full Backup (.zip)</button>
            <button type="button" class="tx-btn sm bad" onclick="if(confirm('Restart panel?')) api('api/local/restart','POST').then(()=>setTimeout(()=>location.reload(),4000))">↻ Restart Panel</button>
          </div>
          <label class="tx-btn sm warn" style="cursor:pointer;">Restore From ZIP<input type="file" accept=".zip" hidden onchange="restorePanelZip(this)"></label>
        </div>
        <div class="tx-card">
          <div class="tx-card-hdr"><b><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21 2-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0 3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg></span> License & Updates</b><span class="tx-pill ok mono">${esc(((lic.license && lic.license.locked) ? 'LOCKED' : ((lic.license && (lic.license.plan_name || lic.license.tier)) || 'FREE')).toString().toUpperCase())}</span></div>
          <div class="tx-row" style="flex-wrap:nowrap; margin-bottom:10px;">
            <input id="lic-in" class="tx-inp mono" placeholder="License token...">
            <button type="button" class="tx-btn sm pri" onclick="api('api/license/activate','POST',{token:$('lic-in').value.trim()}).then(r=>{toast(r&&r.ok?' Activated':'Failed',r&&r.ok?'ok':'bad'); fetchSettingsData();})">Activate</button>
          </div>
          <div class="tx-row">
            <button type="button" class="tx-btn sm" onclick="checkPanelUpd()"><span class="tx-vi" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg></span> Check Update</button>
            <button type="button" class="tx-btn sm ok hidden" id="upd-go" onclick="applyPanelUpd()">⬇ Install Update</button>
          </div>
          <div id="upd-msg" class="tx-sub" style="margin-top:8px;">Current: ${esc(TX.version)}</div>
        </div>
      </div>` : ''}`;
};

async function savePanelName() {
  const r = await api('api/settings/panel-name', 'POST', { panel_name: $('st-pname').value.trim() });
  toast(r && r.ok ? 'Saved' : 'Failed', r && r.ok ? 'ok' : 'bad');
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
  toast(r && r.ok ? 'Password updated' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
}
async function saveViewerAcc() {
  const r = await api('api/users/viewer', 'POST', { enabled: !!$('vw-en')?.checked, role: $('vw-role').value, username: $('vw-user').value.trim(), password: $('vw-pass').value });
  toast(r && r.ok ? 'Saved' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
}
async function saveTgCfg() {
  const r = await api('api/telegram/save', 'POST', {
    enabled: !!$('tg-en')?.checked, bot_token: $('tg-tok').value.trim(),
    admin_ids: $('tg-adm').value.trim(), backup_chat_id: $('tg-bkid').value.trim(),
    language: $('tg-lang')?.value || 'fa',
    page_size: parseInt($('tg-ps')?.value || '6', 10) || 6,
    auto_backup_hours: parseInt($('tg-bhrs')?.value || '0', 10) || 0,
    backup_before_update: !!$('tg-bupd')?.checked,
    single_message_mode: !!$('tg-smsg')?.checked,
    auto_delete_secrets: !!$('tg-dsec')?.checked,
    confirm_destructive: !!$('tg-cdest')?.checked,
    allow_servers: !!$('tg-msrv')?.checked,
    allow_tunnels: !!$('tg-mtun')?.checked,
    allow_monitors: !!$('tg-mmon')?.checked,
    allow_domains: !!$('tg-mdom')?.checked,
    allow_backup: !!$('tg-mbak')?.checked,
    allow_system: !!$('tg-msys')?.checked,
    alert_servers: !!$('tg-alsrv')?.checked,
    alert_tunnels: !!$('tg-altun')?.checked,
    alert_domain_expiry: !!$('tg-aldom')?.checked,
    daily_digest: !!$('tg-ddig')?.checked
  });
  toast(r && r.ok ? 'Telegram saved' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  fetchSettingsData();
}
async function restorePanelZip(inp) {
  if (!inp.files || !inp.files[0] || !confirm('Restore full backup & restart panel?')) return;
  const fd = new FormData(); fd.append('file', inp.files[0]);
  const r = await apiForm('api/backup/restore', fd);
  toast(r && r.ok ? 'Restoring...' : 'Restore failed', r && r.ok ? 'ok' : 'bad');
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
    if ($('upd-msg')) $('upd-msg').textContent = (r && r.error) || 'Up to date';
  }
}
async function applyPanelUpd() {
  if (!OPS_UI.updInfo || !OPS_UI.updInfo.source) return;
  const r = await api('api/update/remote', 'POST', { source: OPS_UI.updInfo.source });
  toast(r && r.ok ? 'Updating panel...' : ((r && r.error) || 'Failed'), r && r.ok ? 'ok' : 'bad');
  if (r && r.ok) setTimeout(() => location.reload(), 6000);
}


function toggleAllDnsSel(on) {
  const q = (OPS_UI.domSearch || '').trim().toLowerCase();
  const list = (TX.domains.records || []).filter(r =>
    (!OPS_UI.domZone || r.zone_id === OPS_UI.domZone) &&
    (!OPS_UI.domType || r.type === OPS_UI.domType) &&
    (!q || (`${r.name} ${r.content} ${r.type} ${r.server_name || ''}`).toLowerCase().includes(q))
  ).slice(0, 120);
  list.forEach(r => { OPS_UI.domSel[r.zone_id + '|' + r.id] = !!on; });
  renderCurrentView();
}

function getSelectedDnsItems() {
  const map = new Map((TX.domains.records || []).map(r => [r.zone_id + '|' + r.id, r]));
  const items = [];
  Object.entries(OPS_UI.domSel || {}).forEach(([k, v]) => {
    if (!v) return;
    const rec = map.get(k);
    if (rec) items.push({ zone_id: rec.zone_id, record_id: rec.id, type: rec.type, name: rec.name, content: rec.content, ttl: rec.ttl || 1 });
  });
  return items;
}

async function bulkDnsProxyUI(proxied) {
  const items = getSelectedDnsItems();
  if (!items.length) return;
  toast(isFa() ? 'در حال تغییر وضعیت Proxy...' : 'Updating proxy status...');
  const r = await api('api/cloudflare/bulk-proxy', 'POST', { proxied: !!proxied, items }, 45000);
  if (r && r.ok) {
    TX.domains.records = r.records || TX.domains.records;
    OPS_UI.domSel = {};
    toast(`Updated: ${r.updated || 0}`, 'ok');
    renderCurrentView();
  } else toast((r && r.error) || 'Failed', 'bad');
}

async function bulkDnsDeleteUI() {
  const items = getSelectedDnsItems();
  if (!items.length) return;
  if (!confirm(isFa() ? `تعداد ${items.length} رکورد انتخاب‌شده حذف شوند؟` : `Delete ${items.length} selected DNS record(s)?`)) return;
  const r = await api('api/cloudflare/bulk-delete', 'POST', { items: items.map(x => ({ zone_id: x.zone_id, record_id: x.record_id })) }, 45000);
  if (r && r.ok) {
    TX.domains.records = r.records || TX.domains.records;
    OPS_UI.domSel = {};
    toast(`Deleted: ${r.deleted || 0}`, 'ok');
    renderCurrentView();
  } else toast((r && r.error) || 'Failed', 'bad');
}

async function checkDomainsExpiryUI() {
  toast(isFa() ? 'در حال استعلام تاریخ انقضای دامنه‌ها...' : 'Checking domain expiry...');
  const r = await api('api/cloudflare/expiry?refresh=1', 'GET', undefined, 45000);
  if (r && r.ok && r.expiry) {
    OPS_UI.domExpiry = r.expiry;
    toast(isFa() ? 'تاریخ انقضای دامنه‌ها بروزرسانی شد' : 'Domain expiry updated', 'ok');
    renderCurrentView();
  } else toast((r && r.error) || 'Failed', 'bad');
}

function openEditDnsRecModal(zoneId, recId) {
  const rec = (TX.domains.records || []).find(r => r.zone_id === zoneId && r.id === recId);
  if (!rec) return;
  openModal(isFa() ? 'ویرایش رکورد DNS' : 'Edit DNS Record', `
    <div style="display:grid; grid-template-columns:110px 1fr; gap:10px;">
      <div class="tx-field"><label>Type</label><select id="dre-t" class="tx-sel">${['A','AAAA','CNAME','TXT'].map(tp => `<option ${rec.type === tp ? 'selected' : ''}>${tp}</option>`).join('')}</select></div>
      <div class="tx-field"><label>Name</label><input id="dre-n" class="tx-inp mono" value="${esc(rec.name)}"></div>
    </div>
    <div class="tx-field"><label>Content</label><input id="dre-v" class="tx-inp mono" value="${esc(rec.content)}"></div>
    <label class="tx-check-row"><span>Cloudflare Proxy (Orange Cloud)</span><input type="checkbox" id="dre-p" ${rec.proxied ? 'checked' : ''}></label>`,
    `<button type="button" class="tx-btn sm" onclick="closeModal()">${esc(t('cancel'))}</button><button type="button" class="tx-btn sm pri" data-zid="${esc(zoneId)}" data-rid="${esc(recId)}" onclick="saveEditDnsRec(this.dataset.zid, this.dataset.rid)">${esc(t('save'))}</button>`);
}

async function saveEditDnsRec(zoneId, recId) {
  const r = await api('api/cloudflare/record', 'PUT', {
    zone_id: zoneId, record_id: recId, type: $('dre-t').value,
    name: $('dre-n').value.trim(), content: $('dre-v').value.trim(),
    ttl: 1, proxied: !!$('dre-p')?.checked
  });
  if (r && r.ok) {
    TX.domains.records = r.records || TX.domains.records;
    toast('Updated', 'ok');
    closeModal();
    renderCurrentView();
  } else toast((r && r.error) || 'Failed', 'bad');
}
