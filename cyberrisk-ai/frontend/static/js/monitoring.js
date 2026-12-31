/* CyberRisk AI — Live Network Monitoring Console */
document.addEventListener('DOMContentLoaded', () => {
  const { api, esc, fmtNum, fmtBytes, fmtShortTime, riskBadge, anomalyBar, toast } = window.CyberRisk;

  const ifaceSelect = document.getElementById('interfaceSelect');
  const authCheck = document.getElementById('authorizedConfirm');
  const startBtn = document.getElementById('startCaptureBtn');
  const stopBtn = document.getElementById('stopCaptureBtn');
  const refreshBtn = document.getElementById('refreshInterfacesBtn');

  async function loadInterfaces() {
    try {
      const data = await api('/api/monitoring/interfaces');
      const driver = document.getElementById('driverStatusText');
      driver.textContent = data.scapy_available
        ? `Scapy ready · Npcap: ${data.npcap_detected ? 'Detected' : 'Not detected (install Npcap for live Windows capture)'}`
        : `Scapy unavailable — ${data.error || 'install scapy to capture packets'}`;

      if (!data.interfaces.length) {
        ifaceSelect.innerHTML = `<option value="">No network interfaces detected</option>`;
        return;
      }

      ifaceSelect.innerHTML = data.interfaces.map((i) => {
        const state = i.is_up ? 'UP' : 'DOWN';
        const tag = i.is_loopback ? ' [Loopback]' : '';
        return `<option value="${esc(i.id)}" data-display="${esc(i.name)}">${esc(i.name)} — ${esc(i.ip)} (${state})${tag}</option>`;
      }).join('');
    } catch (err) {
      toast(`Failed to list interfaces: ${err.message}`, 'error');
    }
  }

  async function pollStatus() {
    try {
      const st = await api('/api/monitoring/status');
      document.getElementById('monState').innerHTML = st.running
        ? '<span class="badge badge-live">Capturing</span>'
        : '<span class="badge badge-neutral">Idle</span>';
      document.getElementById('monUptime').textContent = `${Number(st.uptime_sec || 0).toFixed(1)} s`;
      document.getElementById('monPackets').textContent = fmtNum(st.packets_captured);
      document.getElementById('monActiveFlows').textContent = fmtNum(st.active_flows);
      document.getElementById('monFlowsAnalyzed').textContent = fmtNum(st.flows_analyzed);
      document.getElementById('monAlerts').textContent = fmtNum(st.alerts_generated);
      document.getElementById('monMismatches').textContent = fmtNum(st.mismatched_flows);

      startBtn.disabled = Boolean(st.running);
      stopBtn.disabled = !st.running;
      ifaceSelect.disabled = Boolean(st.running);
      document.getElementById('captureSessionLabel').textContent = st.session_uid
        ? `Session ${st.session_uid} on ${st.interface_display || st.interface_id}`
        : 'No active session';

      // Error banner
      const errBanner = document.getElementById('monitoringErrorBanner');
      errBanner.innerHTML = st.last_error
        ? `<div class="banner danger"><div class="banner-body"><strong>Capture Error:</strong> ${esc(st.last_error)}</div></div>`
        : '';

      // Feature compatibility banner
      const compatBanner = document.getElementById('monitoringCompatBanner');
      if (st.feature_compatibility && st.feature_compatibility !== 'compatible') {
        compatBanner.innerHTML = `<div class="banner warn"><div class="banner-body"><strong>Live Inference Unavailable:</strong> ${esc(st.feature_compatibility_summary)}</div></div>`;
      } else {
        compatBanner.innerHTML = '';
      }

      // Live flows table
      const tbody = document.getElementById('liveFlowsBody');
      const flows = st.recent_flows || [];
      document.getElementById('liveStreamCount').textContent = `${flows.length} flows`;
      if (!flows.length) {
        tbody.innerHTML = `<tr><td colspan="8" class="empty-state"><strong>${st.running ? 'Waiting for flows to complete...' : 'No live flows in current session'}</strong><p>${st.running ? 'Packets are buffered into bidirectional flows and analyzed on close or timeout.' : 'Select an authorized interface and click Start Live Capture to monitor traffic visible to this host.'}</p></td></tr>`;
      } else {
        tbody.innerHTML = flows.map((f) => `
          <tr>
            <td style="font-size:11.5px;color:var(--text-secondary);">${esc(fmtShortTime(f.timestamp))}</td>
            <td class="mono">${esc(f.flow_uid)}</td>
            <td class="mono" style="font-size:11.5px;">${esc(f.src_ip)} &rarr; ${esc(f.dst_ip)}:${esc(f.dst_port)}</td>
            <td><span class="badge badge-neutral">${esc(f.protocol)}</span></td>
            <td class="mono" style="font-size:11.5px;">${fmtNum(f.total_packets)} / ${fmtBytes(f.total_bytes)}</td>
            <td>${esc(f.predicted_category)}</td>
            <td>${anomalyBar(f.anomaly_score)}</td>
            <td>${f.inference_status === 'completed' ? riskBadge(f.risk_level) : '<span class="badge badge-medium">Mismatch</span>'}</td>
          </tr>
        `).join('');
      }

      // Session history
      const sBody = document.getElementById('sessionsHistoryBody');
      const sessions = st.sessions || [];
      if (!sessions.length) {
        sBody.innerHTML = `<tr><td colspan="8" class="empty-state">No monitoring sessions recorded yet.</td></tr>`;
      } else {
        sBody.innerHTML = sessions.map((s) => `
          <tr>
            <td class="mono">${esc(s.session_uid)}</td>
            <td>${s.data_source === 'demo' ? '<span class="badge badge-demo">Demo Data</span>' : '<span class="badge badge-live">Live</span>'}</td>
            <td style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(s.interface_display)}">${esc(s.interface_display)}</td>
            <td>${s.status === 'running' ? '<span class="badge badge-live">Running</span>' : s.status === 'error' ? '<span class="badge badge-critical">Error</span>' : '<span class="badge badge-neutral">Stopped</span>'}</td>
            <td class="mono">${fmtNum(s.packets_captured)}</td>
            <td class="mono">${fmtNum(s.flows_analyzed)}</td>
            <td class="mono">${fmtNum(s.alerts_generated)}</td>
            <td style="font-size:11.5px;color:var(--text-secondary);">${esc(fmtShortTime(s.started_at))}</td>
          </tr>
        `).join('');
      }
    } catch {
      // Quietly ignore polling failures
    }
  }

  startBtn.addEventListener('click', async () => {
    const interfaceId = ifaceSelect.value;
    if (!interfaceId) {
      toast('Select a network interface first.', 'warning');
      return;
    }
    if (!authCheck.checked) {
      toast('Please confirm authorization to monitor this local interface.', 'warning');
      return;
    }
    const opt = ifaceSelect.options[ifaceSelect.selectedIndex];
    startBtn.disabled = true;
    try {
      await api('/api/monitoring/start', {
        method: 'POST',
        body: JSON.stringify({
          interface_id: interfaceId,
          interface_display: opt ? opt.dataset.display : interfaceId,
          authorized: true,
        }),
      });
      toast('Live network monitoring started.', 'success');
      pollStatus();
    } catch (err) {
      toast(err.message, 'error');
      startBtn.disabled = false;
    }
  });

  stopBtn.addEventListener('click', async () => {
    stopBtn.disabled = true;
    try {
      await api('/api/monitoring/stop', { method: 'POST' });
      toast('Live capture stopped and remaining flows flushed.', 'info');
      pollStatus();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  refreshBtn.addEventListener('click', loadInterfaces);

  loadInterfaces();
  pollStatus();
  setInterval(pollStatus, 2500);
});
