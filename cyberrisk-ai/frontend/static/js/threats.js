/* CyberRisk AI — Threat Detection & Classification page */
document.addEventListener('DOMContentLoaded', () => {
  const { api, esc, fmtNum, fmtBytes, fmtTime, riskBadge, sourceBadge, statusBadge, anomalyBar, toast, getSourceFilter } = window.CyberRisk;

  let activeDetectionId = null;
  let searchTimer = null;

  const modal = document.getElementById('threatModal');

  async function loadThreats() {
    const params = new URLSearchParams({
      source: getSourceFilter(),
      risk_level: document.getElementById('threatRiskFilter').value,
      status_label: document.getElementById('threatStatusLabelFilter').value,
      investigation_status: document.getElementById('threatInvFilter').value,
      search: document.getElementById('threatSearch').value.trim(),
      limit: '120',
    });

    try {
      const data = await api(`/api/threats?${params.toString()}`);
      document.getElementById('threatsCountSubtitle').textContent = `Showing ${data.items.length} of ${fmtNum(data.total)} stored detection records`;
      const tbody = document.getElementById('threatsTableBody');

      if (!data.items.length) {
        tbody.innerHTML = `<tr><td colspan="9" class="empty-state"><strong>No matching detections</strong><p>Adjust filters, start live monitoring, or load DEMO DATA to inspect threat classifications.</p></td></tr>`;
        return;
      }

      tbody.innerHTML = data.items.map((r) => {
        const modelsCell = r.inference_status === 'completed'
          ? `<div style="font-size:11.5px;">RF: <strong>${esc(r.rf_prediction)}</strong> <span class="mono" style="color:var(--text-muted);">(${(Number(r.rf_confidence || 0) * 100).toFixed(0)}%)</span></div>
             <div style="font-size:11.5px;">XGB: <strong>${esc(r.xgb_prediction)}</strong> <span class="mono" style="color:var(--text-muted);">(${(Number(r.xgb_confidence || 0) * 100).toFixed(0)}%)</span></div>`
          : `<span class="badge badge-medium">Skipped: ${esc(r.inference_status)}</span>`;

        const clsBadge = r.status_label === 'Suspicious'
          ? '<span class="badge badge-medium">Suspicious</span>'
          : r.status_label === 'Unanalyzed'
          ? '<span class="badge badge-neutral">Unanalyzed</span>'
          : '<span class="badge badge-normal">Normal</span>';

        return `
          <tr class="clickable" data-id="${r.id}">
            <td style="font-size:11.5px;color:var(--text-secondary);white-space:nowrap;">${esc(fmtTime(r.timestamp))}</td>
            <td>${sourceBadge(r.data_source)}</td>
            <td class="mono" style="font-size:11.5px;">
              ${esc(r.src_ip)}:${esc(r.src_port)}
              <span class="cell-sub">&rarr; ${esc(r.dst_ip)}:${esc(r.dst_port)} (${esc(r.protocol)})</span>
            </td>
            <td><strong>${esc(r.predicted_category)}</strong></td>
            <td>${clsBadge}</td>
            <td>${modelsCell}</td>
            <td>${anomalyBar(r.anomaly_score)}</td>
            <td>${riskBadge(r.risk_level)}</td>
            <td>${statusBadge(r.investigation_status)}</td>
          </tr>
        `;
      }).join('');

      tbody.querySelectorAll('tr.clickable').forEach((tr) => {
        tr.addEventListener('click', () => openDetail(Number(tr.dataset.id)));
      });
    } catch (err) {
      toast(`Failed to load detections: ${err.message}`, 'error');
    }
  }

  async function openDetail(id) {
    try {
      const d = await api(`/api/threats/${id}`);
      activeDetectionId = d.id;
      document.getElementById('threatModalTitle').textContent = `Detection ${d.flow_uid}`;
      document.getElementById('modalInvStatus').value = d.investigation_status || 'Open';

      const featureItems = d.features
        ? Object.entries(d.features).map(([k, v]) => `<div><span style="color:var(--text-muted);">${esc(k)}:</span> <span class="mono">${esc(v)}</span></div>`).join('')
        : '<div style="color:var(--text-muted);">No feature vector stored.</div>';

      document.getElementById('threatModalBody').innerHTML = `
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px;">
          ${sourceBadge(d.data_source)}
          ${riskBadge(d.risk_level)}
          ${statusBadge(d.investigation_status)}
          <span class="badge badge-neutral">Risk Score: ${d.risk_score}/100</span>
        </div>
        <p style="font-size:12.5px;color:#CBD5E1;margin:0 0 14px;">${esc(d.description || 'No description.')}</p>
        ${d.mismatch_reason ? `<div class="banner warn" style="margin-bottom:14px;"><div class="banner-body"><strong>Inference Warning:</strong> ${esc(d.mismatch_reason)}</div></div>` : ''}
        <div class="grid-2" style="margin-bottom:14px;">
          <div>
            <div class="metric-row"><span class="k">Endpoint</span><span class="v mono" style="font-size:11.5px;">${esc(d.src_ip)}:${d.src_port} &rarr; ${esc(d.dst_ip)}:${d.dst_port}</span></div>
            <div class="metric-row"><span class="k">Protocol / Duration</span><span class="v mono">${esc(d.protocol)} / ${Number(d.flow_duration_ms || 0).toFixed(1)} ms</span></div>
            <div class="metric-row"><span class="k">Packets (Fwd / Bwd)</span><span class="v mono">${d.fwd_packets} / ${d.bwd_packets}</span></div>
            <div class="metric-row"><span class="k">Total Bytes</span><span class="v mono">${fmtBytes(d.total_bytes)}</span></div>
          </div>
          <div>
            <div class="metric-row"><span class="k">Random Forest</span><span class="v">${esc(d.rf_prediction || 'N/A')} ${d.rf_confidence != null ? `(${(d.rf_confidence * 100).toFixed(1)}%)` : ''}</span></div>
            <div class="metric-row"><span class="k">XGBoost</span><span class="v">${esc(d.xgb_prediction || 'N/A')} ${d.xgb_confidence != null ? `(${(d.xgb_confidence * 100).toFixed(1)}%)` : ''}</span></div>
            <div class="metric-row"><span class="k">Model Agreement</span><span class="v">${d.models_agree === 1 ? 'Consensus' : d.models_agree === 0 ? 'Disagreement' : 'N/A'}</span></div>
            <div class="metric-row"><span class="k">Isolation Forest</span><span class="v">${d.is_anomaly === 1 ? 'Flagged Anomaly' : d.is_anomaly === 0 ? 'Normal' : 'N/A'} (${d.anomaly_score ?? '—'})</span></div>
          </div>
        </div>
        <div style="font-size:12px;font-weight:600;color:var(--text-secondary);margin-bottom:8px;">Extracted CICIDS2017-Compatible Features</div>
        <div class="feature-grid">${featureItems}</div>
      `;
      modal.classList.add('open');
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  document.getElementById('saveThreatStatusBtn').addEventListener('click', async () => {
    if (!activeDetectionId) return;
    const status = document.getElementById('modalInvStatus').value;
    try {
      await api(`/api/threats/${activeDetectionId}/status`, {
        method: 'PATCH',
        body: JSON.stringify({ investigation_status: status }),
      });
      toast(`Updated status to ${status}.`, 'success');
      modal.classList.remove('open');
      loadThreats();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  document.getElementById('closeThreatModal').addEventListener('click', () => modal.classList.remove('open'));
  modal.addEventListener('click', (e) => { if (e.target === modal) modal.classList.remove('open'); });

  ['threatRiskFilter', 'threatStatusLabelFilter', 'threatInvFilter'].forEach((id) => {
    document.getElementById(id).addEventListener('change', loadThreats);
  });
  document.getElementById('threatSearch').addEventListener('input', () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(loadThreats, 260);
  });
  document.getElementById('refreshThreatsBtn').addEventListener('click', loadThreats);

  window.addEventListener('cyberrisk:source-changed', loadThreats);
  window.addEventListener('cyberrisk:data-updated', loadThreats);
  loadThreats();
});
