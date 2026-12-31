/* CyberRisk AI — Security Alerts management page */
document.addEventListener('DOMContentLoaded', () => {
  const { api, esc, fmtNum, fmtTime, riskBadge, sourceBadge, statusBadge, toast, getSourceFilter } = window.CyberRisk;

  let activeAlertId = null;
  let searchTimer = null;
  const modal = document.getElementById('alertModal');

  async function loadAlerts() {
    const params = new URLSearchParams({
      source: getSourceFilter(),
      risk_level: document.getElementById('alertRiskFilter').value,
      status: document.getElementById('alertStatusFilter').value,
      search: document.getElementById('alertSearch').value.trim(),
      limit: '150',
    });

    try {
      const data = await api(`/api/alerts?${params.toString()}`);
      const sc = data.status_counts || {};
      document.getElementById('cntOpen').textContent = fmtNum(sc['Open']);
      document.getElementById('cntReview').textContent = fmtNum(sc['Under Review']);
      document.getElementById('cntConfirmed').textContent = fmtNum(sc['Confirmed']);
      document.getElementById('cntFP').textContent = fmtNum(sc['False Positive']);
      document.getElementById('cntResolved').textContent = fmtNum(sc['Resolved']);

      const tbody = document.getElementById('alertsTableBody');
      if (!data.items.length) {
        tbody.innerHTML = `<tr><td colspan="8" class="empty-state"><strong>No alerts match the current filter</strong><p>Alerts are created automatically when medium, high, or critical risk flows are detected.</p></td></tr>`;
        return;
      }

      tbody.innerHTML = data.items.map((a) => `
        <tr>
          <td class="mono">${esc(a.alert_uid)}</td>
          <td style="font-size:11.5px;color:var(--text-secondary);white-space:nowrap;">${esc(fmtTime(a.detected_at))}</td>
          <td>${sourceBadge(a.data_source)}</td>
          <td><strong>${esc(a.threat_category)}</strong><span class="cell-sub mono">${esc(a.src_ip)} &rarr; ${esc(a.dst_ip)}:${esc(a.dst_port)}</span></td>
          <td>${riskBadge(a.risk_level)}</td>
          <td style="max-width:300px;font-size:12px;color:#CBD5E1;">${esc(a.description)}</td>
          <td>${statusBadge(a.investigation_status)}</td>
          <td><button type="button" class="btn btn-secondary btn-sm review-alert-btn" data-id="${a.id}">Review</button></td>
        </tr>
      `).join('');

      tbody.querySelectorAll('.review-alert-btn').forEach((btn) => {
        const alertObj = data.items.find((x) => x.id === Number(btn.dataset.id));
        btn.addEventListener('click', () => openReviewModal(alertObj));
      });
    } catch (err) {
      toast(`Failed to load alerts: ${err.message}`, 'error');
    }
  }

  function openReviewModal(a) {
    if (!a) return;
    activeAlertId = a.id;
    document.getElementById('alertModalTitle').textContent = `Review Alert ${a.alert_uid}`;
    document.getElementById('alertModalBody').innerHTML = `
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;">
        ${sourceBadge(a.data_source)}
        ${riskBadge(a.risk_level)}
        <span class="badge badge-neutral">Score: ${a.risk_score}/100</span>
      </div>
      <div class="metric-row"><span class="k">Threat Category</span><span class="v">${esc(a.threat_category)}</span></div>
      <div class="metric-row"><span class="k">Endpoint</span><span class="v mono">${esc(a.src_ip)} &rarr; ${esc(a.dst_ip)}:${esc(a.dst_port)} (${esc(a.protocol)})</span></div>
      <div class="metric-row"><span class="k">Detected At</span><span class="v">${esc(fmtTime(a.detected_at))}</span></div>
      <p style="font-size:12.5px;color:#CBD5E1;margin:12px 0;">${esc(a.description)}</p>
      <div class="form-group">
        <label class="form-label" for="alertEditStatus">Investigation Status</label>
        <select class="select" id="alertEditStatus" style="width:100%;">
          ${['Open', 'Under Review', 'Confirmed', 'False Positive', 'Resolved'].map((s) => `<option value="${s}" ${a.investigation_status === s ? 'selected' : ''}>${s}</option>`).join('')}
        </select>
      </div>
      <div class="form-group" style="margin-bottom:0;">
        <label class="form-label" for="alertEditNotes">Analyst Notes</label>
        <textarea class="textarea" id="alertEditNotes" placeholder="Record triage findings, packet evidence, or remediation action...">${esc(a.analyst_notes || '')}</textarea>
      </div>
    `;
    modal.classList.add('open');
  }

  document.getElementById('saveAlertBtn').addEventListener('click', async () => {
    if (!activeAlertId) return;
    try {
      await api(`/api/alerts/${activeAlertId}`, {
        method: 'PATCH',
        body: JSON.stringify({
          investigation_status: document.getElementById('alertEditStatus').value,
          analyst_notes: document.getElementById('alertEditNotes').value.trim(),
        }),
      });
      toast('Alert review saved.', 'success');
      modal.classList.remove('open');
      loadAlerts();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  ['closeAlertModal', 'cancelAlertModal'].forEach((id) => {
    document.getElementById(id).addEventListener('click', () => modal.classList.remove('open'));
  });
  modal.addEventListener('click', (e) => { if (e.target === modal) modal.classList.remove('open'); });

  ['alertRiskFilter', 'alertStatusFilter'].forEach((id) => document.getElementById(id).addEventListener('change', loadAlerts));
  document.getElementById('alertSearch').addEventListener('input', () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(loadAlerts, 250);
  });
  document.getElementById('refreshAlertsBtn').addEventListener('click', loadAlerts);

  window.addEventListener('cyberrisk:source-changed', loadAlerts);
  window.addEventListener('cyberrisk:data-updated', loadAlerts);
  loadAlerts();
});
