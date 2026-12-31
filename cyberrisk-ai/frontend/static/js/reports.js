/* CyberRisk AI — Security Reports page */
document.addEventListener('DOMContentLoaded', () => {
  const { api, esc, fmtNum, fmtBytes, fmtTime, toast } = window.CyberRisk;

  async function loadReports() {
    try {
      const data = await api('/api/reports');
      const tbody = document.getElementById('reportsTableBody');
      const items = data.items || [];
      if (!items.length) {
        tbody.innerHTML = `<tr><td colspan="8" class="empty-state"><strong>No reports generated yet</strong><p>Use the form above to export stored security assessments in HTML, CSV, or JSON format.</p></td></tr>`;
        return;
      }
      tbody.innerHTML = items.map((r) => `
        <tr>
          <td class="mono">${esc(r.report_uid)}</td>
          <td><strong>${esc(r.title)}</strong></td>
          <td><span class="badge badge-neutral">${esc(String(r.format).toUpperCase())}</span></td>
          <td>${r.data_source_filter === 'demo' ? '<span class="badge badge-demo">Demo Data</span>' : r.data_source_filter === 'live' ? '<span class="badge badge-live">Live Only</span>' : '<span class="badge badge-neutral">All Sources</span>'}</td>
          <td class="mono">${fmtNum(r.total_flows)} / ${fmtNum(r.total_alerts)}</td>
          <td class="mono">${fmtBytes(r.file_size_bytes)}</td>
          <td style="font-size:11.5px;color:var(--text-secondary);">${esc(fmtTime(r.generated_at))}</td>
          <td><a class="btn btn-primary btn-sm" href="/api/reports/${encodeURIComponent(r.report_uid)}/download">Download</a></td>
        </tr>
      `).join('');
    } catch (err) {
      toast(`Failed to load reports: ${err.message}`, 'error');
    }
  }

  document.getElementById('reportForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = document.getElementById('generateReportBtn');
    btn.disabled = true;
    btn.textContent = 'Generating...';
    try {
      const res = await api('/api/reports/generate', {
        method: 'POST',
        body: JSON.stringify({
          title: document.getElementById('reportTitle').value.trim(),
          source: document.getElementById('reportSource').value,
          format: document.getElementById('reportFormat').value,
        }),
      });
      toast(`Report ${res.report.report_uid} generated.`, 'success');
      document.getElementById('reportTitle').value = '';
      loadReports();
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Generate & Save Report';
    }
  });

  document.getElementById('clearDemoBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/demo/clear', { method: 'DELETE' });
      toast(`Cleared ${res.flows_deleted} demo flows and ${res.alerts_deleted} demo alerts.`, 'info');
      window.dispatchEvent(new CustomEvent('cyberrisk:data-updated'));
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  document.getElementById('refreshReportsBtn').addEventListener('click', loadReports);
  loadReports();
});
