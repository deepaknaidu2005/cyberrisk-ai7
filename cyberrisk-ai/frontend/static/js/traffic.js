/* CyberRisk AI — Traffic Analysis page */
document.addEventListener('DOMContentLoaded', () => {
  const { api, esc, fmtNum, fmtBytes, fmtShortTime, riskBadge, sourceBadge, getSourceFilter } = window.CyberRisk;

  let protocolChart = null;
  let trendChart = null;
  let portsChart = null;

  async function loadTraffic() {
    const src = getSourceFilter();
    try {
      const data = await api(`/api/traffic/analysis?source=${encodeURIComponent(src)}`);
      const s = data.summary || {};

      document.getElementById('taTotalFlows').textContent = fmtNum(s.total_flows);
      document.getElementById('taTotalPackets').textContent = fmtNum(s.total_packets);
      document.getElementById('taAvgPktSize').textContent = `Avg packet size: ${Number(s.avg_packet_len || 0).toFixed(1)} B`;
      document.getElementById('taTotalBytes').textContent = fmtBytes(s.total_bytes);
      document.getElementById('taFwdBwdMeta').textContent = `Fwd ${fmtBytes(s.fwd_bytes)} / Bwd ${fmtBytes(s.bwd_bytes)}`;
      document.getElementById('taAvgDuration').textContent = `${Number(s.avg_duration_ms || 0).toFixed(1)} ms`;
      document.getElementById('taAvgRate').textContent = `${Number(s.avg_packets_per_sec || 0).toFixed(1)} pkt/s average`;

      renderProtocols(data.protocols || []);
      renderTrend(data.trends || []);
      renderDstPorts(data.destination_ports || []);
      renderTopSources(data.top_sources || []);
      renderRecentFlows(data.recent_flows || []);
    } catch (err) {
      console.error(err);
    }
  }

  function renderProtocols(protocols) {
    const ctx = document.getElementById('protocolChart');
    if (protocolChart) protocolChart.destroy();
    protocolChart = new Chart(ctx, {
      type: 'doughnut',
      data: {
        labels: protocols.length ? protocols.map((p) => p.protocol) : ['No Data'],
        datasets: [{
          data: protocols.length ? protocols.map((p) => p.flows) : [1],
          backgroundColor: protocols.length ? ['#3B82F6', '#14B8A6', '#F59E0B', '#6366F1', '#EF4444'] : ['#1E293B'],
          borderColor: '#172235',
          borderWidth: 2,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '58%',
        plugins: { legend: { position: 'right' } },
      },
    });
  }

  function renderTrend(trends) {
    const ctx = document.getElementById('trafficTrendChart');
    if (trendChart) trendChart.destroy();
    trendChart = new Chart(ctx, {
      type: 'bar',
      data: {
        labels: trends.length ? trends.map((t) => fmtShortTime(t.bucket)) : ['No Data'],
        datasets: [
          {
            label: 'Bytes (KB)',
            data: trends.length ? trends.map((t) => Number((t.bytes / 1024).toFixed(1))) : [0],
            backgroundColor: 'rgba(59, 130, 246, 0.65)',
            borderRadius: 3,
          },
          {
            label: 'Packets',
            data: trends.length ? trends.map((t) => t.packets) : [0],
            backgroundColor: 'rgba(20, 184, 166, 0.65)',
            borderRadius: 3,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
          x: { grid: { display: false } },
          y: { beginAtZero: true },
        },
      },
    });
  }

  function renderDstPorts(ports) {
    const ctx = document.getElementById('dstPortsChart');
    if (portsChart) portsChart.destroy();
    portsChart = new Chart(ctx, {
      type: 'bar',
      data: {
        labels: ports.length ? ports.map((p) => `Port ${p.port}`) : ['No Data'],
        datasets: [{
          label: 'Flows',
          data: ports.length ? ports.map((p) => p.flows) : [0],
          backgroundColor: '#3B82F6',
          borderRadius: 3,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        indexAxis: 'y',
        plugins: { legend: { display: false } },
        scales: {
          x: { beginAtZero: true, ticks: { precision: 0 } },
          y: { grid: { display: false } },
        },
      },
    });
  }

  function renderTopSources(sources) {
    const tbody = document.getElementById('topSourcesBody');
    if (!sources.length) {
      tbody.innerHTML = `<tr><td colspan="4" class="empty-state">No source IP statistics collected yet.</td></tr>`;
      return;
    }
    tbody.innerHTML = sources.map((s) => `
      <tr>
        <td class="mono">${esc(s.ip)}</td>
        <td class="mono">${fmtNum(s.flows)}</td>
        <td class="mono">${fmtNum(s.packets)}</td>
        <td class="mono">${fmtBytes(s.bytes)}</td>
      </tr>
    `).join('');
  }

  function renderRecentFlows(flows) {
    const tbody = document.getElementById('recentFlowsBody');
    if (!flows.length) {
      tbody.innerHTML = `<tr><td colspan="10" class="empty-state">No flow records collected yet for the selected source.</td></tr>`;
      return;
    }
    tbody.innerHTML = flows.map((f) => `
      <tr>
        <td class="mono">${esc(f.flow_uid)}</td>
        <td>${sourceBadge(f.data_source)}</td>
        <td class="mono" style="font-size:11.5px;">${esc(f.src_ip)}:${f.src_port}</td>
        <td class="mono" style="font-size:11.5px;">${esc(f.dst_ip)}:${f.dst_port}</td>
        <td><span class="badge badge-neutral">${esc(f.protocol)}</span></td>
        <td class="mono">${Number(f.flow_duration_ms || 0).toFixed(1)} ms</td>
        <td class="mono">${fmtNum(f.total_packets)}</td>
        <td class="mono">${fmtBytes(f.total_bytes)}</td>
        <td class="mono" style="font-size:11.5px;">${fmtBytes(f.bytes_per_sec)}/s</td>
        <td>${riskBadge(f.risk_level || 'Normal')}</td>
      </tr>
    `).join('');
  }

  window.addEventListener('cyberrisk:source-changed', loadTraffic);
  window.addEventListener('cyberrisk:data-updated', loadTraffic);
  loadTraffic();
});
