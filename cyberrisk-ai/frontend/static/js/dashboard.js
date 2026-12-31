/* CyberRisk AI — Security Overview Dashboard */
document.addEventListener('DOMContentLoaded', () => {
  const { api, esc, fmtNum, fmtTime, fmtShortTime, riskBadge, sourceBadge, statusBadge, getSourceFilter, setSourceFilter } = window.CyberRisk;

  let timelineChart = null;
  let categoryChart = null;

  const sourceLabels = { all: 'All Sources (Live + Demo)', live: 'Live Only', demo: 'DEMO DATA Only' };

  async function loadDashboard() {
    const src = getSourceFilter();
    const tag = document.getElementById('chartSourceTag');
    if (tag) tag.textContent = sourceLabels[src] || src;

    try {
      const data = await api(`/api/dashboard/summary?source=${encodeURIComponent(src)}`);
      renderBanners(data, src);
      renderKpis(data);
      renderTimeline(data.timeline || []);
      renderCategories(data.threat_categories || []);
      renderRecentAlerts(data.recent_alerts || []);
      renderModelStatus(data.model_status || {});
    } catch (err) {
      document.getElementById('dashboardBannerSlot').innerHTML =
        `<div class="banner danger"><div class="banner-body"><strong>Error loading dashboard:</strong> ${esc(err.message)}</div></div>`;
    }
  }

  function renderBanners(data, src) {
    const slot = document.getElementById('dashboardBannerSlot');
    const banners = [];
    const ms = data.model_status || {};
    const sc = data.source_counts || { live: 0, demo: 0 };

    if (ms.data_origin === 'synthetic_demo') {
      banners.push(
        `<div class="banner warn">
          <div class="banner-body">
            <strong>Validation Model Active:</strong> ML artifacts are trained on a <em>synthetic CICIDS2017-schema profile</em> because no official CSV files were found in <span class="mono">data/cicids2017/</span>. Place real CICIDS2017 CSVs and retrain for benchmark accuracy.
          </div>
          <div class="banner-actions"><a href="/models" class="btn btn-secondary btn-sm">Model Details</a></div>
        </div>`
      );
    }
    if (ms.loaded && ms.live_compatibility && !ms.live_compatibility.compatible) {
      banners.push(
        `<div class="banner danger">
          <div class="banner-body">
            <strong>Live Feature Mismatch Detected:</strong> ${esc(ms.live_compatibility.summary)}
          </div>
          <div class="banner-actions"><a href="/models" class="btn btn-secondary btn-sm">Inspect Schema</a></div>
        </div>`
      );
    }
    if (src === 'demo' || (src === 'all' && sc.demo > 0 && sc.live === 0)) {
      banners.push(
        `<div class="banner warn">
          <div class="banner-body">
            <strong>Viewing DEMO DATA:</strong> These records are simulated flows passed through the real ML pipeline for interface demonstration. Start Live Capture on an authorized interface to collect real host traffic.
          </div>
          <div class="banner-actions"><a href="/monitoring" class="btn btn-secondary btn-sm">Go to Live Monitoring</a></div>
        </div>`
      );
    } else if (data.kpis.total_flows === 0) {
      banners.push(
        `<div class="banner info">
          <div class="banner-body">
            <strong>No flow records stored yet for "${esc(sourceLabels[src])}".</strong> Start authorized live capture on your host interface or click <em>Load Demo Data</em> in the top bar to demonstrate the platform.
          </div>
          <div class="banner-actions">
            <a href="/monitoring" class="btn btn-teal btn-sm">Live Monitoring</a>
            <button type="button" class="btn btn-secondary btn-sm" id="bannerDemoBtn">Load Demo Data</button>
          </div>
        </div>`
      );
    }

    slot.innerHTML = banners.join('');
    const btn = document.getElementById('bannerDemoBtn');
    if (btn) {
      btn.addEventListener('click', () => {
        document.getElementById('seedDemoQuickBtn').click();
        setSourceFilter('demo');
      });
    }
  }

  function renderKpis(data) {
    const k = data.kpis;
    const sc = data.source_counts || { live: 0, demo: 0 };
    document.getElementById('kpiTotalFlows').textContent = fmtNum(k.total_flows);
    document.getElementById('kpiTotalMeta').textContent = `Live: ${fmtNum(sc.live)} · Demo: ${fmtNum(sc.demo)}`;

    document.getElementById('kpiNormal').textContent = fmtNum(k.normal_traffic);
    const pctNormal = k.total_flows > 0 ? ((k.normal_traffic / k.total_flows) * 100).toFixed(1) : '0.0';
    document.getElementById('kpiNormalMeta').textContent = `${pctNormal}% of analyzed flows`;

    document.getElementById('kpiSuspicious').textContent = fmtNum(k.suspicious_traffic);
    document.getElementById('kpiSuspiciousMeta').textContent = `${fmtNum(k.open_alerts)} open alert(s)`;

    document.getElementById('kpiAnomalies').textContent = fmtNum(k.anomaly_count);

    const posture = data.risk_posture || { status: 'No Data', score: 0 };
    const statusEl = document.getElementById('kpiRiskStatus');
    statusEl.textContent = posture.status;
    statusEl.style.color =
      posture.status === 'Critical' ? '#EF4444' :
      posture.status === 'High Risk' ? '#FDBA74' :
      posture.status === 'Medium Risk' ? '#F59E0B' :
      posture.status === 'Low Risk' ? '#3B82F6' :
      posture.status === 'Normal' ? '#14B8A6' : '#94A3B8';
    document.getElementById('kpiRiskMeta').textContent = `Risk index: ${posture.score} / 100`;
  }

  function renderTimeline(series) {
    const ctx = document.getElementById('trafficTimelineChart');
    if (timelineChart) timelineChart.destroy();

    const labels = series.length ? series.map((s) => fmtShortTime(s.bucket)) : ['No Data'];
    const normal = series.length ? series.map((s) => s.normal_cnt) : [0];
    const suspicious = series.length ? series.map((s) => s.suspicious_cnt) : [0];
    const anomalies = series.length ? series.map((s) => s.anomaly_cnt) : [0];

    timelineChart = new Chart(ctx, {
      type: 'line',
      data: {
        labels,
        datasets: [
          {
            label: 'Normal',
            data: normal,
            borderColor: '#14B8A6',
            backgroundColor: 'rgba(20, 184, 166, 0.12)',
            borderWidth: 2,
            tension: 0.25,
            fill: true,
            pointRadius: 2.5,
          },
          {
            label: 'Suspicious',
            data: suspicious,
            borderColor: '#F59E0B',
            backgroundColor: 'rgba(245, 158, 11, 0.08)',
            borderWidth: 2,
            tension: 0.25,
            fill: false,
            pointRadius: 2.5,
          },
          {
            label: 'Anomalies',
            data: anomalies,
            borderColor: '#EF4444',
            borderDash: [4, 3],
            borderWidth: 1.8,
            tension: 0.25,
            fill: false,
            pointRadius: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: 'index', intersect: false },
        scales: {
          x: { grid: { display: false } },
          y: { beginAtZero: true, ticks: { precision: 0 } },
        },
      },
    });
  }

  function renderCategories(categories) {
    const ctx = document.getElementById('categoryChart');
    if (categoryChart) categoryChart.destroy();

    const palette = ['#14B8A6', '#3B82F6', '#F59E0B', '#EF4444', '#6366F1', '#EC4899', '#8B5CF6', '#0EA5E9'];
    const labels = categories.length ? categories.map((c) => c.category) : ['No Data'];
    const values = categories.length ? categories.map((c) => c.count) : [1];
    const colors = categories.length ? categories.map((c, idx) => c.category === 'BENIGN' ? '#14B8A6' : palette[(idx + 1) % palette.length]) : ['#1E293B'];

    categoryChart = new Chart(ctx, {
      type: 'doughnut',
      data: {
        labels,
        datasets: [{
          data: values,
          backgroundColor: colors,
          borderColor: '#172235',
          borderWidth: 2,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '62%',
        plugins: {
          legend: { position: 'bottom', labels: { padding: 12, font: { size: 11 } } },
        },
      },
    });
  }

  function renderRecentAlerts(alerts) {
    const tbody = document.getElementById('recentAlertsBody');
    if (!alerts.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-state"><strong>No security alerts recorded</strong><p>Medium, high, and critical risk flows will appear here automatically.</p></td></tr>`;
      return;
    }
    tbody.innerHTML = alerts.map((a) => `
      <tr>
        <td class="mono">${esc(a.alert_uid)}</td>
        <td>${sourceBadge(a.data_source)}</td>
        <td>${esc(a.threat_category)}</td>
        <td>${riskBadge(a.risk_level)}</td>
        <td class="mono" style="font-size:11.5px;">${esc(a.src_ip)} &rarr; ${esc(a.dst_ip)}:${esc(a.dst_port)}</td>
        <td>${statusBadge(a.investigation_status)}</td>
        <td style="font-size:11.5px;color:var(--text-secondary);">${esc(fmtShortTime(a.detected_at))}</td>
      </tr>
    `).join('');
  }

  function renderModelStatus(ms) {
    const panel = document.getElementById('modelStatusPanel');
    const compat = ms.live_compatibility || {};
    const m = ms.models || {};
    const stateTag = (s) => s === 'Ready'
      ? '<span class="badge badge-normal">Ready</span>'
      : '<span class="badge badge-critical">Unavailable</span>';

    panel.innerHTML = `
      <div class="metric-row"><span class="k">Random Forest</span><span class="v">${stateTag(m.random_forest)}</span></div>
      <div class="metric-row"><span class="k">XGBoost</span><span class="v">${stateTag(m.xgboost)}</span></div>
      <div class="metric-row"><span class="k">Isolation Forest</span><span class="v">${stateTag(m.isolation_forest)}</span></div>
      <div class="metric-row"><span class="k">Feature Schema</span><span class="v mono">${ms.feature_count || 0} features</span></div>
      <div class="metric-row"><span class="k">Live Compatibility</span><span class="v">${compat.compatible ? '<span class="badge badge-normal">Compatible</span>' : '<span class="badge badge-critical">Mismatch</span>'}</span></div>
      <div class="metric-row"><span class="k">Training Origin</span><span class="v" style="font-size:11.5px;text-align:right;">${esc(ms.data_origin === 'real_cicids2017' ? 'CICIDS2017 CSV' : ms.data_origin === 'synthetic_demo' ? 'Synthetic Demo' : 'None')}</span></div>
      <div class="metric-row"><span class="k">Last Trained</span><span class="v" style="font-size:11.5px;">${esc(fmtTime(ms.trained_at))}</span></div>
    `;
  }

  window.addEventListener('cyberrisk:source-changed', loadDashboard);
  window.addEventListener('cyberrisk:data-updated', loadDashboard);
  loadDashboard();
});
