/* CyberRisk AI — ML Model Performance & Feature Validation page */
document.addEventListener('DOMContentLoaded', () => {
  const { api, esc, fmtNum, fmtTime, toast } = window.CyberRisk;

  let cachedOffline = null;
  let comparisonChart = null;
  let importanceChart = null;

  // Tabs
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      ['offlineTab', 'liveTab', 'schemaTab'].forEach((id) => {
        document.getElementById(id).style.display = id === btn.dataset.tab ? 'block' : 'none';
      });
    });
  });

  async function loadPerformance() {
    try {
      const data = await api('/api/models/performance');
      cachedOffline = data.offline_evaluation;
      const status = data.status || {};

      renderOriginBanner(status, data.cicids_csv_files || []);
      renderModelCards(status, cachedOffline);
      renderComparisonChart(cachedOffline);
      renderImportanceChart(cachedOffline);
      renderConfusionMatrix(document.getElementById('cmModelSelect').value);
      renderDataQuality(cachedOffline, data.cicids_csv_files || []);
      renderInferenceBox('liveInferenceStats', data.live_monitoring_results || {}, 'No live capture flows have been evaluated yet.');
      renderInferenceBox('demoInferenceStats', data.demo_inference_results || {}, 'No DEMO DATA flows have been evaluated yet.');
      renderFeatureMatrix(status.live_compatibility || {});
    } catch (err) {
      toast(`Failed to load model metrics: ${err.message}`, 'error');
    }
  }

  function renderOriginBanner(status, csvs) {
    const slot = document.getElementById('modelOriginBanner');
    if (!status.loaded) {
      slot.innerHTML = `<div class="banner danger"><div class="banner-body"><strong>Models Unavailable:</strong> ${esc(status.error || 'Run the training pipeline first.')}</div></div>`;
      return;
    }
    if (status.data_origin === 'synthetic_demo') {
      slot.innerHTML = `<div class="banner warn"><div class="banner-body"><strong>Training Origin — Synthetic Validation Profile (NOT Real CICIDS2017):</strong> Metrics below evaluate a synthetic flow profile matching the CICIDS2017 schema so the pipeline can be verified end-to-end. Detected CSV files in <span class="mono">data/cicids2017/</span>: <strong>${csvs.length}</strong>.</div></div>`;
    } else {
      slot.innerHTML = `<div class="banner teal"><div class="banner-body"><strong>Training Origin — Official CICIDS2017 Dataset:</strong> Offline metrics below were computed on a stratified held-out test split with zero preprocessing leakage. Trained ${esc(fmtTime(status.trained_at))}.</div></div>`;
    }
  }

  function pct(val) {
    return val != null ? `${(Number(val) * 100).toFixed(2)}%` : '—';
  }

  function renderModelCards(status, offline) {
    const rfEl = document.getElementById('rfMetricsCard');
    const xgbEl = document.getElementById('xgbMetricsCard');
    const isoEl = document.getElementById('isoMetricsCard');

    if (!offline || !offline.models) {
      [rfEl, xgbEl, isoEl].forEach((el) => el.innerHTML = '<div class="empty-state">No evaluation metrics found.</div>');
      return;
    }

    const rf = offline.models.random_forest;
    const xgb = offline.models.xgboost;
    const iso = offline.models.isolation_forest;

    rfEl.innerHTML = `
      <div class="metric-row"><span class="k">Accuracy</span><span class="v mono">${pct(rf.accuracy)}</span></div>
      <div class="metric-row"><span class="k">Precision (Weighted)</span><span class="v mono">${pct(rf.precision_weighted)}</span></div>
      <div class="metric-row"><span class="k">Recall (Weighted)</span><span class="v mono">${pct(rf.recall_weighted)}</span></div>
      <div class="metric-row"><span class="k">F1-Score (Weighted)</span><span class="v mono">${pct(rf.f1_weighted)}</span></div>
      <div class="metric-row"><span class="k">F1-Score (Macro)</span><span class="v mono">${pct(rf.f1_macro)}</span></div>
    `;

    xgbEl.innerHTML = `
      <div class="metric-row"><span class="k">Accuracy</span><span class="v mono">${pct(xgb.accuracy)}</span></div>
      <div class="metric-row"><span class="k">Precision (Weighted)</span><span class="v mono">${pct(xgb.precision_weighted)}</span></div>
      <div class="metric-row"><span class="k">Recall (Weighted)</span><span class="v mono">${pct(xgb.recall_weighted)}</span></div>
      <div class="metric-row"><span class="k">F1-Score (Weighted)</span><span class="v mono">${pct(xgb.f1_weighted)}</span></div>
      <div class="metric-row"><span class="k">F1-Score (Macro)</span><span class="v mono">${pct(xgb.f1_macro)}</span></div>
    `;

    isoEl.innerHTML = `
      <div class="metric-row"><span class="k">ROC-AUC (Binary)</span><span class="v mono">${Number(iso.roc_auc || 0).toFixed(4)}</span></div>
      <div class="metric-row"><span class="k">Precision (Anomaly)</span><span class="v mono">${pct(iso.precision)}</span></div>
      <div class="metric-row"><span class="k">Recall (Anomaly)</span><span class="v mono">${pct(iso.recall)}</span></div>
      <div class="metric-row"><span class="k">F1-Score</span><span class="v mono">${pct(iso.f1_score)}</span></div>
      <div class="metric-row"><span class="k">False Positive Rate</span><span class="v mono">${pct(iso.false_positive_rate)}</span></div>
    `;
  }

  function renderComparisonChart(offline) {
    const ctx = document.getElementById('modelComparisonChart');
    if (comparisonChart) comparisonChart.destroy();
    if (!offline || !offline.models) return;

    const rf = offline.models.random_forest;
    const xgb = offline.models.xgboost;
    comparisonChart = new Chart(ctx, {
      type: 'bar',
      data: {
        labels: ['Accuracy', 'Precision', 'Recall', 'F1 (Weighted)', 'F1 (Macro)'],
        datasets: [
          {
            label: 'Random Forest',
            data: [rf.accuracy, rf.precision_weighted, rf.recall_weighted, rf.f1_weighted, rf.f1_macro].map((v) => +(v * 100).toFixed(2)),
            backgroundColor: '#3B82F6',
            borderRadius: 3,
          },
          {
            label: 'XGBoost',
            data: [xgb.accuracy, xgb.precision_weighted, xgb.recall_weighted, xgb.f1_weighted, xgb.f1_macro].map((v) => +(v * 100).toFixed(2)),
            backgroundColor: '#14B8A6',
            borderRadius: 3,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
          x: { grid: { display: false } },
          y: { beginAtZero: true, max: 100, ticks: { callback: (v) => `${v}%` } },
        },
      },
    });
  }

  function renderImportanceChart(offline) {
    const ctx = document.getElementById('featureImportanceChart');
    if (importanceChart) importanceChart.destroy();
    const items = (offline && offline.feature_importance ? offline.feature_importance : []).slice(0, 10);
    importanceChart = new Chart(ctx, {
      type: 'bar',
      data: {
        labels: items.map((i) => i.feature),
        datasets: [{
          label: 'Importance',
          data: items.map((i) => +(i.importance * 100).toFixed(2)),
          backgroundColor: 'rgba(59, 130, 246, 0.78)',
          borderRadius: 3,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        indexAxis: 'y',
        plugins: { legend: { display: false } },
        scales: {
          x: { beginAtZero: true, ticks: { callback: (v) => `${v}%` } },
          y: { grid: { display: false } },
        },
      },
    });
  }

  function renderConfusionMatrix(modelKey) {
    const container = document.getElementById('confusionMatrixContainer');
    if (!cachedOffline || !cachedOffline.models || !cachedOffline.models[modelKey]) {
      container.innerHTML = '<div class="empty-state">Confusion matrix unavailable.</div>';
      return;
    }
    const m = cachedOffline.models[modelKey];
    const cm = m.confusion_matrix || [];
    const names = m.class_names || [];
    const maxVal = Math.max(1, ...cm.flat());

    const head = `<tr><th>True \\ Pred</th>${names.map((n) => `<th>${esc(n)}</th>`).join('')}</tr>`;
    const rows = cm.map((row, rIdx) => {
      const cells = row.map((val, cIdx) => {
        const intensity = val / maxVal;
        const bg = rIdx === cIdx
          ? `rgba(20, 184, 166, ${(0.08 + intensity * 0.55).toFixed(2)})`
          : val > 0
          ? `rgba(239, 68, 68, ${(0.10 + intensity * 0.48).toFixed(2)})`
          : 'transparent';
        return `<td style="background:${bg};color:${intensity > 0.45 ? '#FFFFFF' : '#CBD5E1'};font-weight:${rIdx === cIdx ? '600' : '400'};">${val}</td>`;
      }).join('');
      return `<tr><td class="row-label">${esc(names[rIdx])}</td>${cells}</tr>`;
    }).join('');

    container.innerHTML = `<table class="cm-table"><thead>${head}</thead><tbody>${rows}</tbody></table>`;
  }

  function renderDataQuality(offline, csvs) {
    const el = document.getElementById('dataQualityPanel');
    if (!offline || !offline.data_quality) {
      el.innerHTML = '<div class="empty-state">No dataset quality report available.</div>';
      return;
    }
    const q = offline.data_quality;
    const sp = offline.split || {};
    el.innerHTML = `
      <div class="grid-4" style="margin-bottom:10px;">
        <div><div class="metric-row"><span class="k">Initial Rows</span><span class="v mono">${fmtNum(q.initial_rows)}</span></div></div>
        <div><div class="metric-row"><span class="k">Dropped Invalid</span><span class="v mono">${fmtNum(q.rows_dropped_invalid)}</span></div></div>
        <div><div class="metric-row"><span class="k">Duplicates Removed</span><span class="v mono">${fmtNum(q.duplicates_removed)}</span></div></div>
        <div><div class="metric-row"><span class="k">Final Rows</span><span class="v mono">${fmtNum(q.final_rows)}</span></div></div>
      </div>
      <div class="metric-row"><span class="k">Split Strategy</span><span class="v" style="font-weight:500;">${esc(sp.strategy || 'Stratified split')}</span></div>
      <div class="metric-row"><span class="k">Train / Test Samples</span><span class="v mono">${fmtNum(sp.train_samples)} / ${fmtNum(sp.test_samples)}</span></div>
      <div class="metric-row"><span class="k">CICIDS2017 CSVs Detected</span><span class="v mono">${csvs.length ? esc(csvs.join(', ')) : 'None found in data/cicids2017/'}</span></div>
    `;
  }

  function renderInferenceBox(id, stats, emptyText) {
    const el = document.getElementById(id);
    if (!stats.total) {
      el.innerHTML = `<div class="empty-state"><strong>No evaluations recorded</strong><p>${esc(emptyText)}</p></div>`;
      return;
    }
    const cats = (stats.categories || []).map((c) => `<div class="metric-row"><span class="k">${esc(c.category)}</span><span class="v mono">${fmtNum(c.count)}</span></div>`).join('');
    el.innerHTML = `
      <div class="metric-row"><span class="k">Total Flows Evaluated</span><span class="v mono">${fmtNum(stats.total)}</span></div>
      <div class="metric-row"><span class="k">Inference Completed</span><span class="v mono">${fmtNum(stats.completed)}</span></div>
      <div class="metric-row"><span class="k">Skipped (Feature Mismatch)</span><span class="v mono" style="color:${stats.skipped_mismatch ? 'var(--warning)' : 'inherit'};">${fmtNum(stats.skipped_mismatch)}</span></div>
      <div class="metric-row"><span class="k">RF / XGB Agreement</span><span class="v mono">${fmtNum(stats.agreed)} agree / ${fmtNum(stats.disagreed)} differ</span></div>
      <div class="metric-row"><span class="k">Avg RF / XGB Confidence</span><span class="v mono">${pct(stats.avg_rf_conf)} / ${pct(stats.avg_xgb_conf)}</span></div>
      <div class="metric-row"><span class="k">Anomalies Flagged</span><span class="v mono">${fmtNum(stats.anomalies)}</span></div>
      <div style="margin-top:14px;font-size:11px;text-transform:uppercase;letter-spacing:0.05em;color:var(--text-muted);font-weight:600;">Predicted Category Breakdown</div>
      ${cats}
    `;
  }

  function renderFeatureMatrix(compat) {
    const banner = document.getElementById('schemaCompatBanner');
    banner.innerHTML = compat.compatible
      ? `<div class="banner teal"><div class="banner-body"><strong>Schema Compatible:</strong> ${esc(compat.summary)}</div></div>`
      : `<div class="banner danger"><div class="banner-body"><strong>Schema Mismatch Guard Active:</strong> ${esc(compat.summary || 'Models unavailable.')}</div></div>`;

    const tbody = document.getElementById('featureMatrixBody');
    const rows = compat.feature_matrix || [];
    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-state">No feature schema loaded.</td></tr>`;
      return;
    }
    tbody.innerHTML = rows.map((f, idx) => `
      <tr>
        <td class="mono" style="color:var(--text-muted);">${idx + 1}</td>
        <td class="mono">${esc(f.name)}</td>
        <td>${f.available_live ? '<span class="badge badge-normal">Mapped &amp; Live</span>' : '<span class="badge badge-critical">Missing Live</span>'}</td>
        <td class="mono" style="color:var(--text-secondary);">${esc(f.unit)}</td>
        <td style="font-size:12px;">${esc(f.source)}</td>
        <td style="font-size:12px;color:var(--text-secondary);">${esc(f.description)}</td>
      </tr>
    `).join('');
  }

  document.getElementById('cmModelSelect').addEventListener('change', (e) => renderConfusionMatrix(e.target.value));

  async function triggerRetrain(mode, btn) {
    const orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = 'Training...';
    try {
      await api('/api/models/retrain', {
        method: 'POST',
        body: JSON.stringify({ mode, feature_set: 'live_compatible' }),
      });
      toast('Model training and evaluation completed.', 'success');
      loadPerformance();
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      btn.disabled = false;
      btn.textContent = orig;
    }
  }

  document.getElementById('retrainRealBtn').addEventListener('click', (e) => triggerRetrain('real', e.currentTarget));
  document.getElementById('retrainDemoBtn').addEventListener('click', (e) => triggerRetrain('synthetic_demo', e.currentTarget));

  loadPerformance();
});
