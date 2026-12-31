/* CyberRisk AI — Shared API client & UI formatting helpers */
window.CyberRisk = (() => {
  const SOURCE_KEY = 'cyberrisk_source_filter';

  function getSourceFilter() {
    const val = localStorage.getItem(SOURCE_KEY) || 'all';
    return ['all', 'live', 'demo'].includes(val) ? val : 'all';
  }

  function setSourceFilter(val) {
    const clean = ['all', 'live', 'demo'].includes(val) ? val : 'all';
    localStorage.setItem(SOURCE_KEY, clean);
    window.dispatchEvent(new CustomEvent('cyberrisk:source-changed', { detail: { source: clean } }));
  }

  async function api(path, options = {}) {
    const res = await fetch(path, {
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        ...(options.headers || {}),
      },
      ...options,
    });
    if (res.status === 401 && !path.startsWith('/api/auth/')) {
      window.location.href = '/login';
      throw new Error('Authentication required');
    }
    const contentType = res.headers.get('content-type') || '';
    const data = contentType.includes('application/json') ? await res.json() : null;
    if (!res.ok) {
      throw new Error((data && data.error) || `Request failed (${res.status})`);
    }
    return data;
  }

  function esc(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtNum(n) {
    const v = Number(n || 0);
    return Number.isFinite(v) ? v.toLocaleString() : '0';
  }

  function fmtBytes(bytes) {
    const v = Number(bytes || 0);
    if (!Number.isFinite(v) || v <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB'];
    const idx = Math.min(units.length - 1, Math.floor(Math.log(v) / Math.log(1024)));
    return `${(v / Math.pow(1024, idx)).toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
  }

  function fmtTime(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString([], {
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  }

  function fmtShortTime(iso) {
    if (!iso) return '';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }

  function riskBadge(level) {
    const l = String(level || 'Normal');
    const cls =
      l === 'Critical' ? 'badge-critical' :
      l === 'High Risk' ? 'badge-high' :
      l === 'Medium Risk' ? 'badge-medium' :
      l === 'Low Risk' ? 'badge-low' :
      l === 'Normal' ? 'badge-normal' : 'badge-neutral';
    return `<span class="badge ${cls}">${esc(l)}</span>`;
  }

  function sourceBadge(src) {
    return src === 'demo'
      ? '<span class="badge badge-demo">Demo Data</span>'
      : '<span class="badge badge-live">Live</span>';
  }

  function statusBadge(status) {
    const s = String(status || 'Open');
    const cls =
      s === 'Open' ? 'badge-critical' :
      s === 'Under Review' ? 'badge-medium' :
      s === 'Confirmed' ? 'badge-high' :
      s === 'False Positive' ? 'badge-low' :
      s === 'Resolved' ? 'badge-normal' : 'badge-neutral';
    return `<span class="badge ${cls}">${esc(s)}</span>`;
  }

  function anomalyBar(score) {
    if (score === null || score === undefined) return '<span style="color:var(--text-muted)">N/A</span>';
    const val = Math.max(0, Math.min(100, Number(score)));
    const color = val >= 75 ? '#EF4444' : val >= 50 ? '#F59E0B' : val >= 30 ? '#3B82F6' : '#14B8A6';
    return `<span class="score-bar"><span style="width:${val}%;background:${color};"></span></span><span class="mono">${val.toFixed(1)}</span>`;
  }

  function toast(message, type = 'info') {
    const container = document.getElementById('toastContainer');
    if (!container) return;
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transition = 'opacity 220ms ease';
      setTimeout(() => el.remove(), 240);
    }, 3600);
  }

  // Configure Chart.js dark enterprise defaults if loaded
  if (window.Chart) {
    Chart.defaults.color = '#94A3B8';
    Chart.defaults.font.family = '"Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif';
    Chart.defaults.font.size = 11.5;
    Chart.defaults.borderColor = '#1E2C42';
    Chart.defaults.plugins.legend.labels.boxWidth = 10;
    Chart.defaults.plugins.legend.labels.boxHeight = 10;
    Chart.defaults.plugins.legend.labels.usePointStyle = true;
  }

  return {
    api,
    esc,
    fmtNum,
    fmtBytes,
    fmtTime,
    fmtShortTime,
    riskBadge,
    sourceBadge,
    statusBadge,
    anomalyBar,
    toast,
    getSourceFilter,
    setSourceFilter,
  };
})();
