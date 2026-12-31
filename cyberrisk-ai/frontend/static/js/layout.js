/* CyberRisk AI — Global layout controls & capture status indicator */
document.addEventListener('DOMContentLoaded', () => {
  const { api, toast, getSourceFilter, setSourceFilter } = window.CyberRisk;

  // Source filter buttons in top bar
  const sourceBtns = document.querySelectorAll('.source-btn');
  function syncSourceButtons() {
    const current = getSourceFilter();
    sourceBtns.forEach((btn) => btn.classList.toggle('active', btn.dataset.source === current));
  }
  syncSourceButtons();
  sourceBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      setSourceFilter(btn.dataset.source);
      syncSourceButtons();
    });
  });

  // Quick demo data loader
  const seedBtn = document.getElementById('seedDemoQuickBtn');
  if (seedBtn) {
    seedBtn.addEventListener('click', async () => {
      seedBtn.disabled = true;
      seedBtn.textContent = 'Generating...';
      try {
        const res = await api('/api/demo/seed', {
          method: 'POST',
          body: JSON.stringify({ count: 80 }),
        });
        toast(`Loaded ${res.flows_generated} DEMO DATA flows (${res.alerts_generated} alerts).`, 'warning');
        window.dispatchEvent(new CustomEvent('cyberrisk:data-updated'));
      } catch (err) {
        toast(err.message, 'error');
      } finally {
        seedBtn.disabled = false;
        seedBtn.textContent = 'Load Demo Data';
      }
    });
  }

  // Logout
  const logoutBtn = document.getElementById('logoutBtn');
  if (logoutBtn) {
    logoutBtn.addEventListener('click', async () => {
      try {
        await api('/api/auth/logout', { method: 'POST' });
      } finally {
        window.location.href = '/login';
      }
    });
  }

  // Global live capture indicator polling
  const dot = document.getElementById('captureDot');
  const txt = document.getElementById('captureIndicatorText');
  async function pollCaptureBadge() {
    if (!dot || !txt) return;
    try {
      const st = await api('/api/monitoring/status');
      if (st.running) {
        dot.className = 'status-dot live';
        txt.textContent = `Live: ${st.packets_captured} pkts`;
      } else if (st.last_error) {
        dot.className = 'status-dot danger';
        txt.textContent = 'Capture Error';
      } else {
        dot.className = 'status-dot';
        txt.textContent = 'Capture Idle';
      }
    } catch {
      // Ignore transient poll errors
    }
  }
  pollCaptureBadge();
  setInterval(pollCaptureBadge, 5000);
});
