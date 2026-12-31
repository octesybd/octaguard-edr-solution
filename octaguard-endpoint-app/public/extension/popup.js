document.addEventListener('DOMContentLoaded', async () => {
  const dot = document.getElementById('status-dot');
  const stateText = document.getElementById('state-text');
  const blockedCount = document.getElementById('blocked-count');
  const serverInput = document.getElementById('server-url');
  const epInput = document.getElementById('endpoint-id');
  const toggleBtn = document.getElementById('toggle-btn');
  const saveBtn = document.getElementById('save-btn');
  const hint = document.getElementById('hint');

  const cfg = await chrome.storage.local.get(['shieldEnabled', 'blockedCount', 'serverUrl', 'endpointId']);
  let enabled = cfg.shieldEnabled !== false;

  const render = () => {
    dot.classList.toggle('off', !enabled);
    stateText.textContent = enabled ? 'Active' : 'Paused';
    stateText.style.color = enabled ? '#34D399' : '#F59E0B';
    toggleBtn.textContent = enabled ? 'Pause Shield' : 'Resume Shield';
    blockedCount.textContent = String(cfg.blockedCount || 0);
  };

  serverInput.value = cfg.serverUrl || 'http://localhost:3000';
  epInput.value = cfg.endpointId || '';
  render();

  toggleBtn.addEventListener('click', async () => {
    enabled = !enabled;
    await chrome.storage.local.set({ shieldEnabled: enabled });
    render();
    hint.textContent = enabled ? 'Protection resumed.' : 'Protection paused.';
  });

  saveBtn.addEventListener('click', async () => {
    await chrome.storage.local.set({
      serverUrl: serverInput.value.trim(),
      endpointId: epInput.value.trim()
    });
    chrome.runtime.sendMessage({ type: 'SYNC_NOW' });
    hint.textContent = 'Settings saved & sync requested.';
  });
});
