// OctaGuard Web Shield — MV3 Background Service Worker
const DEFAULT_SERVER = 'http://localhost:3000';
const ALARM_SYNC = 'octaguard_policy_sync';

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.local.set({
    shieldEnabled: true,
    blockedCount: 0,
    serverUrl: DEFAULT_SERVER,
    endpointId: '',
    lastSyncAt: null
  });
  chrome.alarms.create(ALARM_SYNC, { periodInMinutes: 5 });
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === ALARM_SYNC) {
    void sendBrowserHeartbeat();
  }
});

async function sendBrowserHeartbeat() {
  const cfg = await chrome.storage.local.get(['serverUrl', 'endpointId', 'authToken', 'shieldEnabled']);
  if (!cfg.shieldEnabled || !cfg.serverUrl || !cfg.endpointId || !cfg.authToken) return;
  try {
    await fetch(`${cfg.serverUrl.replace(/\/$/, '')}/api/endpoints/heartbeat`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${cfg.authToken}`
      },
      body: JSON.stringify({
        endpointId: cfg.endpointId,
        cpu: 12,
        ram: 34,
        disk: 40
      })
    });
    await chrome.storage.local.set({ lastSyncAt: new Date().toISOString() });
  } catch (err) {
    console.warn('[OctaGuard Shield] Heartbeat skipped:', err);
  }
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.type === 'PHISHING_FLAGGED') {
    chrome.storage.local.get(['blockedCount'], (data) => {
      const next = (data.blockedCount || 0) + 1;
      chrome.storage.local.set({ blockedCount: next });
      chrome.notifications.create({
        type: 'basic',
        title: 'OctaGuard Web Shield',
        message: `Suspicious page flagged: ${msg.host || 'unknown domain'}`
      });
      sendResponse({ ok: true, blockedCount: next });
    });
    return true;
  }
  if (msg?.type === 'SYNC_NOW') {
    void sendBrowserHeartbeat().then(() => sendResponse({ ok: true }));
    return true;
  }
  return false;
});
