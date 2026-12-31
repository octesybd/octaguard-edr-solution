// OctaGuard Web Shield — Content Script (heuristic phishing banner)
(async () => {
  try {
    const cfg = await chrome.storage.local.get(['shieldEnabled']);
    if (cfg.shieldEnabled === false) return;

    const host = (window.location.hostname || '').toLowerCase();
    const suspicious = /(login-verify|secure-bank-verify|free-crypto|wallet-drain|paypa1|micros0ft)/i.test(host);
    if (!suspicious) return;

    chrome.runtime.sendMessage({ type: 'PHISHING_FLAGGED', host });

    const banner = document.createElement('div');
    banner.id = 'octaguard-shield-banner';
    banner.style.cssText = [
      'position:fixed',
      'top:0',
      'left:0',
      'right:0',
      'z-index:2147483647',
      'background:#0B0E11',
      'border-bottom:2px solid #F97316',
      'color:#F3F4F6',
      'padding:12px 18px',
      'font-family:system-ui,-apple-system,sans-serif',
      'font-size:13px',
      'display:flex',
      'align-items:center',
      'justify-content:space-between',
      'gap:12px',
      'box-shadow:0 8px 30px rgba(0,0,0,0.45)'
    ].join(';');

    const text = document.createElement('span');
    text.textContent = `OctaGuard Web Shield: "${host}" matched a phishing/impersonation heuristic. Avoid entering credentials.`;

    const btn = document.createElement('button');
    btn.textContent = 'Dismiss';
    btn.style.cssText = 'background:#F97316;color:#0B0E11;border:none;border-radius:6px;padding:6px 12px;font-weight:700;cursor:pointer;font-size:12px;';
    btn.addEventListener('click', () => banner.remove());

    banner.appendChild(text);
    banner.appendChild(btn);
    document.body.appendChild(banner);
  } catch {
    // Ignore restricted pages
  }
})();
