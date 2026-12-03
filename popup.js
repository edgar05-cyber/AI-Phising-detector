const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

async function render() {
  const { history = [], lastScan, lastError } = await chrome.storage.local.get(['history', 'lastScan', 'lastError']);
  $('status').textContent = lastScan ? `Last scan: ${new Date(lastScan).toLocaleTimeString()}` : 'No scans yet. Click "Scan now" to sign in to Gmail.';
  $('err').textContent = lastError || '';
  $('list').innerHTML = history.length ? history.map((h) => `
    <div class="item ${h.certain ? 'certain' : ''}">
      <span class="tag">${h.certain ? 'LABELED: Phishing' : 'Suspicious'}</span> <span class="small">score ${h.score}</span>
      <div><b>${esc(h.subject)}</b></div>
      <div class="small">${esc(h.from)}</div>
      ${h.basis ? `<div class="small">${esc(h.basis)}</div>` : ''}
      <ul>${[...h.reasons, ...h.llmReasons.map((r) => 'AI: ' + r)].map((r) => `<li>${esc(r)}</li>`).join('')}</ul>
    </div>`).join('') : '<p class="small">Nothing suspicious found yet.</p>';
}

$('scan').onclick = async () => {
  $('status').textContent = 'Scanning…';
  const r = await chrome.runtime.sendMessage({ type: 'scanNow' });
  if (r?.error) $('err').textContent = r.error;
  render();
};
$('opts').onclick = () => chrome.runtime.openOptionsPage();
chrome.runtime.sendMessage({ type: 'clearBadge' });
render();
