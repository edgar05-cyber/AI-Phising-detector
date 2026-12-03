const D = { enabled: true, pollMinutes: 1, safeBrowsingKey: '', virusTotalKey: '', anthropicKey: '', llmModel: 'claude-sonnet-5-5', certainScore: 90, moveOutOfInbox: false };
const ids = Object.keys(D);
(async () => {
  const s = await chrome.storage.sync.get(D);
  for (const id of ids) {
    const el = document.getElementById(id);
    if (el.type === 'checkbox') el.checked = s[id]; else el.value = s[id];
  }
})();
document.getElementById('save').onclick = async () => {
  const out = {};
  for (const id of ids) {
    const el = document.getElementById(id);
    out[id] = el.type === 'checkbox' ? el.checked : el.type === 'number' ? Number(el.value) : el.value.trim();
  }
  await chrome.storage.sync.set(out);
  document.getElementById('msg').textContent = 'Saved';
  setTimeout(() => (document.getElementById('msg').textContent = ''), 1500);
};
