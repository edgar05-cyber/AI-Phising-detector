# PhishGuard

Chrome extension (Manifest V3) that watches your Gmail inbox, scores each new email for phishing, scans its links, and applies a **Phishing** label to emails it is confident are malicious.

## How detection works
1. **Header checks**: SPF/DKIM/DMARC results, Reply-To and Return-Path mismatches, display-name spoofing, lookalike/homoglyph/punycode sender domains.
2. **Body checks**: urgency and threats, credential/payment requests, generic greetings, embedded forms, brand lures.
3. **Attachment checks**: double extensions and risky file types.
4. **Link checks**: link text vs. real destination, raw-IP URLs, shorteners, punycode, deep subdomains, lookalike domains, plus Google Safe Browsing (and optionally VirusTotal) reputation lookups.
5. **Optional AI analyst**: Claude gives a second opinion on borderline or high-scoring emails. It can confirm or veto, never label on its own.

### When is an email labeled "Phishing"?
Only when evidence is independent and strong:
- a link is confirmed malicious by threat intelligence **and** at least one other signal exists, or
- the static score is >= the threshold (default 90) across **3+ evidence categories** (and the AI analyst agrees, if an Anthropic key is set).

Everything else with a moderate score is shown in the popup as "Suspicious" but not labeled. No detector is literally 100% accurate, so "certain" here means a deliberately high bar.

## Setup
1. **Google Cloud**: create a project, enable the **Gmail API**, configure the OAuth consent screen (add yourself as a test user), then create an OAuth client of type **Chrome Extension**. It needs your extension's ID, which is stable only if you add a `"key"` to `manifest.json` (see Chrome docs: "Keep a consistent extension ID"). Load unpacked once, copy the ID, create the client, paste the client ID into `manifest.json` under `oauth2.client_id`, reload.
2. Get a **Safe Browsing API key** (Google Cloud, Safe Browsing API). Optional: VirusTotal and Anthropic keys.
3. `chrome://extensions` > Developer mode > **Load unpacked** > select this folder.
4. Open the extension's Settings, paste your keys, Save.
5. Click the toolbar icon > **Scan now** and approve Gmail access. It then checks every minute.

## Privacy notes
- Emails are processed locally. URLs go to Safe Browsing / VirusTotal if you set keys; email excerpts (headers, up to 6000 chars of body) go to Anthropic only if you set that key.
- API keys are stored in `chrome.storage.sync`.
- Scope used: `gmail.modify` (needed to create and apply the label). The extension never deletes or sends mail.
