// PhishGuard analyzer: header + body + link heuristics based on common phishing-awareness training.
// Each signal has a category so we can require independent lines of evidence before being "certain".

const BRANDS = {
  paypal: ['paypal.com'], microsoft: ['microsoft.com', 'live.com', 'office.com', 'outlook.com', 'microsoftonline.com'],
  google: ['google.com', 'gmail.com', 'youtube.com'], apple: ['apple.com', 'icloud.com'],
  amazon: ['amazon.com', 'amazon.com.mx', 'amazon.co.uk'], netflix: ['netflix.com'],
  chase: ['chase.com'], wellsfargo: ['wellsfargo.com'], bankofamerica: ['bankofamerica.com'],
  citibank: ['citi.com', 'citibank.com'], dhl: ['dhl.com'], fedex: ['fedex.com'], ups: ['ups.com'],
  usps: ['usps.com'], docusign: ['docusign.com', 'docusign.net'], dropbox: ['dropbox.com'],
  linkedin: ['linkedin.com'], facebook: ['facebook.com', 'facebookmail.com'], instagram: ['instagram.com'],
  coinbase: ['coinbase.com'], irs: ['irs.gov'], intuit: ['intuit.com', 'quickbooks.com'],
};

const SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'cutt.ly', 'rb.gy', 'shorturl.at', 'tiny.cc']);
const RISKY_TLDS = new Set(['zip', 'mov', 'top', 'xyz', 'click', 'link', 'work', 'support', 'icu', 'cfd', 'sbs', 'rest', 'country', 'gq', 'tk', 'ml', 'cf', 'ga']);
const TWO_LEVEL = new Set(['co.uk', 'com.au', 'com.br', 'com.mx', 'co.jp', 'co.in', 'com.cn', 'co.nz', 'org.uk', 'gov.uk']);
const BAD_EXT = new Set(['exe', 'scr', 'js', 'jse', 'vbs', 'bat', 'cmd', 'com', 'pif', 'jar', 'iso', 'img', 'lnk', 'hta', 'html', 'htm', 'svg', 'one', 'docm', 'xlsm', 'pptm']);

const URGENCY = /\b(urgent(ly)?|immediately|within 24 hours|within 48 hours|act now|final notice|last warning|account (will be )?(suspended|locked|closed|disabled)|suspended|verify (your )?(account|identity)|unusual (sign[- ]?in|activity)|security alert|action required|expires? (today|soon)|failure to (comply|respond))\b/i;
const CREDENTIALS = /\b(password|passcode|login credentials|social security|ssn|credit card|card number|cvv|bank account|routing number|pin number|seed phrase|recovery phrase|one[- ]time (code|password)|2fa code|verification code)\b/i;
const MONEY_LURE = /\b(wire transfer|gift cards?|bitcoin|crypto|invoice attached|payment (failed|declined|pending)|refund|you(')?ve won|lottery|inheritance|unclaimed)\b/i;
const GENERIC_GREETING = /^\s*(dear (customer|user|client|member|account holder|sir|madam)|hello (customer|user)|valued (customer|member))/im;

export function registrable(host) {
  const h = host.toLowerCase().replace(/\.$/, '');
  const parts = h.split('.');
  if (parts.length <= 2) return h;
  const last2 = parts.slice(-2).join('.');
  return TWO_LEVEL.has(last2) ? parts.slice(-3).join('.') : last2;
}

function tld(host) { return host.split('.').pop(); }

function normalizeHomoglyphs(s) {
  return s.toLowerCase().replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/0/g, 'o').replace(/[1|!]/g, 'l').replace(/5/g, 's').replace(/\$/g, 's');
}

function lev(a, b) {
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++)
    for (let j = 1; j <= b.length; j++)
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
  return dp[a.length][b.length];
}

// Returns brand name if `domain` imitates a brand it does not belong to.
export function brandImpersonation(domain) {
  const reg = registrable(domain);
  const label = reg.split('.')[0];
  const norm = normalizeHomoglyphs(domain);
  for (const [brand, legit] of Object.entries(BRANDS)) {
    if (legit.includes(reg)) return null;
  }
  for (const [brand, legit] of Object.entries(BRANDS)) {
    const legitLabels = legit.map((d) => d.split('.')[0]);
    if (legitLabels.some((l) => l.length >= 5 && lev(normalizeHomoglyphs(label), l) <= 1 && label !== l)) return brand;
    if (brand.length >= 4 && norm.includes(brand)) return brand;
  }
  return null;
}

export function parseFromAddress(value = '') {
  const m = value.match(/^\s*"?([^"<]*?)"?\s*<([^>]+)>\s*$/);
  const email = (m ? m[2] : value).trim().toLowerCase();
  const name = m ? m[1].trim() : '';
  const domain = email.split('@')[1] || '';
  return { name, email, domain };
}

export function extractLinks(html, text) {
  const links = [];
  const seen = new Set();
  const add = (href, label = '') => {
    try {
      const u = new URL(href.replace(/&amp;/g, '&'));
      if (!/^https?:$/.test(u.protocol)) return;
      const key = u.href + '|' + label;
      if (seen.has(key)) return;
      seen.add(key);
      links.push({ url: u.href, host: u.hostname.toLowerCase(), label: label.replace(/<[^>]+>/g, '').trim() });
    } catch { /* ignore */ }
  };
  if (html) {
    const re = /<a\s[^>]*?href\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
    let m;
    while ((m = re.exec(html))) add(m[1], m[2]);
  }
  const plain = (text || '') + ' ' + (html || '').replace(/<[^>]+>/g, ' ');
  for (const m of plain.matchAll(/https?:\/\/[^\s<>"')\]]+/gi)) add(m[0]);
  return links;
}

/**
 * email = { headers: {lowercase-name: value}, text, html, attachments: [filename], links? }
 * Returns { score 0-100, signals: [{id, category, weight, detail}], links }
 */
export function analyze(email) {
  const signals = [];
  const sig = (id, category, weight, detail) => signals.push({ id, category, weight, detail });
  const h = email.headers || {};
  const from = parseFromAddress(h['from']);
  const body = (email.text || '') + ' ' + (email.html || '').replace(/<style[\s\S]*?<\/style>|<[^>]+>/g, ' ');
  const subject = h['subject'] || '';
  const links = email.links || extractLinks(email.html, email.text);

  // ---- Header analysis ----
  const authRes = (h['authentication-results'] || '') + ' ' + (h['received-spf'] || '');
  const spf = (authRes.match(/spf=(\w+)/i) || authRes.match(/^\s*(pass|fail|softfail|neutral|none)/i) || [])[1]?.toLowerCase();
  const dkim = (authRes.match(/dkim=(\w+)/i) || [])[1]?.toLowerCase();
  const dmarc = (authRes.match(/dmarc=(\w+)/i) || [])[1]?.toLowerCase();
  if (dmarc === 'fail') sig('dmarc_fail', 'auth', 25, 'DMARC failed');
  if (spf === 'fail' || spf === 'softfail') sig('spf_fail', 'auth', 18, `SPF ${spf}`);
  if (dkim === 'fail') sig('dkim_fail', 'auth', 18, 'DKIM failed');
  if (!dkim && !spf && !dmarc && h['authentication-results'] === undefined) sig('no_auth', 'auth', 5, 'No authentication results present');

  const replyTo = parseFromAddress(h['reply-to'] || '');
  if (replyTo.domain && from.domain && registrable(replyTo.domain) !== registrable(from.domain))
    sig('replyto_mismatch', 'header', 15, `Reply-To (${replyTo.domain}) differs from From (${from.domain})`);

  const rp = parseFromAddress(h['return-path'] || '');
  if (rp.domain && from.domain && registrable(rp.domain) !== registrable(from.domain) && spf !== 'pass')
    sig('returnpath_mismatch', 'header', 8, `Return-Path domain ${rp.domain} differs from From`);

  const nameLower = from.name.toLowerCase().replace(/[^a-z0-9 ]/g, '');
  for (const [brand, legit] of Object.entries(BRANDS)) {
    if (nameLower.includes(brand) && from.domain && !legit.includes(registrable(from.domain))) {
      sig('display_name_spoof', 'header', 25, `Display name mentions "${brand}" but sender domain is ${from.domain}`);
      break;
    }
  }
  if (/@/.test(from.name) && from.name.split('@')[1]?.toLowerCase() !== from.domain)
    sig('name_has_other_email', 'header', 15, 'Display name contains a different email address');

  const imp = from.domain && brandImpersonation(from.domain);
  if (imp) sig('lookalike_sender', 'header', 25, `Sender domain ${from.domain} imitates ${imp}`);
  if (/xn--/.test(from.domain)) sig('punycode_sender', 'header', 15, 'Sender domain uses punycode (possible homoglyph attack)');
  if (RISKY_TLDS.has(tld(from.domain || ''))) sig('risky_tld_sender', 'header', 6, `Sender uses high-abuse TLD .${tld(from.domain)}`);

  // ---- Body analysis ----
  const text = subject + ' ' + body;
  if (URGENCY.test(text)) sig('urgency', 'content', 10, 'Urgent / threatening language');
  if (CREDENTIALS.test(text)) sig('credential_request', 'content', 14, 'Asks for credentials or sensitive data');
  if (MONEY_LURE.test(text)) sig('money_lure', 'content', 8, 'Payment / prize / crypto lure');
  if (GENERIC_GREETING.test(body)) sig('generic_greeting', 'content', 5, 'Generic greeting');
  if (/<form[\s>]/i.test(email.html || '')) sig('html_form', 'content', 15, 'Embedded HTML form');
  if (/\b(click (here|below)|log ?in (here|now)|sign ?in (here|now)|confirm (here|now))\b/i.test(text) && links.length)
    sig('click_cta', 'content', 5, 'Generic click-through call to action');

  // ---- Attachments ----
  for (const f of email.attachments || []) {
    const parts = f.toLowerCase().split('.');
    const ext = parts.pop();
    if (parts.length >= 2 && BAD_EXT.has(ext)) sig('double_ext', 'attachment', 25, `Double extension: ${f}`);
    else if (BAD_EXT.has(ext)) sig('risky_attachment', 'attachment', 14, `Risky attachment type: ${f}`);
  }

  // ---- Link analysis (static) ----
  let flagged = 0;
  for (const l of links) {
    const reg = registrable(l.host);
    const reasons = [];
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(l.host)) reasons.push(['ip_url', 'link', 20, `Link points to a raw IP (${l.host})`]);
    if (SHORTENERS.has(reg)) reasons.push(['shortener', 'link', 8, `URL shortener (${reg})`]);
    if (/xn--/.test(l.host)) reasons.push(['punycode_link', 'link', 15, `Punycode link host ${l.host}`]);
    if (l.host.split('.').length >= 5) reasons.push(['deep_subdomain', 'link', 8, `Excessive subdomains: ${l.host}`]);
    if (/@/.test(new URL(l.url).username + '@') && new URL(l.url).username) reasons.push(['userinfo_url', 'link', 20, 'URL contains user@host trick']);
    if (RISKY_TLDS.has(tld(l.host))) reasons.push(['risky_tld_link', 'link', 6, `High-abuse TLD on ${l.host}`]);
    const imp2 = brandImpersonation(l.host);
    if (imp2) reasons.push(['lookalike_link', 'link', 25, `Link domain ${l.host} imitates ${imp2}`]);
    const shown = l.label.match(/(?:https?:\/\/)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)/i);
    if (shown && registrable(shown[1]) !== reg && !SHORTENERS.has(reg))
      reasons.push(['link_text_mismatch', 'link', 25, `Link text shows ${shown[1]} but goes to ${l.host}`]);
    if (reasons.length) flagged++;
    for (const r of reasons) sig(...r);
  }
  if (links.length >= 12) sig('many_links', 'content', 4, `${links.length} links`);

  // De-duplicate repeated ids (count once at full weight, extras at 30%)
  const byId = {};
  let score = 0;
  for (const s of signals) {
    byId[s.id] = (byId[s.id] || 0) + 1;
    score += byId[s.id] === 1 ? s.weight : Math.round(s.weight * 0.3);
  }
  return { score: Math.min(100, score), signals, links, from };
}

export function categories(signals) { return new Set(signals.map((s) => s.category)); }
