// SC6 Redirect Tracker Worker — v2.9.42
// Deploy at: s.sharelink-1.workers.dev

const SC6_VERSION = '2.9.44';
const FIREBASE = 'https://device-scan-8898e-default-rtdb.firebaseio.com';
const PARAMS = ['yt','ig','tt','tw','sc','fb','dc','tv','sp','sl','rd','wa','tg','r'];

// ── Server-side email alerts ──
// Same EmailJS project as the client-side alert system in index.html.
// EmailJS public keys are meant to be used client-side, so duplicating the
// public key, service id and template id here is not a secret leak — none
// of them grant send access on their own. For this server-to-server call to
// actually go through, the EmailJS account needs "Allow EmailJS API for
// non-browser applications" enabled in its dashboard, since a Cloudflare
// Worker has no browser Origin header and EmailJS blocks those by default.
const EJS_PUBLIC = 'mUmPqMu2UV2nOSa4T';
const EJS_SERVICE = 'service_f7xdfho';
const EJS_TEMPLATE = 'template_me3wdpj';

// Reads _sc6/globalAlerts and emails every rule subscribed to actionKey.
// Runs via ctx.waitUntil so it never delays the redirect/403 response, and
// a failure here (bad EmailJS config, Firebase hiccup, etc.) never breaks
// the request it was triggered from.
function fireServerAlert(actionKey, detail, ctx) {
  const task = (async () => {
    try {
      const res = await fetch(`${FIREBASE}/_sc6/globalAlerts.json`);
      if (!res.ok) return;
      const d = await res.json();
      if (!d || typeof d !== 'object') return;
      const alerts = Array.isArray(d) ? d : Object.values(d);
      const now = new Date().toLocaleString();
      for (const a of alerts) {
        if (!a || !Array.isArray(a.actions) || (!a.email && !a.discordWebhook)) continue;
        if (a.paused === true) continue;
        if (a.code) continue; // these alerts have no associated dev code — only blanket (any-user) rules fire
        if (a.actions.indexOf(actionKey) < 0) continue;
        const subject = 'SC6 Alert — ' + actionKey.replace(/_/g, ' ');
        const message = '[' + actionKey.toUpperCase() + ']\n\n' + detail + '\n\nTime: ' + now;
        if (a.email) {
          await fetch('https://api.emailjs.com/api/v1.0/email/send', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              service_id: EJS_SERVICE,
              template_id: EJS_TEMPLATE,
              user_id: EJS_PUBLIC,
              template_params: { to_email: a.email, subject, message },
            }),
          }).catch(() => {});
        }
        if (a.discordWebhook) {
          await fetch(a.discordWebhook, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              embeds: [{
                title: subject,
                description: detail,
                color: 0xf5c800,
                footer: { text: now }
              }]
            }),
          }).catch(() => {});
        }
      }
    } catch (e) { /* alert failures shouldn't break the redirect */ }
  })();
  if (ctx && ctx.waitUntil) ctx.waitUntil(task);
  return task;
}

// Sign a webhook body with HMAC-SHA256, hex-encoded (same scheme GitHub/Stripe
// use), so a receiver with the shared secret can verify the payload is genuine.
async function hmacHex(secret, body) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(body));
  return Array.from(new Uint8Array(sig)).map(b => b.toString(16).padStart(2, '0')).join('');
}

// Reads _sc6/webhooks and POSTs a JSON event payload to every webhook
// subscribed to actionKey. Generic integration point (Zapier, a Discord bot,
// your own server, anything that accepts a POST) — separate from the
// email/Discord alert system above, which is for human-readable notices.
// Runs via ctx.waitUntil; failures never break the request that triggered it.
function fireServerWebhooks(actionKey, detail, data, ctx) {
  const task = (async () => {
    try {
      const res = await fetch(`${FIREBASE}/_sc6/webhooks.json`);
      if (!res.ok) return;
      const d = await res.json();
      if (!d || typeof d !== 'object') return;
      const hooks = Array.isArray(d) ? d : Object.values(d);
      const now = new Date().toISOString();
      for (const h of hooks) {
        if (!h || !h.url || !Array.isArray(h.events)) continue;
        if (h.enabled === false) continue;
        if (h.events.indexOf(actionKey) < 0) continue;
        const payload = { event: actionKey, timestamp: now, detail, data: data || {} };
        const body = JSON.stringify(payload);
        const headers = { 'Content-Type': 'application/json' };
        if (h.secret) {
          try { headers['X-SC6-Signature'] = 'sha256=' + (await hmacHex(h.secret, body)); } catch (e) {}
        }
        await fetch(h.url, { method: 'POST', headers, body }).catch(() => {});
      }
    } catch (e) { /* webhook failures shouldn't break the redirect */ }
  })();
  if (ctx && ctx.waitUntil) ctx.waitUntil(task);
  return task;
}

// In-memory cache for vpnapi.io results — avoids burning quota on the same IP
// within a single worker instance lifetime (a few minutes at most)
const VPN_CACHE = new Map();
const VPN_CACHE_MAX = 500;

// Query vpnapi.io for VPN/proxy/tor/relay detection.
// Returns {vpn, proxy, tor, relay, source} or null on failure.
async function queryVpnApi(ip, apiKey) {
  if (!apiKey || !ip || ip === '?') return null;
  if (VPN_CACHE.has(ip)) return VPN_CACHE.get(ip);
  try {
    const r = await fetch(`https://vpnapi.io/api/${encodeURIComponent(ip)}?key=${encodeURIComponent(apiKey)}`, {
      headers: { 'User-Agent': 'SC6-Worker/1.0' },
      signal: AbortSignal.timeout(2500)  // 2.5s timeout — don't delay the visitor
    });
    if (!r.ok) return null;
    const j = await r.json();
    if (j.message) return null;  // quota exceeded or bad key
    const result = {
      vpn:   !!(j.security && j.security.vpn),
      proxy: !!(j.security && j.security.proxy),
      tor:   !!(j.security && j.security.tor),
      relay: !!(j.security && j.security.relay),
      source: 'vpnapi'
    };
    // Keep cache small
    if (VPN_CACHE.size >= VPN_CACHE_MAX) {
      VPN_CACHE.delete(VPN_CACHE.keys().next().value);
    }
    VPN_CACHE.set(ip, result);
    return result;
  } catch(e) {
    return null;
  }
}

function getOS(ua) {
  if (/Windows NT 10/.test(ua)) return 'Windows 10/11';
  if (/Windows/.test(ua)) return 'Windows';
  if (/Android/.test(ua)) { const m=ua.match(/Android ([\d.]+)/); return 'Android'+(m?' '+m[1]:''); }
  if (/iPhone/.test(ua)) { const m=ua.match(/OS ([\d_]+)/); return 'iOS'+(m?' '+m[1].replace(/_/g,'.'):''); }
  if (/iPad/.test(ua)) { const m=ua.match(/OS ([\d_]+)/); return 'iPadOS'+(m?' '+m[1].replace(/_/g,'.'):''); }
  if (/Mac/.test(ua)) return 'macOS';
  if (/CrOS/.test(ua)) return 'ChromeOS';
  if (/Linux/.test(ua)) return 'Linux';
  return '?';
}

function getBrowser(ua) {
  let m;
  if (m = ua.match(/Edg\/([\d.]+)/)) return 'Edge ' + m[1].split('.')[0];
  if (m = ua.match(/OPR\/([\d.]+)/)) return 'Opera ' + m[1].split('.')[0];
  if (m = ua.match(/SamsungBrowser\/([\d.]+)/)) return 'Samsung ' + m[1].split('.')[0];
  if (m = ua.match(/(?:Firefox|FxiOS)\/([\d.]+)/)) return 'Firefox ' + m[1].split('.')[0];
  if (m = ua.match(/(?:Chrome|CriOS)\/([\d.]+)/)) return 'Chrome ' + m[1].split('.')[0];
  if (m = ua.match(/Version\/([\d.]+).*Safari/)) return 'Safari ' + m[1].split('.')[0];
  return '?';
}

function getDeviceType(ua) {
  if (/iPad/.test(ua)) return 'Tablet';
  if (/iPhone|Android.*Mobile|Mobile/.test(ua)) return 'Mobile';
  return 'Desktop';
}

// Map Android model codes → marketing names (common devices)
const ANDROID_MODELS = {
  // Samsung Galaxy S
  'SM-S928':'Samsung Galaxy S24 Ultra','SM-S926':'Samsung Galaxy S24+','SM-S921':'Samsung Galaxy S24',
  'SM-S918':'Samsung Galaxy S23 Ultra','SM-S916':'Samsung Galaxy S23+','SM-S911':'Samsung Galaxy S23',
  'SM-S908':'Samsung Galaxy S22 Ultra','SM-S906':'Samsung Galaxy S22+','SM-S901':'Samsung Galaxy S22',
  'SM-G998':'Samsung Galaxy S21 Ultra','SM-G996':'Samsung Galaxy S21+','SM-G991':'Samsung Galaxy S21',
  'SM-G988':'Samsung Galaxy S20 Ultra','SM-G986':'Samsung Galaxy S20+','SM-G981':'Samsung Galaxy S20',
  // Samsung Galaxy A
  'SM-A556':'Samsung Galaxy A55','SM-A546':'Samsung Galaxy A54','SM-A536':'Samsung Galaxy A53',
  'SM-A526':'Samsung Galaxy A52','SM-A346':'Samsung Galaxy A34','SM-A336':'Samsung Galaxy A33',
  'SM-A156':'Samsung Galaxy A15','SM-A146':'Samsung Galaxy A14','SM-A136':'Samsung Galaxy A13',
  'SM-A057':'Samsung Galaxy A05s','SM-A047':'Samsung Galaxy A04s',
  // Samsung Galaxy Z
  'SM-F956':'Samsung Galaxy Z Fold 6','SM-F731':'Samsung Galaxy Z Flip 5',
  'SM-F946':'Samsung Galaxy Z Fold 5','SM-F721':'Samsung Galaxy Z Flip 4',
  // Google Pixel
  'Pixel 9 Pro XL':'Google Pixel 9 Pro XL','Pixel 9 Pro':'Google Pixel 9 Pro','Pixel 9':'Google Pixel 9',
  'Pixel 8 Pro':'Google Pixel 8 Pro','Pixel 8a':'Google Pixel 8a','Pixel 8':'Google Pixel 8',
  'Pixel 7 Pro':'Google Pixel 7 Pro','Pixel 7a':'Google Pixel 7a','Pixel 7':'Google Pixel 7',
  'Pixel 6 Pro':'Google Pixel 6 Pro','Pixel 6a':'Google Pixel 6a','Pixel 6':'Google Pixel 6',
  // OnePlus
  'CPH2581':'OnePlus 12','CPH2423':'OnePlus 11','CPH2409':'OnePlus 10 Pro',
  'LE2125':'OnePlus 9 Pro','LE2115':'OnePlus 9',
  // Xiaomi
  '23116PN5BC':'Xiaomi 14 Ultra','2312DRAABL':'Xiaomi 14','2210132C':'Xiaomi 13 Pro','2211133C':'Xiaomi 13',
  '22071212AG':'Xiaomi 12 Pro','2201122G':'Xiaomi 12',
  'M2101K7BG':'Xiaomi Redmi Note 10 Pro','M2101K7BNY':'Xiaomi Redmi Note 10',
  '2203129G':'Xiaomi Redmi Note 12 Pro','22111317I':'Xiaomi Redmi Note 12',
  'M2010J19SG':'Xiaomi Redmi Note 9 Pro',
  // Realme
  'RMX3686':'Realme GT 5','RMX3741':'Realme 11 Pro+','RMX3561':'Realme GT Neo 3',
  // Oppo
  'CPH2525':'OPPO Find X6 Pro','CPH2219':'OPPO A74','CPH2179':'OPPO A54',
  // Huawei (UA may still appear)
  'VOG-L29':'Huawei P30 Pro','ELS-NX9':'Huawei P40 Pro','NOH-NX9':'Huawei P40',
  // Sony
  'XQ-EC54':'Sony Xperia 1 V','XQ-DQ54':'Sony Xperia 1 IV',
  // Motorola
  'XT2341':'Motorola Edge 40 Pro','XT2251':'Motorola Edge 30 Pro',
};

function getDeviceModel(ua) {
  if (!ua || ua === '?') return null;
  // iPhone / iPad — iOS doesn't expose model
  if (/iPhone/.test(ua)) return 'iPhone';
  if (/iPad/.test(ua)) return 'iPad';
  // Android — try to extract model token
  // UA format: (Linux; Android X.Y; MODEL Build/...) or (Linux; Android X.Y; MODEL)
  const m = ua.match(/Android[\d. ]+;([^)]+)/);
  if (!m) return null;
  const raw = m[1].trim().replace(/\s+Build.*$/, '').replace(/\s+\d+$/, '').trim();
  if (!raw) return null;
  // Check full token first, then prefix (model codes like SM-S928B → SM-S928)
  if (ANDROID_MODELS[raw]) return ANDROID_MODELS[raw];
  const prefix = raw.replace(/-[A-Z0-9]{1,3}$/, ''); // strip suffix like -B, -DS, -BN
  if (ANDROID_MODELS[prefix]) return ANDROID_MODELS[prefix];
  // Check if it starts with a known prefix key (Pixel models are stored as full name)
  for (const [k, v] of Object.entries(ANDROID_MODELS)) {
    if (raw.startsWith(k) || raw.includes(k)) return v;
  }
  // Unknown model — return the raw code so it's still informative
  return raw;
}

// Network numbers of big VPN and server providers — catches them even when the name is disguised.
const HOSTING_ASN = new Set([9009, 60068, 212238, 39351, 136787, 207137, 13335, 209242, 36183, 20940, 54113, 16276, 24940, 14061, 20473, 63949, 16509, 14618, 396982, 8075, 31898, 45102, 62371, 199218, 209103, 51167, 12876, 8100, 40676, 62240, 46562, 203020, 47583, 22612, 210644, 44477, 3214, 50304, 60781, 28753, 30633, 53667, 200651, 62904, 29802, 36352, 55286, 11878, 42831, 35913, 63023, 19318, 46573, 35916, 32505, 25820, 64236, 206092, 212477, 49981, 34665, 43350, 206264, 131199, 197540, 51852, 208046, 210558]);
function isHostingAsn(asn) { const n = Number(String(asn).replace(/[^0-9]/g, '')); return !!n && HOSTING_ASN.has(n); }

// Name-based VPN/datacenter check. Used alongside vpnapi.io, never only as a fallback.
function detectVpnByKeyword(isp) {
  if (!isp || isp === '?') return false;
  const s = isp.toLowerCase();
  const vpnNames = [
    'nordvpn','expressvpn','mullvad','surfshark','protonvpn','cyberghost',
    'ipvanish','hidemyass','purevpn','windscribe','private internet access',
    'torguard','vyprvpn','strongvpn','tunnelbear','hotspot shield',
    'proton','mullvad','windscribe','cyberghost','tefincom','packethub','31173','aeza','stark industries','xtom','blix','zscaler','relay',
    'nordlayer','nordsec','atlas vpn','atlasvpn','mysterium','perfect privacy','hide.me','ivpn','airvpn','zenmate','vpn unlimited','ultrasurf','psiphon','pia','privadovpn','hola vpn','betternet','privatevpn',' overplay','vpn.ac'
  ];
  if (vpnNames.some(k => s.includes(k))) return true;
  const dcKeywords = [
    'hosting','hosted','datacenter','data center','colocation','colo',
    'cloud','server','dedicated','vps','virtual private',
    'digitalocean','linode','vultr','ovh','hetzner','leaseweb','choopa',
    'psychz','quadranet','coresite','zenlayer','datacamp','datapacket',
    'm247','heficed','tzulo','sharktech','frantech','buyvm','terrahost',
    'amazon','google llc','microsoft azure','cloudflare','fastly','akamai',
    'pvsl','incapsula','imperva','sucuri',
    'contabo','scaleway','ionos','hostinger','namecheap','aeza','stark','clouvider','performive','gsl networks','hostroyale','alibaba','aliyun','tencent','oracle',
    'racknerd','nforce','worldstream','serverius','flokinet','njalla','colocrossing','reliablesite','hostwinds','kamatera','bytevirt','nexeon','privatelayer','latitude.sh','gcore','g-core','stackpath','constant company','servers.com','serverhub','hostus','greenhost','maxihost','fiberstate','webnx','hivelocity','gthost'
  ];
  if (dcKeywords.some(k => s.includes(k))) return true;
  if (/\b(vpn|proxy|tor|relay|tunnel|exit node|anon)\b/.test(s)) return true;
  return false;
}

// Parse referer into a human-readable source
function parseReferer(ref) {
  if (!ref || ref === '?') return null;
  try {
    const u = new URL(ref);
    const host = u.hostname.replace(/^www\./, '');
    const sources = {
      'instagram.com': 'Instagram', 't.co': 'Twitter/X', 'twitter.com': 'Twitter/X',
      'x.com': 'Twitter/X', 'facebook.com': 'Facebook', 'fb.com': 'Facebook',
      'wa.me': 'WhatsApp', 'web.whatsapp.com': 'WhatsApp', 't.me': 'Telegram',
      'discord.com': 'Discord', 'discordapp.com': 'Discord',
      'reddit.com': 'Reddit', 'tiktok.com': 'TikTok', 'youtube.com': 'YouTube',
      'youtu.be': 'YouTube', 'snapchat.com': 'Snapchat', 'linkedin.com': 'LinkedIn',
      'google.com': 'Google', 'bing.com': 'Bing', 'yahoo.com': 'Yahoo',
      'mail.google.com': 'Gmail', 'outlook.live.com': 'Outlook', 'mail.yahoo.com': 'Yahoo Mail',
      'telegram.org': 'Telegram', 'signal.org': 'Signal',
      'spotify.com': 'Spotify', 'twitch.tv': 'Twitch'
    };
    return sources[host] || host;
  } catch(e) {
    return ref.slice(0, 60);
  }
}

// ── Video link helpers ──────────────────────────────────────────────
// Detect a YouTube target and pull out the video id (+ optional start time).
// Handles watch, youtu.be, shorts, embed, live, m./music. subdomains.
function parseYouTube(target) {
  if (!target) return null;
  try {
    const u = new URL(target);
    const host = u.hostname.replace(/^www\./, '').replace(/^m\./, '').replace(/^music\./, '');
    let id = null;
    if (host === 'youtu.be') {
      id = u.pathname.slice(1).split('/')[0];
    } else if (host === 'youtube.com' || host === 'youtube-nocookie.com') {
      if (u.pathname === '/watch') id = u.searchParams.get('v');
      else if (u.pathname.startsWith('/shorts/')) id = u.pathname.split('/')[2];
      else if (u.pathname.startsWith('/embed/'))  id = u.pathname.split('/')[2];
      else if (u.pathname.startsWith('/live/'))   id = u.pathname.split('/')[2];
      else if (u.pathname.startsWith('/v/'))      id = u.pathname.split('/')[2];
    }
    if (!id || !/^[A-Za-z0-9_-]{6,20}$/.test(id)) return null;
    let start = 0;
    const t = u.searchParams.get('t') || u.searchParams.get('start');
    if (t) {
      if (/^\d+$/.test(t)) start = parseInt(t, 10);
      else {
        const mt = String(t).match(/(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s?)?/);
        if (mt) start = (parseInt(mt[1] || 0, 10) * 3600) + (parseInt(mt[2] || 0, 10) * 60) + parseInt(mt[3] || 0, 10);
      }
    }
    return { id, start };
  } catch (e) { return null; }
}

// Is this request a social / link-preview crawler (not a real visitor)?
function isSocialCrawler(ua) {
  if (!ua || ua === '?') return false;
  return /facebookexternalhit|facebot|Twitterbot|TelegramBot|WhatsApp|Discordbot|Slackbot|Slack-ImgProxy|LinkedInBot|Pinterest|redditbot|Googlebot|Google-InspectionTool|bingbot|Applebot|SkypeUriPreview|vkShare|Embedly|Iframely|Mastodon|Pleroma|Snapchat|Viber|Line\/|KakaoTalk|DuckDuckBot|Yeti|W3C_Validator/i.test(ua);
}

// Escape a string for safe insertion into HTML attribute/text.
function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

// Page shown when a tracked link has expired or hit its click limit.
function linkGoneHtml(msg) {
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Link Unavailable</title><style>*{margin:0;padding:0;box-sizing:border-box}body{background:#04040a;color:#ccc;font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:24px}.box{text-align:center;max-width:380px}.icon{font-size:2.8rem;margin-bottom:16px}.title{font-size:1.1rem;font-weight:700;color:#ff3333;margin-bottom:10px;letter-spacing:.04em}.msg{font-size:.82rem;color:#666;line-height:1.6}</style></head><body><div class="box"><div class="icon">⏳</div><div class="title">Link Unavailable</div><div class="msg">${esc(msg)}</div></div></body></html>`;
}

// Fetch YouTube title/author/thumbnail via oEmbed (no API key needed).
// Falls back to a guaranteed hqdefault thumbnail, and upgrades to maxres if present.
async function ytMeta(id) {
  const out = { title: 'Watch video', author: '', thumb: `https://i.ytimg.com/vi/${id}/hqdefault.jpg` };
  try {
    const r = await fetch(`https://www.youtube.com/oembed?url=${encodeURIComponent('https://www.youtube.com/watch?v=' + id)}&format=json`, { signal: AbortSignal.timeout(2500) });
    if (r.ok) {
      const j = await r.json();
      if (j.title) out.title = j.title;
      if (j.author_name) out.author = j.author_name;
      if (j.thumbnail_url) out.thumb = j.thumbnail_url;
    }
  } catch (e) {}
  try {
    const maxres = `https://i.ytimg.com/vi/${id}/maxresdefault.jpg`;
    const hr = await fetch(maxres, { method: 'HEAD', signal: AbortSignal.timeout(1500) });
    if (hr.ok) out.thumb = maxres;
  } catch (e) {}
  return out;
}

// Generic oEmbed fetcher (title / author / thumbnail from a provider).
async function fetchOembed(endpoint) {
  try {
    const r = await fetch(endpoint, { signal: AbortSignal.timeout(2500), headers: { 'User-Agent': 'Mozilla/5.0 (compatible; SC6)' } });
    if (r.ok) return await r.json();
  } catch (e) {}
  return null;
}

function parseVimeo(target) {
  try {
    const u = new URL(target);
    const host = u.hostname.replace(/^www\./, '');
    if (host === 'vimeo.com') { const m = u.pathname.match(/^\/(\d{6,})/); if (m) return { id: m[1] }; }
    if (host === 'player.vimeo.com') { const m = u.pathname.match(/^\/video\/(\d{6,})/); if (m) return { id: m[1] }; }
  } catch (e) {}
  return null;
}

function parseTikTok(target) {
  try {
    const u = new URL(target);
    const host = u.hostname.replace(/^www\./, '');
    if (/(^|\.)tiktok\.com$/.test(host)) {
      const m = u.pathname.match(/\/video\/(\d{6,})/);
      return { id: m ? m[1] : null, url: target };  // short links (vm./vt.) resolve via oEmbed
    }
  } catch (e) {}
  return null;
}

function parseFileVideo(target) {
  try {
    const u = new URL(target);
    if (!/^https?:$/.test(u.protocol)) return null;
    const m = u.pathname.match(/\.(mp4|webm|mov|m4v)$/i);
    if (m) return { url: target, ext: m[1].toLowerCase() };
  } catch (e) {}
  return null;
}

// Dispatcher — identify a video target and its provider.
function parseVideo(target) {
  const yt = parseYouTube(target);  if (yt) return { kind: 'yt', id: yt.id, start: yt.start };
  const vm = parseVimeo(target);    if (vm) return { kind: 'vm', id: vm.id };
  const tt = parseTikTok(target);   if (tt) return { kind: 'tt', id: tt.id, url: tt.url };
  const fl = parseFileVideo(target); if (fl) return { kind: 'file', url: fl.url, ext: fl.ext };
  return null;
}

// Title / author / thumbnail for a parsed video (may resolve a missing TikTok id).
async function videoMeta(info) {
  if (info.kind === 'yt') { const m = await ytMeta(info.id); m.site = 'YouTube'; return m; }
  const out = { title: 'Watch video', author: '', thumb: '', site: 'Video' };
  if (info.kind === 'vm') {
    out.site = 'Vimeo';
    const j = await fetchOembed(`https://vimeo.com/api/oembed.json?url=${encodeURIComponent('https://vimeo.com/' + info.id)}`);
    if (j) { if (j.title) out.title = j.title; if (j.author_name) out.author = j.author_name; if (j.thumbnail_url) out.thumb = j.thumbnail_url; }
    return out;
  }
  if (info.kind === 'tt') {
    out.site = 'TikTok';
    const j = await fetchOembed(`https://www.tiktok.com/oembed?url=${encodeURIComponent(info.url)}`);
    if (j) {
      if (j.title) out.title = j.title; if (j.author_name) out.author = j.author_name; if (j.thumbnail_url) out.thumb = j.thumbnail_url;
      if (!info.id) { const m = (j.html || '').match(/data-video-id="(\d+)"/) || (j.html || '').match(/\/video\/(\d+)/); if (m) info.id = m[1]; }
    }
    return out;
  }
  if (info.kind === 'file') {
    try { const u = new URL(info.url); out.title = decodeURIComponent(u.pathname.split('/').pop() || 'Video'); } catch (e) { out.title = 'Video'; }
    return out;
  }
  return out;
}

async function writeLog(ws, linkId, entry) {
  const logUrl = `${FIREBASE}/_sc6/workspaces/${encodeURIComponent(ws)}/redirectLogs/${encodeURIComponent(linkId)}.json`;
  try {
    await fetch(logUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(entry)
    });
  } catch(e) {}
}

async function writeExecLog(entry) {
  const execUrl = `${FIREBASE}/_sc6/execLog.json`;
  try {
    await fetch(execUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(entry)
    });
  } catch(e) {}
}

// Normalizes an IP string before it's turned into a Firebase ban key, so a
// ban stored from one representation of an address still matches a hit
// recorded under another. Currently folds an IPv4-mapped IPv6 address
// ("::ffff:1.2.3.4") down to plain IPv4, and trims/lower-cases defensively.
// index.html's _banIpKey must apply the exact same normalization before
// writing a ban, or the two will disagree on what key an address maps to.
function _normIp(ip) {
  ip = (ip || '').trim();
  const m = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (m) ip = m[1];
  return ip.toLowerCase();
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    // ── Version endpoint ──
    if (url.pathname === '/version') {
      return new Response(JSON.stringify({ v: SC6_VERSION }), {
        headers: {
          'Content-Type': 'application/json',
          'Access-Control-Allow-Origin': '*',
          'Cache-Control': 'no-store'
        }
      });
    }

    // ── Public-shortener wrap (optional, best-effort) ──
    // NOTE: a /shorten route previously wrapped our own /s/<code> links in
    // is.gd for an even shorter result. Removed — is.gd is blocked in Turkey,
    // which made the final link unopenable for the people it was handed to.
    // The self-hosted /s/<code> link below is what gets handed out now.

    // ── Short link resolver ──
    // /s/<code> → looks up a short code written by the panel and 302s to the
    // full URL it points at (a /r tracker link, an error.html link, or any
    // other URL). Keeps SC6's own workers.dev domain as the only link surface
    // — no third-party shortener, no new accounts, fully self-hosted.
    if (url.pathname.startsWith('/s/')) {
      const code = url.pathname.slice(3).replace(/\/+$/, '');
      if (!code) return new Response('Not found', { status: 404 });
      let dest = null;
      try {
        const res = await fetch(`${FIREBASE}/_sc6/shortLinks/${encodeURIComponent(code)}.json`);
        const data = res.ok ? await res.json() : null;
        if (data && typeof data === 'string') dest = data;
      } catch (e) {}
      if (!dest) return new Response('Short link not found', { status: 404 });
      return new Response(null, { status: 302, headers: { 'Location': dest, 'Cache-Control': 'no-store' } });
    }

    // Root-level short codes, e.g. https://s.sharelink-1.workers.dev/ab3k9 —
    // a few characters shorter than the /s/<code> path above (which stays
    // working for links already generated with it). Only matches a single
    // path segment built from our own code alphabet, so it can never collide
    // with /version, /geo, /ping, /embed, /admin/fb or /r.
    if (/^\/[abcdefghijkmnpqrstuvwxyz23456789]{5,7}$/.test(url.pathname)) {
      const code = url.pathname.slice(1);
      let dest = null;
      try {
        const res = await fetch(`${FIREBASE}/_sc6/shortLinks/${encodeURIComponent(code)}.json`);
        const data = res.ok ? await res.json() : null;
        if (data && typeof data === 'string') dest = data;
      } catch (e) {}
      if (dest) {
        return new Response(null, { status: 302, headers: { 'Location': dest, 'Cache-Control': 'no-store' } });
      }
      // not a known code — fall through to the normal 404 below
    }

    // ── Cloudflare edge geo endpoint ──
    // Returns Cloudflare's own IP geolocation from the edge (MaxMind-based, different DB from free APIs)
    if (url.pathname === '/geo') {
      const cf = request.cf || {};
      const ip = request.headers.get('CF-Connecting-IP') || request.headers.get('X-Forwarded-For') || '?';
      return new Response(JSON.stringify({
        ip: ip,
        city: cf.city || '?',
        region: cf.region || '',
        regionCode: cf.regionCode || '',
        country: cf.country || '?',
        continent: cf.continent || '',
        lat: cf.latitude || '?',
        lon: cf.longitude || '?',
        postalCode: cf.postalCode || '',
        timezone: cf.timezone || '',
        asn: cf.asn || '',
        asOrganization: cf.asOrganization || '',
        src: 'cloudflare-edge'
      }), {
        headers: {
          'Content-Type': 'application/json',
          'Access-Control-Allow-Origin': '*',
          'Cache-Control': 'no-store'
        }
      });
    }

    // ── Dwell ping endpoint: POST /ping with JSON body ──
    if (url.pathname === '/ping' && request.method === 'POST') {
      try {
        const body = await request.json();
        const { ws, linkId, logKey, dwell } = body;
        if (ws && linkId && logKey && typeof dwell === 'number') {
          // Update the specific log entry with dwell time
          const patchUrl = `${FIREBASE}/_sc6/workspaces/${encodeURIComponent(ws)}/redirectLogs/${encodeURIComponent(linkId)}/${encodeURIComponent(logKey)}/dwell.json`;
          ctx.waitUntil(fetch(patchUrl, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(dwell)
          }));
          // Also write a dwell exec log entry so it appears in the live stream / exec log
          if (dwell > 0) {
            const dwellStr = dwell < 60 ? dwell + 's' : Math.floor(dwell / 60) + 'm ' + (dwell % 60) + 's';
            const dwellEntry = {
              time: new Date().toISOString(),
              t: new Date().toISOString(),
              action: '⏱ Dwell time recorded',
              detail: 'Link: ' + linkId + ' | Dwell: ' + dwellStr + ' WS:' + ws,
              who: 'visitor',
              tag: '?'
            };
            ctx.waitUntil(writeExecLog(dwellEntry));
          }
        }
      } catch(e) {}
      return new Response('ok', { status: 200, headers: { 'Access-Control-Allow-Origin': '*' } });
    }

    // ── Geo patch endpoint: POST /geo — browser got precise coords, patch them into the log ──
    if (url.pathname === '/geo' && request.method === 'POST') {
      try {
        const body = await request.json();
        const { ws, linkId, logKey, lat, lon, acc } = body;
        if (ws && linkId && logKey && typeof lat === 'number' && typeof lon === 'number') {
          const patch = { geoLat: lat, geoLon: lon, geoAcc: acc || null, geoSrc: 'browser' };
          const patchUrl = `${FIREBASE}/_sc6/workspaces/${encodeURIComponent(ws)}/redirectLogs/${encodeURIComponent(linkId)}/${encodeURIComponent(logKey)}.json`;
          ctx.waitUntil(fetch(patchUrl, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(patch)
          }));
        }
      } catch(e) {}
      return new Response('ok', { status: 200, headers: { 'Access-Control-Allow-Origin': '*' } });
    }

    // ── CORS preflight for admin endpoints ──
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type,X-Admin-Key', 'Access-Control-Max-Age': '86400' } });
    }

    // ── Admin Firebase proxy: POST /admin/fb ──
    // Allows authenticated writes to Firebase from environments that can't reach it directly.
    // Requires X-Admin-Key header matching env.ADMIN_KEY secret.
    // Body: { "path": "_sc6/devPasswords", "method": "PUT", "data": [...] }
    if (url.pathname === '/admin/fb' && request.method === 'POST') {
      const adminKey = request.headers.get('X-Admin-Key');
      if (!env.ADMIN_KEY || !adminKey || adminKey !== env.ADMIN_KEY) {
        return new Response(JSON.stringify({ error: 'Unauthorized' }), { status: 401, headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' } });
      }
      try {
        const body = await request.json();
        const fbPath = body.path;
        const fbMethod = (body.method || 'PUT').toUpperCase();
        if (!fbPath || !['GET','PUT','PATCH','DELETE','POST'].includes(fbMethod)) {
          return new Response(JSON.stringify({ error: 'Invalid path or method' }), { status: 400, headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' } });
        }
        const fbUrl = `${FIREBASE}/${fbPath}.json`;
        const fbOpts = { method: fbMethod, headers: { 'Content-Type': 'application/json' } };
        if (body.data !== undefined && fbMethod !== 'GET' && fbMethod !== 'DELETE') {
          fbOpts.body = JSON.stringify(body.data);
        }
        const fbRes = await fetch(fbUrl, fbOpts);
        const fbData = await fbRes.text();
        return new Response(fbData, { status: fbRes.status, headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' } });
      } catch(e) {
        return new Response(JSON.stringify({ error: e.message }), { status: 500, headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' } });
      }
    }

    // ── Inline video player endpoint ──
    // GET /embed?<v=ytId | vm=vimeoId | tt=tiktokId | file=encodedUrl>&ws=<code>&id=<linkId>[&t=secs]
    // Served inside social inline players (og:video / twitter:player) and openable
    // directly. Plays the video full-bleed and tracks the play (dwell + geo) into the
    // same workspace log as a normal hit. Crawlers scraping og:video are not logged.
    if (url.pathname === '/embed') {
      const ews = url.searchParams.get('ws') || 'void-alpha';
      const eid = url.searchParams.get('id') || '';
      const estart = parseInt(url.searchParams.get('t') || '0', 10) || 0;
      const ua = request.headers.get('User-Agent') || '?';

      // Resolve provider → media to embed
      let prov = null, embedSrc = null, fileSrc = null;
      const pv   = (url.searchParams.get('v')  || '').replace(/[^A-Za-z0-9_-]/g, '');
      const pvm  = (url.searchParams.get('vm') || '').replace(/[^0-9]/g, '');
      const ptt  = (url.searchParams.get('tt') || '').replace(/[^0-9]/g, '');
      const pfile = url.searchParams.get('file') || '';
      if (pv)        { prov = 'yt'; embedSrc = `https://www.youtube-nocookie.com/embed/${pv}?autoplay=1&playsinline=1&rel=0${estart ? ('&start=' + estart) : ''}`; }
      else if (pvm)  { prov = 'vm'; embedSrc = `https://player.vimeo.com/video/${pvm}?autoplay=1&playsinline=1`; }
      else if (ptt)  { prov = 'tt'; embedSrc = `https://www.tiktok.com/embed/v2/${ptt}`; }
      else if (pfile) { try { const fu = new URL(pfile); if (/^https?:$/.test(fu.protocol)) { prov = 'file'; fileSrc = fu.href; } } catch (e) {} }
      if (!prov) return new Response('Not found', { status: 404 });

      let logKey = null;
      if (eid && !isSocialCrawler(ua)) {
        const cf  = request.cf || {};
        const ip  = request.headers.get('CF-Connecting-IP') || '?';
        const isp = cf.asOrganization || '?';
        const vr = await queryVpnApi(ip, env.VPNAPI_KEY);
        const apiVpn = !!(vr && (vr.vpn || vr.proxy || vr.tor || vr.relay));
        const isVpn = apiVpn || detectVpnByKeyword(isp) || isHostingAsn(cf.asn) || cf.country === 'T1';
        const vpnSource = apiVpn ? 'vpnapi' : (isHostingAsn(cf.asn) ? 'asn' : 'keyword');
        const referer = request.headers.get('Referer') || '?';
        const entry = {
          time: new Date().toISOString(),
          ip, country: cf.country || '?', city: cf.city || '?', region: cf.region || '?',
          timezone: cf.timezone || '?', isp, asn: cf.asn ? String(cf.asn) : '?',
          lat: cf.latitude ? String(cf.latitude) : '?', lon: cf.longitude ? String(cf.longitude) : '?',
          isVpn, vpnSource,
          os: getOS(ua), browser: getBrowser(ua), device: getDeviceType(ua),
          model: getDeviceModel(ua) || undefined,
          lang: (request.headers.get('Accept-Language') || '?').split(',')[0],
          referer, refSource: parseReferer(referer), ua,
          linkId: eid, param: prov, playedInline: true, dwell: null
        };
        try {
          const logUrl = `${FIREBASE}/_sc6/workspaces/${encodeURIComponent(ews)}/redirectLogs/${encodeURIComponent(eid)}.json`;
          const r = await fetch(logUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(entry) });
          if (r.ok) { const j = await r.json(); logKey = j && j.name ? j.name : null; }
        } catch (e) {}
        ctx.waitUntil(writeExecLog({
          time: entry.time, t: entry.time,
          action: '▶ Inline video play',
          detail: 'Link: ' + eid
            + (entry.city !== '?' ? ' | ' + entry.city : '')
            + (entry.country !== '?' ? ', ' + entry.country : '')
            + (ip !== '?' ? ' | ' + ip : '')
            + (isVpn ? ' | ⚠ VPN' : '')
            + ' WS:' + ews,
          who: 'visitor', tag: '?',
          ip, country: entry.country, city: entry.city, region: entry.region,
          os: entry.os, browser: entry.browser, device: entry.device, br: entry.browser
        }));
      }

      const pingUrl = `${url.origin}/ping`;
      const player = prov === 'file'
        ? `<video src="${esc(fileSrc)}" controls autoplay playsinline></video>`
        : `<iframe src="${esc(embedSrc)}" allow="autoplay; encrypted-media; picture-in-picture; fullscreen" allowfullscreen></iframe>`;
      const embHtml = `<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>html,body{margin:0;height:100%;background:#000;overflow:hidden}iframe,video{border:0;width:100%;height:100%;display:block;object-fit:contain}</style>
</head><body>
${player}
<script>
var _t=Date.now(),_ws=${JSON.stringify(ews)},_id=${JSON.stringify(eid)},_key=${JSON.stringify(logKey)};
function ping(d){if(!_key)return;try{fetch(${JSON.stringify(pingUrl)},{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ws:_ws,linkId:_id,logKey:_key,dwell:d})});}catch(e){}}
window.addEventListener('pagehide',function(){ping(Math.round((Date.now()-_t)/1000));},{capture:true});
window.addEventListener('beforeunload',function(){ping(Math.round((Date.now()-_t)/1000));});
</script>
</body></html>`;
      return new Response(embHtml, { status: 200, headers: { 'Content-Type': 'text/html;charset=utf-8', 'Cache-Control': 'no-store' } });
    }

    if (url.pathname !== '/r') {
      return new Response('Not found', { status: 404 });
    }

    // Find link ID or alias from param
    let linkId = null, param = null;
    for (const p of PARAMS) {
      const v = url.searchParams.get(p);
      if (v) { linkId = v; param = p; break; }
    }
    const ws = url.searchParams.get('ws') || 'void-alpha';

    if (!linkId) return new Response('Not found', { status: 404 });

    // ── Alias resolution ──
    let resolvedId = linkId;
    try {
      const directRes = await fetch(`${FIREBASE}/_sc6/workspaces/${encodeURIComponent(ws)}/redirectLinks/${encodeURIComponent(linkId)}.json`);
      const directData = directRes.ok ? await directRes.json() : null;
      if (!directData || !directData.target) {
        const aliasRes = await fetch(`${FIREBASE}/_sc6/workspaces/${encodeURIComponent(ws)}/redirectAliases/${encodeURIComponent(linkId)}.json`);
        const aliasData = aliasRes.ok ? await aliasRes.json() : null;
        if (aliasData && typeof aliasData === 'string') resolvedId = aliasData;
      }
    } catch(e) {}

    // Fetch redirect target + link metadata
    let target = null;
    let linkData = null;
    try {
      const res = await fetch(`${FIREBASE}/_sc6/workspaces/${encodeURIComponent(ws)}/redirectLinks/${encodeURIComponent(resolvedId)}.json`);
      linkData = res.ok ? await res.json() : null;
      target = linkData && linkData.target ? linkData.target : null;
    } catch(e) {}

    if (!target) return new Response('Link expired', { status: 410 });

    // ── Link expiry + click-limit (operator-set, checked server-side so it can't be bypassed) ──
    if (linkData.expiresAt) {
      const expTs = Date.parse(linkData.expiresAt);
      if (!isNaN(expTs) && Date.now() > expTs) {
        return new Response(linkGoneHtml('This link has expired.'), { status: 410, headers: { 'Content-Type': 'text/html;charset=utf-8', 'Cache-Control': 'no-store' } });
      }
    }
    if (linkData.maxClicks && linkData.maxClicks > 0 && (linkData.clickCount || 0) >= linkData.maxClicks) {
      return new Response(linkGoneHtml('This link has reached its click limit.'), { status: 410, headers: { 'Content-Type': 'text/html;charset=utf-8', 'Cache-Control': 'no-store' } });
    }

    // ── Video link compatibility ──
    // If the target is a video (YouTube, Vimeo, TikTok, or a direct video file) AND
    // this request is a social / link-preview crawler, serve a rich video card
    // (title + thumbnail + inline player) so the converted link unfurls and plays
    // like the original. Real visitors fall through to the tracking bridge below.
    const uaForCard = request.headers.get('User-Agent') || '?';
    const vinfo = parseVideo(target);
    if (vinfo && isSocialCrawler(uaForCard)) {
      const meta = await videoMeta(vinfo);  // may resolve a missing TikTok id
      const siteName = meta.site || 'Video';
      const base = `${url.origin}/embed`;
      const tail = `&ws=${encodeURIComponent(ws)}&id=${encodeURIComponent(resolvedId)}`;
      let embedUrl = null;
      if (vinfo.kind === 'yt')                      embedUrl = `${base}?v=${encodeURIComponent(vinfo.id)}${vinfo.start ? ('&t=' + vinfo.start) : ''}${tail}`;
      else if (vinfo.kind === 'vm')                 embedUrl = `${base}?vm=${encodeURIComponent(vinfo.id)}${tail}`;
      else if (vinfo.kind === 'tt' && vinfo.id)     embedUrl = `${base}?tt=${encodeURIComponent(vinfo.id)}${tail}`;
      else if (vinfo.kind === 'file')               embedUrl = `${base}?file=${encodeURIComponent(vinfo.url)}${tail}`;

      const crawler = (uaForCard.match(/facebookexternalhit|Twitterbot|TelegramBot|WhatsApp|Discordbot|Slackbot|LinkedInBot|Pinterest|redditbot|Googlebot|bingbot|Applebot|SkypeUriPreview|Snapchat|Viber|Mastodon/i) || ['crawler'])[0];
      ctx.waitUntil(writeExecLog({
        time: new Date().toISOString(), t: new Date().toISOString(),
        action: '🔗 Link preview generated',
        detail: 'Video card (' + siteName + ') served to ' + crawler + ' | Link: ' + resolvedId + ' WS:' + ws,
        who: 'crawler', tag: '?'
      }));

      const title = esc(meta.title);
      const desc  = esc(meta.author ? (meta.author + ' · ' + siteName) : siteName);
      const emb   = embedUrl ? esc(embedUrl) : '';
      // og:video — a direct file points straight at the file (native playback on
      // Discord/Telegram); hosted providers point at our /embed html player.
      const fileType = vinfo.kind === 'file' ? (vinfo.ext === 'mov' ? 'video/quicktime' : (vinfo.ext === 'm4v' ? 'video/mp4' : 'video/' + vinfo.ext)) : null;
      const ogVideo = vinfo.kind === 'file'
        ? `<meta property="og:video" content="${esc(vinfo.url)}">
<meta property="og:video:url" content="${esc(vinfo.url)}">
<meta property="og:video:secure_url" content="${esc(vinfo.url)}">
<meta property="og:video:type" content="${fileType}">
<meta property="og:video:width" content="1280">
<meta property="og:video:height" content="720">`
        : (emb ? `<meta property="og:video" content="${emb}">
<meta property="og:video:url" content="${emb}">
<meta property="og:video:secure_url" content="${emb}">
<meta property="og:video:type" content="text/html">
<meta property="og:video:width" content="1280">
<meta property="og:video:height" content="720">` : '');
      const ogImg = meta.thumb ? `<meta property="og:image" content="${esc(meta.thumb)}">
<meta name="twitter:image" content="${esc(meta.thumb)}">` : '';
      const twPlayer = emb
        ? `<meta name="twitter:card" content="player">
<meta name="twitter:player" content="${emb}">
<meta name="twitter:player:width" content="1280">
<meta name="twitter:player:height" content="720">`
        : `<meta name="twitter:card" content="summary_large_image">`;
      const card = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title}</title>
<meta property="og:type" content="video.other">
<meta property="og:site_name" content="${esc(siteName)}">
<meta property="og:title" content="${title}">
<meta property="og:description" content="${desc}">
${ogImg}
${ogVideo}
<meta name="twitter:title" content="${title}">
<meta name="twitter:description" content="${desc}">
${twPlayer}
</head><body style="margin:0;background:#000">
<a href="${emb || esc(target)}" style="color:#fff">${title}</a>
</body></html>`;
      return new Response(card, { status: 200, headers: { 'Content-Type': 'text/html;charset=utf-8', 'Cache-Control': 'public, max-age=300' } });
    }

    // Gather visitor info — geo from request.cf, rest from headers
    const cf        = request.cf || {};
    const ip        = request.headers.get('CF-Connecting-IP') || '?';

    // ── Per-link network ban (checked FIRST, before anything is logged) ──
    // Operator can block a network (keyed by its public IP) from using one
    // specific link, from Network bans — forever, or for a set duration
    // (banned.until, an epoch-ms timestamp). Checked server-side here so it
    // can't be bypassed from the client, and checked before any other work
    // (rate-flagging, geo lookups, VPN check) so a banned visitor never gets
    // logged and is turned away fast.
    //
    // Two defensive fixes after the ban not actually blocking anyone in
    // practice: (1) a 900ms budget was tight enough for an ordinary
    // Firebase-latency blip to abort the fetch and silently fail OPEN (the
    // catch below used to swallow it with zero trace, so a visitor would
    // just sail through and get logged like normal — exactly what was
    // reported). Loosened to 1400ms, still well inside "under a second and
    // a half". (2) Some networks present the same address two different
    // ways (e.g. an IPv4-mapped IPv6 form, "::ffff:1.2.3.4", vs the plain
    // IPv4 that got banned) — _normIp collapses that so a stored ban still
    // matches. When the lookup itself fails, that failure is now written to
    // the exec log (visible in the Live Feed) instead of disappearing, so a
    // repeat of this exact bug shows up as a concrete, chaseable entry
    // instead of just "nothing happened".
    if (ip !== '?') {
      const ipKey = _normIp(ip).replace(/[.:]/g, '_');
      try {
        const banRes = await fetch(`${FIREBASE}/_sc6/workspaces/${encodeURIComponent(ws)}/linkBans/${encodeURIComponent(resolvedId)}/${ipKey}.json`, { signal: AbortSignal.timeout(1400) });
        const banned = banRes.ok ? await banRes.json() : null;
        if (banned && (!banned.until || banned.until > Date.now())) {
          const banAttemptDetail = '🚫 Banned network tried a blocked link — Link: ' + resolvedId + ' | WS: ' + ws + ' | IP: ' + ip + ' | ' + (cf.city || '?') + ', ' + (cf.country || '?') + ' | ISP: ' + (cf.asOrganization || '?');
          fireServerAlert('banned_ip_link_attempt', banAttemptDetail, ctx);
          fireServerWebhooks('banned_ip_link_attempt', banAttemptDetail, { ip, linkId: resolvedId, ws, city: cf.city || '?', country: cf.country || '?' }, ctx);
          return new Response('This link is no longer available on your network.', { status: 403, headers: { 'Cache-Control': 'no-store' } });
        }
      } catch (e) {
        // Ban lookup failing (timeout/offline) shouldn't break ordinary redirects,
        // but it should no longer vanish without a trace — log it so a repeat of
        // this exact failure mode is visible and chaseable instead of silent.
        ctx.waitUntil(writeExecLog({
          time: new Date().toISOString(), t: new Date().toISOString(),
          action: '⚠️ Link ban check failed — treated as not banned',
          detail: 'Link: ' + resolvedId + ' | WS: ' + ws + ' | IP: ' + ip + ' | ' + String((e && e.message) || e),
          who: 'system', tag: '?'
        }));
      }
    }

    // ── Rate-based auto-flagging ──
    // Tracks hits per IP (across all links/workspaces) in a sliding window and
    // auto-flags — never auto-bans — an IP that bursts past the operator-set
    // threshold, so it shows up for manual review in Network bans. Best-effort
    // (read-then-write, no transaction) — an occasional race under-counts by
    // one, which is fine for a soft heuristic. Never blocks the actual hit.
    if (ip !== '?') {
      const ipKeyRate = ip.replace(/[.:]/g, '_');
      try {
        const settRes = await fetch(`${FIREBASE}/_sc6/rateFlagSettings.json`, { signal: AbortSignal.timeout(1200) });
        const sett = settRes.ok ? await settRes.json() : null;
        if (sett && sett.enabled) {
          const threshold = Math.max(2, sett.threshold || 8);
          const windowMs = Math.max(1, sett.windowSeconds || 10) * 1000;
          const rtUrl = `${FIREBASE}/_sc6/rateTrack/${ipKeyRate}.json`;
          const rtRes = await fetch(rtUrl, { signal: AbortSignal.timeout(1200) });
          const rt = rtRes.ok ? await rtRes.json() : null;
          const now = Date.now();
          let count = 1, windowStart = now;
          if (rt && rt.windowStart && (now - rt.windowStart) < windowMs) {
            count = (rt.count || 0) + 1;
            windowStart = rt.windowStart;
          }
          ctx.waitUntil(fetch(rtUrl, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ count, windowStart, lastSeen: now }) }).catch(() => {}));
          if (count === threshold) {
            // Crossed the threshold on this hit — flag it once (not on every subsequent hit this window).
            const flagUrl = `${FIREBASE}/_sc6/flaggedIPs/${ipKeyRate}.json`;
            const flagDetail = '⚡ Bursty IP auto-flagged — IP: ' + ip + ' | ' + count + ' hits in ' + Math.round(windowMs / 1000) + 's | ' + (cf.city || '?') + ', ' + (cf.country || '?') + ' | ISP: ' + (cf.asOrganization || '?') + ' | Link: ' + resolvedId + ' WS:' + ws;
            ctx.waitUntil(fetch(flagUrl, {
              method: 'PUT', headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ ip, count, windowSeconds: Math.round(windowMs / 1000), flaggedAt: now, linkId: resolvedId, ws, city: cf.city || '?', country: cf.country || '?', isp: cf.asOrganization || '?' })
            }).catch(() => {}));
            fireServerAlert('bursty_ip_flagged', flagDetail, ctx);
            fireServerWebhooks('bursty_ip_flagged', flagDetail, { ip, count, windowSeconds: Math.round(windowMs / 1000), linkId: resolvedId, ws }, ctx);
            ctx.waitUntil(writeExecLog({ time: new Date(now).toISOString(), t: new Date(now).toISOString(), action: '⚡ Bursty IP auto-flagged', detail: flagDetail, who: 'visitor', tag: '?' }));
          }
        }
      } catch (e) { /* rate-tracking failures shouldn't break ordinary redirects */ }
    }

    let   country   = cf.country || '?';
    let   city      = cf.city || '?';
    let   region    = cf.region || '?';
    const timezone  = cf.timezone || '?';
    const asn       = cf.asn ? String(cf.asn) : '?';
    const isp       = cf.asOrganization || '?';
    let   lat       = cf.latitude ? String(cf.latitude) : '?';
    let   lon       = cf.longitude ? String(cf.longitude) : '?';

    // ── Per-link pinned location (highest priority) ──
    // Operator pins a city/country when creating the link — no IP guessing needed
    let locationPinned = false;
    if (linkData && linkData.fixedCity) {
      city = linkData.fixedCity;
      if (linkData.fixedCountry) country = linkData.fixedCountry;
      if (linkData.fixedRegion) region = linkData.fixedRegion;
      if (linkData.fixedLat) lat = String(linkData.fixedLat);
      if (linkData.fixedLon) lon = String(linkData.fixedLon);
      locationPinned = true;
    }

    // ── IP location override (fallback if no pinned location) ──
    if (!locationPinned) {
      try {
        const ovRes = await fetch(`${FIREBASE}/_sc6/ipOverrides.json`, { signal: AbortSignal.timeout(2000) });
        if (ovRes.ok) {
          const overrides = await ovRes.json();
          if (overrides && ip !== '?') {
            for (const k of Object.keys(overrides)) {
              const o = overrides[k];
              if (o && o.prefix && ip.startsWith(o.prefix)) {
                if (o.city) city = o.city;
                if (o.region) region = o.region;
                if (o.country) country = o.country;
                if (o.lat) lat = String(o.lat);
                if (o.lon) lon = String(o.lon);
                break;
              }
            }
          }
        }
      } catch(e) { /* override fetch failed — use CF geo as fallback */ }
    }

    // ── Region/city fallback (Cloudflare's cf.region is only populated for a
    //    subset of countries and is frequently blank — this fills the gap) ──
    if (!locationPinned && ip !== '?' && (region === '?' || region === '' || city === '?' || city === '')) {
      try {
        const fbGeo = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, { signal: AbortSignal.timeout(2000) });
        if (fbGeo.ok) {
          const g = await fbGeo.json();
          if (g && g.success !== false) {
            if ((region === '?' || region === '') && g.region) region = g.region;
            if ((city === '?' || city === '') && g.city) city = g.city;
            if ((country === '?' || country === '') && g.country_code) country = g.country_code;
            if ((lat === '?' || lat === '') && g.latitude) lat = String(g.latitude);
            if ((lon === '?' || lon === '') && g.longitude) lon = String(g.longitude);
          }
        }
      } catch(e) { /* fallback geo lookup failed — keep whatever CF/overrides gave us */ }
    }

    const ua        = request.headers.get('User-Agent') || '?';
    const lang      = (request.headers.get('Accept-Language') || '?').split(',')[0];
    const referer   = request.headers.get('Referer') || '?';
    const refSource = parseReferer(referer);

    // ── VPN detection ──
    // Every signal counts. A "clean" answer from vpnapi.io no longer skips the name
    // and network-number checks, which is why a real VPN used to slip straight through.
    const vpnApiResult = await queryVpnApi(ip, env.VPNAPI_KEY);
    const apiVpn = !!(vpnApiResult && (vpnApiResult.vpn || vpnApiResult.proxy || vpnApiResult.tor || vpnApiResult.relay));
    const isVpn = apiVpn || detectVpnByKeyword(isp) || isHostingAsn(asn) || country === 'T1';
    const vpnSource = apiVpn ? 'vpnapi' : (isHostingAsn(asn) ? 'asn' : 'keyword');

    // ── Geofencing check ──
    let geoBlocked = false;
    try {
      const geoRes = await fetch(`${FIREBASE}/_sc6/geofence.json`);
      const geoData = geoRes.ok ? await geoRes.json() : null;
      if (geoData && country !== '?') {
        // Support old format (plain array = allowlist) and new format {mode, countries}
        if (Array.isArray(geoData)) {
          // Legacy: plain array = allowlist
          if (geoData.length > 0 && !geoData.includes(country)) geoBlocked = true;
        } else if (geoData && typeof geoData === 'object') {
          const mode = geoData.mode || 'block';
          const list = Array.isArray(geoData.countries) ? geoData.countries : [];
          if (list.length > 0) {
            if (mode === 'allow' && !list.includes(country)) geoBlocked = true;
            if (mode === 'block' && list.includes(country)) geoBlocked = true;
          }
        }
      }
    } catch(e) {}

    if (geoBlocked) {
      // Log a redacted entry — country only, no IP/ISP/city/device info stored
      const geoEntry = {
        time: new Date().toISOString(),
        country,
        geoBlocked: true,
        linkId: resolvedId, param,
        _redacted: 'Visitor info hidden — geo-fenced by operator'
      };
      ctx.waitUntil(writeLog(ws, resolvedId, geoEntry));
      const geoExecEntry = {
        time: geoEntry.time,
        t: geoEntry.time,
        action: '🌍 Geo-blocked redirect hit',
        detail: 'Country: ' + country + ' — geo-fenced by operator, info not shown | Link: ' + resolvedId + ' WS:' + ws,
        who: 'visitor',
        tag: '?',
        country,
        geoBlocked: true,
        _redacted: true
      };
      ctx.waitUntil(writeExecLog(geoExecEntry));
      const bannedHtml = `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Access Restricted</title><style>*{margin:0;padding:0;box-sizing:border-box}body{background:#04040a;color:#ccc;font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:24px}.box{text-align:center;max-width:380px}.icon{font-size:2.8rem;margin-bottom:16px}.title{font-size:1.1rem;font-weight:700;color:#ff3333;margin-bottom:10px;letter-spacing:.04em}.msg{font-size:.82rem;color:#666;line-height:1.6}</style></head><body><div class="box"><div class="icon">🌍</div><div class="title">Access Restricted</div><div class="msg">This link is not available in your country (${country}).</div></div></body></html>`;
      return new Response(bannedHtml, { status: 403, headers: { 'Content-Type': 'text/html;charset=utf-8' } });
    }

    if (isVpn) {
      const vpnEntry = {
        time: new Date().toISOString(),
        ip, country, city, region, timezone, isp, asn,
        lat, lon, isVpn: true, vpnBlocked: true, vpnSource,
        os: getOS(ua), browser: getBrowser(ua), device: getDeviceType(ua),
        model: getDeviceModel(ua) || undefined,
        lang, referer, refSource, ua, linkId: resolvedId, param,
        originalParam: linkId !== resolvedId ? linkId : undefined,
      };
      ctx.waitUntil(writeLog(ws, resolvedId, vpnEntry));
      // Also write to exec log so VPN blocks appear in live stream and exec log
      const vpnExecEntry = {
        time: vpnEntry.time,
        t: vpnEntry.time,
        action: '🚫 VPN blocked redirect hit',
        detail: 'Link: ' + resolvedId
          + (city !== '?' ? ' | ' + city : '')
          + (country !== '?' ? ', ' + country : '')
          + (ip !== '?' ? ' | ' + ip : '')
          + ' | ISP: ' + (isp !== '?' ? isp : 'unknown')
          + ' [' + vpnSource + ']'
          + ' WS:' + ws,
        who: 'visitor',
        tag: '?',
        ip, country, city, region,
        os: getOS(ua), browser: getBrowser(ua), device: getDeviceType(ua),
        br: getBrowser(ua)
      };
      ctx.waitUntil(writeExecLog(vpnExecEntry));
      const ref = `ERR_PROXY_${Date.now().toString(36).toUpperCase()}`;
      const vpnHtml = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Network Error — Connection Could Not Be Established</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:#f5f5f7;color:#1d1d1f;font-family:-apple-system,BlinkMacSystemFont,'Helvetica Neue',Arial,sans-serif;min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:32px 20px}
.wrap{max-width:480px;width:100%}
.code{font-size:.7rem;font-weight:600;letter-spacing:.12em;color:#86868b;text-transform:uppercase;margin-bottom:18px}
h1{font-size:1.45rem;font-weight:700;color:#1d1d1f;margin-bottom:10px;line-height:1.3}
.sub{font-size:.9rem;color:#515154;line-height:1.65;margin-bottom:24px}
.box{background:#fff;border:1px solid #d2d2d7;border-radius:12px;padding:16px 18px;margin-bottom:24px;font-size:.8rem;color:#515154;line-height:2}
.box b{color:#1d1d1f;font-weight:600}
.box .lbl{display:inline-block;width:72px;color:#86868b}
.actions{display:flex;gap:10px}
button{flex:1;padding:11px 16px;border-radius:8px;border:1px solid #d2d2d7;font-size:.88rem;font-weight:500;cursor:pointer;background:#fff;color:#1d1d1f;transition:background .12s}
button.primary{background:#1d1d1f;color:#fff;border-color:#1d1d1f}
button:active{opacity:.8}
.hint{margin-top:20px;font-size:.72rem;color:#86868b;line-height:1.6}
@media(prefers-color-scheme:dark){body{background:#111;color:#f5f5f7}.box{background:#1c1c1e;border-color:#3a3a3c}.box b{color:#f5f5f7}.box .lbl{color:#636366}h1{color:#f5f5f7}.sub{color:#aeaeb2}.hint{color:#636366}button{background:#2c2c2e;color:#f5f5f7;border-color:#3a3a3c}button.primary{background:#f5f5f7;color:#111;border-color:#f5f5f7}}
</style>
</head><body>
<div class="wrap">
  <div class="code">Network error &nbsp;·&nbsp; ${ref}</div>
  <h1>Your connection could not be verified</h1>
  <p class="sub">This link requires a direct connection. Your network is being routed through an intermediary server, which is not permitted.</p>
  <div class="box">
    <div><span class="lbl">Network</span> <b>${isp !== '?' ? isp : 'Unknown'}</b></div>
    <div><span class="lbl">Location</span> <b>${city !== '?' ? city + ', ' : ''}${country !== '?' ? country : 'Unknown'}</b></div>
    <div><span class="lbl">Address</span> <b>${ip}</b></div>
  </div>
  <div class="actions">
    <button onclick="location.reload()">Try Again</button>
    <button class="primary" onclick="history.back()">Go Back</button>
  </div>
  <p class="hint">If you are connected to a VPN, proxy, or private relay, disable it and try again. This error may also appear on some corporate or school networks.</p>
</div>
</body></html>`;
      return new Response(vpnHtml, {
        status: 200,
        headers: {
          'Content-Type': 'text/html;charset=utf-8',
          'Cache-Control': 'no-store, no-cache, must-revalidate',
          'Pragma': 'no-cache'
        }
      });
    }

    const entry = {
      time: new Date().toISOString(),
      ip, country, city, region, timezone, isp, asn,
      lat, lon, isVpn, vpnSource,
      os: getOS(ua), browser: getBrowser(ua), device: getDeviceType(ua),
      model: getDeviceModel(ua) || undefined,
      lang, referer, refSource, ua, linkId: resolvedId, param,
      originalParam: linkId !== resolvedId ? linkId : undefined,
      dwell: null  // filled in later via /ping
    };

    const execEntry = {
      time: entry.time,
      t: entry.time,
      action: 'Visitor hit redirect link',
      detail: 'Link: ' + resolvedId + ' → ' + target.slice(0, 50)
        + (city !== '?' ? ' | ' + city : '')
        + (country !== '?' ? ', ' + country : '')
        + (ip !== '?' ? ' | ' + ip : '')
        + (isVpn ? ' | ⚠ VPN' : '')
        + (refSource ? ' | from: ' + refSource : '')
        + ' WS:' + ws,
      who: 'visitor',
      tag: '?',
      ip, country, city, region,
      os: entry.os, browser: entry.browser, device: entry.device,
      br: entry.browser
    };

    // Write log first to get the Firebase push key back for dwell pinging
    let logKey = null;
    try {
      const logUrl = `${FIREBASE}/_sc6/workspaces/${encodeURIComponent(ws)}/redirectLogs/${encodeURIComponent(resolvedId)}.json`;
      const r = await fetch(logUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(entry)
      });
      if (r.ok) {
        const j = await r.json();
        logKey = j && j.name ? j.name : null;
      }
    } catch(e) {}

    ctx.waitUntil(writeExecLog(execEntry));

    // ── Redirect-hit alert + webhook (opt-in — off by default, since this fires
    // on every single hit and can be noisy on a busy link; the operator has to
    // explicitly subscribe a rule to 'redirect_hit' for it to do anything). ──
    {
      const hitDetail = '➡️ Redirect hit — Link: ' + resolvedId + ' | WS: ' + ws + ' | IP: ' + ip + ' | ' + city + ', ' + country + ' | ' + (entry.device || '?') + '/' + (entry.os || '?') + '/' + (entry.browser || '?');
      fireServerAlert('redirect_hit', hitDetail, ctx);
      fireServerWebhooks('redirect_hit', hitDetail, {
        ip, country, city, region, linkId: resolvedId, ws,
        os: entry.os, browser: entry.browser, device: entry.device,
        referer: entry.referer, refSource: entry.refSource, param: entry.param,
        time: entry.time
      }, ctx);
    }

    // ── Click-limit counter ──
    // Best-effort increment (read-then-write; a race can under-count by one under
    // heavy concurrent load, which is fine for an operator-set soft limit).
    if (linkData.maxClicks && linkData.maxClicks > 0) {
      ctx.waitUntil((async () => {
        try {
          const countUrl = `${FIREBASE}/_sc6/workspaces/${encodeURIComponent(ws)}/redirectLinks/${encodeURIComponent(resolvedId)}/clickCount.json`;
          const cRes = await fetch(countUrl);
          const cur = cRes.ok ? (await cRes.json()) || 0 : 0;
          await fetch(countUrl, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(cur + 1) });
        } catch (e) {}
      })());
    }

    // ── Media-player / URL-resolver compatibility ──
    // Players that turn a URL into a stream (yt-dlp-based resolvers, direct media
    // players, etc.) don't run JavaScript, so they can't follow the HTML bridge
    // below. For those clients send a real HTTP 302 to the target — the hit is
    // already logged above, so tracking still works; we just skip the dwell/geo
    // pings (a media player has no page to measure dwell on). Interactive browsers
    // (Accept: text/html) still get the full bridge.
    const acceptsHtml = (request.headers.get('Accept') || '').includes('text/html');
    const isMediaClient = !acceptsHtml ||
      /yt-dlp|youtube-dl|\bVLC\b|Lavf|FFmpeg|AVPro|UnityPlayer|ExoPlayer|Stagefright|libmpv|\bmpv\b|GStreamer|AppleCoreMedia|NSPlayer|MediaPlayer/i.test(ua);
    if (isMediaClient) {
      return new Response(null, { status: 302, headers: { 'Location': target, 'Cache-Control': 'no-store' } });
    }

    // Serve an HTML bridge page that records dwell time then redirects.
    // - Attach pagehide/beforeunload listeners FIRST so they're wired before navigation starts
    // - location.replace() inline in <script> is a top-level navigation — browsers allow it
    //   without a user gesture (it's not a popup); no setTimeout needed or wanted
    // - A noscript meta-refresh fallback handles the rare JS-disabled case
    const pingUrl = `${url.origin}/ping`;
    const geoUrl = `${url.origin}/geo`;
    const html = `<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<noscript><meta http-equiv="refresh" content="2;url=${target.replace(/"/g,'&quot;')}"></noscript>
<style>body{margin:0;background:#000}</style>
</head><body>
<script>
var _t=Date.now();
var _ws=${JSON.stringify(ws)};
var _id=${JSON.stringify(resolvedId)};
var _key=${JSON.stringify(logKey)};
var _target=${JSON.stringify(target)};
var _gone=false;
function go(){if(_gone)return;_gone=true;location.replace(_target);}
function ping(dwell){
  if(!_key)return;
  try{fetch(${JSON.stringify(pingUrl)},{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({ws:_ws,linkId:_id,logKey:_key,dwell:dwell})});}catch(e){}
}
window.addEventListener('pagehide',function(){ping(Math.round((Date.now()-_t)/1000));},{capture:true});
window.addEventListener('beforeunload',function(){ping(Math.round((Date.now()-_t)/1000));});
// Try browser geolocation ONLY if already permitted (no popup ever)
function tryGeo(){
  var timer=setTimeout(go,2000);
  navigator.geolocation.getCurrentPosition(function(pos){
    clearTimeout(timer);
    try{fetch(${JSON.stringify(geoUrl)},{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({ws:_ws,linkId:_id,logKey:_key,lat:pos.coords.latitude,lon:pos.coords.longitude,acc:Math.round(pos.coords.accuracy)})});}catch(e){}
    go();
  },function(){clearTimeout(timer);go();},{timeout:1800,maximumAge:30000,enableHighAccuracy:false});
}
if(navigator.geolocation&&_key&&navigator.permissions){
  navigator.permissions.query({name:'geolocation'}).then(function(p){
    if(p.state==='granted')tryGeo();else go();
  }).catch(function(){go();});
}else{go();}
</script>
</body></html>`;

    return new Response(html, {
      status: 200,
      headers: { 'Content-Type': 'text/html;charset=utf-8', 'Cache-Control': 'no-store' }
    });
  }
};
