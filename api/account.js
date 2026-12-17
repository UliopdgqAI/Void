// Vercel Serverless Function: Hardened Persistent Cloud Accounts + Anti-Cheat (Upstash Redis)
// Features: Per-account secret authToken, anti-tamper delta validation, SVG/XSS sanitization, rate limiting.
import crypto from 'node:crypto';

const REDIS_URL =
  process.env.KV_REST_API_URL ||
  process.env.UPSTASH_REDIS_REST_API_URL ||
  '';
const REDIS_TOKEN =
  process.env.KV_REST_API_TOKEN ||
  process.env.UPSTASH_REDIS_REST_API_TOKEN ||
  '';

const ACCOUNTS_HASH_KEY = 'voidcase:accounts:hash:v1';
const COSMETICS_HASH_KEY = 'voidcase:cosmetics:hash:v1';
const SYNCCODES_HASH_KEY = 'voidcase:synccodes:hash:v1';
const TOKENS_HASH_KEY = 'voidcase:acctokens:hash:v2';
const PARTNERS_SET_KEY = 'voidcase:partners:set:v1';
const VERIFIED_SET_KEY = 'voidcase:verified:set:v1';
const BANNED_ACC_HASH = 'voidcase:banned_acc:hash:v1';
const RATELIMIT_PREFIX = 'voidcase:rl:acc:';
const BAN_IP_PREFIX = 'voidcase:ban:v5:ip:';
const STRIKE_IP_PREFIX = 'voidcase:strikes:v5:ip:';
const RL_IP10_PREFIX = 'voidcase:rl:ip10:';
const RL_IP60_PREFIX = 'voidcase:rl:ip60:';
const BANLOG_KEY = 'voidcase:sec:banlog:v1';

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  const raw = req.headers['x-real-ip'] || (typeof fwd === 'string' ? fwd.split(',')[0] : '') || (req.socket && req.socket.remoteAddress) || 'unknown';
  return String(raw).trim().replace(/[^0-9a-fA-F.:]/g, '').slice(0, 48) || 'unknown';
}

async function recordIpStrike(ip, reason, weight = 1, banSeconds = 3600) {
  if (!ip || ip === 'unknown') return false;
  try {
    const skey = STRIKE_IP_PREFIX + ip;
    const total = await redisCmd(['INCRBY', skey, String(weight)]);
    if (Number(total) <= weight) {
      await redisCmd(['EXPIRE', skey, '3600']);
    }
    if (Number(total) >= 3) {
      await redisCmd(['SET', BAN_IP_PREFIX + ip, cleanStr(reason, 80) || 'Suspicious activity', 'EX', String(banSeconds)]);
      await redisCmd(['LPUSH', BANLOG_KEY, JSON.stringify({ ip, reason: cleanStr(reason, 80), ts: Date.now(), ttl: banSeconds })]);
      await redisCmd(['LTRIM', BANLOG_KEY, '0', '99']);
      return true;
    }
  } catch {}
  return false;
}

async function ipFirewallPrecheck(req, res) {
  const ip = getClientIp(req);
  if (ip === 'unknown') return ip;

  // 1. Reject oversized payloads before parsing
  const clen = Number(req.headers['content-length'] || 0);
  if (clen > 4200000) {
    res.status(413).json({ ok: false, error: 'Файл слишком большой (лимит 2 МБ)' });
    return null;
  }

  // 2. Block known exploit scanners & empty-UA automated POST floods
  const ua = String(req.headers['user-agent'] || '').toLowerCase();
  if (/(sqlmap|nikto|nuclei|masscan|zgrab|nmap|dirbuster|gobuster|wpscan)/.test(ua) || (req.method === 'POST' && ua.length < 6)) {
    await recordIpStrike(ip, 'Automated scanner/bot request', 3, 14400);
    res.status(403).json({ ok: false, blocked: true, error: 'Запрос заблокирован защитой' });
    return null;
  }

  // 3. Instant IP ban check
  try {
    const bannedReason = await redisCmd(['GET', BAN_IP_PREFIX + ip]);
    if (bannedReason) {
      res.setHeader('Retry-After', '3600');
      res.status(403).json({ ok: false, blocked: true, error: 'Ваш IP временно заблокирован за подозрительную активность' });
      return null;
    }

    // 4. Sliding-burst IP rate limits (10s burst & 60s sustained)
    const c10 = await redisCmd(['INCR', RL_IP10_PREFIX + ip]);
    if (Number(c10) === 1) await redisCmd(['EXPIRE', RL_IP10_PREFIX + ip, '10']);
    if (Number(c10) > 450) {
      await recordIpStrike(ip, 'DDoS burst flood (>450 req/10s)', 3, 600);
      res.setHeader('Retry-After', '7200');
      res.status(429).json({ ok: false, blocked: true, error: 'IP заблокирован за DDoS-флуд' });
      return null;
    }
    if (Number(c10) > 260) {
      await recordIpStrike(ip, 'High burst rate (>260 req/10s)', 1, 600);
      res.setHeader('Retry-After', '15');
      res.status(429).json({ ok: false, error: 'Слишком много запросов с вашего IP' });
      return null;
    }

    const c60 = await redisCmd(['INCR', RL_IP60_PREFIX + ip]);
    if (Number(c60) === 1) await redisCmd(['EXPIRE', RL_IP60_PREFIX + ip, '60']);
    if (Number(c60) > 1200) {
      await recordIpStrike(ip, 'Sustained DDoS flood (>1200 req/min)', 2, 600);
      res.setHeader('Retry-After', '60');
      res.status(429).json({ ok: false, error: 'Превышен лимит запросов' });
      return null;
    }
  } catch {}

  return ip;
}

const MAX_SINGLE_SKIN_PRICE = 25000000000;
const MAX_BALANCE = 250000000000;
const REFILL_AMOUNT = 7500;
const REFILL_COOLDOWN_MS = 10 * 60 * 1000;

async function redisCmd(commandArray) {
  const res = await fetch(REDIS_URL, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${REDIS_TOKEN}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(commandArray)
  });
  if (!res.ok) {
    const txt = await res.text().catch(() => '');
    throw new Error(`Redis HTTP ${res.status}: ${txt.slice(0, 160)}`);
  }
  const data = await res.json();
  if (data.error) throw new Error(data.error);
  return data.result;
}

function cleanStr(v, maxLen) {
  return String(v || '').replace(/[<>'"`]/g, '').trim().slice(0, maxLen);
}

function cleanSyncCode(raw) {
  return String(raw || '').toUpperCase().replace(/[^A-Z0-9-]/g, '').slice(0, 20);
}

function safeAvatar(raw) {
  let avatar = typeof raw === 'string' ? raw.trim() : '';
  if (!avatar || avatar.length > 2900000) return '';
  if (/^\/api\/leaderboard\?type=media&id=[a-zA-Z0-9_-]{8,64}$/.test(avatar)) return avatar;
  const low = avatar.toLowerCase();
  // Block SVG XSS vectors (<script>, onload, onerror, javascript:, foreignObject)
  if (
    low.includes('<script') ||
    low.includes('javascript:') ||
    low.includes('onerror') ||
    low.includes('onload') ||
    low.includes('foreignobject') ||
    low.includes('onclick')
  ) {
    return '';
  }
  if (
    !(avatar.startsWith('data:image/webp;base64,') ||
      avatar.startsWith('data:image/png;base64,') ||
      avatar.startsWith('data:image/jpeg;base64,') ||
      avatar.startsWith('data:image/gif;base64,') ||
      avatar.startsWith('data:image/svg+xml;utf8,'))
  ) {
    return '';
  }
  return avatar;
}


function safeBanner(raw) {
  const s = typeof raw === 'string' ? raw.trim() : '';
  if (!s || s.length > 2900000) return '';
  if (/^\/api\/leaderboard\?type=media&id=[a-zA-Z0-9_-]{8,64}$/.test(s)) return s;
  if (/^preset:[a-z0-9_-]{1,32}$/i.test(s)) return s;
  if (/^https:\/\/media\.giphy\.com\/media\/[a-zA-Z0-9_-]{4,40}\/giphy[a-z0-9_-]*\.gif$/i.test(s)) return s;
  const low = s.toLowerCase();
  if (low.includes('<script') || low.includes('javascript:') || low.includes('onerror') || low.includes('onload')) return '';
  if (s.startsWith('data:image/gif;base64,') || s.startsWith('data:image/webp;base64,') || s.startsWith('data:image/png;base64,') || s.startsWith('data:image/jpeg;base64,')) return s;
  return '';
}

function safeHex(v) {
  const s = String(v || '').trim();
  return /^#[0-9a-fA-F]{6}$/.test(s) ? s.toLowerCase() : '';
}

function sanitizeInvItem(it) {
  if (!it || typeof it !== 'object') return null;
  const rar = ['blue', 'purple', 'pink', 'red', 'gold'].includes(it.rarity) ? it.rarity : 'blue';
  const rawPrice = Number(it.price) || 0;
  if (!Number.isFinite(rawPrice) || rawPrice < 0) return null;
  const clampedPrice = Math.min(MAX_SINGLE_SKIN_PRICE, rawPrice);
  const stickersRaw = Array.isArray(it.stickers) ? it.stickers.slice(0, 4) : [];
  const stickers = stickersRaw
    .filter(s => s && typeof s === 'object')
    .map(s => ({
      id: cleanStr(s.id || s.skinId, 80),
      skinId: cleanStr(s.skinId || s.id, 80),
      name: cleanStr(s.name, 64),
      fullName: cleanStr(s.fullName, 110),
      price: Math.max(0, Math.min(MAX_SINGLE_SKIN_PRICE, +(Number(s.price) || 0).toFixed(2)))
    }));
  const charmRaw = it.charm && typeof it.charm === 'object' ? it.charm : null;
  const charm = charmRaw && (charmRaw.name || charmRaw.fullName) ? {
    id: cleanStr(charmRaw.id || charmRaw.skinId, 80),
    skinId: cleanStr(charmRaw.skinId || charmRaw.id, 80),
    name: cleanStr(charmRaw.name, 64),
    fullName: cleanStr(charmRaw.fullName, 110),
    rarity: cleanStr(charmRaw.rarity || 'purple', 16),
    price: Math.max(0, Math.min(MAX_SINGLE_SKIN_PRICE, +(Number(charmRaw.price) || 0).toFixed(2))),
    patternTemplate: charmRaw.patternTemplate ? Math.floor(Number(charmRaw.patternTemplate)) : undefined
  } : null;
  const srcType = ['upgrade', 'market', 'case', 'battle'].includes(it.sourceType) ? it.sourceType : 'case';
  return {
    uid: cleanStr(it.uid, 48),
    skinId: cleanStr(it.skinId, 80),
    weapon: cleanStr(it.weapon, 44),
    name: cleanStr(it.name, 56),
    fullName: cleanStr(it.fullName, 96),
    rarity: rar,
    price: +(clampedPrice).toFixed(2),
    wearCode: cleanStr(it.wearCode, 10) || 'FT',
    wearName: cleanStr(it.wearName, 24) || 'Field-Tested',
    floatVal: Math.max(0, Math.min(1, Number(it.floatVal) || 0.15)),
    statTrak: Boolean(it.statTrak),
    isSticker: Boolean(it.isSticker),
    isCharm: Boolean(it.isCharm),
    isAgent: Boolean(it.isAgent),
    stickers,
    charm,
    sourceType: srcType,
    caseName: cleanStr(it.caseName, 48) || 'Кейс',
    upgradeMult: it.upgradeMult ? cleanStr(it.upgradeMult, 12) : '',
    timestamp: Number(it.timestamp) || Date.now()
  };
}

function sanitizeAccountPayload(body) {
  const id = cleanStr(body.playerId || body.id, 64);
  const syncCode = cleanSyncCode(body.syncCode);
  const profileIn = body.profile && typeof body.profile === 'object' ? body.profile : {};
  const statsIn = body.stats && typeof body.stats === 'object' ? body.stats : {};
  const byRarIn = statsIn.byRarity && typeof statsIn.byRarity === 'object' ? statsIn.byRarity : {};

  const rawInvArr = Array.isArray(body.inventory) ? body.inventory.map(sanitizeInvItem).filter(Boolean) : [];
  const seenInvUids = new Set();
  const invAll = [];
  for (const it of rawInvArr) {
    if (!it.uid || seenInvUids.has(it.uid)) continue;
    seenInvUids.add(it.uid);
    invAll.push(it);
  }
  let inventory = invAll;
  if (invAll.length > 650) {
    // Keep top 200 most expensive skins guaranteed + newest remaining up to 650
    const byPrice = [...invAll].sort((a, b) => (b.price || 0) - (a.price || 0));
    const keepUids = new Set(byPrice.slice(0, 200).map(x => x.uid));
    const kept = [];
    for (const it of invAll) {
      if (keepUids.has(it.uid) || kept.length < 650) kept.push(it);
      if (kept.length >= 650 && !keepUids.has(it.uid)) continue;
    }
    inventory = kept.slice(0, 650);
  }

  const recRaw = Array.isArray(body.recentDrops) ? body.recentDrops.slice(0, 40) : [];
  const recentDrops = recRaw.map(sanitizeInvItem).filter(Boolean);

  return {
    playerId: id,
    syncCode,
    onboarded: Boolean(body.onboarded),
    balance: Math.max(0, Math.min(MAX_BALANCE, +(Number(body.balance) || 0).toFixed(2))),
    lastRefillAt: Math.max(0, Math.min(Date.now() + 60000, Number(body.lastRefillAt) || 0)),
    lastFreeCaseAt: Math.max(0, Math.min(Date.now() + 60000, Number(body.lastFreeCaseAt) || 0)),
    profile: {
      nickname: cleanStr(profileIn.nickname || 'VoidPlayer', 22) || 'VoidPlayer',
      tag: cleanStr(profileIn.tag || 'Global Elite', 24) || 'Global Elite',
      avatar: safeAvatar(profileIn.avatar),
      banner: safeBanner(profileIn.banner),
      frame: cleanStr(profileIn.frame || 'none', 24) || 'none',
      nickColor1: safeHex(profileIn.nickColor1),
      nickColor2: safeHex(profileIn.nickColor2),
      nickGradient: Boolean(profileIn.nickGradient),
      santaHat: Boolean(profileIn.santaHat),
      showcase: Array.isArray(profileIn.showcase) ? profileIn.showcase.slice(0, 3).map(sanitizeInvItem).filter(Boolean) : [],
      joinedAt: Number(profileIn.joinedAt) || Date.now()
    },
    inventory,
    recentDrops,
    album: Array.isArray(body.album) ? Array.from(new Set(body.album.map(x => cleanStr(x, 80)).filter(Boolean))).slice(0, 1400) : [],
    albumClaimed: Array.isArray(body.albumClaimed) ? Array.from(new Set(body.albumClaimed.map(x => cleanStr(x, 40)).filter(Boolean))).slice(0, 40) : [],
    stats: {
      opened: Math.max(0, Math.floor(Number(statsIn.opened) || 0)),
      spent: Math.max(0, +(Number(statsIn.spent) || 0).toFixed(2)),
      won: Math.max(0, +(Number(statsIn.won) || 0).toFixed(2)),
      upgradesTotal: Math.max(0, Math.floor(Number(statsIn.upgradesTotal) || 0)),
      upgradesWon: Math.max(0, Math.floor(Number(statsIn.upgradesWon) || 0)),
      byRarity: {
        blue: Math.max(0, Math.floor(Number(byRarIn.blue) || 0)),
        purple: Math.max(0, Math.floor(Number(byRarIn.purple) || 0)),
        pink: Math.max(0, Math.floor(Number(byRarIn.pink) || 0)),
        red: Math.max(0, Math.floor(Number(byRarIn.red) || 0)),
        gold: Math.max(0, Math.floor(Number(byRarIn.gold) || 0))
      },
      bestDrop: sanitizeInvItem(statsIn.bestDrop)
    },
    adminUpdatedAt: Number(body.adminUpdatedAt) || 0,
    updatedAt: Date.now()
  };
}

function calcWealth(acc) {
  const invVal = (Array.isArray(acc.inventory) ? acc.inventory : []).reduce((s, i) => s + (Number(i.price) || 0), 0);
  return (Number(acc.balance) || 0) + invVal;
}

function isFreshStarterAccount(acc) {
  if (!acc) return true;
  const invLen = Array.isArray(acc.inventory) ? acc.inventory.length : 0;
  const opened = Number(acc.stats && acc.stats.opened) || 0;
  const upgs = Number(acc.stats && acc.stats.upgradesTotal) || 0;
  const bal = Number(acc.balance) || 0;
  return opened === 0 && upgs === 0 && invLen === 0 && bal <= 10000;
}

function detectSuspiciousJump(existing, incoming) {
  if (!existing) {
    const opened = incoming.stats.opened || 0;
    const upgs = incoming.stats.upgradesTotal || 0;
    if (opened === 0 && upgs === 0 && calcWealth(incoming) > 1000000000) {
      return 'Невозможный стартовый баланс без открытий';
    }
    return null;
  }

  const prevWealth = calcWealth(existing);
  const nextWealth = calcWealth(incoming);
  const wealthDelta = nextWealth - prevWealth;

  const openedDelta = (incoming.stats.opened || 0) - (existing.stats.opened || 0);
  const upgDelta = (incoming.stats.upgradesTotal || 0) - (existing.stats.upgradesTotal || 0);

  if (openedDelta < 0 || upgDelta < 0) {
    return null;
  }

  const prevInvLen = Array.isArray(existing.inventory) ? existing.inventory.length : 0;
  const nextInvLen = Array.isArray(incoming.inventory) ? incoming.inventory.length : 0;
  const balDelta = (Number(incoming.balance) || 0) - (Number(existing.balance) || 0);

  // Allow legitimate Market sales, Battle refunds & Promo codes; only block extreme balance injection
  if (openedDelta === 0 && upgDelta === 0 && nextInvLen >= prevInvLen && balDelta > 50000000) {
    return 'Накрутка баланса без игровой активности';
  }

  // Allow StatTrak FN Collector drops (up to 360M+ per skin), Mystery 5M drops & Case Battle pots!
  const maxPlausibleGain = REFILL_AMOUNT + 300000000 + Math.max(1, openedDelta) * 800000000 + upgDelta * 800000000;
  if (wealthDelta > maxPlausibleGain) {
    return 'Аномальный скачок капитала';
  }

  return null;
}

function genAuthToken() {
  return crypto.randomBytes(24).toString('hex');
}

async function checkRateLimit(playerId) {
  try {
    const key = RATELIMIT_PREFIX + playerId;
    const count = await redisCmd(['INCR', key]);
    if (Number(count) === 1) {
      await redisCmd(['EXPIRE', key, '30']);
    }
    return Number(count) <= 45;
  } catch (e) {
    return true;
  }
}


function isAllowedOrigin(req) {
  const origin = String(req.headers.origin || '').trim();
  if (!origin) return true; // Same-origin navigations / non-CORS tools
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').toLowerCase();
  try {
    const u = new URL(origin);
    const oHost = u.host.toLowerCase();
    if (!host || oHost === host) return true;
    if (oHost.startsWith('localhost:') || oHost.startsWith('127.0.0.1:')) return true;
    return false;
  } catch {
    return false;
  }
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store, max-age=0');
  const reqOrigin = req.headers.origin;
  if (reqOrigin && isAllowedOrigin(req)) res.setHeader('Access-Control-Allow-Origin', reqOrigin);
  res.setHeader('Vary', 'Origin');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Auth-Token');

  if (req.method === 'OPTIONS') return res.status(204).end();

  if (!REDIS_URL || !REDIS_TOKEN) {
    return res.status(200).json({ ok: false, configured: false });
  }

  try {
    const clientIp = await ipFirewallPrecheck(req, res);
    if (!clientIp) return;

    if (req.method === 'GET') {
      let playerId = cleanStr(req.query && req.query.id, 64);
      const code = cleanSyncCode(req.query && req.query.code);
      const isCodeRestore = Boolean(!playerId && code);

      if (isCodeRestore) {
        const codeRlKey = `voidcase:rl:code:${clientIp}`;
        const codeHits = await redisCmd(['INCR', codeRlKey]).catch(() => 1);
        if (Number(codeHits) === 1) await redisCmd(['EXPIRE', codeRlKey, '300']).catch(() => {});
        if (Number(codeHits) > 12) {
          return res.status(429).json({ ok: false, configured: true, error: 'Слишком много попыток ввода кода, подожди пару минут' });
        }
        const mappedId = await redisCmd(['HGET', SYNCCODES_HASH_KEY, code]);
        if (!mappedId) {
          // non-blocking typo
          return res.status(404).json({ ok: false, configured: true, error: 'Код восстановления не найден' });
        }
        playerId = String(mappedId);
      }

      if (!playerId) {
        return res.status(400).json({ ok: false, configured: true, error: 'Missing id or code' });
      }

      const raw = await redisCmd(['HGET', ACCOUNTS_HASH_KEY, playerId]);
      if (!raw) {
        return res.status(404).json({ ok: false, configured: true, error: 'Аккаунт не найден в облаке' });
      }

      const account = JSON.parse(raw);
      // Only return authToken when restoring via secret syncCode! Never expose syncCode or authToken to public id lookups!
      if (isCodeRestore) {
        let token = await redisCmd(['HGET', TOKENS_HASH_KEY, playerId]);
        if (!token) {
          token = genAuthToken();
          await redisCmd(['HSET', TOKENS_HASH_KEY, playerId, token]);
        }
        const isP = Number(await redisCmd(['SISMEMBER', PARTNERS_SET_KEY, playerId]).catch(() => 0)) === 1;
        return res.status(200).json({ ok: true, configured: true, account, authToken: token, partnerBoost: isP });
      }

      // Public/ID read: strip secret syncCode unless caller proves ownership with X-Auth-Token
      const reqToken = cleanStr(req.headers['x-auth-token'], 80);
      const storedToken = await redisCmd(['HGET', TOKENS_HASH_KEY, playerId]);
      const isOwner = storedToken && reqToken && storedToken === reqToken;
      if (!isOwner) {
        const safePublic = { ...account };
        delete safePublic.syncCode;
        const isVerifiedPub = Number(await redisCmd(['SISMEMBER', VERIFIED_SET_KEY, playerId]).catch(() => 0)) === 1;
        safePublic.verified = isVerifiedPub;
        return res.status(200).json({ ok: true, configured: true, account: safePublic });
      }
      const [isPartnerOwner, isVerifiedOwner] = await Promise.all([
        redisCmd(['SISMEMBER', PARTNERS_SET_KEY, playerId]).then(v => Number(v) === 1).catch(() => false),
        redisCmd(['SISMEMBER', VERIFIED_SET_KEY, playerId]).then(v => Number(v) === 1).catch(() => false)
      ]);
      account.verified = isVerifiedOwner;
      return res.status(200).json({ ok: true, configured: true, account, partnerBoost: isPartnerOwner, verified: isVerifiedOwner });
    }

    if (req.method === 'POST') {
      if (!isAllowedOrigin(req)) {
        return res.status(403).json({ ok: false, configured: true, error: 'Forbidden origin' });
      }
      const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
      const incoming = sanitizeAccountPayload(body);

      if (!incoming.playerId) {
        return res.status(400).json({ ok: false, configured: true, error: 'Missing playerId' });
      }

      const allowed = await checkRateLimit(incoming.playerId);
      if (!allowed) {
        return res.status(429).json({ ok: false, configured: true, error: 'Слишком много запросов' });
      }

      const existingRaw = await redisCmd(['HGET', ACCOUNTS_HASH_KEY, incoming.playerId]);
      const existing = existingRaw ? JSON.parse(existingRaw) : null;
      let storedToken = await redisCmd(['HGET', TOKENS_HASH_KEY, incoming.playerId]);
      const providedToken = cleanStr(body.authToken || req.headers['x-auth-token'], 80);

      // Verify ownership if account already has an authToken
      let issuedToken = null;
      if (storedToken && providedToken !== storedToken) {
        // Allow seamless recovery if caller proves they know the account's secret syncCode
        if (existing && existing.syncCode && incoming.syncCode && existing.syncCode === incoming.syncCode) {
          issuedToken = storedToken;
        } else {
          return res.status(403).json({
            ok: false,
            configured: true,
            cheatDetected: true,
            error: 'Ошибка авторизации аккаунта'
          });
        }
      }

      // Issue authToken for new/migrating accounts
      if (!storedToken) {
        storedToken = genAuthToken();
        issuedToken = storedToken;
        await redisCmd(['HSET', TOKENS_HASH_KEY, incoming.playerId, storedToken]);
      }

      const banReason = await redisCmd(['HGET', BANNED_ACC_HASH, incoming.playerId]).catch(() => null);
      if (banReason) {
        return res.status(403).json({ ok: false, configured: true, accountBanned: true, error: `Аккаунт заблокирован: ${banReason}` });
      }
      const isPartnerPost = Number(await redisCmd(['SISMEMBER', PARTNERS_SET_KEY, incoming.playerId]).catch(() => 0)) === 1;

      if (existing && Number(existing.adminUpdatedAt || 0) > Number(incoming.adminUpdatedAt || 0)) {
        return res.status(200).json({
          ok: true,
          configured: true,
          restored: true,
          account: existing,
          authToken: issuedToken || undefined,
          partnerBoost: isPartnerPost
        });
      }

      // Anti-reset guard: never overwrite rich cloud account with fresh starter state
      if (existing && isFreshStarterAccount(incoming) && !isFreshStarterAccount(existing) && !body.forceOverwrite) {
        return res.status(200).json({
          ok: true,
          configured: true,
          restored: true,
          account: existing,
          authToken: issuedToken || undefined,
          partnerBoost: isPartnerPost
        });
      }

      // Server-side anti-cheat delta check
      const cheatReason = body.marketBuy ? null : detectSuspiciousJump(existing, incoming);
      if (cheatReason) {
        // no IP ban on gameplay check
        return res.status(403).json({
          ok: false,
          configured: true,
          cheatDetected: true,
          error: `Античит: ${cheatReason}`,
          rollbackAccount: existing || null
        });
      }

      await redisCmd(['HSET', ACCOUNTS_HASH_KEY, incoming.playerId, JSON.stringify(incoming)]);
      if (incoming.profile) {
        const cosm = {
          avatar: incoming.profile.avatar || '',
          banner: incoming.profile.banner || '',
          frame: incoming.profile.frame || 'none',
          nickColor1: incoming.profile.nickColor1 || '',
          nickColor2: incoming.profile.nickColor2 || '',
          nickGradient: Boolean(incoming.profile.nickGradient)
        };
        redisCmd(['HSET', COSMETICS_HASH_KEY, incoming.playerId, JSON.stringify(cosm)]).catch(() => {});
      }
      if (incoming.syncCode) {
        await redisCmd(['HSET', SYNCCODES_HASH_KEY, incoming.syncCode, incoming.playerId]);
      }

      return res.status(200).json({
        ok: true,
        configured: true,
        savedAt: incoming.updatedAt,
        syncCode: incoming.syncCode,
        authToken: issuedToken || undefined,
        partnerBoost: isPartnerPost
      });
    }

    return res.status(405).json({ ok: false, error: 'Method not allowed' });
  } catch (err) {
    return res.status(500).json({ ok: false, configured: true, error: String(err.message || err) });
  }
}
