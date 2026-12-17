import crypto from 'node:crypto';
// Vercel Serverless Function: Real Global Leaderboard, Live Drops & Public Profiles (Upstash Redis)
// Zero npm dependencies required — uses native Node 18+ fetch with Upstash REST API.

const REDIS_URL =
  process.env.KV_REST_API_URL ||
  process.env.UPSTASH_REDIS_REST_API_URL ||
  '';
const REDIS_TOKEN =
  process.env.KV_REST_API_TOKEN ||
  process.env.UPSTASH_REDIS_REST_API_TOKEN ||
  '';

const ZSET_KEY = 'voidcase:wealth:zset:v6';
const ACCOUNTS_HASH_KEY = 'voidcase:accounts:hash:v1';
const COSMETICS_HASH_KEY = 'voidcase:cosmetics:hash:v1';
const MEDIA_KEY_PREFIX = 'voidcase:media:v1:';
const FX_CACHE_KEY = 'voidcase:fxrates:v1';
const RL_MEDIA_PREFIX = 'voidcase:rl:media:';
const HASH_KEY = 'voidcase:profiles:hash:v6';
const VERIFIED_SET_KEY = 'voidcase:verified:set:v1';
const DROPS_KEY = 'voidcase:livedrops:list:v6';
const CHAT_DEPLOY_ID = String(process.env.VERCEL_DEPLOYMENT_ID || process.env.VERCEL_GIT_COMMIT_SHA || 'local').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 20) || 'local';
const CHAT_KEY = `voidcase:chat:list:v2:${CHAT_DEPLOY_ID}`;
const CHAT_MAX_MESSAGES = 25;
const CHAT_TYPING_KEY = 'voidcase:chat:typing:v1';
const ONLINE_ZSET_KEY = 'voidcase:online:zset:v1';
const MARKET_HASH_KEY = 'voidcase:market:hash:v1';
const MARKET_PAYOUTS_HASH_KEY = 'voidcase:market:payouts:hash:v1';
const CHAT_MUTE_PREFIX = 'voidcase:chatmute:v1:';
const RL_CHAT_PREFIX = 'voidcase:rl:chat:';
const RL_CHAT_COOLDOWN = 'voidcase:rl:chatcd:';
const TOKENS_HASH_KEY = 'voidcase:acctokens:hash:v2';
const RL_LB_PREFIX = 'voidcase:rl:lb:';
const RL_DROP_PREFIX = 'voidcase:rl:drop:';
const MAX_SINGLE_SKIN_PRICE = 25000000000;
const MAX_BALANCE = 250000000000;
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

  const clen = Number(req.headers['content-length'] || 0);
  if (clen > 4200000) {
    res.status(413).json({ configured: true, error: 'Файл слишком большой (лимит 2 МБ)' });
    return null;
  }

  const ua = String(req.headers['user-agent'] || '').toLowerCase();
  if (/(sqlmap|nikto|nuclei|masscan|zgrab|nmap|dirbuster|gobuster|wpscan)/.test(ua) || (req.method === 'POST' && ua.length < 6)) {
    await recordIpStrike(ip, 'Automated scanner/bot request', 3, 14400);
    res.status(403).json({ configured: true, blocked: true, error: 'Запрос заблокирован защитой' });
    return null;
  }

  try {
    const bannedReason = await redisCmd(['GET', BAN_IP_PREFIX + ip]);
    if (bannedReason) {
      res.setHeader('Retry-After', '3600');
      res.status(403).json({ configured: true, blocked: true, error: 'Ваш IP временно заблокирован за подозрительную активность' });
      return null;
    }

    const c10 = await redisCmd(['INCR', RL_IP10_PREFIX + ip]);
    if (Number(c10) === 1) await redisCmd(['EXPIRE', RL_IP10_PREFIX + ip, '10']);
    if (Number(c10) > 450) {
      await recordIpStrike(ip, 'DDoS burst flood (>450 req/10s)', 3, 600);
      res.setHeader('Retry-After', '7200');
      res.status(429).json({ configured: true, blocked: true, error: 'IP заблокирован за DDoS-флуд' });
      return null;
    }
    if (Number(c10) > 260) {
      await recordIpStrike(ip, 'High burst rate (>260 req/10s)', 1, 600);
      res.setHeader('Retry-After', '15');
      res.status(429).json({ configured: true, error: 'Слишком много запросов с вашего IP' });
      return null;
    }

    const c60 = await redisCmd(['INCR', RL_IP60_PREFIX + ip]);
    if (Number(c60) === 1) await redisCmd(['EXPIRE', RL_IP60_PREFIX + ip, '60']);
    if (Number(c60) > 1200) {
      await recordIpStrike(ip, 'Sustained DDoS flood (>1200 req/min)', 2, 600);
      res.setHeader('Retry-After', '60');
      res.status(429).json({ configured: true, error: 'Превышен лимит запросов' });
      return null;
    }
  } catch {}

  return ip;
}

async function checkRateLimit(prefix, id, limit, ttlSec) {
  try {
    const key = prefix + id;
    const cnt = await redisCmd(['INCR', key]);
    if (Number(cnt) === 1) await redisCmd(['EXPIRE', key, String(ttlSec)]);
    return Number(cnt) <= limit;
  } catch {
    return true;
  }
}

async function verifyPlayerToken(playerId, providedToken) {
  if (!playerId) return false;
  const stored = await redisCmd(['HGET', TOKENS_HASH_KEY, playerId]);
  if (!stored) return true;
  return Boolean(providedToken && stored === providedToken);
}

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
  return String(v || '').replace(/[<>]/g, '').trim().slice(0, maxLen);
}

async function offloadMediaIfLarge(rawData, prefix = 'ava_m') {
  if (!rawData || typeof rawData !== 'string') return '';
  if (rawData.startsWith('/api/leaderboard?type=media&id=')) return rawData;
  if (rawData.length <= 12000 || !rawData.startsWith('data:image/')) return rawData;
  try {
    const hash = crypto.createHash('sha1').update(rawData).digest('hex').slice(0, 18);
    const mediaId = `${prefix}_${hash}`;
    await redisCmd(['SET', MEDIA_KEY_PREFIX + mediaId, rawData, 'NX']);
    return `/api/leaderboard?type=media&id=${mediaId}`;
  } catch {
    return rawData;
  }
}

function safeAvatar(raw) {
  let avatar = typeof raw === 'string' ? raw.trim() : '';
  if (!avatar || avatar.length > 2900000) return '';
  if (/^\/api\/leaderboard\?type=media&id=[a-zA-Z0-9_-]{8,64}$/.test(avatar)) return avatar;
  const low = avatar.toLowerCase();
  if (low.includes('<script') || low.includes('javascript:') || low.includes('onerror') || low.includes('onload') || low.includes('foreignobject') || low.includes('onclick')) {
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

function sanitizeSkinItem(d) {
  if (!d || typeof d !== 'object') return null;
  const rar = ['blue', 'purple', 'pink', 'red', 'gold'].includes(d.rarity) ? d.rarity : 'blue';
  return {
    skinId: cleanStr(d.skinId, 64),
    weapon: cleanStr(d.weapon, 40),
    name: cleanStr(d.name, 48),
    fullName: cleanStr(d.fullName, 80),
    rarity: rar,
    price: Math.max(0, Math.min(MAX_SINGLE_SKIN_PRICE, Math.round(Number(d.price) || 0))),
    wearCode: cleanStr(d.wearCode, 6) || 'FT',
    floatVal: Math.max(0, Math.min(1, Number(d.floatVal) || 0.15)),
    statTrak: Boolean(d.statTrak),
    sourceType: d.sourceType === 'upgrade' ? 'upgrade' : 'case',
    caseName: cleanStr(d.caseName, 40) || 'Кейс',
    upgradeMult: d.upgradeMult ? cleanStr(d.upgradeMult, 10) : '',
    stickers: Array.isArray(d.stickers) ? d.stickers.slice(0, 4).map(st => ({
      id: cleanStr(st && st.id, 64),
      name: cleanStr(st && st.name, 80),
      price: Math.max(0, Math.min(MAX_SINGLE_SKIN_PRICE, Math.round(Number(st && st.price) || 0)))
    })) : [],
    timestamp: Number(d.timestamp) || Date.now()
  };
}


function safeChatImage(raw) {
  const s = typeof raw === 'string' ? raw.trim() : '';
  if (!s || s.length > 2900000) return '';
  if (/^\/api\/leaderboard\?type=media&id=[a-zA-Z0-9_-]{8,64}$/.test(s)) return s;
  const low = s.toLowerCase();
  if (low.includes('<script') || low.includes('javascript:') || low.includes('onerror') || low.includes('onload')) return '';
  if (s.startsWith('data:image/gif;base64,') || s.startsWith('data:image/webp;base64,') || s.startsWith('data:image/png;base64,') || s.startsWith('data:image/jpeg;base64,')) return s;
  return '';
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
  if (req.method === 'POST' && !isAllowedOrigin(req)) return res.status(403).json({ configured: true, error: 'Forbidden origin' });
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Auth-Token');

  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }

  const reqType = (req.query && req.query.type) || '';

  // === LIVE CURRENCY & CRYPTO EXCHANGE RATES (?type=rates) ===
  if (reqType === 'rates') {
    const fallback = {
      ok: true,
      live: false,
      updatedAt: Date.now(),
      usdRub: 82.974,
      usdUah: 45.207,
      btcUsd: 47698,
      ethUsd: 1469.14,
      tonUsd: 0.771,
      usdtUsd: 1.0,
      rubPer: {
        RUB: 1,
        USD: 82.974,
        UAH: +(82.974 / 45.207).toFixed(4),
        USDT: 82.974,
        TON: +(82.974 * 0.771).toFixed(4),
        ETH: +(82.974 * 1469.14).toFixed(2),
        BTC: +(82.974 * 47698).toFixed(2)
      }
    };
    const force = req.query && req.query.force === '1';
    if (!force && REDIS_URL && REDIS_TOKEN) {
      try {
        const cached = await redisCmd(['GET', FX_CACHE_KEY]);
        if (cached) {
          const parsed = JSON.parse(cached);
          if (parsed && parsed.rubPer && parsed.rubPer.USD) {
            return res.status(200).json(parsed);
          }
        }
      } catch {}
    }
    let usdRub = fallback.usdRub;
    let usdUah = fallback.usdUah;
    let btcUsd = fallback.btcUsd;
    let ethUsd = fallback.ethUsd;
    let tonUsd = fallback.tonUsd;
    let usdtUsd = 1.0;
    let gotLive = false;
    const fetchJson = async (url) => {
      const ac = new AbortController();
      const t = setTimeout(() => ac.abort(), 3800);
      try {
        const r = await fetch(url, { signal: ac.signal, headers: { 'Accept': 'application/json' } });
        if (!r.ok) return null;
        return await r.json();
      } catch { return null; } finally { clearTimeout(t); }
    };
    const [fiatData, cryptoData] = await Promise.all([
      fetchJson('https://open.er-api.com/v6/latest/USD'),
      fetchJson('https://api.coingecko.com/api/v3/simple/price?ids=bitcoin,ethereum,the-open-network,tether&vs_currencies=usd')
    ]);
    if (fiatData && fiatData.rates) {
      if (Number(fiatData.rates.RUB) > 10) { usdRub = Number(fiatData.rates.RUB); gotLive = true; }
      if (Number(fiatData.rates.UAH) > 5) { usdUah = Number(fiatData.rates.UAH); gotLive = true; }
    }
    if (cryptoData) {
      if (cryptoData.bitcoin && Number(cryptoData.bitcoin.usd) > 1000) { btcUsd = Number(cryptoData.bitcoin.usd); gotLive = true; }
      if (cryptoData.ethereum && Number(cryptoData.ethereum.usd) > 100) { ethUsd = Number(cryptoData.ethereum.usd); gotLive = true; }
      if (cryptoData['the-open-network'] && Number(cryptoData['the-open-network'].usd) > 0.05) { tonUsd = Number(cryptoData['the-open-network'].usd); gotLive = true; }
      if (cryptoData.tether && Number(cryptoData.tether.usd) > 0.8) { usdtUsd = Number(cryptoData.tether.usd); }
    }
    const out = {
      ok: true,
      live: gotLive,
      updatedAt: Date.now(),
      usdRub: +usdRub.toFixed(3),
      usdUah: +usdUah.toFixed(3),
      btcUsd: +btcUsd.toFixed(2),
      ethUsd: +ethUsd.toFixed(2),
      tonUsd: +tonUsd.toFixed(4),
      usdtUsd: +usdtUsd.toFixed(4),
      rubPer: {
        RUB: 1,
        USD: +usdRub.toFixed(4),
        UAH: +(usdRub / usdUah).toFixed(4),
        USDT: +(usdRub * usdtUsd).toFixed(4),
        TON: +(usdRub * tonUsd).toFixed(4),
        ETH: +(usdRub * ethUsd).toFixed(2),
        BTC: +(usdRub * btcUsd).toFixed(2)
      }
    };
    if (REDIS_URL && REDIS_TOKEN) {
      await redisCmd(['SET', FX_CACHE_KEY, JSON.stringify(out), 'EX', '600']).catch(() => {});
    }
    return res.status(200).json(out);
  }

  if (!REDIS_URL || !REDIS_TOKEN) {
    if (reqType === 'drops') return res.status(200).json({ configured: false, drops: [] });
    if (reqType === 'chat') return res.status(200).json({ configured: false, messages: [] });
    if (reqType === 'online') return res.status(200).json({ configured: false, online: 1 });
    if (reqType === 'market') return res.status(200).json({ configured: false, listings: [], payouts: [] });
    if (reqType === 'profile') return res.status(200).json({ configured: false, profile: null });
    return res.status(200).json({
      configured: false,
      players: [],
      message: 'Upstash Redis not connected yet.'
    });
  }

  try {
    const clientIp = await ipFirewallPrecheck(req, res);
    if (!clientIp) return;

    // === PLAYER SKIN MARKET / EXCHANGE (?type=market) ===
    if (reqType === 'market') {
      if (req.method === 'GET') {
        const playerId = cleanStr(req.query && req.query.playerId, 64).replace(/[^a-zA-Z0-9_-]/g, '');
        const rawMap = await redisCmd(['HGETALL', MARKET_HASH_KEY]);
        const listings = [];
        if (Array.isArray(rawMap)) {
          for (let i = 0; i < rawMap.length; i += 2) {
            try {
              const parsed = JSON.parse(rawMap[i + 1]);
              if (parsed && parsed.id && parsed.skin) listings.push(parsed);
            } catch {}
          }
        }
        listings.sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));

        let payouts = [];
        if (playerId) {
          const rawPay = await redisCmd(['HGET', MARKET_PAYOUTS_HASH_KEY, playerId]);
          if (rawPay) {
            try {
              const arr = JSON.parse(rawPay);
              if (Array.isArray(arr) && arr.length) {
                payouts = arr;
                await redisCmd(['HDEL', MARKET_PAYOUTS_HASH_KEY, playerId]);
              }
            } catch {}
          }
        }
        return res.status(200).json({ configured: true, listings: listings.slice(0, 200), payouts });
      }

      if (req.method === 'POST') {
        const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
        const action = cleanStr(body.action, 24);

        if (action === 'list') {
          const sellerId = cleanStr(body.sellerId, 64).replace(/[^a-zA-Z0-9_-]/g, '');
          const sellerNick = cleanStr(body.sellerNick || 'VoidPlayer', 24) || 'VoidPlayer';
          const price = Math.round(Number(body.price) || 0);
          const skin = body.skin && typeof body.skin === 'object' ? body.skin : null;
          if (!sellerId || !skin || !skin.fullName) {
            return res.status(400).json({ ok: false, error: 'Некорректные данные скина' });
          }
          if (!Number.isFinite(price) || price < 10 || price > 1000000000) {
            return res.status(400).json({ ok: false, error: 'Цена должна быть от 10 ₽ до 25 000 000 ₽' });
          }

          // Check seller active limit (max 20)
          const rawMap = await redisCmd(['HGETALL', MARKET_HASH_KEY]);
          let ownCount = 0;
          if (Array.isArray(rawMap)) {
            for (let i = 0; i < rawMap.length; i += 2) {
              try {
                const it = JSON.parse(rawMap[i + 1]);
                if (it && it.sellerId === sellerId) ownCount++;
              } catch {}
            }
          }
          if (ownCount >= 20) {
            return res.status(400).json({ ok: false, error: 'Максимум 20 активных лотов на бирже' });
          }

          const stickersClean = Array.isArray(skin.stickers)
            ? skin.stickers.slice(0, 4).filter(s => s && typeof s === 'object').map(s => ({
                id: cleanStr(s.id || s.skinId, 80),
                name: cleanStr(s.name, 64),
                fullName: cleanStr(s.fullName, 110),
                price: Math.max(0, Math.min(1000000000, Number(s.price) || 0))
              }))
            : [];

          const lotId = 'mkt_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 7);
          const lot = {
            id: lotId,
            sellerId,
            sellerNick,
            price,
            createdAt: Date.now(),
            skin: {
              uid: cleanStr(skin.uid, 48),
              skinId: cleanStr(skin.skinId, 80),
              weapon: cleanStr(skin.weapon, 44),
              name: cleanStr(skin.name, 56),
              fullName: cleanStr(skin.fullName, 96),
              rarity: ['blue', 'purple', 'pink', 'red', 'gold'].includes(skin.rarity) ? skin.rarity : 'blue',
              price: Math.max(1, Math.min(1000000000, Number(skin.price) || 10)),
              wearCode: cleanStr(skin.wearCode, 6) || 'FT',
              wearName: cleanStr(skin.wearName, 24) || 'Field-Tested',
              floatVal: Math.max(0, Math.min(1, Number(skin.floatVal) || 0.15)),
              statTrak: Boolean(skin.statTrak),
              isSticker: Boolean(skin.isSticker),
              stickers: stickersClean,
              caseName: cleanStr(skin.caseName, 48) || 'Биржа'
            }
          };

          await redisCmd(['HSET', MARKET_HASH_KEY, lotId, JSON.stringify(lot)]);
          return res.status(200).json({ ok: true, lot });
        }

        if (action === 'buy') {
          const listingId = cleanStr(body.listingId, 64);
          const buyerId = cleanStr(body.buyerId, 64).replace(/[^a-zA-Z0-9_-]/g, '');
          const buyerNick = cleanStr(body.buyerNick || 'Игрок', 24) || 'Игрок';
          if (!listingId || !buyerId) {
            return res.status(400).json({ ok: false, error: 'Некорректный запрос' });
          }

          const rawLot = await redisCmd(['HGET', MARKET_HASH_KEY, listingId]);
          if (!rawLot) {
            return res.status(404).json({ ok: false, error: 'Лот уже куплен или снят с продажи' });
          }
          let lot = null;
          try { lot = JSON.parse(rawLot); } catch {}
          if (!lot || !lot.skin) {
            return res.status(404).json({ ok: false, error: 'Лот не найден' });
          }
          if (lot.sellerId === buyerId) {
            return res.status(400).json({ ok: false, error: 'Нельзя купить собственный скин' });
          }

          // Atomic delete prevents double-buy race condition
          const removed = await redisCmd(['HDEL', MARKET_HASH_KEY, listingId]);
          if (!removed || Number(removed) < 1) {
            return res.status(409).json({ ok: false, error: 'Кто-то успел купить этот скин раньше!' });
          }

          // Queue payout for seller
          let prevPay = [];
          try {
            const rawP = await redisCmd(['HGET', MARKET_PAYOUTS_HASH_KEY, lot.sellerId]);
            if (rawP) {
              const parsed = JSON.parse(rawP);
              if (Array.isArray(parsed)) prevPay = parsed;
            }
          } catch {}
          prevPay.push({
            amount: lot.price,
            skinName: lot.skin.fullName,
            buyerNick,
            ts: Date.now()
          });
          await redisCmd(['HSET', MARKET_PAYOUTS_HASH_KEY, lot.sellerId, JSON.stringify(prevPay.slice(-50))]);

          return res.status(200).json({ ok: true, lot });
        }

        if (action === 'cancel') {
          const listingId = cleanStr(body.listingId, 64);
          const sellerId = cleanStr(body.sellerId, 64).replace(/[^a-zA-Z0-9_-]/g, '');
          const rawLot = await redisCmd(['HGET', MARKET_HASH_KEY, listingId]);
          if (!rawLot) return res.status(404).json({ ok: false, error: 'Лот уже продан или удалён' });
          let lot = null;
          try { lot = JSON.parse(rawLot); } catch {}
          if (!lot || lot.sellerId !== sellerId) {
            return res.status(403).json({ ok: false, error: 'Это не твой лот' });
          }
          const removed = await redisCmd(['HDEL', MARKET_HASH_KEY, listingId]);
          if (!removed || Number(removed) < 1) {
            return res.status(409).json({ ok: false, error: 'Лот только что купили!' });
          }
          return res.status(200).json({ ok: true, lot });
        }

        return res.status(400).json({ ok: false, error: 'Unknown market action' });
      }
      return res.status(405).json({ ok: false, error: 'Method not allowed' });
    }

    // === REAL LIVE ONLINE COUNTER (?type=online) ===
    if (reqType === 'online') {
      const now = Date.now();
      if (req.method === 'POST') {
        const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
        const sid = cleanStr(body.playerId || body.sid || clientIp, 64).replace(/[^a-zA-Z0-9_.:-]/g, '');
        if (sid) {
          await redisCmd(['ZADD', ONLINE_ZSET_KEY, String(now), sid]);
        }
      }
      await redisCmd(['ZREMRANGEBYSCORE', ONLINE_ZSET_KEY, '0', String(now - 75000)]);
      const cnt = await redisCmd(['ZCARD', ONLINE_ZSET_KEY]);
      return res.status(200).json({ configured: true, online: Math.max(1, Number(cnt) || 1) });
    }

    // === LIVE PLAYER CHAT ENDPOINT (?type=chat) ===
    if (reqType === 'chat') {
      if (req.method === 'GET') {
        res.setHeader('Cache-Control', 'no-store');
        const [rawListRes, tRawRes, verifiedRaw] = await Promise.all([
          redisCmd(['LRANGE', CHAT_KEY, 0, CHAT_MAX_MESSAGES - 1]).catch(() => []),
          redisCmd(['GET', CHAT_TYPING_KEY]).catch(() => null),
          redisCmd(['SMEMBERS', VERIFIED_SET_KEY]).catch(() => [])
        ]);
        const verifiedSet = new Set(Array.isArray(verifiedRaw) ? verifiedRaw : []);
        const messages = [];
        if (Array.isArray(rawListRes)) {
          for (let idx = rawListRes.length - 1; idx >= 0; idx--) {
            const item = rawListRes[idx];
            try {
              const m = typeof item === 'string' ? JSON.parse(item) : item;
              if (m && (m.text || m.image || m.sharedDrop)) {
                m.verified = verifiedSet.has(m.playerId);
                messages.push(m);
              }
            } catch {}
          }
        }
        let typing = null;
        try {
          if (tRawRes) {
            const tp = JSON.parse(tRawRes);
            if (tp && tp.nickname && (Date.now() - (Number(tp.ts) || 0)) < 7000) typing = tp;
          }
        } catch {}
        return res.status(200).json({ configured: true, deployId: CHAT_DEPLOY_ID, messages, typing });
      }

      if (req.method === 'POST') {
        const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
        const playerId = cleanStr(body.playerId, 48).replace(/[^a-zA-Z0-9_-]/g, '');
        const reqToken = cleanStr(body.authToken || req.headers['x-auth-token'], 80);
        if (!playerId || playerId.length < 4 || !(await verifyPlayerToken(playerId, reqToken))) {
          return res.status(403).json({ configured: true, error: 'Ошибка авторизации в чате' });
        }

        if (body.action === 'typing') {
          const nick = cleanStr(body.nickname, 22) || 'Player';
          await redisCmd(['SET', CHAT_TYPING_KEY, JSON.stringify({ playerId, nickname: nick, ts: Date.now() }), 'EX', '6']);
          return res.status(200).json({ configured: true, ok: true });
        }

        const muteUntil = await redisCmd(['GET', CHAT_MUTE_PREFIX + playerId]).catch(() => null);
        if (muteUntil && Number(muteUntil) > Date.now()) {
          const minsLeft = Math.max(1, Math.ceil((Number(muteUntil) - Date.now()) / 60000));
          return res.status(403).json({ configured: true, error: `Вы замучены в чате ещё на ${minsLeft} мин.` });
        }
        const rawText = String(body.text || '').replace(/[\r\n]+/g, ' ').replace(/[<>]/g, '').trim().slice(0, 220);
        const chatImage = await offloadMediaIfLarge(safeChatImage(body.image), 'cht_m');
        let replyTo = undefined;
        if (body.replyTo && typeof body.replyTo === 'object') {
          const rNick = cleanStr(body.replyTo.nick, 24);
          const rText = String(body.replyTo.text || '').replace(/[\r\n]+/g, ' ').replace(/[<>]/g, '').trim().slice(0, 90);
          const rId = cleanStr(body.replyTo.id, 64);
          if (rNick) replyTo = { id: rId, nick: rNick, text: rText || 'Фото / дроп' };
        }
        let sharedDrop = undefined;
        if (body.sharedDrop && typeof body.sharedDrop === 'object') {
          const sd = sanitizeSkinItem(body.sharedDrop);
          if (sd && sd.name) sharedDrop = sd;
        }
        if (!rawText && !chatImage && !sharedDrop) {
          return res.status(400).json({ configured: true, error: 'Пустое сообщение' });
        }

        // Anti-spam cooldown: 1 msg per 2s and max 8 msgs per 30s
        const cdKey = RL_CHAT_COOLDOWN + playerId;
        const cdSet = await redisCmd(['SET', cdKey, '1', 'EX', '2', 'NX']);
        if (!cdSet) {
          return res.status(429).json({ configured: true, error: 'Подожди 2 секунды перед следующим сообщением' });
        }
        if (!(await checkRateLimit(RL_CHAT_PREFIX, playerId, 8, 30))) {
          return res.status(429).json({ configured: true, error: 'Слишком много сообщений подряд, подожди немного' });
        }

        const nickname = cleanStr(body.nickname, 22) || 'Player';
        const tag = cleanStr(body.tag, 24) || 'CS2';
        const avatar = await offloadMediaIfLarge(safeAvatar(body.avatar), 'ava_m');
      const bannerVal = await offloadMediaIfLarge(safeBanner(body.banner), 'ban_m');
        const wealth = Math.max(0, Math.min(MAX_BALANCE, Math.round(Number(body.wealth) || 0)));

        const msg = {
          id: 'm_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6),
          playerId,
          nickname,
          tag,
          avatar,
          frame: cleanStr(body.frame || 'none', 24) || 'none',
          nickColor1: safeHex(body.nickColor1),
          nickColor2: safeHex(body.nickColor2),
          nickGradient: Boolean(body.nickGradient),
          santaHat: Boolean(body.santaHat),
          wealth,
          text: rawText,
          image: chatImage || undefined,
          replyTo,
          sharedDrop,
          ts: Date.now()
        };

        await redisCmd(['LPUSH', CHAT_KEY, JSON.stringify(msg)]);
        await Promise.all([
          redisCmd(['LTRIM', CHAT_KEY, 0, CHAT_MAX_MESSAGES - 1]),
          redisCmd(['EXPIRE', CHAT_KEY, 259200])
        ]);
        return res.status(200).json({ configured: true, message: msg });
      }

      return res.status(405).json({ error: 'Method not allowed' });
    }

    // === MEDIA UPLOAD & SERVING ENDPOINT (?type=media) — supports up to 2MB GIFs cleanly ===
    if (reqType === 'media') {
      if (req.method === 'GET') {
        const mediaId = cleanStr(req.query && req.query.id, 64).replace(/[^a-zA-Z0-9_-]/g, '');
        if (!mediaId || mediaId.length < 8) return res.status(400).end('Invalid media id');
        const dataUrl = await redisCmd(['GET', MEDIA_KEY_PREFIX + mediaId]);
        if (!dataUrl || typeof dataUrl !== 'string') return res.status(404).end('Not found');
        const m = /^data:(image\/(?:gif|webp|png|jpeg));base64,([A-Za-z0-9+/=\s]+)$/.exec(dataUrl);
        if (!m) return res.status(415).end('Unsupported media');
        const buf = Buffer.from(m[2], 'base64');
        res.setHeader('Content-Type', m[1]);
        res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
        return res.status(200).send(buf);
      }
      if (req.method === 'POST') {
        const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
        const playerId = cleanStr(body.playerId, 48).replace(/[^a-zA-Z0-9_-]/g, '');
        const reqToken = cleanStr(body.authToken || req.headers['x-auth-token'], 80);
        if (!playerId || playerId.length < 4 || !(await verifyPlayerToken(playerId, reqToken))) {
          return res.status(403).json({ configured: true, error: 'Ошибка авторизации медиа' });
        }
        if (!(await checkRateLimit(RL_MEDIA_PREFIX, playerId, 20, 60))) {
          return res.status(429).json({ configured: true, error: 'Слишком много загрузок, подожди минуту' });
        }
        const rawData = typeof body.data === 'string' ? body.data.trim() : '';
        if (!rawData || rawData.length > 2900000) {
          return res.status(413).json({ configured: true, error: 'Файл превышает лимит 2 МБ' });
        }
        const low = rawData.toLowerCase();
        if (low.includes('<script') || low.includes('javascript:') || low.includes('onerror') || low.includes('onload')) {
          return res.status(400).json({ configured: true, error: 'Недопустимый файл' });
        }
        if (!/^data:image\/(gif|webp|png|jpeg);base64,/.test(rawData)) {
          return res.status(400).json({ configured: true, error: 'Поддерживаются GIF, WEBP, PNG, JPG' });
        }
        const kind = body.kind === 'banner' ? 'ban' : body.kind === 'chat' ? 'cht' : 'ava';
        const mediaId = `${kind}_${crypto.randomBytes(9).toString('hex')}`;
        if (kind === 'cht') {
          await redisCmd(['SET', MEDIA_KEY_PREFIX + mediaId, rawData, 'EX', '2592000']);
        } else {
          await redisCmd(['SET', MEDIA_KEY_PREFIX + mediaId, rawData]);
        }
        const mediaUrl = `/api/leaderboard?type=media&id=${mediaId}`;
        if (kind === 'ava' || kind === 'ban') {
          try {
            const [cRaw, pRaw] = await Promise.all([
              redisCmd(['HGET', COSMETICS_HASH_KEY, playerId]).catch(() => null),
              redisCmd(['HGET', HASH_KEY, playerId]).catch(() => null)
            ]);
            const cosm = cRaw ? JSON.parse(cRaw) : {};
            if (kind === 'ava') cosm.avatar = mediaUrl;
            else cosm.banner = mediaUrl;
            await redisCmd(['HSET', COSMETICS_HASH_KEY, playerId, JSON.stringify(cosm)]).catch(() => {});
            if (pRaw) {
              const prof = JSON.parse(pRaw);
              if (kind === 'ava') prof.avatar = mediaUrl;
              else prof.banner = mediaUrl;
              await redisCmd(['HSET', HASH_KEY, playerId, JSON.stringify(prof)]).catch(() => {});
            }
          } catch {}
        }
        return res.status(200).json({
          configured: true,
          ok: true,
          id: mediaId,
          url: mediaUrl
        });
      }
      return res.status(405).json({ error: 'Method not allowed' });
    }

    // === PUBLIC PLAYER PROFILE ENDPOINT (?type=profile&id=<id>) ===
    if (reqType === 'profile') {
      if (req.method !== 'GET') return res.status(405).json({ error: 'Method not allowed' });
      const targetId = cleanStr(req.query && req.query.id, 48).replace(/[^a-zA-Z0-9_-]/g, '');
      if (!targetId) return res.status(400).json({ error: 'Missing player id' });
      const [raw, accRaw, revRank] = await Promise.all([
        redisCmd(['HGET', HASH_KEY, targetId]),
        redisCmd(['HGET', ACCOUNTS_HASH_KEY, targetId]).catch(() => null),
        redisCmd(['ZREVRANK', ZSET_KEY, targetId]).catch(() => null)
      ]);
      let profile = null;
      let acc = null;
      try { if (raw) profile = JSON.parse(raw); } catch {}
      try { if (accRaw) acc = JSON.parse(accRaw); } catch {}
      if (!profile && !acc) return res.status(404).json({ configured: true, profile: null });
      if (!profile && acc) {
        const inv = Array.isArray(acc.inventory) ? acc.inventory : [];
        const invVal = inv.reduce((s, x) => s + (Number(x && x.price) || 0), 0);
        profile = {
          id: targetId,
          nickname: (acc.profile && acc.profile.nickname) || 'VoidPlayer',
          tag: (acc.profile && acc.profile.tag) || 'CS2',
          avatar: (acc.profile && acc.profile.avatar) || '',
          banner: (acc.profile && acc.profile.banner) || '',
          frame: (acc.profile && acc.profile.frame) || 'none',
          nickColor1: (acc.profile && acc.profile.nickColor1) || '',
          nickColor2: (acc.profile && acc.profile.nickColor2) || '',
          nickGradient: Boolean(acc.profile && acc.profile.nickGradient),
          santaHat: Boolean(acc.profile && acc.profile.santaHat),
          showcase: Array.isArray(acc.profile && acc.profile.showcase) ? acc.profile.showcase.slice(0, 3).map(sanitizeSkinItem).filter(Boolean) : [],
          balance: Math.round(Number(acc.balance) || 0),
          inventoryValue: Math.round(invVal),
          totalWealth: Math.round((Number(acc.balance) || 0) + invVal),
          opened: (acc.stats && acc.stats.opened) || 0,
          spent: (acc.stats && acc.stats.spent) || 0,
          won: (acc.stats && acc.stats.won) || 0,
          upgradesTotal: (acc.stats && acc.stats.upgradesTotal) || 0,
          upgradesWon: (acc.stats && acc.stats.upgradesWon) || 0,
          joinedAt: (acc.profile && acc.profile.joinedAt) || Date.now(),
          byRarity: (acc.stats && acc.stats.byRarity) || null,
          bestDrop: (acc.stats && acc.stats.bestDrop) || null,
          topSkins: [],
          recentDrops: Array.isArray(acc.recentDrops) ? acc.recentDrops.slice(0, 12) : []
        };
      }
      // Merge freshest live cosmetics & current inventory from account store
      if (acc && acc.profile) {
        if (acc.profile.avatar) profile.avatar = acc.profile.avatar;
        if (acc.profile.banner) profile.banner = acc.profile.banner;
        if (acc.profile.frame) profile.frame = acc.profile.frame;
        if (acc.profile.nickColor1 !== undefined) profile.nickColor1 = acc.profile.nickColor1;
        if (acc.profile.nickColor2 !== undefined) profile.nickColor2 = acc.profile.nickColor2;
        if (acc.profile.nickGradient !== undefined) profile.nickGradient = Boolean(acc.profile.nickGradient);
        if (acc.profile.santaHat !== undefined) profile.santaHat = Boolean(acc.profile.santaHat);
        if (acc.profile.nickname) profile.nickname = acc.profile.nickname;
        if (acc.profile.tag) profile.tag = acc.profile.tag;
        if (Array.isArray(acc.profile.showcase)) {
          profile.showcase = acc.profile.showcase.slice(0, 3).map(sanitizeSkinItem).filter(Boolean);
        }
      }
      if (acc && Array.isArray(acc.inventory)) {
        const liveInv = [...acc.inventory]
          .sort((a, b) => (Number(b && b.price) || 0) - (Number(a && a.price) || 0))
          .slice(0, 48)
          .map(sanitizeSkinItem)
          .filter(Boolean);
        profile.currentInventory = liveInv;
        profile.inventoryCount = acc.inventory.length;
        const liveInvVal = acc.inventory.reduce((s, x) => s + (Number(x && x.price) || 0), 0);
        profile.inventoryValue = Math.round(liveInvVal);
        if (Number.isFinite(Number(acc.balance))) {
          profile.balance = Math.round(Number(acc.balance));
          profile.totalWealth = Math.round(profile.balance + profile.inventoryValue);
        }
      } else {
        profile.currentInventory = Array.isArray(profile.topSkins) ? profile.topSkins : [];
        profile.inventoryCount = profile.currentInventory.length;
      }
      profile.rank = revRank !== null && revRank !== undefined ? Number(revRank) + 1 : null;
      return res.status(200).json({ configured: true, profile });
    }

    // === GLOBAL LIVE DROPS ENDPOINT (?type=drops) ===
    if (reqType === 'drops') {
      if (req.method === 'GET') {
        const rawList = await redisCmd(['LRANGE', DROPS_KEY, 0, 24]);
        const drops = [];
        if (Array.isArray(rawList)) {
          for (const item of rawList) {
            try {
              const parsed = typeof item === 'string' ? JSON.parse(item) : item;
              if (parsed && parsed.skinId) drops.push(parsed);
            } catch {}
          }
        }
        return res.status(200).json({ configured: true, drops });
      }

      if (req.method === 'POST') {
        const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
        const incoming = Array.isArray(body.drops) ? body.drops.slice(0, 7) : [body];
        const playerId = cleanStr(body.playerId, 48).replace(/[^a-zA-Z0-9_-]/g, '');
        const reqToken = cleanStr(body.authToken || req.headers['x-auth-token'], 80);
        if (!playerId || !(await verifyPlayerToken(playerId, reqToken))) {
          return res.status(403).json({ configured: true, error: 'Unauthorized drop push' });
        }
        if (!(await checkRateLimit(RL_DROP_PREFIX, playerId, 14, 15))) {
          return res.status(429).json({ configured: true, error: 'Too many drops' });
        }
        const nick = cleanStr(body.nickname, 24) || 'Player';
        const avatar = await offloadMediaIfLarge(safeAvatar(body.avatar), 'ava_m');
        const pushed = [];

        for (const d of incoming) {
          if (!d || !d.skinId) continue;
          const record = {
            id: cleanStr(d.uid || ('d_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6)), 40),
            playerId,
            skinId: cleanStr(d.skinId, 64),
            weapon: cleanStr(d.weapon, 40),
            name: cleanStr(d.name, 48),
            fullName: cleanStr(d.fullName, 80),
            rarity: ['blue', 'purple', 'pink', 'red', 'gold'].includes(d.rarity) ? d.rarity : 'blue',
            price: Math.max(0, Math.min(MAX_SINGLE_SKIN_PRICE, Math.round(Number(d.price) || 0))),
            statTrak: Boolean(d.statTrak),
            isUpgrade: Boolean(d.isUpgrade),
            caseName: cleanStr(d.caseName, 40) || '',
            nickname: nick,
            avatar,
            ts: Date.now()
          };
          await redisCmd(['LPUSH', DROPS_KEY, JSON.stringify(record)]);
          pushed.push(record);
        }
        if (pushed.length) {
          await redisCmd(['LTRIM', DROPS_KEY, 0, 29]);
        }
        return res.status(200).json({ configured: true, pushed: pushed.length });
      }

      return res.status(405).json({ error: 'Method not allowed' });
    }

    // === GLOBAL RICH PLAYERS LEADERBOARD ===
    if (req.method === 'GET') {
      const zres = await redisCmd(['ZREVRANGE', ZSET_KEY, 0, 49, 'WITHSCORES']);
      if (!Array.isArray(zres) || zres.length === 0) {
        return res.status(200).json({ configured: true, players: [] });
      }

      const ids = [];
      const scores = new Map();
      for (let i = 0; i < zres.length; i += 2) {
        const id = String(zres[i]);
        const score = Math.round(Number(zres[i + 1]) || 0);
        ids.push(id);
        scores.set(id, score);
      }

      const [profilesRaw, cosmeticsRaw, verifiedRaw] = await Promise.all([
        redisCmd(['HMGET', HASH_KEY, ...ids]),
        redisCmd(['HMGET', COSMETICS_HASH_KEY, ...ids]).catch(() => null),
        redisCmd(['SMEMBERS', VERIFIED_SET_KEY]).catch(() => [])
      ]);
      const verifiedSet = new Set(Array.isArray(verifiedRaw) ? verifiedRaw : []);
      const parsedList = [];
      for (let i = 0; i < ids.length; i++) {
        const id = ids[i];
        let profile = null;
        let cosm = null;
        try { profile = profilesRaw && profilesRaw[i] ? JSON.parse(profilesRaw[i]) : null; } catch {}
        try { cosm = cosmeticsRaw && cosmeticsRaw[i] ? JSON.parse(cosmeticsRaw[i]) : null; } catch {}
        if (profile) {
          profile.verified = verifiedSet.has(id);
          if (cosm) {
            if (cosm.avatar) profile.avatar = cosm.avatar;
            if (cosm.frame && cosm.frame !== 'none') profile.frame = cosm.frame;
            if (cosm.nickColor1 !== undefined && cosm.nickColor1) profile.nickColor1 = cosm.nickColor1;
            if (cosm.nickColor2 !== undefined && cosm.nickColor2) profile.nickColor2 = cosm.nickColor2;
            if (cosm.nickGradient !== undefined) profile.nickGradient = Boolean(cosm.nickGradient);
            if (cosm.santaHat !== undefined) profile.santaHat = Boolean(cosm.santaHat);
          }
          parsedList.push({ id, profile });
        }
      }

      // Auto-offload any legacy inline base64 GIFs (>12KB) to cached /api/leaderboard?type=media&id=... URLs in parallel!
      const players = await Promise.all(parsedList.map(async ({ id, profile }, idx) => {
        let ava = profile.avatar || '';
        let dirty = false;
        if (ava.length > 12000 && ava.startsWith('data:image/')) {
          ava = await offloadMediaIfLarge(ava, 'ava_m');
          profile.avatar = ava;
          dirty = true;
        }
        if (profile.banner && profile.banner.length > 12000 && profile.banner.startsWith('data:image/')) {
          profile.banner = await offloadMediaIfLarge(profile.banner, 'ban_m');
          dirty = true;
        }
        if (dirty) {
          redisCmd(['HSET', HASH_KEY, id, JSON.stringify(profile)]).catch(() => {});
        }
        return {
          id,
          rank: idx + 1,
          nickname: profile.nickname || 'Player',
          tag: profile.tag || 'CS2',
          avatar: ava,
          frame: profile.frame || 'none',
          nickColor1: profile.nickColor1 || '',
          nickColor2: profile.nickColor2 || '',
          nickGradient: Boolean(profile.nickGradient),
          santaHat: Boolean(profile.santaHat),
          balance: Math.round(Number(profile.balance) || 0),
          inventoryValue: Math.round(Number(profile.inventoryValue) || 0),
          totalWealth: scores.get(id) ?? Math.round((Number(profile.balance) || 0) + (Number(profile.inventoryValue) || 0)),
          opened: Number(profile.opened) || 0,
          upgradesTotal: Number(profile.upgradesTotal) || 0,
          upgradesWon: Number(profile.upgradesWon) || 0,
          bestDrop: profile.bestDrop ? {
            fullName: profile.bestDrop.fullName,
            rarity: profile.bestDrop.rarity,
            price: profile.bestDrop.price
          } : null,
          updatedAt: profile.updatedAt || Date.now()
        };
      }));

      return res.status(200).json({ configured: true, players });
    }

    if (req.method === 'POST') {
      const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
      const id = cleanStr(body.id, 48).replace(/[^a-zA-Z0-9_-]/g, '');
      if (!id || id.length < 4) {
        return res.status(400).json({ error: 'Invalid player id' });
      }
      const reqToken = cleanStr(body.authToken || req.headers['x-auth-token'], 80);
      if (!(await verifyPlayerToken(id, reqToken))) {
        return res.status(403).json({ configured: true, cheatDetected: true, error: 'Ошибка авторизации профиля' });
      }
      if (!(await checkRateLimit(RL_LB_PREFIX, id, 30, 30))) {
        return res.status(429).json({ configured: true, error: 'Слишком частые запросы' });
      }

      const nickname = cleanStr(body.nickname, 24) || 'Player';
      const tag = cleanStr(body.tag, 26) || 'CS2';
      const balance = Math.max(0, Math.min(MAX_BALANCE, Math.round(Number(body.balance) || 0)));
      const inventoryValue = Math.max(0, Math.min(MAX_BALANCE, Math.round(Number(body.inventoryValue) || 0)));
      const totalWealth = Math.round(balance + inventoryValue);
      const opened = Math.max(0, Math.min(1000000, Math.floor(Number(body.opened) || 0)));
      const upgradesTotal = Math.max(0, Math.min(1000000, Math.floor(Number(body.upgradesTotal) || 0)));
      const upgradesWon = Math.max(0, Math.min(1000000, Math.floor(Number(body.upgradesWon) || 0)));
      const spent = Math.max(0, Math.min(250000000000, Math.round(Number(body.spent) || 0)));
      const won = Math.max(0, Math.min(250000000000, Math.round(Number(body.won) || 0)));
      const joinedAt = Number(body.joinedAt) || Date.now();
      const avatar = await offloadMediaIfLarge(safeAvatar(body.avatar), 'ava_m');
      const bannerVal = await offloadMediaIfLarge(safeBanner(body.banner), 'ban_m');

      const br = body.byRarity && typeof body.byRarity === 'object' ? body.byRarity : {};
      const byRarity = {
        blue: Math.max(0, Math.floor(Number(br.blue) || 0)),
        purple: Math.max(0, Math.floor(Number(br.purple) || 0)),
        pink: Math.max(0, Math.floor(Number(br.pink) || 0)),
        red: Math.max(0, Math.floor(Number(br.red) || 0)),
        gold: Math.max(0, Math.floor(Number(br.gold) || 0))
      };

      const bestDrop = sanitizeSkinItem(body.bestDrop);
      const topSkins = Array.isArray(body.topSkins)
        ? body.topSkins.slice(0, 12).map(sanitizeSkinItem).filter(Boolean)
        : [];
      const recentDrops = Array.isArray(body.recentDrops)
        ? body.recentDrops.slice(0, 12).map(sanitizeSkinItem).filter(Boolean)
        : [];

      const record = {
        id,
        nickname,
        tag,
        avatar,
        banner: bannerVal,
        frame: cleanStr(body.frame || 'none', 24) || 'none',
        nickColor1: safeHex(body.nickColor1),
        nickColor2: safeHex(body.nickColor2),
        nickGradient: Boolean(body.nickGradient),
        santaHat: Boolean(body.santaHat),
        balance,
        inventoryValue,
        totalWealth,
        opened,
        upgradesTotal,
        upgradesWon,
        spent,
        won,
        joinedAt,
        byRarity,
        bestDrop,
        showcase: Array.isArray(body.showcase) ? body.showcase.slice(0, 3).map(sanitizeSkinItem).filter(Boolean) : [],
        topSkins,
        recentDrops,
        updatedAt: Date.now()
      };

      const prevRaw = await redisCmd(['HGET', HASH_KEY, id]);
      if (prevRaw) {
        try {
          const prev = JSON.parse(prevRaw);
          const prevWealth = Number(prev.totalWealth) || 0;
          const wealthDelta = totalWealth - prevWealth;
          const openedDelta = opened - (Number(prev.opened) || 0);
          const upgDelta = upgradesTotal - (Number(prev.upgradesTotal) || 0);
          if (openedDelta < 0 || upgDelta < 0) {
            const staleRank = await redisCmd(['ZREVRANK', ZSET_KEY, id]);
            return res.status(200).json({ configured: true, stale: true, rank: staleRank !== null && staleRank !== undefined ? Number(staleRank) + 1 : null });
          }
          // Allow legitimate jumps from Case Battles, 5M Mystery Case (up to 150M drops), Market sales, Promos & Admin grants
          const maxGain = 1000000000 + Math.max(1, openedDelta) * 200000000 + upgDelta * 200000000;
          if (wealthDelta > maxGain) {
            return res.status(403).json({ configured: true, cheatDetected: true, error: 'Античит: аномальный прирост капитала' });
          }
        } catch {}
      } else if (opened === 0 && upgradesTotal === 0 && totalWealth > 1000000000) {
        return res.status(403).json({ configured: true, cheatDetected: true, error: 'Античит: фейковый стартовый баланс' });
      }

      const cosmRecord = {
        avatar,
        banner: bannerVal,
        frame: record.frame,
        nickColor1: record.nickColor1,
        nickColor2: record.nickColor2,
        nickGradient: record.nickGradient,
        santaHat: record.santaHat
      };
      await Promise.all([
        redisCmd(['ZADD', ZSET_KEY, totalWealth, id]),
        redisCmd(['HSET', HASH_KEY, id, JSON.stringify(record)]),
        redisCmd(['HSET', COSMETICS_HASH_KEY, id, JSON.stringify(cosmRecord)])
      ]);
      const revRank = await redisCmd(['ZREVRANK', ZSET_KEY, id]);

      return res.status(200).json({
        configured: true,
        rank: revRank !== null && revRank !== undefined ? Number(revRank) + 1 : null,
        totalWealth
      });
    }

    return res.status(405).json({ error: 'Method not allowed' });
  } catch (err) {
    return res.status(500).json({
      configured: true,
      error: err && err.message ? err.message : 'Leaderboard server error'
    });
  }
}
