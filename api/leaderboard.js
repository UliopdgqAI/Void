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
const HASH_KEY = 'voidcase:profiles:hash:v6';
const DROPS_KEY = 'voidcase:livedrops:list:v6';
const CHAT_KEY = 'voidcase:chat:list:v1';
const CHAT_TYPING_KEY = 'voidcase:chat:typing:v1';
const RL_CHAT_PREFIX = 'voidcase:rl:chat:';
const RL_CHAT_COOLDOWN = 'voidcase:rl:chatcd:';
const TOKENS_HASH_KEY = 'voidcase:acctokens:hash:v2';
const RL_LB_PREFIX = 'voidcase:rl:lb:';
const RL_DROP_PREFIX = 'voidcase:rl:drop:';
const MAX_SINGLE_SKIN_PRICE = 25000000;
const MAX_BALANCE = 1000000000;
const BAN_IP_PREFIX = 'voidcase:ban:v4:ip:';
const STRIKE_IP_PREFIX = 'voidcase:strikes:v4:ip:';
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
  if (clen > 350000) {
    await recordIpStrike(ip, 'Oversized payload flood', 3, 7200);
    res.status(413).json({ configured: true, blocked: true, error: 'Payload too large' });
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

function safeAvatar(raw) {
  let avatar = typeof raw === 'string' ? raw.trim() : '';
  if (!avatar || avatar.length > 48000) return '';
  const low = avatar.toLowerCase();
  if (low.includes('<script') || low.includes('javascript:') || low.includes('onerror') || low.includes('onload') || low.includes('foreignobject') || low.includes('onclick')) {
    return '';
  }
  if (
    !(avatar.startsWith('data:image/webp;base64,') ||
      avatar.startsWith('data:image/png;base64,') ||
      avatar.startsWith('data:image/jpeg;base64,') ||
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
    timestamp: Number(d.timestamp) || Date.now()
  };
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store, max-age=0');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Auth-Token');

  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }

  const reqType = (req.query && req.query.type) || '';

  if (!REDIS_URL || !REDIS_TOKEN) {
    if (reqType === 'drops') return res.status(200).json({ configured: false, drops: [] });
    if (reqType === 'chat') return res.status(200).json({ configured: false, messages: [] });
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

        // === LIVE PLAYER CHAT ENDPOINT (?type=chat) ===
    if (reqType === 'chat') {
      if (req.method === 'GET') {
        const rawList = await redisCmd(['LRANGE', CHAT_KEY, 0, 59]);
        const messages = [];
        if (Array.isArray(rawList)) {
          for (const item of rawList) {
            try {
              const parsed = typeof item === 'string' ? JSON.parse(item) : item;
              if (parsed && parsed.text) messages.push(parsed);
            } catch {}
          }
        }
        messages.reverse();
        let typing = null;
        try {
          const tRaw = await redisCmd(['GET', CHAT_TYPING_KEY]);
          if (tRaw) {
            const tp = JSON.parse(tRaw);
            if (tp && tp.nickname && (Date.now() - (Number(tp.ts) || 0)) < 7000) typing = tp;
          }
        } catch {}
        return res.status(200).json({ configured: true, messages, typing });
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

        const rawText = String(body.text || '').replace(/[\r\n]+/g, ' ').replace(/[<>]/g, '').trim().slice(0, 220);
        if (!rawText) {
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
        const avatar = safeAvatar(body.avatar);
        const wealth = Math.max(0, Math.min(MAX_BALANCE, Math.round(Number(body.wealth) || 0)));

        const msg = {
          id: 'm_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6),
          playerId,
          nickname,
          tag,
          avatar,
          wealth,
          text: rawText,
          ts: Date.now()
        };

        await redisCmd(['LPUSH', CHAT_KEY, JSON.stringify(msg)]);
        await redisCmd(['LTRIM', CHAT_KEY, 0, 59]);
        return res.status(200).json({ configured: true, message: msg });
      }

      return res.status(405).json({ error: 'Method not allowed' });
    }

    // === PUBLIC PLAYER PROFILE ENDPOINT (?type=profile&id=<id>) ===
    if (reqType === 'profile') {
      if (req.method !== 'GET') return res.status(405).json({ error: 'Method not allowed' });
      const targetId = cleanStr(req.query && req.query.id, 48).replace(/[^a-zA-Z0-9_-]/g, '');
      if (!targetId) return res.status(400).json({ error: 'Missing player id' });
      const raw = await redisCmd(['HGET', HASH_KEY, targetId]);
      if (!raw) return res.status(404).json({ configured: true, profile: null });
      let profile = null;
      try { profile = JSON.parse(raw); } catch {}
      if (!profile) return res.status(404).json({ configured: true, profile: null });
      const revRank = await redisCmd(['ZREVRANK', ZSET_KEY, targetId]);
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
        const avatar = safeAvatar(body.avatar);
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

      const profilesRaw = await redisCmd(['HMGET', HASH_KEY, ...ids]);
      const players = [];
      for (let i = 0; i < ids.length; i++) {
        const id = ids[i];
        let profile = null;
        try {
          profile = profilesRaw && profilesRaw[i] ? JSON.parse(profilesRaw[i]) : null;
        } catch {}
        if (!profile) continue;
        players.push({
          id,
          rank: players.length + 1,
          nickname: profile.nickname || 'Player',
          tag: profile.tag || 'CS2',
          avatar: profile.avatar || '',
          balance: Math.round(Number(profile.balance) || 0),
          inventoryValue: Math.round(Number(profile.inventoryValue) || 0),
          totalWealth: scores.get(id) ?? Math.round((Number(profile.balance) || 0) + (Number(profile.inventoryValue) || 0)),
          opened: Number(profile.opened) || 0,
          upgradesTotal: Number(profile.upgradesTotal) || 0,
          upgradesWon: Number(profile.upgradesWon) || 0,
          spent: Math.round(Number(profile.spent) || 0),
          won: Math.round(Number(profile.won) || 0),
          joinedAt: Number(profile.joinedAt) || Date.now(),
          byRarity: profile.byRarity || null,
          bestDrop: profile.bestDrop || null,
          topSkins: Array.isArray(profile.topSkins) ? profile.topSkins.slice(0, 12) : [],
          recentDrops: Array.isArray(profile.recentDrops) ? profile.recentDrops.slice(0, 12) : [],
          updatedAt: profile.updatedAt || Date.now()
        });
      }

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
      const spent = Math.max(0, Math.min(50000000000, Math.round(Number(body.spent) || 0)));
      const won = Math.max(0, Math.min(50000000000, Math.round(Number(body.won) || 0)));
      const joinedAt = Number(body.joinedAt) || Date.now();
      const avatar = safeAvatar(body.avatar);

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
          if (openedDelta === 0 && upgDelta === 0 && wealthDelta > 350000) {
            return res.status(403).json({ configured: true, cheatDetected: true, error: 'Античит: накрутка баланса заблокирована' });
          }
          const maxGain = 250000 + Math.max(1, openedDelta) * 15000000 + upgDelta * 15000000;
          if (wealthDelta > maxGain) {
            // no IP ban on gameplay check
            return res.status(403).json({ configured: true, cheatDetected: true, error: 'Античит: аномальный прирост капитала' });
          }
        } catch {}
      } else if (opened === 0 && upgradesTotal === 0 && totalWealth > 25000) {
        // no IP ban on gameplay check
            return res.status(403).json({ configured: true, cheatDetected: true, error: 'Античит: фейковый стартовый баланс' });
      }

      await redisCmd(['ZADD', ZSET_KEY, totalWealth, id]);
      await redisCmd(['HSET', HASH_KEY, id, JSON.stringify(record)]);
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
