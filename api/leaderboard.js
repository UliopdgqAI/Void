// Vercel Serverless Function: Real Global Leaderboard & Live Drops powered by Upstash Redis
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
  if (
    avatar.length > 45000 ||
    !(avatar.startsWith('data:image/webp;base64,') ||
      avatar.startsWith('data:image/png;base64,') ||
      avatar.startsWith('data:image/jpeg;base64,') ||
      avatar.startsWith('data:image/svg+xml;utf8,'))
  ) {
    avatar = '';
  }
  return avatar;
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store, max-age=0');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }

  const reqType = (req.query && req.query.type) || '';

  if (!REDIS_URL || !REDIS_TOKEN) {
    if (reqType === 'drops') {
      return res.status(200).json({ configured: false, drops: [] });
    }
    return res.status(200).json({
      configured: false,
      players: [],
      message: 'Upstash Redis not connected yet.'
    });
  }

  try {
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
        const nick = cleanStr(body.nickname, 24) || 'Player';
        const avatar = safeAvatar(body.avatar);
        const pushed = [];

        for (const d of incoming) {
          if (!d || !d.skinId) continue;
          const record = {
            id: cleanStr(d.uid || ('d_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6)), 40),
            skinId: cleanStr(d.skinId, 64),
            weapon: cleanStr(d.weapon, 40),
            name: cleanStr(d.name, 48),
            fullName: cleanStr(d.fullName, 80),
            rarity: ['blue', 'purple', 'pink', 'red', 'gold'].includes(d.rarity) ? d.rarity : 'blue',
            price: Math.max(0, Math.min(50000000, Math.round(Number(d.price) || 0))),
            statTrak: Boolean(d.statTrak),
            isUpgrade: Boolean(d.isUpgrade),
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
          upgradesWon: Number(profile.upgradesWon) || 0,
          bestDrop: profile.bestDrop || null,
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

      const nickname = cleanStr(body.nickname, 24) || 'Player';
      const tag = cleanStr(body.tag, 26) || 'CS2';
      const balance = Math.max(0, Math.min(500000000, Math.round(Number(body.balance) || 0)));
      const inventoryValue = Math.max(0, Math.min(500000000, Math.round(Number(body.inventoryValue) || 0)));
      const totalWealth = Math.round(balance + inventoryValue);
      const opened = Math.max(0, Math.min(1000000, Math.floor(Number(body.opened) || 0)));
      const upgradesWon = Math.max(0, Math.min(1000000, Math.floor(Number(body.upgradesWon) || 0)));
      const avatar = safeAvatar(body.avatar);

      let bestDrop = null;
      if (body.bestDrop && typeof body.bestDrop === 'object') {
        bestDrop = {
          fullName: cleanStr(body.bestDrop.fullName, 64),
          rarity: ['blue', 'purple', 'pink', 'red', 'gold'].includes(body.bestDrop.rarity)
            ? body.bestDrop.rarity
            : 'blue',
          price: Math.max(0, Math.min(50000000, Math.round(Number(body.bestDrop.price) || 0)))
        };
      }

      const record = {
        id,
        nickname,
        tag,
        avatar,
        balance,
        inventoryValue,
        totalWealth,
        opened,
        upgradesWon,
        bestDrop,
        updatedAt: Date.now()
      };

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
