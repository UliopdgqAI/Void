// Vercel Serverless Function: Real Global Leaderboard powered by Upstash Redis (Vercel Marketplace)
// Zero npm dependencies required — uses native Node 18+ fetch with Upstash REST API.

const REDIS_URL =
  process.env.KV_REST_API_URL ||
  process.env.UPSTASH_REDIS_REST_API_URL ||
  '';
const REDIS_TOKEN =
  process.env.KV_REST_API_TOKEN ||
  process.env.UPSTASH_REDIS_REST_API_TOKEN ||
  '';

const WEALTH_KEY = 'voidcase:wealth:zset';
const PROFILES_KEY = 'voidcase:profiles:hash';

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
    throw new Error(`Redis HTTP ${res.status}`);
  }
  const data = await res.json();
  if (data.error) throw new Error(data.error);
  return data.result;
}

function sanitizeStr(val, maxLen, fallback = '') {
  if (typeof val !== 'string') return fallback;
  return val.replace(/[<>]/g, '').trim().slice(0, maxLen) || fallback;
}

function sanitizeNum(val, maxVal = 1e9) {
  const n = Number(val);
  if (!Number.isFinite(n) || n < 0) return 0;
  return Math.min(maxVal, Math.round(n * 100) / 100);
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store, max-age=0');

  if (!REDIS_URL || !REDIS_TOKEN) {
    return res.status(200).json({
      configured: false,
      players: [],
      message: 'Upstash Redis не подключён в Vercel (добавьте интеграцию Upstash Redis в Storage).'
    });
  }

  try {
    if (req.method === 'GET') {
      // Fetch top 50 richest players descending
      const raw = await redisCmd(['ZREVRANGE', WEALTH_KEY, '0', '49', 'WITHSCORES']);
      if (!Array.isArray(raw) || raw.length === 0) {
        return res.status(200).json({ configured: true, players: [] });
      }

      const ids = [];
      const scores = {};
      for (let i = 0; i < raw.length; i += 2) {
        const id = raw[i];
        const score = Number(raw[i + 1]) || 0;
        ids.push(id);
        scores[id] = score;
      }

      const profilesRaw = await redisCmd(['HMGET', PROFILES_KEY, ...ids]);
      const players = [];
      ids.forEach((id, idx) => {
        const pStr = Array.isArray(profilesRaw) ? profilesRaw[idx] : null;
        if (!pStr) return;
        try {
          const p = JSON.parse(pStr);
          players.push({
            id,
            rank: players.length + 1,
            nickname: p.nickname || 'Player',
            tag: p.tag || 'CS2 Player',
            avatar: p.avatar || '',
            balance: Number(p.balance) || 0,
            inventoryValue: Number(p.inventoryValue) || 0,
            totalWealth: scores[id] ?? (Number(p.totalWealth) || 0),
            opened: Number(p.opened) || 0,
            upgradesWon: Number(p.upgradesWon) || 0,
            bestDrop: p.bestDrop || null,
            updatedAt: p.updatedAt || Date.now()
          });
        } catch (_) {}
      });

      return res.status(200).json({ configured: true, players });
    }

    if (req.method === 'POST') {
      const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
      const id = sanitizeStr(body.id, 64);
      if (!id || !/^[a-zA-Z0-9_-]{6,64}$/.test(id)) {
        return res.status(400).json({ error: 'Invalid player id' });
      }

      const balance = sanitizeNum(body.balance, 50000000);
      const inventoryValue = sanitizeNum(body.inventoryValue, 50000000);
      const totalWealth = Math.round((balance + inventoryValue) * 100) / 100;

      // Limit avatar size to keep Redis fast
      let avatar = '';
      if (typeof body.avatar === 'string' && body.avatar.length <= 45000) {
        if (body.avatar.startsWith('data:image/')) {
          avatar = body.avatar;
        }
      }

      let bestDrop = null;
      if (body.bestDrop && typeof body.bestDrop === 'object') {
        bestDrop = {
          fullName: sanitizeStr(body.bestDrop.fullName, 80),
          rarity: sanitizeStr(body.bestDrop.rarity, 16, 'blue'),
          price: sanitizeNum(body.bestDrop.price, 10000000)
        };
      }

      const profileObj = {
        nickname: sanitizeStr(body.nickname, 22, 'VoidPlayer'),
        tag: sanitizeStr(body.tag, 26, 'CS2 Player'),
        avatar,
        balance,
        inventoryValue,
        totalWealth,
        opened: Math.floor(sanitizeNum(body.opened, 1000000)),
        upgradesWon: Math.floor(sanitizeNum(body.upgradesWon, 1000000)),
        bestDrop,
        updatedAt: Date.now()
      };

      await Promise.all([
        redisCmd(['ZADD', WEALTH_KEY, String(totalWealth), id]),
        redisCmd(['HSET', PROFILES_KEY, id, JSON.stringify(profileObj)])
      ]);

      const rankZero = await redisCmd(['ZREVRANK', WEALTH_KEY, id]);
      return res.status(200).json({
        configured: true,
        ok: true,
        rank: typeof rankZero === 'number' ? rankZero + 1 : null,
        totalWealth
      });
    }

    res.setHeader('Allow', 'GET, POST');
    return res.status(405).json({ error: 'Method not allowed' });
  } catch (err) {
    console.error('Leaderboard API error:', err);
    return res.status(500).json({ error: 'Leaderboard storage error' });
  }
}
