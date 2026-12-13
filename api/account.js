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
const SYNCCODES_HASH_KEY = 'voidcase:synccodes:hash:v1';
const TOKENS_HASH_KEY = 'voidcase:acctokens:hash:v1';
const RATELIMIT_PREFIX = 'voidcase:rl:acc:';

const MAX_SINGLE_SKIN_PRICE = 3500000;
const MAX_BALANCE = 250000000;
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
  if (!avatar || avatar.length > 48000) return '';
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
      avatar.startsWith('data:image/svg+xml;utf8,'))
  ) {
    return '';
  }
  return avatar;
}

function sanitizeInvItem(it) {
  if (!it || typeof it !== 'object') return null;
  const rar = ['blue', 'purple', 'pink', 'red', 'gold'].includes(it.rarity) ? it.rarity : 'blue';
  const rawPrice = Number(it.price) || 0;
  if (!Number.isFinite(rawPrice) || rawPrice < 0 || rawPrice > MAX_SINGLE_SKIN_PRICE) return null;
  return {
    uid: cleanStr(it.uid, 48),
    skinId: cleanStr(it.skinId, 80),
    weapon: cleanStr(it.weapon, 44),
    name: cleanStr(it.name, 56),
    fullName: cleanStr(it.fullName, 96),
    rarity: rar,
    price: +(rawPrice).toFixed(2),
    wearCode: cleanStr(it.wearCode, 6) || 'FT',
    wearName: cleanStr(it.wearName, 24) || 'Field-Tested',
    floatVal: Math.max(0, Math.min(1, Number(it.floatVal) || 0.15)),
    statTrak: Boolean(it.statTrak),
    sourceType: it.sourceType === 'upgrade' ? 'upgrade' : 'case',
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

  const invRaw = Array.isArray(body.inventory) ? body.inventory.slice(0, 450) : [];
  const inventory = invRaw.map(sanitizeInvItem).filter(Boolean);

  const recRaw = Array.isArray(body.recentDrops) ? body.recentDrops.slice(0, 40) : [];
  const recentDrops = recRaw.map(sanitizeInvItem).filter(Boolean);

  return {
    playerId: id,
    syncCode,
    onboarded: Boolean(body.onboarded),
    balance: Math.max(0, Math.min(MAX_BALANCE, +(Number(body.balance) || 0).toFixed(2))),
    lastRefillAt: Math.max(0, Math.min(Date.now() + 60000, Number(body.lastRefillAt) || 0)),
    profile: {
      nickname: cleanStr(profileIn.nickname || 'VoidPlayer', 22) || 'VoidPlayer',
      tag: cleanStr(profileIn.tag || 'Global Elite', 24) || 'Global Elite',
      avatar: safeAvatar(profileIn.avatar),
      joinedAt: Number(profileIn.joinedAt) || Date.now()
    },
    inventory,
    recentDrops,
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
    // Brand new account claiming > 50k with 0 cases opened and 0 upgrades -> obvious cheat!
    const opened = incoming.stats.opened || 0;
    const upgs = incoming.stats.upgradesTotal || 0;
    if (opened === 0 && upgs === 0 && calcWealth(incoming) > 25000) {
      return 'Невозможный стартовый баланс без открытий';
    }
    return null;
  }

  const prevWealth = calcWealth(existing);
  const nextWealth = calcWealth(incoming);
  const wealthDelta = nextWealth - prevWealth;

  const openedDelta = (incoming.stats.opened || 0) - (existing.stats.opened || 0);
  const upgDelta = (incoming.stats.upgradesTotal || 0) - (existing.stats.upgradesTotal || 0);

  // Never allow negative stats rollback to fake deltas
  if (openedDelta < 0 || upgDelta < 0) {
    return 'Подмена статистики';
  }

  // If wealth jumped by > 12,000 without ANY case opened or upgrade performed (even accounting for +7500 refill)
  if (openedDelta === 0 && upgDelta === 0 && wealthDelta > REFILL_AMOUNT + 500) {
    return 'Накрутка баланса без игровой активности';
  }

  // Enforce refill cooldown if balance increased without activity
  if (openedDelta === 0 && upgDelta === 0 && wealthDelta > 500) {
    const prevRefill = Number(existing.lastRefillAt || 0);
    if (prevRefill > 0 && (Date.now() - prevRefill) < (REFILL_COOLDOWN_MS - 15000)) {
      return 'Попытка обхода таймера пополнения';
    }
  }

  // Hard sanity cap per sync window: max plausible gain per single sync
  const maxPlausibleGain = REFILL_AMOUNT + openedDelta * 2200000 + upgDelta * 2500000 + 25000;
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

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store, max-age=0');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Auth-Token');

  if (req.method === 'OPTIONS') return res.status(204).end();

  if (!REDIS_URL || !REDIS_TOKEN) {
    return res.status(200).json({ ok: false, configured: false });
  }

  try {
    if (req.method === 'GET') {
      let playerId = cleanStr(req.query && req.query.id, 64);
      const code = cleanSyncCode(req.query && req.query.code);
      const isCodeRestore = Boolean(!playerId && code);

      if (isCodeRestore) {
        const mappedId = await redisCmd(['HGET', SYNCCODES_HASH_KEY, code]);
        if (!mappedId) {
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
        return res.status(200).json({ ok: true, configured: true, account, authToken: token });
      }

      // Public/ID read: strip secret syncCode unless caller proves ownership with X-Auth-Token
      const reqToken = cleanStr(req.headers['x-auth-token'], 80);
      const storedToken = await redisCmd(['HGET', TOKENS_HASH_KEY, playerId]);
      const isOwner = storedToken && reqToken && storedToken === reqToken;
      if (!isOwner) {
        const safePublic = { ...account };
        delete safePublic.syncCode;
        return res.status(200).json({ ok: true, configured: true, account: safePublic });
      }
      return res.status(200).json({ ok: true, configured: true, account });
    }

    if (req.method === 'POST') {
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
      if (storedToken && providedToken !== storedToken) {
        // Allow seamless migration only if caller proves they know the account's secret syncCode
        if (!(existing && existing.syncCode && incoming.syncCode && existing.syncCode === incoming.syncCode)) {
          return res.status(403).json({
            ok: false,
            configured: true,
            cheatDetected: true,
            error: 'Ошибка авторизации аккаунта'
          });
        }
      }

      // Issue authToken for new/migrating accounts
      let issuedToken = null;
      if (!storedToken) {
        storedToken = genAuthToken();
        issuedToken = storedToken;
        await redisCmd(['HSET', TOKENS_HASH_KEY, incoming.playerId, storedToken]);
      }

      // Anti-reset guard: never overwrite rich cloud account with fresh starter state
      if (existing && isFreshStarterAccount(incoming) && !isFreshStarterAccount(existing) && !body.forceOverwrite) {
        return res.status(200).json({
          ok: true,
          configured: true,
          restored: true,
          account: existing,
          authToken: issuedToken || undefined
        });
      }

      // Server-side anti-cheat delta check
      const cheatReason = detectSuspiciousJump(existing, incoming);
      if (cheatReason) {
        return res.status(403).json({
          ok: false,
          configured: true,
          cheatDetected: true,
          error: `Античит: ${cheatReason}`,
          rollbackAccount: existing || null
        });
      }

      await redisCmd(['HSET', ACCOUNTS_HASH_KEY, incoming.playerId, JSON.stringify(incoming)]);
      if (incoming.syncCode) {
        await redisCmd(['HSET', SYNCCODES_HASH_KEY, incoming.syncCode, incoming.playerId]);
      }

      return res.status(200).json({
        ok: true,
        configured: true,
        savedAt: incoming.updatedAt,
        syncCode: incoming.syncCode,
        authToken: issuedToken || undefined
      });
    }

    return res.status(405).json({ ok: false, error: 'Method not allowed' });
  } catch (err) {
    return res.status(500).json({ ok: false, configured: true, error: String(err.message || err) });
  }
}
