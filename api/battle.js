// Vercel Serverless Function — VOID//CASE Real Multiplayer Case Battle API (v42)
// Zero npm dependencies — uses native Node 18+ fetch with Upstash / Vercel KV REST API.

import crypto from 'node:crypto';

const REDIS_URL =
  process.env.KV_REST_API_URL ||
  process.env.UPSTASH_REDIS_REST_API_URL ||
  '';
const REDIS_TOKEN =
  process.env.KV_REST_API_TOKEN ||
  process.env.UPSTASH_REDIS_REST_API_TOKEN ||
  '';

const BATTLES_HASH_KEY = 'voidcase:battles:hash:v1';
const COSMETICS_HASH_KEY = 'voidcase:cosmetics:hash:v1';
const MAX_SINGLE_SKIN_PRICE = 1000000000;
const ROUND_DURATION_MS = 4600;
const BATTLE_TTL_MS = 45 * 60 * 1000;

const WEARS = [
  { code: 'FN', name: 'Прямо с завода',     min: 0.0001, max: 0.07,   mult: 1.45 },
  { code: 'MW', name: 'Немного поношенное', min: 0.07,   max: 0.15,   mult: 1.15 },
  { code: 'FT', name: 'После полевых',      min: 0.15,   max: 0.38,   mult: 0.90 },
  { code: 'WW', name: 'Поношенное',         min: 0.38,   max: 0.45,   mult: 0.72 },
  { code: 'BS', name: 'Закалённое в боях',  min: 0.45,   max: 0.98,   mult: 0.58 }
];

const BOT_PROFILES = [
  { id: 'bot_s1mple', nickname: 'BOT // s1mple', frame: 'gold', nickColor1: '#fef08a', nickColor2: '#f59e0b', nickGradient: true },
  { id: 'bot_donk',   nickname: 'BOT // donk',   frame: 'cyber', nickColor1: '#00f5ff', nickColor2: '#c084fc', nickGradient: true },
  { id: 'bot_m0nesy', nickname: 'BOT // m0NESY', frame: 'bluegem', nickColor1: '#38bdf8', nickColor2: '#2563eb', nickGradient: true },
  { id: 'bot_zywoo',  nickname: 'BOT // ZywOo',  frame: 'holo', nickColor1: '#f97316', nickColor2: '#ec4899', nickGradient: true }
];

async function redisCmd(args) {
  if (!REDIS_URL || !REDIS_TOKEN) return null;
  const res = await fetch(REDIS_URL, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${REDIS_TOKEN}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(args)
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || data.error) throw new Error(data.error || `Redis HTTP ${res.status}`);
  return data.result;
}

function parseJson(raw) {
  if (!raw) return null;
  if (typeof raw === 'object') return raw;
  try { return JSON.parse(raw); } catch { return null; }
}

function cleanStr(s, max = 64) {
  return String(s || '').replace(/[\u0000-\u001F\u007F]/g, '').trim().slice(0, max);
}

function randFloat() {
  return crypto.randomInt(0, 1000000) / 1000000;
}

function pickWear() {
  const r = randFloat();
  if (r < 0.12) return WEARS[0];
  if (r < 0.34) return WEARS[1];
  if (r < 0.72) return WEARS[2];
  if (r < 0.88) return WEARS[3];
  return WEARS[4];
}

function rollCaseItemServer(cs) {
  const items = Array.isArray(cs.items) ? cs.items : [];
  if (!items.length) {
    return {
      uid: 'btl_' + crypto.randomBytes(5).toString('hex'),
      skinId: 'fallback',
      weapon: 'AK-47',
      name: 'Slate',
      fullName: 'AK-47 | Slate',
      rarity: 'purple',
      price: 500,
      wearCode: 'FT',
      wearName: 'После полевых',
      floatVal: 0.22,
      statTrak: false,
      sourceType: 'battle',
      caseName: 'Кейс Батл',
      timestamp: Date.now()
    };
  }

  let picked = null;
  if (cs.mystery) {
    // Mystery 5M case: 56% unprofitable (< price), 44% profitable (>= price)
    const unprof = items.filter(it => Number(it.price || 0) < Number(cs.price || 5000000));
    const prof = items.filter(it => Number(it.price || 0) >= Number(cs.price || 5000000));
    const isProfit = prof.length > 0 && (unprof.length === 0 || randFloat() < 0.44);
    const pool = isProfit ? prof : unprof;
    if (isProfit && pool.length > 1) {
      // Weight profitable drops inversely by price so 6M-25M drops happen often and 95M-150M are epic rare hits!
      const weights = pool.map(it => 1 / Math.pow(Math.max(1, Number(it.price || 1) / 5000000), 1.35));
      const sumW = weights.reduce((a, b) => a + b, 0);
      let roll = randFloat() * sumW;
      for (let i = 0; i < pool.length; i++) {
        roll -= weights[i];
        if (roll <= 0) { picked = pool[i]; break; }
      }
      if (!picked) picked = pool[0];
    } else {
      picked = pool[crypto.randomInt(0, pool.length)];
    }
  } else {
    const present = {};
    for (const it of items) {
      const r = it.rarity || 'blue';
      if (!present[r]) present[r] = [];
      present[r].push(it);
    }
    const baseWeights = { blue: 72, purple: 17.5, pink: 6.5, red: 2.8, gold: 1.2 };
    const rKeys = Object.keys(present);
    const sumW = rKeys.reduce((s, k) => s + (baseWeights[k] || 5), 0);
    let roll = randFloat() * sumW;
    let chosenR = rKeys[0];
    for (const k of rKeys) {
      roll -= (baseWeights[k] || 5);
      if (roll <= 0) { chosenR = k; break; }
    }
    const pool = present[chosenR];
    picked = pool[crypto.randomInt(0, pool.length)];
  }

  const isCharm = Boolean(picked.isCharm);
  const isSticker = Boolean(picked.isSticker);
  const w = (isCharm || isSticker) ? null : pickWear();
  const st = (!isCharm && !isSticker && randFloat() < 0.08);
  const basePrice = Math.max(1, Math.min(MAX_SINGLE_SKIN_PRICE, Number(picked.price || 100)));
  const finalPrice = Math.max(1, Math.min(MAX_SINGLE_SKIN_PRICE, Math.round(basePrice * (w ? w.mult : 1) * (st ? 1.35 : 1))));
  const fVal = w ? +(w.min + randFloat() * (w.max - w.min)).toFixed(4) : 0;

  return {
    uid: 'btl_' + crypto.randomBytes(5).toString('hex'),
    skinId: cleanStr(picked.id || picked.skinId || '', 80),
    weapon: cleanStr(picked.weapon || '', 64),
    name: cleanStr(picked.name || '', 80),
    fullName: cleanStr(picked.fullName || `${picked.weapon || ''} | ${picked.name || ''}`, 140),
    rarity: cleanStr(picked.rarity || 'blue', 16),
    price: finalPrice,
    isCharm,
    isSticker,
    patternTemplate: isCharm ? crypto.randomInt(1, 100000) : undefined,
    wearCode: w ? w.code : (isCharm ? 'CHARM' : 'STK'),
    wearName: w ? w.name : (isCharm ? 'Брелок CS2' : 'Наклейка'),
    floatVal: fVal,
    statTrak: st,
    stickers: [],
    sourceType: 'battle',
    caseName: `⚔️ Батл: ${cleanStr(cs.name || 'Кейс', 40)}`,
    timestamp: Date.now()
  };
}

function resolveBattleServer(battle) {
  const numPlayers = battle.players.length;
  const numRounds = battle.cases.length;
  const rounds = [];
  const totals = new Array(numPlayers).fill(0);
  const allDrops = [];

  for (let r = 0; r < numRounds; r++) {
    const cs = battle.cases[r];
    const drops = [];
    for (let p = 0; p < numPlayers; p++) {
      const drop = rollCaseItemServer(cs);
      drops.push(drop);
      totals[p] = +(totals[p] + drop.price).toFixed(2);
      allDrops.push(drop);
    }
    rounds.push({ round: r, caseId: cs.id, caseName: cs.name, mystery: Boolean(cs.mystery), drops });
  }

  let bestIdx = 0;
  for (let p = 1; p < numPlayers; p++) {
    if (battle.crazy) {
      if (totals[p] < totals[bestIdx]) bestIdx = p;
    } else {
      if (totals[p] > totals[bestIdx]) bestIdx = p;
    }
  }

  // Strip bulky items arrays from cases once resolved so Redis payload stays tiny & fast!
  battle.cases = battle.cases.map(c => ({
    id: c.id,
    name: c.name,
    price: c.price,
    mystery: Boolean(c.mystery)
  }));
  battle.rounds = rounds;
  battle.totals = totals;
  battle.totalPot = Math.round(totals.reduce((a, b) => a + b, 0));
  battle.winnerIndex = bestIdx;
  battle.winnerId = battle.players[bestIdx].id;
  battle.winnerName = battle.players[bestIdx].nickname;
  battle.allDrops = allDrops;
  battle.status = 'running';
  battle.startedAt = Date.now();
  battle.finishAt = battle.startedAt + numRounds * ROUND_DURATION_MS + 1600;
  return battle;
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
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  if (req.method === 'OPTIONS') return res.status(200).end();
  if (!REDIS_URL || !REDIS_TOKEN) {
    return res.status(503).json({ ok: false, error: 'Redis не настроен' });
  }

  try {
    if (req.method === 'GET') {
      const rawAll = await redisCmd(['HGETALL', BATTLES_HASH_KEY]);
      const now = Date.now();
      const battles = [];
      const toDelete = [];
      const playerIds = new Set();

      if (Array.isArray(rawAll)) {
        for (let i = 0; i < rawAll.length; i += 2) {
          const bid = String(rawAll[i]);
          const b = parseJson(rawAll[i + 1]);
          if (!b || !b.id) { toDelete.push(bid); continue; }
          if (now - Number(b.createdAt || 0) > BATTLE_TTL_MS && b.status !== 'open') {
            toDelete.push(bid);
            continue;
          }
          if (b.status === 'open' && now - Number(b.createdAt || 0) > 25 * 60 * 1000) {
            toDelete.push(bid);
            continue;
          }
          if (b.status === 'running' && b.finishAt && now >= b.finishAt) {
            b.status = 'finished';
            redisCmd(['HSET', BATTLES_HASH_KEY, bid, JSON.stringify(b)]).catch(() => {});
          }
          for (const pl of (b.players || [])) {
            if (pl && pl.id && !pl.isBot) playerIds.add(pl.id);
          }
          // Strip raw case item pools from GET list response to keep polling super lightweight
          const slim = {
            ...b,
            cases: (b.cases || []).map(c => ({ id: c.id, name: c.name, price: c.price, mystery: Boolean(c.mystery) }))
          };
          battles.push(slim);
        }
      }

      if (toDelete.length) {
        redisCmd(['HDEL', BATTLES_HASH_KEY, ...toDelete]).catch(() => {});
      }

      // Enrich players with latest cosmetics (GIF avatars, frames, gradient nicks)
      if (playerIds.size > 0) {
        const ids = Array.from(playerIds);
        const rawCos = await redisCmd(['HMGET', COSMETICS_HASH_KEY, ...ids]).catch(() => null);
        if (Array.isArray(rawCos)) {
          const cosMap = {};
          ids.forEach((id, idx) => {
            const c = parseJson(rawCos[idx]);
            if (c) cosMap[id] = c;
          });
          for (const b of battles) {
            for (const pl of (b.players || [])) {
              const c = cosMap[pl.id];
              if (c) {
                if (c.avatar) pl.avatar = c.avatar;
                if (c.frame) pl.frame = c.frame;
                if (c.nickColor1) pl.nickColor1 = c.nickColor1;
                if (c.nickColor2) pl.nickColor2 = c.nickColor2;
                pl.nickGradient = Boolean(c.nickGradient);
              }
            }
          }
        }
      }

      battles.sort((a, b) => {
        const ord = { open: 0, running: 1, finished: 2 };
        const da = ord[a.status] ?? 3;
        const db = ord[b.status] ?? 3;
        if (da !== db) return da - db;
        return Number(b.createdAt || 0) - Number(a.createdAt || 0);
      });

      return res.status(200).json({ ok: true, serverNow: now, battles: battles.slice(0, 24) });
    }

    if (req.method === 'POST') {
      if (!isAllowedOrigin(req)) {
        return res.status(403).json({ ok: false, error: 'Forbidden origin' });
      }
      const bIp = String(req.headers['x-forwarded-for'] || req.socket?.remoteAddress || 'unknown').split(',')[0].trim().slice(0, 64);
      const bRlKey = `voidcase:rl:battle:${bIp}`;
      const bHits = await redisCmd(['INCR', bRlKey]).catch(() => 1);
      if (Number(bHits) === 1) await redisCmd(['EXPIRE', bRlKey, '60']).catch(() => {});
      if (Number(bHits) > 35) {
        return res.status(429).json({ ok: false, error: 'Слишком много запросов в баттлах, подожди немного' });
      }
      const body = typeof req.body === 'string' ? parseJson(req.body) : (req.body || {});
      const action = cleanStr(body.action, 32);

      if (action === 'create') {
        const player = body.player && typeof body.player === 'object' ? body.player : null;
        const casesIn = Array.isArray(body.cases) ? body.cases.slice(0, 5) : [];
        if (!player || !player.id || !casesIn.length) {
          return res.status(400).json({ ok: false, error: 'Неверные параметры батла' });
        }
        const mode = ['1v1', '1v1v1', '4way'].includes(body.mode) ? body.mode : '1v1';
        const maxPlayers = mode === '4way' ? 4 : (mode === '1v1v1' ? 3 : 2);
        const crazy = Boolean(body.crazy);

        const cleanCases = casesIn.map(c => ({
          id: cleanStr(c.id, 64),
          name: cleanStr(c.name, 64),
          price: Math.max(10, Math.min(MAX_SINGLE_SKIN_PRICE, Number(c.price || 100))),
          mystery: Boolean(c.mystery),
          items: (Array.isArray(c.items) ? c.items.slice(0, 85) : []).map(it => ({
            id: cleanStr(it.id, 80),
            weapon: cleanStr(it.weapon, 64),
            name: cleanStr(it.name, 80),
            fullName: cleanStr(it.fullName, 140),
            rarity: cleanStr(it.rarity || 'blue', 16),
            price: Math.max(1, Math.min(MAX_SINGLE_SKIN_PRICE, Number(it.price || 50))),
            isCharm: Boolean(it.isCharm),
            isSticker: Boolean(it.isSticker)
          }))
        }));

        const entryCost = Math.round(cleanCases.reduce((s, c) => s + c.price, 0));
        const bid = 'btl_' + Date.now().toString(36) + '_' + crypto.randomBytes(3).toString('hex');
        const battle = {
          id: bid,
          mode,
          maxPlayers,
          crazy,
          entryCost,
          status: 'open',
          creatorId: cleanStr(player.id, 64),
          createdAt: Date.now(),
          claimedByWinner: false,
          cases: cleanCases,
          players: [{
            id: cleanStr(player.id, 64),
            nickname: cleanStr(player.nickname || 'VoidPlayer', 28),
            avatar: cleanStr(player.avatar || '', 260),
            frame: cleanStr(player.frame || 'none', 24),
            nickColor1: cleanStr(player.nickColor1 || '', 12),
            nickColor2: cleanStr(player.nickColor2 || '', 12),
            nickGradient: Boolean(player.nickGradient),
            isBot: false
          }]
        };

        await redisCmd(['HSET', BATTLES_HASH_KEY, bid, JSON.stringify(battle)]);
        const slim = { ...battle, cases: battle.cases.map(c => ({ id: c.id, name: c.name, price: c.price, mystery: c.mystery })) };
        return res.status(200).json({ ok: true, battle: slim });
      }

      if (action === 'join') {
        const battleId = cleanStr(body.battleId, 64);
        const asBot = Boolean(body.asBot);
        const raw = await redisCmd(['HGET', BATTLES_HASH_KEY, battleId]);
        const battle = parseJson(raw);
        if (!battle) return res.status(404).json({ ok: false, error: 'Батл не найден' });
        if (battle.status !== 'open') return res.status(409).json({ ok: false, error: 'Батл уже начался или завершён' });
        if (battle.players.length >= battle.maxPlayers) {
          return res.status(409).json({ ok: false, error: 'Все места уже заняты' });
        }

        if (asBot) {
          const requesterId = cleanStr(body.requesterId, 64);
          if (requesterId !== battle.creatorId) {
            return res.status(403).json({ ok: false, error: 'Только создатель может добавить бота' });
          }
          const usedIds = new Set(battle.players.map(p => p.id));
          const botTemplate = BOT_PROFILES.find(b => !usedIds.has(b.id)) || {
            id: 'bot_' + crypto.randomBytes(3).toString('hex'),
            nickname: 'BOT // Void',
            frame: 'cyber',
            nickColor1: '#a855f7',
            nickColor2: '#ec4899',
            nickGradient: true
          };
          battle.players.push({ ...botTemplate, avatar: '', isBot: true });
        } else {
          const player = body.player && typeof body.player === 'object' ? body.player : null;
          if (!player || !player.id) return res.status(400).json({ ok: false, error: 'Неверный игрок' });
          const pid = cleanStr(player.id, 64);
          if (battle.players.some(p => p.id === pid)) {
            return res.status(409).json({ ok: false, error: 'Ты уже в этом батле!' });
          }
          battle.players.push({
            id: pid,
            nickname: cleanStr(player.nickname || 'VoidPlayer', 28),
            avatar: cleanStr(player.avatar || '', 260),
            frame: cleanStr(player.frame || 'none', 24),
            nickColor1: cleanStr(player.nickColor1 || '', 12),
            nickColor2: cleanStr(player.nickColor2 || '', 12),
            nickGradient: Boolean(player.nickGradient),
            isBot: false
          });
        }

        if (battle.players.length >= battle.maxPlayers) {
          resolveBattleServer(battle);
        }

        await redisCmd(['HSET', BATTLES_HASH_KEY, battleId, JSON.stringify(battle)]);
        const slim = { ...battle, cases: battle.cases.map(c => ({ id: c.id, name: c.name, price: c.price, mystery: Boolean(c.mystery) })) };
        return res.status(200).json({ ok: true, battle: slim });
      }

      if (action === 'cancel') {
        const battleId = cleanStr(body.battleId, 64);
        const playerId = cleanStr(body.playerId, 64);
        const raw = await redisCmd(['HGET', BATTLES_HASH_KEY, battleId]);
        const battle = parseJson(raw);
        if (!battle) return res.status(404).json({ ok: false, error: 'Батл не найден' });
        if (battle.creatorId !== playerId) return res.status(403).json({ ok: false, error: 'Отменить может только создатель' });
        if (battle.status !== 'open' || battle.players.some(p => !p.isBot && p.id !== playerId)) {
          return res.status(409).json({ ok: false, error: 'Нельзя отменить — в батл уже зашёл игрок' });
        }
        await redisCmd(['HDEL', BATTLES_HASH_KEY, battleId]);
        return res.status(200).json({ ok: true, refund: battle.entryCost });
      }

      if (action === 'claim') {
        const battleId = cleanStr(body.battleId, 64);
        const playerId = cleanStr(body.playerId, 64);
        const raw = await redisCmd(['HGET', BATTLES_HASH_KEY, battleId]);
        const battle = parseJson(raw);
        if (!battle) return res.status(404).json({ ok: false, error: 'Батл не найден' });
        if (battle.winnerId !== playerId) return res.status(403).json({ ok: false, error: 'Ты не победитель' });
        if (battle.claimedByWinner) return res.status(200).json({ ok: true, alreadyClaimed: true, drops: [] });
        battle.claimedByWinner = true;
        battle.status = 'finished';
        await redisCmd(['HSET', BATTLES_HASH_KEY, battleId, JSON.stringify(battle)]);
        return res.status(200).json({ ok: true, alreadyClaimed: false, drops: battle.allDrops || [] });
      }

      return res.status(400).json({ ok: false, error: 'Unknown action' });
    }

    return res.status(405).json({ ok: false, error: 'Method not allowed' });
  } catch (e) {
    return res.status(500).json({ ok: false, error: e.message || 'Battle server error' });
  }
}
