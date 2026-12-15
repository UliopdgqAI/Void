// Vercel Serverless Function — VOID//CASE Admin Panel & Promo API (v26)
// Zero npm dependencies — uses native Node 18+ fetch with Upstash / Vercel KV REST API.
// Одноразовая активация: введи в поле «Промокод» `activate-твойкод` (регистр не важен, работает 1 раз навсегда!)

import crypto from 'node:crypto';

const REDIS_URL =
  process.env.KV_REST_API_URL ||
  process.env.UPSTASH_REDIS_REST_API_URL ||
  '';
const REDIS_TOKEN =
  process.env.KV_REST_API_TOKEN ||
  process.env.UPSTASH_REDIS_REST_API_TOKEN ||
  '';

const ENV_ADMIN_SECRET = (process.env.ADMIN_SECRET || '').trim();

const ADMIN_OWNER_KEY = 'voidcase:admin:owner:v1';
const ACCOUNTS_HASH_KEY = 'voidcase:accounts:hash:v1';
const PROFILES_HASH_KEY = 'voidcase:profiles:hash:v6';
const WEALTH_ZSET_KEY = 'voidcase:wealth:zset:v6';
const PARTNERS_SET_KEY = 'voidcase:partners:set:v1';
const VERIFIED_SET_KEY = 'voidcase:verified:set:v1';
const BANNED_ACC_HASH_KEY = 'voidcase:banned_acc:hash:v1';
const PROMOS_HASH_KEY = 'voidcase:promos:hash:v1';
const PROMO_USED_PREFIX = 'voidcase:promoused:v1:';
const CHAT_DEPLOY_ID = String(process.env.VERCEL_DEPLOYMENT_ID || process.env.VERCEL_GIT_COMMIT_SHA || 'local').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 20) || 'local';
const CHAT_LIST_KEY = `voidcase:chat:list:v2:${CHAT_DEPLOY_ID}`;
const CHAT_MUTE_PREFIX = 'voidcase:chatmute:v1:';
const ONLINE_ZSET_KEY = 'voidcase:online:zset:v1';
const BAN_LOG_LIST = 'voidcase:sec:banlog:v1';
const IP_BAN_PREFIX = 'voidcase:ban:v5:ip:';
const IP_STRIKES_PREFIX = 'voidcase:strikes:v5:ip:';
const ADMIN_LOG_LIST = 'voidcase:admin:log:v1';
const ADM_FAIL_PREFIX = 'voidcase:adm_fail:ip:';
const ADM_BAN_PREFIX = 'voidcase:adm_ban:ip:';
const ACCOUNT_TOKEN_HASH_KEY = 'voidcase:acctokens:hash:v2';

const COOKIE_NAME = 'void_adm_sess';
const SESSION_TTL_SEC = 3600; // 1 час
const MAX_ADM_FAILS = 5;
const ADM_BAN_TTL_SEC = 86400; // 24 часа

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
  if (!res.ok || data.error) {
    throw new Error(data.error || `Redis HTTP ${res.status}`);
  }
  return data.result;
}


async function syncPlayerWealthToLeaderboard(targetId, acc) {
  try {
    const inv = Array.isArray(acc.inventory) ? acc.inventory : [];
    const invVal = inv.reduce((s, it) => s + Math.max(0, Number(it && it.price) || 0), 0);
    const bal = Math.max(0, Number(acc.balance) || 0);
    const wealth = Math.round(bal + invVal);
    let bestDrop = (acc.stats && acc.stats.bestDrop) || null;
    for (const it of inv) {
      if (it && Number(it.price || 0) > Number((bestDrop && bestDrop.price) || 0)) {
        bestDrop = {
          skinId: it.skinId || it.id || '',
          weapon: it.weapon || '',
          name: it.name || it.fullName || '',
          fullName: it.fullName || '',
          rarity: it.rarity || 'gold',
          price: Number(it.price || 0),
          wearCode: it.wearCode || 'FN'
        };
      }
    }
    const rawProf = await redisCmd(['HGET', PROFILES_HASH_KEY, targetId]);
    const prof = parseJson(rawProf) || {
      id: targetId,
      nickname: (acc.profile && acc.profile.nickname) || 'VoidPlayer',
      avatar: (acc.profile && acc.profile.avatar) || '',
      opened: (acc.stats && acc.stats.opened) || 0
    };
    prof.balance = bal;
    prof.inventoryValue = Math.round(invVal);
    prof.wealth = wealth;
    prof.totalWealth = wealth;
    if (bestDrop) prof.bestDrop = bestDrop;
    prof.updatedAt = Date.now();
    await Promise.all([
      redisCmd(['ZADD', WEALTH_ZSET_KEY, String(wealth), targetId]),
      redisCmd(['HSET', PROFILES_HASH_KEY, targetId, JSON.stringify(prof)])
    ]);
  } catch {}
}

function pairsToObject(arr) {
  const out = {};
  if (!Array.isArray(arr)) return out;
  for (let i = 0; i < arr.length; i += 2) {
    out[String(arr[i])] = arr[i + 1];
  }
  return out;
}

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'] || req.headers['x-real-ip'] || '';
  const first = Array.isArray(fwd) ? fwd[0] : String(fwd).split(',')[0];
  return (first || req.socket?.remoteAddress || 'unknown').trim().slice(0, 64);
}

function getUaHash(req) {
  const ua = String(req.headers['user-agent'] || 'none').slice(0, 200);
  return crypto.createHash('sha256').update(ua).digest('hex').slice(0, 16);
}

function sha256Hex(str) {
  return crypto.createHash('sha256').update(String(str)).digest('hex');
}

function timingSafeEqualHex(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  try {
    return crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
  } catch {
    return false;
  }
}

function parseCookies(req) {
  const out = {};
  const raw = String(req.headers.cookie || '');
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      try { out[k] = decodeURIComponent(v); } catch { out[k] = v; }
    }
  }
  return out;
}

function parseJson(raw) {
  if (!raw) return null;
  if (typeof raw === 'object') return raw;
  try { return JSON.parse(raw); } catch { return null; }
}

function cleanStr(v, max = 64) {
  return String(v || '').replace(/[\r\n\t\x00-\x1F]/g, ' ').trim().slice(0, max);
}

async function getAdminOwner() {
  const raw = await redisCmd(['GET', ADMIN_OWNER_KEY]);
  return parseJson(raw);
}

function getSigningSecret(owner) {
  return (owner && owner.signingSalt) || ENV_ADMIN_SECRET || '';
}

function verifySecretCode(input, owner) {
  const clean = String(input || '').trim();
  if (!clean) return false;
  if (owner && owner.secretHash) {
    const candidateHash = sha256Hex(clean + ':' + (owner.hashSalt || ''));
    if (timingSafeEqualHex(candidateHash, owner.secretHash)) return true;
  }
  if (ENV_ADMIN_SECRET && timingSafeEqualHex(sha256Hex(clean), sha256Hex(ENV_ADMIN_SECRET))) {
    return true;
  }
  return false;
}

function signSession(ip, uaHash, signingSecret) {
  const exp = Math.floor(Date.now() / 1000) + SESSION_TTL_SEC;
  const nonce = crypto.randomBytes(12).toString('hex');
  const payload = `${exp}.${uaHash}.${nonce}`;
  const sig = crypto.createHmac('sha256', signingSecret + ':void_sess_v5').update(payload).digest('hex');
  return `${payload}.${sig}`;
}

function verifySession(req, ip, uaHash, signingSecret) {
  if (!signingSecret) return false;
  const token = parseCookies(req)[COOKIE_NAME];
  if (!token) return false;
  const parts = token.split('.');
  if (parts.length !== 4) return false;
  const [expStr, tokUa, nonce, sig] = parts;
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || exp < Math.floor(Date.now() / 1000)) return false;
  if (tokUa !== uaHash) return false;
  const payload = `${expStr}.${tokUa}.${nonce}`;
  const expected = crypto.createHmac('sha256', signingSecret + ':void_sess_v5').update(payload).digest('hex');
  return timingSafeEqualHex(sig, expected);
}

function setSessionCookie(res, token) {
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_TTL_SEC}`);
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`);
}

async function logAdminAction(action, detail) {
  try {
    const entry = JSON.stringify({
      ts: Date.now(),
      action: cleanStr(action, 40),
      detail: cleanStr(detail, 200)
    });
    await redisCmd(['LPUSH', ADMIN_LOG_LIST, entry]);
    await redisCmd(['LTRIM', ADMIN_LOG_LIST, '0', '79']);
  } catch {}
}

async function recordAdminFail(ip) {
  const fails = Number(await redisCmd(['INCR', ADM_FAIL_PREFIX + ip])) || 1;
  if (fails === 1) await redisCmd(['EXPIRE', ADM_FAIL_PREFIX + ip, '3600']);
  if (fails >= MAX_ADM_FAILS) {
    await redisCmd(['SET', ADM_BAN_PREFIX + ip, JSON.stringify({ ip, ts: Date.now(), reason: 'admin_bruteforce' }), 'EX', String(ADM_BAN_TTL_SEC)]);
    await logAdminAction('adm_ip_ban', `Заблокирован IP ${ip} на 24ч (${fails} неверных попыток)`);
    return true;
  }
  return false;
}

function renderLoginHtml() {
  return `<!DOCTYPE html>
<html lang="ru"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>Доступ</title>
<style>
  *{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#070912;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif;padding:16px}
  .box{width:100%;max-width:340px;background:#0e1425;border:1px solid rgba(168,85,247,.35);border-radius:18px;padding:24px;box-shadow:0 20px 60px rgba(0,0,0,.6)}
  h1{margin:0 0 14px;font-size:17px;text-align:center}
  input{width:100%;padding:12px 14px;border-radius:12px;border:1px solid #334155;background:#05070e;color:#fff;font-size:14px;outline:none;margin-bottom:10px}
  input:focus{border-color:#a855f7}
  button{width:100%;padding:12px;border:0;border-radius:12px;background:linear-gradient(135deg,#9333ea,#6366f1);color:#fff;font-weight:800;font-size:14px;cursor:pointer}
  button:disabled{opacity:.5}
  .err{color:#fb7185;font-size:12px;margin-top:10px;text-align:center;min-height:16px}
  .back{display:block;text-align:center;margin-top:14px;color:#94a3b8;font-size:12px;text-decoration:none}
</style></head><body>
<form class="box" id="f">
  <h1>🔐 Секретный вход</h1>
  <input id="k" type="password" placeholder="Введи секретный код..." autocomplete="off" required />
  <button id="b" type="submit">Войти</button>
  <div class="err" id="e"></div>
  <a class="back" href="/">← Вернуться на сайт</a>
</form>
<script>
document.getElementById('f').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const b = document.getElementById('b'), e = document.getElementById('e');
  b.disabled = true; e.textContent = '';
  try {
    const r = await fetch('/api/admin', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'login', adminKey: document.getElementById('k').value.trim() })
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok || !d.ok) { e.textContent = d.error || 'Неверный код'; b.disabled = false; return; }
    location.reload();
  } catch { e.textContent = 'Ошибка сети'; b.disabled = false; }
});
</script></body></html>`;
}

function renderDashboardHtml() {
  return `<!DOCTYPE html>
<html lang="ru"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>VOID//CASE — Панель</title>
<style>
  *{box-sizing:border-box}body{margin:0;background:#070912;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif;padding:12px}
  .wrap{max-width:960px;margin:0 auto}
  .top{display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:space-between;background:#0e1425;border:1px solid rgba(168,85,247,.35);border-radius:16px;padding:12px 14px;margin-bottom:12px}
  .pill{font-size:12px;background:rgba(16,185,129,.15);border:1px solid rgba(16,185,129,.35);color:#6ee7b7;padding:4px 10px;border-radius:999px;font-weight:700}
  .tabs{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px}
  .tab{padding:8px 14px;border-radius:10px;border:1px solid #334155;background:#0f172a;color:#cbd5e1;font-weight:700;font-size:12px;cursor:pointer}
  .tab.on{background:#7e22ce;border-color:#a855f7;color:#fff}
  .card{background:#0e1425;border:1px solid #1e293b;border-radius:14px;padding:12px;margin-bottom:10px}
  .row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
  input{padding:8px 11px;border-radius:10px;border:1px solid #334155;background:#05070e;color:#fff;font-size:13px;outline:none}
  input:focus{border-color:#a855f7}
  .btn{padding:8px 12px;border-radius:10px;border:1px solid #334155;background:#1e293b;color:#f1f5f9;font-size:12px;font-weight:700;cursor:pointer;text-decoration:none;display:inline-flex;align-items:center}
  .btn-g{background:rgba(16,185,129,.22);border-color:rgba(16,185,129,.45);color:#6ee7b7}
  .btn-a{background:rgba(245,158,11,.22);border-color:rgba(245,158,11,.45);color:#fcd34d}
  .btn-r{background:rgba(244,63,94,.22);border-color:rgba(244,63,94,.45);color:#fda4af}
  .btn-p{background:rgba(168,85,247,.25);border-color:rgba(168,85,247,.5);color:#e9d5ff}
  .item{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:10px 12px;border-radius:12px;background:#090d19;border:1px solid #1e293b;margin-bottom:6px;font-size:12px;cursor:pointer}
  .item.sel{border-color:#a855f7;background:rgba(147,51,234,.14)}
  .sub{font-size:11px;color:#94a3b8}
  .hide{display:none}
  #toast{position:fixed;bottom:16px;right:16px;background:#1e1b4b;border:1px solid #a855f7;color:#fff;padding:10px 14px;border-radius:12px;font-size:12px;font-weight:700;display:none;z-index:99}
</style></head><body>
<div class="wrap">
  <div class="top">
    <div class="row">
      <strong style="font-size:15px">🛡️ VOID//CASE Админка</strong>
      <span class="pill" id="stats">Загрузка...</span>
    </div>
    <div class="row">
      <a class="btn" href="/">← На сайт</a>
      <button class="btn btn-g" onclick="loadAll()">Обновить</button>
      <button class="btn btn-r" onclick="logout()">Выйти</button>
    </div>
  </div>

  <div class="tabs">
    <button class="tab on" data-t="players">Игроки и Партнёры</button>
    <button class="tab" data-t="chat">Чат</button>
    <button class="tab" data-t="promos">Промокоды</button>
    <button class="tab" data-t="logs">Баны и Код</button>
  </div>

  <div id="t-players">
    <div class="card">
      <input id="q" type="text" placeholder="Поиск игрока по нику или ID..." style="width:100%" oninput="renderPlayers()" />
    </div>
    <div id="selBox" class="card hide" style="border-color:rgba(168,85,247,.55)">
      <div class="row" style="justify-content:space-between;margin-bottom:10px">
        <div><strong id="selNick">—</strong> <span class="sub" id="selId"></span></div>
        <div class="row">
          <button class="btn btn-a" id="btnPartner" onclick="togglePartner()">⭐ Выдать партнёра (×1.5)</button>
          <button class="btn" id="btnVerify" style="background:#15803d;border-color:#22c55e;color:#fff" onclick="toggleVerified()">✓ Выдать галочку</button>
          <button class="btn" onclick="muteSel()">🔇 Мут 60м</button>
          <button class="btn btn-r" id="btnBan" onclick="banSel()">🚫 Бан</button>
        </div>
      </div>
      <div class="row" style="margin-bottom:8px">
        <input id="balAmt" type="number" placeholder="Сумма ₽ (напр. 50000)" style="flex:1;min-width:140px" />
        <button class="btn btn-g" onclick="modBal('add')">+ Выдать ₽</button>
        <button class="btn btn-p" onclick="modBal('set')">Задать ₽</button>
      </div>
      <div class="row">
        <input id="skName" type="text" placeholder="Название скина (напр. AWP | Dragon Lore)" style="flex:2;min-width:170px" />
        <input id="skPrice" type="number" placeholder="Цена ₽" value="500000" style="width:120px" />
        <button class="btn btn-p" onclick="giveCustomSkin()">🎁 Выдать скин</button>
      </div>
    </div>
    <div id="pList"></div>
  </div>

  <div id="t-chat" class="hide">
    <div class="card row" style="justify-content:space-between">
      <span class="sub">Последние сообщения чата</span>
      <button class="btn btn-r" onclick="clearChat()">Очистить весь чат</button>
    </div>
    <div id="cList"></div>
  </div>

  <div id="t-promos" class="hide">
    <div class="card row">
      <input id="prCode" type="text" placeholder="Код (VOID5K)" style="flex:1;min-width:110px;text-transform:uppercase" />
      <input id="prAmt" type="number" placeholder="Бонус ₽" value="5000" style="width:110px" />
      <input id="prUses" type="number" placeholder="Лимит" value="50" style="width:90px" />
      <button class="btn btn-g" onclick="createPromo()">Создать</button>
    </div>
    <div id="prList"></div>
  </div>

  <div id="t-logs" class="hide">
    <div class="card">
      <strong>🔐 Сменить мой секретный код входа</strong>
      <div class="row" style="margin-top:8px">
        <input id="newSec" type="password" placeholder="Новый секретный код (мин. 4 симв.)" style="flex:1;min-width:180px" />
        <button class="btn btn-p" onclick="changeSecret()">Сохранить новый код</button>
      </div>
    </div>
    <div class="card"><strong>IP-баны</strong><div id="bList" style="margin-top:8px"></div></div>
    <div class="card"><strong>Лог действий</strong><div id="lList" style="margin-top:8px"></div></div>
  </div>
</div>
<div id="toast"></div>
<script>
let DATA = null, selId = null;
const esc = s => String(s||'').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt = n => Math.round(Number(n||0)).toLocaleString('ru-RU');
function toast(m){const t=document.getElementById('toast');t.textContent=m;t.style.display='block';clearTimeout(window._tt);window._tt=setTimeout(()=>t.style.display='none',2800);}
document.querySelectorAll('.tab').forEach(b=>b.onclick=()=>{
  document.querySelectorAll('.tab').forEach(x=>x.classList.toggle('on',x===b));
  ['players','chat','promos','logs'].forEach(k=>document.getElementById('t-'+k).classList.toggle('hide',k!==b.dataset.t));
});
async function api(body, method='POST'){
  const r = await fetch('/api/admin' + (method==='GET'?'?format=json':''), {
    method, headers: method==='POST'?{'Content-Type':'application/json'}:{},
    body: method==='POST'?JSON.stringify(body):undefined
  });
  const d = await r.json().catch(()=>({}));
  if (r.status === 401 || r.status === 403) { location.reload(); throw new Error(d.error||'Нет доступа'); }
  if (!r.ok || !d.ok) throw new Error(d.error||'Ошибка');
  return d;
}
async function loadAll(){
  try {
    DATA = await api(null, 'GET');
    document.getElementById('stats').textContent = '🟢 ' + DATA.stats.onlineNow + ' онлайн • 👥 ' + DATA.stats.totalAccounts + ' • ⭐ ' + DATA.stats.partnersCount + ' партн.';
    renderPlayers(); renderChat(); renderPromos(); renderLogs();
  } catch(e){ toast(e.message); }
}
function renderPlayers(){
  if (!DATA) return;
  const q = (document.getElementById('q').value||'').trim().toLowerCase();
  const list = DATA.players.filter(p => !q || p.nickname.toLowerCase().includes(q) || p.id.toLowerCase().includes(q));
  document.getElementById('pList').innerHTML = list.slice(0,100).map(p =>
    '<div class="item '+(p.id===selId?'sel':'')+'" onclick="selectP(\\''+esc(p.id)+'\\')">'
    + '<div><strong>'+esc(p.nickname)+'</strong> '+(p.isVerified?'<span style="color:#4ade80;font-weight:800">✓</span> ':'')+(p.isPartner?'<span style="color:#fcd34d">⭐ ПАРТНЁР ×1.5</span> ':'')+(p.bannedReason?'<span style="color:#fda4af">🚫 БАН</span>':'')
    + '<div class="sub">'+esc(p.id)+' • Скинов: '+p.invCount+' • Кейсов: '+p.casesOpened+'</div></div>'
    + '<div style="text-align:right"><strong style="color:#6ee7b7">'+fmt(p.balance)+' ₽</strong><div class="sub">Итого: '+fmt(p.totalWealth)+' ₽</div></div></div>'
  ).join('') || '<div class="sub">Игроков не найдено</div>';
  updateSel();
}
function selectP(id){ selId = id; renderPlayers(); }
function updateSel(){
  const box = document.getElementById('selBox');
  const p = DATA && DATA.players.find(x => x.id === selId);
  if (!p){ box.classList.add('hide'); return; }
  box.classList.remove('hide');
  document.getElementById('selNick').textContent = p.nickname;
  document.getElementById('selId').textContent = p.id;
  document.getElementById('btnPartner').textContent = p.isPartner ? '❌ Снять партнёра' : '⭐ Выдать партнёра (×1.5)';
  const bv = document.getElementById('btnVerify'); if (bv) bv.textContent = p.isVerified ? '❌ Снять галочку' : '✓ Выдать галочку';
  document.getElementById('btnBan').textContent = p.bannedReason ? '✅ Разбанить' : '🚫 Забанить';
}
function renderChat(){
  document.getElementById('cList').innerHTML = (DATA.chat||[]).map(m =>
    '<div class="item" style="cursor:default"><div><strong>'+esc(m.nickname)+'</strong> <span class="sub">('+esc(m.playerId)+')</span><div>'+esc(m.text)+'</div></div>'
    + '<button class="btn btn-r" onclick="delMsg(\\''+esc(m.id)+'\\')">Удалить</button></div>'
  ).join('') || '<div class="sub">Чат пуст</div>';
}
function renderPromos(){
  document.getElementById('prList').innerHTML = (DATA.promos||[]).map(pr =>
    '<div class="item" style="cursor:default"><div><strong style="color:#fcd34d">'+esc(pr.code)+'</strong> — +'+fmt(pr.amount)+' ₽ <span class="sub">('+pr.used+'/'+pr.maxUses+')</span></div>'
    + '<button class="btn btn-r" onclick="delPromo(\\''+esc(pr.code)+'\\')">Удалить</button></div>'
  ).join('') || '<div class="sub">Промокодов нет</div>';
}
function renderLogs(){
  document.getElementById('bList').innerHTML = (DATA.banLog||[]).map(b =>
    '<div class="item" style="cursor:default"><div><code>'+esc(b.ip)+'</code> — '+esc(b.reason)+'</div><button class="btn btn-g" onclick="unbanIp(\\''+esc(b.ip)+'\\')">Разбанить IP</button></div>'
  ).join('') || '<div class="sub">IP-банов нет</div>';
  document.getElementById('lList').innerHTML = (DATA.adminLog||[]).map(l =>
    '<div class="sub" style="padding:3px 0;border-bottom:1px solid #1e293b">['+new Date(l.ts).toLocaleTimeString('ru-RU')+'] <strong>'+esc(l.action)+'</strong>: '+esc(l.detail)+'</div>'
  ).join('') || '<div class="sub">Логов пока нет</div>';
}
async function togglePartner(){const p=DATA.players.find(x=>x.id===selId);if(!p)return;await api({action:'set_partner',targetId:p.id,enable:!p.isPartner});toast(p.isPartner?'Партнёрка снята':'⭐ Партнёрка ×1.5 выдана!');loadAll();}
async function toggleVerified(){const p=DATA.players.find(x=>x.id===selId);if(!p)return;await api({action:'set_verified',targetId:p.id,enable:!p.isVerified});toast(p.isVerified?'Галочка снята':'✓ Зелёная галочка выдана!');loadAll();}
async function modBal(mode){const v=Number(document.getElementById('balAmt').value||0);if(!selId||!Number.isFinite(v))return;const r=await api({action:'give_balance',targetId:selId,delta:v,mode});toast('Баланс: '+fmt(r.balance)+' ₽');loadAll();}
async function giveCustomSkin(){const n=document.getElementById('skName').value.trim(),pr=Number(document.getElementById('skPrice').value||10000);if(!selId||!n)return;const parts=n.includes('|')?n.split('|'):['★ Special',n];const w=parts[0].trim(),sn=(parts[1]||n).trim(),isCh=n.toLowerCase().includes('брелок')||n.toLowerCase().includes('charm');await api({action:'give_skin',targetId:selId,skin:{id:'custom_'+Date.now(),weapon:w,name:sn,fullName:n,rarity:'gold',price:pr,isSticker:n.toLowerCase().includes('holo'),isCharm:isCh}});toast('Предмет выдан + Топ обновлён!');loadAll();}
async function muteSel(){if(!selId)return;await api({action:'mute_chat',targetId:selId,minutes:60});toast('Мут на 60 мин');loadAll();}
async function banSel(){const p=DATA.players.find(x=>x.id===selId);if(!p)return;await api({action:'ban_account',targetId:p.id,ban:!p.bannedReason,reason:'Заблокирован администратором'});toast(p.bannedReason?'Разбанен':'Забанен');loadAll();}
async function delMsg(id){await api({action:'delete_chat_msg',msgId:id});toast('Удалено');loadAll();}
async function clearChat(){await api({action:'delete_chat_msg',clearAll:true});toast('Чат очищен');loadAll();}
async function createPromo(){const code=document.getElementById('prCode').value.trim(),amount=Number(document.getElementById('prAmt').value||5000),maxUses=Number(document.getElementById('prUses').value||50);await api({action:'create_promo',code,amount,maxUses});toast('Промокод создан');loadAll();}
async function delPromo(code){await api({action:'delete_promo',code});toast('Удалён');loadAll();}
async function unbanIp(ip){await api({action:'unban_ip',ip});toast('IP разбанен');loadAll();}
async function changeSecret(){const s=document.getElementById('newSec').value.trim();if(s.length<4){toast('Минимум 4 символа');return;}await api({action:'change_secret',newSecret:s});document.getElementById('newSec').value='';toast('Новый секретный код сохранён!');}
async function logout(){await api({action:'logout'});location.reload();}
loadAll();
</script></body></html>`;
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');

  if (req.method === 'OPTIONS') return res.status(200).end();
  if (!REDIS_URL || !REDIS_TOKEN) {
    return res.status(503).json({ ok: false, error: 'База Redis не подключена в Vercel' });
  }

  const clientIp = getClientIp(req);
  const uaHash = getUaHash(req);
  let body = {};
  try {
    body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body && typeof req.body === 'object' ? req.body : {});
  } catch { body = {}; }
  const action = cleanStr(body.action || '', 40);

  try {
    let owner = await getAdminOwner();

    // 1. Поле «Промокод» на сайте:
    //    a) Одноразовая активация: activate-<твой_код> (регистр activate- не важен, работает 1 раз навсегда)
    //    b) Вход по уже активированному коду
    //    c) Обычный промокод игрока
    if (req.method === 'POST' && action === 'redeem_promo') {
      const rawInput = String(body.code || '').trim();
      const playerId = cleanStr(body.playerId, 64);
      const authToken = cleanStr(req.headers['x-auth-token'] || body.authToken || '', 128);
      const code = cleanStr(rawInput, 24).toUpperCase().replace(/[^A-ZА-ЯЁ0-9_-]/g, '');
      if (!playerId || !code) return res.status(400).json({ ok: false, error: 'Промокод не найден' });

      const storedToken = await redisCmd(['HGET', ACCOUNT_TOKEN_HASH_KEY, playerId]);
      if (storedToken && authToken && String(storedToken) !== authToken) {
        return res.status(403).json({ ok: false, error: 'Недействительная сессия аккаунта' });
      }

      const rawPromo = await redisCmd(['HGET', PROMOS_HASH_KEY, code]);
      const promo = parseJson(rawPromo);
      if (!promo) return res.status(404).json({ ok: false, error: 'Промокод не найден' });
      if (promo.used >= promo.maxUses) return res.status(400).json({ ok: false, error: 'Лимит активаций исчерпан' });

      const usedKey = PROMO_USED_PREFIX + code;
      const already = Number(await redisCmd(['SISMEMBER', usedKey, playerId])) || 0;
      if (already) return res.status(400).json({ ok: false, error: 'Ты уже активировал этот промокод' });

      const rawAcc = await redisCmd(['HGET', ACCOUNTS_HASH_KEY, playerId]);
      const acc = parseJson(rawAcc);
      promo.used = Number(promo.used || 0) + 1;
      const nowTs = Date.now();

      if (acc) {
        acc.balance = Math.min(25000000000, Math.max(0, Number(acc.balance || 0)) + Number(promo.amount || 0));
        acc.adminUpdatedAt = nowTs;
        acc.updatedAt = nowTs;
        await Promise.all([
          redisCmd(['HSET', ACCOUNTS_HASH_KEY, playerId, JSON.stringify(acc)]),
          redisCmd(['HSET', PROMOS_HASH_KEY, code, JSON.stringify(promo)]),
          redisCmd(['SADD', usedKey, playerId])
        ]);
        return res.status(200).json({ ok: true, amount: promo.amount, newBalance: acc.balance, adminUpdatedAt: nowTs });
      }

      await Promise.all([
        redisCmd(['HSET', PROMOS_HASH_KEY, code, JSON.stringify(promo)]),
        redisCmd(['SADD', usedKey, playerId])
      ]);
      return res.status(200).json({ ok: true, amount: promo.amount });
    }

    // 2. Проверка IP-бана за брутфорс
    const admBanned = await redisCmd(['GET', ADM_BAN_PREFIX + clientIp]);
    if (admBanned) {
      return res.status(403).json({ ok: false, error: 'Доступ временно заблокирован (24 часа).' });
    }

    // 3. Вход / первая одноразовая активация по секретному коду
    if (req.method === 'POST' && action === 'login') {
      const keyInput = String(body.adminKey || '').trim();
      const playerId = cleanStr(body.playerId || '', 64);

      if (keyInput.length < 3 || keyInput.length > 64) {
        return res.status(400).json({ ok: false, error: 'Код должен быть от 3 до 64 символов' });
      }

      // Если админ ещё НИ РАЗУ не активирован — первый введённый код становится постоянным кодом навсегда!
      if (!owner && !ENV_ADMIN_SECRET) {
        const hashSalt = crypto.randomBytes(16).toString('hex');
        const signingSalt = crypto.randomBytes(24).toString('hex');
        const newOwner = {
          ownerPlayerId: playerId || 'owner',
          hashSalt,
          signingSalt,
          secretHash: sha256Hex(keyInput + ':' + hashSalt),
          claimedAt: Date.now()
        };
        const claimed = await redisCmd(['SET', ADMIN_OWNER_KEY, JSON.stringify(newOwner), 'NX']);
        if (claimed === 'OK') {
          owner = newOwner;
          const token = signSession(clientIp, uaHash, signingSalt);
          setSessionCookie(res, token);
          await logAdminAction('admin_claimed', `Админка активирована (1 раз) с IP ${clientIp}`);
          return res.status(200).json({ ok: true, claimed: true, openPanel: '/api/admin' });
        }
        owner = await getAdminOwner();
      }

      if (!verifySecretCode(keyInput, owner)) {
        await new Promise(r => setTimeout(r, 1200));
        const bannedNow = await recordAdminFail(clientIp);
        return res.status(403).json({
          ok: false,
          error: bannedNow ? 'Слишком много попыток. IP заблокирован на 24 часа.' : 'Неверный секретный код'
        });
      }
      await redisCmd(['DEL', ADM_FAIL_PREFIX + clientIp]);
      const token = signSession(clientIp, uaHash, getSigningSecret(owner));
      setSessionCookie(res, token);
      await logAdminAction('admin_login', `Вход с IP ${clientIp}`);
      return res.status(200).json({ ok: true, openPanel: '/api/admin' });
    }

    if (req.method === 'POST' && action === 'logout') {
      clearSessionCookie(res);
      return res.status(200).json({ ok: true });
    }

    // 4. Проверка подписанной HttpOnly-сессии
    const signingSecret = getSigningSecret(owner);
    const isAuthed = verifySession(req, clientIp, uaHash, signingSecret);

    if (req.method === 'GET' && String(req.query?.format || '') !== 'json') {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      return res.status(200).send(isAuthed ? renderDashboardHtml() : renderLoginHtml());
    }

    if (!isAuthed) {
      return res.status(401).json({ ok: false, error: 'Требуется авторизация' });
    }

    // 5. GET ?format=json — данные для дашборда
    if (req.method === 'GET') {
      const now = Date.now();
      const [
        rawAccs, rawProfs, partnerIds, verifiedIds, rawBanned,
        rawPromos, rawChat, rawBanLog, rawAdminLog, onlineCount
      ] = await Promise.all([
        redisCmd(['HGETALL', ACCOUNTS_HASH_KEY]),
        redisCmd(['HGETALL', PROFILES_HASH_KEY]),
        redisCmd(['SMEMBERS', PARTNERS_SET_KEY]),
        redisCmd(['SMEMBERS', VERIFIED_SET_KEY]),
        redisCmd(['HGETALL', BANNED_ACC_HASH_KEY]),
        redisCmd(['HGETALL', PROMOS_HASH_KEY]),
        redisCmd(['LRANGE', CHAT_LIST_KEY, '0', '39']),
        redisCmd(['LRANGE', BAN_LOG_LIST, '0', '29']),
        redisCmd(['LRANGE', ADMIN_LOG_LIST, '0', '39']),
        redisCmd(['ZCOUNT', ONLINE_ZSET_KEY, String(now - 75000), '+inf'])
      ]);

      const partnerSet = new Set(Array.isArray(partnerIds) ? partnerIds.map(String) : []);
      const verifiedSet = new Set(Array.isArray(verifiedIds) ? verifiedIds.map(String) : []);
      const bannedObj = pairsToObject(rawBanned);
      const accObj = pairsToObject(rawAccs);
      const profObj = pairsToObject(rawProfs);
      const promosObj = pairsToObject(rawPromos);

      const allIds = new Set([...Object.keys(accObj), ...Object.keys(profObj)]);
      const players = [];
      for (const id of allIds) {
        const a = parseJson(accObj[id]);
        const p = parseJson(profObj[id]);
        const balance = Number(a?.balance ?? p?.balance ?? 0);
        const inv = Array.isArray(a?.inventory) ? a.inventory : [];
        const invValue = inv.reduce((s, x) => s + Number(x?.price || 0), 0) || Number(p?.inventoryValue || 0);
        players.push({
          id,
          nickname: String(a?.profile?.nickname || a?.nickname || p?.nickname || 'Player'),
          balance: Math.round(balance),
          inventoryValue: Math.round(invValue),
          totalWealth: Math.round(balance + invValue),
          invCount: inv.length,
          casesOpened: Number(a?.stats?.opened ?? a?.stats?.casesOpened ?? p?.casesOpened ?? 0),
          isPartner: partnerSet.has(id),
          isVerified: verifiedSet.has(id),
          bannedReason: bannedObj[id] ? String(bannedObj[id]) : '',
          updatedAt: Number(a?.updatedAt || p?.updatedAt || 0)
        });
      }
      players.sort((x, y) => y.totalWealth - x.totalWealth);

      const promos = [];
      for (const [code, val] of Object.entries(promosObj)) {
        const pr = parseJson(val);
        if (pr) promos.push({ code, ...pr });
      }

      return res.status(200).json({
        ok: true,
        stats: {
          onlineNow: Math.max(1, Number(onlineCount || 0)),
          totalAccounts: players.length,
          partnersCount: partnerSet.size,
          bannedCount: Object.keys(bannedObj).length
        },
        players: players.slice(0, 200),
        promos,
        chat: (Array.isArray(rawChat) ? rawChat : []).map(parseJson).filter(Boolean),
        banLog: (Array.isArray(rawBanLog) ? rawBanLog : []).map(parseJson).filter(Boolean),
        adminLog: (Array.isArray(rawAdminLog) ? rawAdminLog : []).map(parseJson).filter(Boolean)
      });
    }

    // 6. POST — действия администратора
    if (req.method === 'POST') {
      if (action === 'change_secret') {
        const newSecret = String(body.newSecret || '').trim();
        if (newSecret.length < 3 || newSecret.length > 64) {
          return res.status(400).json({ ok: false, error: 'Код должен быть от 3 до 64 символов' });
        }
        const hashSalt = crypto.randomBytes(16).toString('hex');
        const signingSalt = (owner && owner.signingSalt) || crypto.randomBytes(24).toString('hex');
        const updated = {
          ownerPlayerId: (owner && owner.ownerPlayerId) || 'owner',
          hashSalt,
          signingSalt,
          secretHash: sha256Hex(newSecret + ':' + hashSalt),
          claimedAt: (owner && owner.claimedAt) || Date.now(),
          updatedAt: Date.now()
        };
        await redisCmd(['SET', ADMIN_OWNER_KEY, JSON.stringify(updated)]);
        await logAdminAction('change_secret', 'Секретный код администратора изменён');
        return res.status(200).json({ ok: true });
      }

      if (action === 'set_partner') {
        const targetId = cleanStr(body.targetId, 64);
        const enable = Boolean(body.enable);
        if (!targetId) return res.status(400).json({ ok: false, error: 'targetId required' });
        if (enable) await redisCmd(['SADD', PARTNERS_SET_KEY, targetId]);
        else await redisCmd(['SREM', PARTNERS_SET_KEY, targetId]);
        await logAdminAction('set_partner', `${targetId} -> ${enable ? 'PARTNER ON (×1.5)' : 'OFF'}`);
        return res.status(200).json({ ok: true, targetId, isPartner: enable });
      }

      if (action === 'set_verified') {
        const targetId = cleanStr(body.targetId, 64);
        const enable = Boolean(body.enable);
        if (!targetId) return res.status(400).json({ ok: false, error: 'targetId required' });
        if (enable) await redisCmd(['SADD', VERIFIED_SET_KEY, targetId]);
        else await redisCmd(['SREM', VERIFIED_SET_KEY, targetId]);
        await logAdminAction('set_verified', `${targetId} -> ${enable ? 'VERIFIED ON ✓' : 'OFF'}`);
        return res.status(200).json({ ok: true, targetId, isVerified: enable });
      }

      if (action === 'give_balance') {
        const targetId = cleanStr(body.targetId, 64);
        const delta = Number(body.delta || 0);
        const mode = body.mode === 'set' ? 'set' : 'add';
        if (!targetId || !Number.isFinite(delta)) return res.status(400).json({ ok: false, error: 'Invalid params' });

        const rawAcc = await redisCmd(['HGET', ACCOUNTS_HASH_KEY, targetId]);
        const acc = parseJson(rawAcc);
        if (!acc) return res.status(404).json({ ok: false, error: 'Аккаунт не найден в облаке' });

        const prev = Number(acc.balance || 0);
        const next = Math.max(0, Math.min(25000000000, mode === 'set' ? delta : prev + delta));
        acc.balance = Math.round(next);
        acc.adminUpdatedAt = Date.now();
        acc.updatedAt = Date.now();
        await redisCmd(['HSET', ACCOUNTS_HASH_KEY, targetId, JSON.stringify(acc)]);
        await syncPlayerWealthToLeaderboard(targetId, acc);
        await logAdminAction('give_balance', `${targetId}: ${prev} -> ${acc.balance} ₽ (${mode})`);
        return res.status(200).json({ ok: true, balance: acc.balance });
      }

      if (action === 'give_skin') {
        const targetId = cleanStr(body.targetId, 64);
        const skin = body.skin && typeof body.skin === 'object' ? body.skin : null;
        if (!targetId || !skin || !skin.fullName) return res.status(400).json({ ok: false, error: 'Invalid skin' });

        const rawAcc = await redisCmd(['HGET', ACCOUNTS_HASH_KEY, targetId]);
        const acc = parseJson(rawAcc);
        if (!acc) return res.status(404).json({ ok: false, error: 'Аккаунт не найден в облаке' });

        if (!Array.isArray(acc.inventory)) acc.inventory = [];
        const drop = {
          uid: 'adm_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 6),
          skinId: cleanStr(skin.id || 'adm_skin', 64),
          weapon: cleanStr(skin.weapon || '★ Special', 64),
          name: cleanStr(skin.name || skin.fullName, 80),
          fullName: cleanStr(skin.fullName, 120),
          rarity: cleanStr(skin.rarity || 'gold', 16),
          price: Math.max(1, Math.min(1000000000, Number(skin.price || 1000))),
          isSticker: Boolean(skin.isSticker),
          isCharm: Boolean(skin.isCharm),
          stickers: [],
          wearCode: 'FN',
          wearName: 'Factory New',
          floatVal: 0.0042,
          statTrak: false,
          sourceType: 'case',
          caseName: 'Подарок',
          timestamp: Date.now()
        };
        acc.inventory.unshift(drop);
        acc.adminUpdatedAt = Date.now();
        acc.updatedAt = Date.now();
        await redisCmd(['HSET', ACCOUNTS_HASH_KEY, targetId, JSON.stringify(acc)]);
        await syncPlayerWealthToLeaderboard(targetId, acc);
        await logAdminAction('give_skin', `${targetId} <- ${drop.fullName} (${drop.price} ₽)`);
        return res.status(200).json({ ok: true, drop });
      }

      if (action === 'ban_account') {
        const targetId = cleanStr(body.targetId, 64);
        const ban = Boolean(body.ban);
        const reason = cleanStr(body.reason || 'Нарушение правил', 120);
        if (!targetId) return res.status(400).json({ ok: false, error: 'targetId required' });
        if (ban) {
          await Promise.all([
            redisCmd(['HSET', BANNED_ACC_HASH_KEY, targetId, reason]),
            redisCmd(['ZREM', WEALTH_ZSET_KEY, targetId]),
            redisCmd(['HDEL', PROFILES_HASH_KEY, targetId])
          ]);
        } else {
          await redisCmd(['HDEL', BANNED_ACC_HASH_KEY, targetId]);
        }
        await logAdminAction('ban_account', `${targetId} -> ${ban ? 'BANNED: ' + reason : 'UNBANNED'}`);
        return res.status(200).json({ ok: true, banned: ban });
      }

      if (action === 'mute_chat') {
        const targetId = cleanStr(body.targetId, 64);
        const minutes = Math.max(0, Math.min(43200, Number(body.minutes || 0)));
        if (!targetId) return res.status(400).json({ ok: false, error: 'targetId required' });
        if (minutes > 0) await redisCmd(['SET', CHAT_MUTE_PREFIX + targetId, '1', 'EX', String(Math.round(minutes * 60))]);
        else await redisCmd(['DEL', CHAT_MUTE_PREFIX + targetId]);
        await logAdminAction('mute_chat', `${targetId} -> ${minutes} min`);
        return res.status(200).json({ ok: true, minutes });
      }

      if (action === 'delete_chat_msg') {
        if (body.clearAll) {
          await redisCmd(['DEL', CHAT_LIST_KEY]);
          await logAdminAction('clear_chat', 'Чат очищен полностью');
          return res.status(200).json({ ok: true });
        }
        const msgId = cleanStr(body.msgId, 64);
        const raw = await redisCmd(['LRANGE', CHAT_LIST_KEY, '0', '59']);
        const kept = (Array.isArray(raw) ? raw : []).filter(item => {
          const parsed = parseJson(item);
          return parsed && parsed.id !== msgId;
        });
        await redisCmd(['DEL', CHAT_LIST_KEY]);
        for (let i = kept.length - 1; i >= 0; i--) {
          await redisCmd(['LPUSH', CHAT_LIST_KEY, typeof kept[i] === 'string' ? kept[i] : JSON.stringify(kept[i])]);
        }
        await logAdminAction('delete_chat_msg', `Удалено сообщение ${msgId}`);
        return res.status(200).json({ ok: true });
      }

      if (action === 'create_promo') {
        const code = cleanStr(body.code, 24).toUpperCase().replace(/[^A-ZА-ЯЁ0-9_-]/g, '');
        const amount = Math.max(100, Math.min(10000000, Number(body.amount || 0)));
        const maxUses = Math.max(1, Math.min(100000, Number(body.maxUses || 10)));
        if (!code) return res.status(400).json({ ok: false, error: 'Укажи код промокода' });
        const promo = { amount: Math.round(amount), maxUses: Math.round(maxUses), used: 0, createdAt: Date.now() };
        await redisCmd(['HSET', PROMOS_HASH_KEY, code, JSON.stringify(promo)]);
        await logAdminAction('create_promo', `${code} (+${promo.amount} ₽, лимит ${promo.maxUses})`);
        return res.status(200).json({ ok: true, code, promo });
      }

      if (action === 'delete_promo') {
        const code = cleanStr(body.code, 24).toUpperCase();
        await Promise.all([
          redisCmd(['HDEL', PROMOS_HASH_KEY, code]),
          redisCmd(['DEL', PROMO_USED_PREFIX + code])
        ]);
        await logAdminAction('delete_promo', code);
        return res.status(200).json({ ok: true });
      }

      if (action === 'unban_ip') {
        const ip = cleanStr(body.ip, 64);
        if (!ip) return res.status(400).json({ ok: false, error: 'IP required' });
        await Promise.all([
          redisCmd(['DEL', IP_BAN_PREFIX + ip]),
          redisCmd(['DEL', IP_STRIKES_PREFIX + ip]),
          redisCmd(['DEL', ADM_BAN_PREFIX + ip]),
          redisCmd(['DEL', ADM_FAIL_PREFIX + ip])
        ]);
        await logAdminAction('unban_ip', `Разбанен IP ${ip}`);
        return res.status(200).json({ ok: true });
      }

      return res.status(400).json({ ok: false, error: 'Unknown action' });
    }

    return res.status(405).json({ ok: false, error: 'Method not allowed' });
  } catch (err) {
    console.error('Admin API error:', err);
    return res.status(500).json({ ok: false, error: 'Ошибка сервера: ' + (err?.message || 'unknown') });
  }
}
