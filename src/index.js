// RewardFF — Worker (API + site estático + download do APK)
// Bindings: DB (D1), APK (R2), ASSETS (public/)
// Secrets: TOKEN_SECRET, ADMIN_PASSWORD   | opcional: APK_SHA256
// Vars: ALLOW_TEST_REWARDS ("1" só em desenvolvimento)

const te = new TextEncoder();
const now = () => Math.floor(Date.now() / 1000);
const dayKey = (t = now()) => new Date((t - 3 * 3600) * 1000).toISOString().slice(0, 10); // dia de Brasília
const dayStart = () => Math.floor(Date.parse(dayKey() + 'T00:00:00Z') / 1000) + 3 * 3600;

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers },
  });
const fail = (status, error, message) => json({ error, message }, status);

class HttpError extends Error {
  constructor(status, code, message) { super(message); this.status = status; this.code = code; }
}

// ---------- utilidades ----------
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => {
  s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '=';
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
};
async function sha256Hex(str) {
  const d = await crypto.subtle.digest('SHA-256', te.encode(str));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
async function hmacKey(secret) {
  return crypto.subtle.importKey('raw', te.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}
async function signToken(env, payload) {
  const body = b64u(te.encode(JSON.stringify(payload)));
  const sig = await crypto.subtle.sign('HMAC', await hmacKey(env.TOKEN_SECRET), te.encode(body));
  return body + '.' + b64u(sig);
}
async function readToken(env, token) {
  if (!token || !env.TOKEN_SECRET) return null;
  const [body, sig] = token.split('.');
  if (!body || !sig) return null;
  const ok = await crypto.subtle.verify('HMAC', await hmacKey(env.TOKEN_SECRET), unb64u(sig), te.encode(body));
  if (!ok) return null;
  try {
    const p = JSON.parse(new TextDecoder().decode(unb64u(body)));
    return p.exp > now() ? p : null;
  } catch { return null; }
}
function safeEqual(a, b) {
  a = te.encode(String(a)); b = te.encode(String(b));
  if (a.length !== b.length) return false;
  let r = 0; for (let i = 0; i < a.length; i++) r |= a[i] ^ b[i];
  return r === 0;
}
function rnd(n) { const a = new Uint32Array(1); crypto.getRandomValues(a); return a[0] % n; }
const clientIp = (req) => req.headers.get('cf-connecting-ip') || '0.0.0.0';

async function readBody(req) {
  try { return await req.json(); } catch { return {}; }
}
async function getConfig(env) {
  const { results } = await env.DB.prepare('SELECT key, value FROM config').all();
  const c = {}; for (const r of results) c[r.key] = r.value;
  return c;
}
const num = (c, k, d) => { const v = parseInt(c[k], 10); return Number.isFinite(v) ? v : d; };

// ---------- autenticação ----------
async function requirePlayer(req, env) {
  if (env.APK_SHA256) {
    const want = env.APK_SHA256.replace(/:/g, '').toLowerCase();
    const got = (req.headers.get('x-sig') || '').replace(/:/g, '').toLowerCase();
    if (!safeEqual(want, got)) throw new HttpError(403, 'bad_sig', 'Versão do app não reconhecida. Baixe o app oficial no site.');
  }
  const auth = req.headers.get('authorization') || '';
  const p = await readToken(env, auth.replace(/^Bearer /, ''));
  if (!p || !p.p) throw new HttpError(401, 'unauthorized', 'Sessão expirada.');
  const player = await env.DB.prepare('SELECT * FROM players WHERE id = ?').bind(p.p).first();
  if (!player) throw new HttpError(401, 'unauthorized', 'Sessão inválida.');
  if (player.banned) throw new HttpError(403, 'banned', 'Conta bloqueada por uso indevido.');
  const ip = clientIp(req);
  await env.DB.prepare('UPDATE players SET last_seen = ?, last_ip = ? WHERE id = ?').bind(now(), ip, player.id).run();
  return player;
}
async function requireAdmin(req, env) {
  const auth = req.headers.get('authorization') || '';
  const p = await readToken(env, auth.replace(/^Bearer /, ''));
  if (!p || p.r !== 'admin') throw new HttpError(401, 'unauthorized', 'Faça login no painel.');
}
const logIp = (env, ip, playerId, action) =>
  env.DB.prepare('INSERT INTO ip_log(ip, player_id, action, created_at) VALUES (?,?,?,?)').bind(ip, playerId || null, action, now()).run();

// ---------- jogador ----------
async function register(req, env) {
  const b = await readBody(req);
  if (env.APK_SHA256) {
    const want = env.APK_SHA256.replace(/:/g, '').toLowerCase();
    const got = (req.headers.get('x-sig') || '').replace(/:/g, '').toLowerCase();
    if (!safeEqual(want, got)) throw new HttpError(403, 'bad_sig', 'Versão do app não reconhecida. Baixe o app oficial no site.');
  }
  const deviceId = String(b.device_id || '').slice(0, 128);
  if (deviceId.length < 8) throw new HttpError(400, 'bad_request', 'Dispositivo inválido.');
  const deviceHash = await sha256Hex('dev:' + deviceId);
  const ip = clientIp(req);
  const cfg = await getConfig(env);
  let player = await env.DB.prepare('SELECT * FROM players WHERE device_hash = ?').bind(deviceHash).first();
  if (!player) {
    const since = now() - 30 * 86400;
    const row = await env.DB.prepare('SELECT COUNT(*) AS n FROM players WHERE first_ip = ? AND created_at > ?').bind(ip, since).first();
    if (row.n >= num(cfg, 'max_per_ip', 8)) throw new HttpError(403, 'ip_limit', 'Limite de contas para esta rede atingido.');
    const id = crypto.randomUUID();
    const t = now();
    await env.DB.prepare(
      'INSERT INTO players(id, device_hash, install_id, first_ip, last_ip, country, user_agent, app_version, created_at, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?)'
    ).bind(id, deviceHash, String(b.install_id || '').slice(0, 64), ip, ip, req.cf?.country || null,
      (req.headers.get('user-agent') || '').slice(0, 200), String(b.app_version || '').slice(0, 20), t, t).run();
    player = { id };
    await logIp(env, ip, id, 'register');
  } else if (player.banned) {
    throw new HttpError(403, 'banned', 'Conta bloqueada por uso indevido.');
  }
  const token = await signToken(env, { p: player.id, exp: now() + 90 * 86400 });
  return json({ token, player_id: player.id });
}

async function todayCounts(env, playerId) {
  const { results } = await env.DB.prepare(
    'SELECT kind, COUNT(*) AS n FROM ad_rewards WHERE player_id = ? AND created_at >= ? GROUP BY kind'
  ).bind(playerId, dayStart()).all();
  const m = { card1: 0, card2: 0, spin: 0 };
  for (const r of results) m[r.kind] = r.n;
  return m;
}

async function me(req, env) {
  const player = await requirePlayer(req, env);
  const cfg = await getConfig(env);
  const used = await todayCounts(env, player.id);
  const each = num(cfg, 'card_daily_each', 3);
  const spins = num(cfg, 'daily_spins', 3);
  const pending = await env.DB.prepare(
    "SELECT id, game_id, amount, status, created_at FROM withdrawals WHERE player_id = ? ORDER BY id DESC LIMIT 1"
  ).bind(player.id).first();
  return json({
    balance: player.balance,
    min_withdraw: num(cfg, 'min_withdraw', 500),
    server_online: cfg.server_online !== '0',
    thanks_video_url: cfg.thanks_video_url || '',
    rewards: { card1: num(cfg, 'reward_card_1', 5), card2: num(cfg, 'reward_card_2', 10) },
    left: { card1: Math.max(0, each - used.card1), card2: Math.max(0, each - used.card2), spin: Math.max(0, spins - used.spin) },
    last_withdrawal: pending || null,
  });
}

async function listReviews(env) {
  const { results } = await env.DB.prepare(
    'SELECT display_name, stars, body, created_at FROM reviews WHERE approved = 1 ORDER BY id DESC LIMIT 20'
  ).all();
  return json({ reviews: results });
}

// ---------- anúncios premiados ----------
const KINDS = ['card1', 'card2', 'spin'];

async function adStart(req, env) {
  const player = await requirePlayer(req, env);
  const b = await readBody(req);
  const kind = String(b.kind || '');
  if (!KINDS.includes(kind)) throw new HttpError(400, 'bad_request', 'Tipo inválido.');
  const cfg = await getConfig(env);
  if (cfg.server_online === '0') throw new HttpError(503, 'offline', 'Servidor em manutenção.');
  await assertLimits(env, cfg, player, kind, clientIp(req));
  const nonce = crypto.randomUUID();
  await env.DB.prepare('INSERT INTO pending_ads(nonce, player_id, kind, ip, created_at) VALUES (?,?,?,?,?)')
    .bind(nonce, player.id, kind, clientIp(req), now()).run();
  await logIp(env, clientIp(req), player.id, 'ad_start:' + kind);
  return json({ nonce });
}

async function assertLimits(env, cfg, player, kind, ip) {
  const used = await todayCounts(env, player.id);
  const limit = kind === 'spin' ? num(cfg, 'daily_spins', 3) : num(cfg, 'card_daily_each', 3);
  if (used[kind] >= limit) throw new HttpError(429, 'limit', 'Limite diário atingido. Volte amanhã.');
  const row = await env.DB.prepare('SELECT COUNT(*) AS n FROM ad_rewards WHERE ip = ? AND created_at >= ?').bind(ip, dayStart()).first();
  if (row.n >= num(cfg, 'ip_daily_cap', 90)) throw new HttpError(429, 'ip_cap', 'Muitos acessos desta rede hoje. Tente amanhã.');
}

function pickPrize(cfg) {
  let weights; try { weights = JSON.parse(cfg.roulette_weights); } catch { weights = { 0: 5500, 1: 2500, 5: 1200, 10: 794, 400: 6 }; }
  const total = Object.values(weights).reduce((a, b) => a + Number(b), 0);
  let r = rnd(total);
  for (const [k, w] of Object.entries(weights)) { if (r < Number(w)) return Number(k); r -= Number(w); }
  return 0;
}

async function adClaim(req, env) {
  const player = await requirePlayer(req, env);
  const b = await readBody(req);
  const nonce = String(b.nonce || '');
  const p = await env.DB.prepare('SELECT * FROM pending_ads WHERE nonce = ? AND player_id = ?').bind(nonce, player.id).first();
  if (!p) throw new HttpError(404, 'not_found', 'Pedido não encontrado.');
  if (p.used === 2) throw new HttpError(409, 'claimed', 'Recompensa já recebida.');
  const testMode = env.ALLOW_TEST_REWARDS === '1';
  // Plano B (ADS_FALLBACK=1): se o AdMob não confirmou (SSV) depois de um tempo mínimo,
  // credita com limite diário baixo por jogador. Mantém SSV como caminho principal.
  let viaFallback = false;
  if (p.used === 0 && !testMode) {
    const minAge = parseInt(env.FALLBACK_MIN_AGE, 10) || 18;
    if (env.ADS_FALLBACK !== '1' || now() - p.created_at < minAge) return json({ status: 'waiting' }, 202);
    viaFallback = true;
  }
  if (now() - p.created_at > 1800) throw new HttpError(410, 'expired', 'Pedido expirado.');

  const cfg = await getConfig(env);
  const ip = clientIp(req);
  await assertLimits(env, cfg, player, p.kind, ip);
  if (viaFallback) {
    const fb = await env.DB.prepare("SELECT COUNT(*) AS n FROM ad_rewards WHERE player_id = ? AND ssv_transaction_id LIKE 'fb:%' AND created_at >= ?")
      .bind(player.id, dayStart()).first();
    if (fb.n >= num(cfg, 'fallback_daily', 4)) throw new HttpError(429, 'fb_limit', 'Limite diário de recompensas atingido. Volte amanhã.');
  }

  // consome o pedido (atômico)
  const upd = await env.DB.prepare('UPDATE pending_ads SET used = 2 WHERE nonce = ? AND used IN (0,1)').bind(nonce).run();
  if (upd.meta.changes !== 1) throw new HttpError(409, 'claimed', 'Recompensa já recebida.');

  const t = now();
  let amount = 0; let prize = null;
  if (p.kind === 'card1') amount = num(cfg, 'reward_card_1', 5);
  else if (p.kind === 'card2') amount = num(cfg, 'reward_card_2', 10);
  else {
    prize = pickPrize(cfg);
    if (viaFallback && prize > 10) prize = 5; // sem SSV nunca sai o prêmio grande
    if (prize === 400) {
      const minAge = num(cfg, 'roulette_400_min_age_days', 7) * 86400;
      const cap = num(cfg, 'roulette_400_daily_cap', 1);
      const won = await env.DB.prepare('SELECT COUNT(*) AS n FROM roulette_spins WHERE prize = 400 AND day = ?').bind(dayKey()).first();
      if (t - player.created_at < minAge || won.n >= cap) prize = 5; // conta nova ou teto diário: cai para 5
    }
    amount = prize;
  }
  const txId = p.tx || (viaFallback ? 'fb:' + nonce : testMode ? 'test:' + nonce : null);
  const stmts = [
    env.DB.prepare('INSERT INTO ad_rewards(player_id, kind, amount, ssv_transaction_id, ip, created_at) VALUES (?,?,?,?,?,?)')
      .bind(player.id, p.kind, amount, txId, ip, t),
    env.DB.prepare('UPDATE players SET balance = balance + ?, total_earned = total_earned + ? WHERE id = ?').bind(amount, amount, player.id),
  ];
  if (p.kind === 'spin') {
    stmts.push(env.DB.prepare('INSERT INTO roulette_spins(player_id, day, prize, ip, created_at) VALUES (?,?,?,?,?)')
      .bind(player.id, dayKey(), prize, ip, t));
  }
  try {
    await env.DB.batch(stmts);
  } catch (e) {
    // transação SSV repetida (UNIQUE) = tentativa de reaproveitar o mesmo anúncio
    await env.DB.prepare('UPDATE players SET flags = flags + 1 WHERE id = ?').bind(player.id).run();
    throw new HttpError(409, 'duplicate', 'Recompensa já recebida.');
  }
  if (viaFallback) await logIp(env, ip, player.id, 'claim_fallback:' + p.kind);
  try { await maybeRewardReferrer(env, player.id, cfg); } catch (e) { console.error('referral', e); }
  const bal = await env.DB.prepare('SELECT balance FROM players WHERE id = ?').bind(player.id).first();
  return json({ status: 'ok', kind: p.kind, amount, prize, balance: bal.balance });
}

// ---------- verificação do AdMob (SSV) ----------
let keyCache = { at: 0, keys: {} };
async function admobKeys() {
  if (now() - keyCache.at < 3600 && Object.keys(keyCache.keys).length) return keyCache.keys;
  const r = await fetch('https://www.gstatic.com/admob/reward/verifier-keys.json');
  const j = await r.json();
  const keys = {};
  for (const k of j.keys) keys[String(k.keyId)] = k.base64;
  keyCache = { at: now(), keys };
  return keys;
}
function derToRaw(der) {
  let o = 2; if (der[1] & 0x80) o = 2 + (der[1] & 0x7f);
  const rl = der[o + 1]; const r = der.slice(o + 2, o + 2 + rl); o = o + 2 + rl;
  const sl = der[o + 1]; const s = der.slice(o + 2, o + 2 + sl);
  const fix = (a) => { while (a.length > 32 && a[0] === 0) a = a.slice(1); const out = new Uint8Array(32); out.set(a, 32 - a.length); return out; };
  const raw = new Uint8Array(64); raw.set(fix(r), 0); raw.set(fix(s), 32);
  return raw;
}
async function verifySsv(url) {
  const q = url.search.slice(1);
  const i = q.indexOf('&signature=');
  if (i < 0) return { ok: false, why: 'nosig' };
  const message = q.slice(0, i);
  const params = new URLSearchParams(q.slice(i + 1));
  const sig = params.get('signature'); const keyId = params.get('key_id');
  if (!sig || !keyId) return { ok: false, why: 'nokeyid' };
  let keys = await admobKeys();
  if (!keys[keyId]) { keyCache.at = 0; keys = await admobKeys(); }
  if (!keys[keyId]) return { ok: false, why: 'unknownkey' };
  const spki = Uint8Array.from(atob(keys[keyId]), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey('spki', spki, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, derToRaw(unb64u(sig)), te.encode(message));
  return { ok, why: ok ? 'ok' : 'badsig' };
}
async function ssv(req, env, url) {
  let r;
  try { r = await verifySsv(url); } catch (e) { r = { ok: false, why: 'err:' + String(e.message || e).slice(0, 40) }; }
  // diagnóstico: cada chamada do AdMob fica registrada (ssv_ok / ssv_bad:motivo)
  await logIp(env, clientIp(req), url.searchParams.get('user_id'), r.ok ? 'ssv_ok' : 'ssv_bad:' + r.why);
  if (!r.ok) return new Response('invalid', { status: 400 });
  const nonce = url.searchParams.get('custom_data');
  const userId = url.searchParams.get('user_id');
  const tx = url.searchParams.get('transaction_id');
  if (nonce && userId && tx) {
    const u = await env.DB.prepare('UPDATE pending_ads SET used = 1, tx = ? WHERE nonce = ? AND player_id = ? AND used = 0').bind(tx, nonce, userId).run();
    if (u.meta.changes !== 1) await logIp(env, clientIp(req), userId, 'ssv_nomatch');
  } else {
    await logIp(env, clientIp(req), userId, 'ssv_missing_params');
  }
  return new Response('ok');
}

// ---------- convites (indique um amigo) ----------
const REF_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; // sem 0/O/1/I/L
const normCode = (c) => String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 12);

async function ensureRefCode(env, player) {
  if (player.ref_code) return player.ref_code;
  for (let i = 0; i < 8; i++) {
    let code = ''; for (let k = 0; k < 6; k++) code += REF_ALPHABET[rnd(REF_ALPHABET.length)];
    try {
      const u = await env.DB.prepare('UPDATE players SET ref_code = ? WHERE id = ? AND ref_code IS NULL').bind(code, player.id).run();
      if (u.meta.changes === 1) return code;
      const again = await env.DB.prepare('SELECT ref_code FROM players WHERE id = ?').bind(player.id).first();
      if (again?.ref_code) return again.ref_code;
    } catch { /* código repetido (UNIQUE): tenta outro */ }
  }
  throw new HttpError(500, 'server', 'Não foi possível gerar o código. Tente novamente.');
}

function refCfg(cfg) {
  return {
    inviter: num(cfg, 'ref_reward_inviter', 80),
    friend: num(cfg, 'ref_bonus_friend', 10),
    goal: num(cfg, 'ref_goal', 50),
    maxInvites: num(cfg, 'ref_max_invites', 30),
    windowDays: num(cfg, 'ref_window_days', 3),
    blockSameIp: cfg.ref_block_same_ip !== '0',
  };
}

async function referralInfo(req, env) {
  const player = await requirePlayer(req, env);
  const cfg = await getConfig(env);
  const rc = refCfg(cfg);
  const code = await ensureRefCode(env, player);
  const row = await env.DB.prepare(
    `SELECT COUNT(*) AS total,
            COALESCE(SUM(status = 'rewarded'), 0) AS rewarded,
            COALESCE(SUM(status = 'pending'), 0) AS pending,
            COALESCE(SUM(CASE WHEN status = 'rewarded' THEN reward_referrer ELSE 0 END), 0) AS earned
     FROM referrals WHERE referrer_id = ?`
  ).bind(player.id).first();
  const within = now() - player.created_at <= rc.windowDays * 86400;
  const origin = new URL(req.url).origin;
  return json({
    code,
    link: `${origin}/convite/${code}`,
    inviter_reward: rc.inviter, friend_bonus: rc.friend, goal: rc.goal, window_days: rc.windowDays,
    invited: row.total, pending: row.pending, rewarded: row.rewarded, earned: row.earned,
    can_redeem: !player.referred_by && within,
    already_redeemed: !!player.referred_by,
  });
}

async function referralRedeem(req, env) {
  const player = await requirePlayer(req, env);
  const b = await readBody(req);
  const code = normCode(b.code);
  if (code.length < 4) throw new HttpError(400, 'bad_code', 'Digite o código do convite.');
  const cfg = await getConfig(env);
  const rc = refCfg(cfg);
  if (player.referred_by) throw new HttpError(409, 'already', 'Você já usou um código de convite.');
  if (now() - player.created_at > rc.windowDays * 86400) {
    throw new HttpError(403, 'too_late', `O código só vale nos primeiros ${rc.windowDays} dias da conta.`);
  }
  const ref = await env.DB.prepare('SELECT id, banned, first_ip, last_ip FROM players WHERE ref_code = ?').bind(code).first();
  if (!ref) throw new HttpError(404, 'bad_code', 'Código não encontrado. Confira e tente de novo.');
  if (ref.id === player.id) throw new HttpError(400, 'self', 'Você não pode usar o seu próprio código.');
  if (ref.banned) throw new HttpError(400, 'bad_code', 'Este código não está mais disponível.');
  const ip = clientIp(req);
  if (rc.blockSameIp && (ref.first_ip === player.first_ip || ref.last_ip === ip || ref.first_ip === ip)) {
    throw new HttpError(403, 'same_network', 'Não é possível usar o código de alguém na mesma rede.');
  }
  const cnt = await env.DB.prepare('SELECT COUNT(*) AS n FROM referrals WHERE referrer_id = ?').bind(ref.id).first();
  if (cnt.n >= rc.maxInvites) throw new HttpError(403, 'full', 'Este código atingiu o limite de convites.');

  // marca o jogador (atômico: só passa se ainda não tinha código)
  const mark = await env.DB.prepare('UPDATE players SET referred_by = ? WHERE id = ? AND referred_by IS NULL').bind(ref.id, player.id).run();
  if (mark.meta.changes !== 1) throw new HttpError(409, 'already', 'Você já usou um código de convite.');
  const t = now();
  await env.DB.batch([
    env.DB.prepare('INSERT INTO referrals(referrer_id, referred_id, status, bonus_friend, created_at) VALUES (?,?,?,?,?)')
      .bind(ref.id, player.id, 'pending', rc.friend, t),
    env.DB.prepare('UPDATE players SET balance = balance + ? WHERE id = ?').bind(rc.friend, player.id),
  ]);
  await logIp(env, ip, player.id, 'ref_redeem');
  await maybeRewardReferrer(env, player.id, cfg); // se já tinha 50 ganhos, libera na hora
  const bal = await env.DB.prepare('SELECT balance FROM players WHERE id = ?').bind(player.id).first();
  return json({ status: 'ok', bonus: rc.friend, balance: bal.balance });
}

// Chamado depois de cada recompensa do amigo: ao chegar na meta, o convidador recebe.
async function maybeRewardReferrer(env, referredId, cfg) {
  const r = await env.DB.prepare(
    `SELECT r.id, r.referrer_id, p.total_earned, p.banned
     FROM referrals r JOIN players p ON p.id = r.referred_id
     WHERE r.referred_id = ? AND r.status = 'pending'`
  ).bind(referredId).first();
  if (!r) return null;
  const rc = refCfg(cfg || await getConfig(env));
  if (r.total_earned < rc.goal) return null;
  if (r.banned) return null;
  const t = now();
  // crédito condicionado ao pedido ainda estar "pending" + virada de estado, na mesma transação
  const res = await env.DB.batch([
    env.DB.prepare(`UPDATE players SET balance = balance + ? WHERE id = ? AND banned = 0
                    AND EXISTS (SELECT 1 FROM referrals WHERE id = ? AND status = 'pending')`).bind(rc.inviter, r.referrer_id, r.id),
    env.DB.prepare("UPDATE referrals SET status = 'rewarded', reward_referrer = ?, rewarded_at = ? WHERE id = ? AND status = 'pending'")
      .bind(rc.inviter, t, r.id),
  ]);
  return res[1].meta.changes === 1 ? rc.inviter : null;
}

// página pública do link de convite: só diz se o código existe (nada pessoal)
async function inviteCheck(env, code) {
  const c = normCode(code);
  const row = c.length >= 4 ? await env.DB.prepare('SELECT 1 AS ok FROM players WHERE ref_code = ? AND banned = 0').bind(c).first() : null;
  return json({ valid: !!row, code: c });
}

// ---------- saque ----------
async function withdraw(req, env) {
  const player = await requirePlayer(req, env);
  const b = await readBody(req);
  const gameId = String(b.game_id || '').trim();
  if (!/^\d{5,14}$/.test(gameId)) throw new HttpError(400, 'bad_id', 'ID do jogo inválido. Use apenas números.');
  const cfg = await getConfig(env);
  const min = num(cfg, 'min_withdraw', 500);
  const open = await env.DB.prepare("SELECT id FROM withdrawals WHERE player_id = ? AND status = 'pending'").bind(player.id).first();
  if (open) throw new HttpError(409, 'pending', 'Você já tem uma solicitação em análise.');
  // débito atômico: só passa se ainda houver saldo suficiente
  const amount = player.balance;
  const upd = await env.DB.prepare('UPDATE players SET balance = balance - ? WHERE id = ? AND balance >= ? AND balance >= ?')
    .bind(amount, player.id, amount, min).run();
  if (upd.meta.changes !== 1) throw new HttpError(403, 'locked', `Saque liberado a partir de ${min} diamantes.`);
  const ip = clientIp(req);
  await env.DB.prepare('INSERT INTO withdrawals(player_id, game_id, amount, video_seen, ip, created_at) VALUES (?,?,?,?,?,?)')
    .bind(player.id, gameId, amount, b.video_seen ? 1 : 0, ip, now()).run();
  await logIp(env, ip, player.id, 'withdraw');
  return json({ status: 'pending', amount, game_id: gameId });
}

// ---------- admin ----------
async function adminLogin(req, env) {
  const ip = clientIp(req);
  const row = await env.DB.prepare("SELECT COUNT(*) AS n FROM ip_log WHERE ip = ? AND action = 'admin_fail' AND created_at > ?")
    .bind(ip, now() - 900).first();
  if (row.n >= 5) throw new HttpError(429, 'rate', 'Muitas tentativas. Aguarde 15 minutos.');
  const b = await readBody(req);
  if (!env.ADMIN_PASSWORD || !safeEqual(b.password || '', env.ADMIN_PASSWORD)) {
    await logIp(env, ip, null, 'admin_fail');
    throw new HttpError(401, 'bad_password', 'Senha incorreta.');
  }
  return json({ token: await signToken(env, { r: 'admin', exp: now() + 12 * 3600 }) });
}

async function adminApi(req, env, url, path) {
  await requireAdmin(req, env);
  const m = req.method;
  if (path === '/stats' && m === 'GET') {
    const t = dayStart();
    const [players, today, pend, rew] = await Promise.all([
      env.DB.prepare('SELECT COUNT(*) AS n FROM players').first(),
      env.DB.prepare('SELECT COUNT(*) AS n FROM players WHERE created_at >= ?').bind(t).first(),
      env.DB.prepare("SELECT COUNT(*) AS n, COALESCE(SUM(amount),0) AS d FROM withdrawals WHERE status = 'pending'").first(),
      env.DB.prepare('SELECT COUNT(*) AS n, COALESCE(SUM(amount),0) AS d FROM ad_rewards WHERE created_at >= ?').bind(t).first(),
    ]);
    const refs = await env.DB.prepare("SELECT COUNT(*) AS n, COALESCE(SUM(status = 'rewarded'),0) AS ok FROM referrals").first();
    return json({ referrals: refs.n, referrals_rewarded: refs.ok, players: players.n, new_today: today.n, pending: pend.n, pending_diamonds: pend.d, ads_today: rew.n, diamonds_today: rew.d });
  }
  if (path === '/withdrawals' && m === 'GET') {
    const status = url.searchParams.get('status') || 'pending';
    const { results } = await env.DB.prepare(
      `SELECT w.id, w.game_id, w.amount, w.status, w.video_seen, w.ip, w.note, w.created_at, w.processed_at,
              p.id AS player_id, p.total_earned, p.created_at AS player_since, p.country, p.flags,
              (SELECT COUNT(*) FROM players x WHERE x.first_ip = p.first_ip) AS same_ip_players
       FROM withdrawals w JOIN players p ON p.id = w.player_id
       WHERE w.status = ? ORDER BY w.id DESC LIMIT 200`
    ).bind(status).all();
    return json({ items: results });
  }
  let mm;
  if ((mm = path.match(/^\/withdrawals\/(\d+)$/)) && m === 'POST') {
    const b = await readBody(req);
    const st = b.status;
    if (!['sent', 'rejected'].includes(st)) throw new HttpError(400, 'bad_request', 'Estado inválido.');
    const w = await env.DB.prepare("SELECT * FROM withdrawals WHERE id = ? AND status = 'pending'").bind(mm[1]).first();
    if (!w) throw new HttpError(404, 'not_found', 'Pedido não encontrado ou já tratado.');
    const stmts = [env.DB.prepare('UPDATE withdrawals SET status = ?, note = ?, processed_at = ? WHERE id = ?')
      .bind(st, String(b.note || '').slice(0, 200), now(), w.id)];
    if (st === 'rejected' && b.refund) stmts.push(env.DB.prepare('UPDATE players SET balance = balance + ? WHERE id = ?').bind(w.amount, w.player_id));
    await env.DB.batch(stmts);
    return json({ ok: true });
  }
  if (path === '/players' && m === 'GET') {
    const q = (url.searchParams.get('q') || '').trim();
    const like = '%' + q + '%';
    const { results } = await env.DB.prepare(
      `SELECT id, last_ip, first_ip, country, balance, total_earned, banned, ban_reason, flags, created_at, last_seen,
              (SELECT COUNT(*) FROM players x WHERE x.first_ip = players.first_ip) AS same_ip_players
       FROM players WHERE ? = '' OR id LIKE ? OR last_ip LIKE ? OR first_ip LIKE ? ORDER BY last_seen DESC LIMIT 100`
    ).bind(q, like, like, like).all();
    return json({ items: results });
  }
  if ((mm = path.match(/^\/players\/([\w-]+)\/ban$/)) && m === 'POST') {
    const b = await readBody(req);
    await env.DB.prepare('UPDATE players SET banned = ?, ban_reason = ? WHERE id = ?')
      .bind(b.banned ? 1 : 0, b.banned ? String(b.reason || '').slice(0, 120) : null, mm[1]).run();
    return json({ ok: true });
  }
  if (path === '/config' && m === 'GET') return json({ config: await getConfig(env) });
  if (path === '/config' && m === 'POST') {
    const b = await readBody(req);
    const allowed = ['min_withdraw', 'daily_spins', 'card_daily_each', 'reward_card_1', 'reward_card_2', 'roulette_weights',
      'roulette_400_min_age_days', 'roulette_400_daily_cap', 'fallback_daily', 'thanks_video_url', 'server_online', 'max_per_ip', 'ip_daily_cap',
      'ref_reward_inviter', 'ref_bonus_friend', 'ref_goal', 'ref_max_invites', 'ref_window_days', 'ref_block_same_ip'];
    const stmts = [];
    for (const [k, v] of Object.entries(b.config || {})) {
      if (!allowed.includes(k)) continue;
      if (k === 'roulette_weights') { try { JSON.parse(v); } catch { throw new HttpError(400, 'bad_request', 'roulette_weights não é JSON válido.'); } }
      stmts.push(env.DB.prepare('INSERT INTO config(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').bind(k, String(v)));
    }
    if (stmts.length) await env.DB.batch(stmts);
    return json({ ok: true });
  }
  if (path === '/reviews' && m === 'GET') {
    const { results } = await env.DB.prepare('SELECT * FROM reviews ORDER BY id DESC LIMIT 100').all();
    return json({ items: results });
  }
  if (path === '/reviews' && m === 'POST') {
    const b = await readBody(req);
    const name = String(b.display_name || '').trim().slice(0, 40);
    const body = String(b.body || '').trim().slice(0, 200);
    if (!name || !body) throw new HttpError(400, 'bad_request', 'Nome e texto são obrigatórios.');
    await env.DB.prepare('INSERT INTO reviews(display_name, stars, body, approved, created_at) VALUES (?,?,?,1,?)')
      .bind(name, Math.min(5, Math.max(1, parseInt(b.stars, 10) || 5)), body, now()).run();
    return json({ ok: true });
  }
  if ((mm = path.match(/^\/reviews\/(\d+)\/delete$/)) && m === 'POST') {
    await env.DB.prepare('DELETE FROM reviews WHERE id = ?').bind(mm[1]).run();
    return json({ ok: true });
  }
  throw new HttpError(404, 'not_found', 'Rota não encontrada.');
}

// ---------- download do APK ----------
async function download(env) {
  const obj = await env.APK.get('RewardFF.apk');
  if (!obj) return new Response('APK ainda não publicado.', { status: 404 });
  return new Response(obj.body, {
    headers: {
      'content-type': 'application/vnd.android.package-archive',
      'content-disposition': 'attachment; filename="RewardFF.apk"',
      'content-length': String(obj.size),
      'cache-control': 'public, max-age=300',
    },
  });
}

// ---------- roteador ----------
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;
    try {
      if (path === '/download' || path === '/RewardFF.apk') return await download(env);
      if (path.startsWith('/api/')) {
        const r = path.slice(4);
        const m = req.method;
        if (r === '/health') return json({ ok: true });
        if (r === '/ssv' && m === 'GET') return await ssv(req, env, url);
        if (r === '/register' && m === 'POST') return await register(req, env);
        if (r === '/me' && m === 'GET') return await me(req, env);
        if (r === '/reviews' && m === 'GET') return await listReviews(env);
        if (r === '/ads/start' && m === 'POST') return await adStart(req, env);
        if (r === '/ads/claim' && m === 'POST') return await adClaim(req, env);
        if (r === '/withdraw' && m === 'POST') return await withdraw(req, env);
        if (r === '/referral' && m === 'GET') return await referralInfo(req, env);
        if (r === '/referral/redeem' && m === 'POST') return await referralRedeem(req, env);
        if (r.startsWith('/invite/') && m === 'GET') return await inviteCheck(env, r.slice(8));
        if (r === '/admin/login' && m === 'POST') return await adminLogin(req, env);
        if (r.startsWith('/admin/')) return await adminApi(req, env, url, r.slice(6));
        return fail(404, 'not_found', 'Rota não encontrada.');
      }
      if (path.startsWith('/convite/')) return env.ASSETS.fetch(new Request(new URL('/convite', req.url), req));
      return env.ASSETS.fetch(req);
    } catch (e) {
      if (e instanceof HttpError) return fail(e.status, e.code, e.message);
      console.error(e);
      return fail(500, 'server', 'Erro interno. Tente novamente.');
    }
  },
};
