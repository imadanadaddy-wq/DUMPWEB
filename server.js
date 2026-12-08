import express from 'express';
import Database from 'better-sqlite3';
import bcrypt from 'bcryptjs';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { sendCode } from './mailer.js';
import { ProxyChecker, configFromEnv, validatePublicIp } from './proxycheck.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT) || 3000;
const BRAND = process.env.BRAND || 'Violet';
const SITE = 'HW HELPER';
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'accounts.db');

const CODE_LEN = 6;
const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // 0/O, 1/I 제외
const CODE_TTL_MS = 10 * 60 * 1000;
const RESEND_COOLDOWN_MS = 60 * 1000;
const MAX_ATTEMPTS = 5;

let CODE_SECRET = process.env.CODE_SECRET;
if (!CODE_SECRET || CODE_SECRET === 'change-me') {
  CODE_SECRET = crypto.randomBytes(32).toString('hex');
  console.warn('[WARN] CODE_SECRET 미설정: 임시 값 사용 (재시작하면 진행 중인 인증번호가 무효가 됨)');
}

const COUNTRIES = [
  { code: 'US', name: 'United States' }, { code: 'CA', name: 'Canada' },
  { code: 'GB', name: 'United Kingdom' }, { code: 'DE', name: 'Germany' },
  { code: 'FR', name: 'France' }, { code: 'JP', name: 'Japan' },
  { code: 'KR', name: 'South Korea' }, { code: 'AU', name: 'Australia' },
  { code: 'BR', name: 'Brazil' }, { code: 'MX', name: 'Mexico' },
];
const COUNTRY_CODES = new Set(COUNTRIES.map((c) => c.code));
const MIN_YEAR = 1980;
const MAX_YEAR = 2000;

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS accounts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  name TEXT NOT NULL,
  nationality TEXT NOT NULL,
  birth_date TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS pending_signups (
  email TEXT PRIMARY KEY,
  code_hash TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL,
  last_sent_at INTEGER NOT NULL,
  password_hash TEXT NOT NULL,
  name TEXT NOT NULL,
  nationality TEXT NOT NULL,
  birth_date TEXT NOT NULL
);
`);

const newCode = () =>
  Array.from({ length: CODE_LEN }, () => CODE_ALPHABET[crypto.randomInt(CODE_ALPHABET.length)]).join('');
const hashCode = (email, code) =>
  crypto.createHmac('sha256', CODE_SECRET).update(`${email}:${code}`).digest();

function validBirth(y, m, d) {
  if (![y, m, d].every(Number.isInteger)) return null;
  if (y < MIN_YEAR || y > MAX_YEAR || m < 1 || m > 12 || d < 1 || d > 31) return null;
  const dt = new Date(Date.UTC(y, m - 1, d));
  if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== m - 1 || dt.getUTCDate() !== d) return null;
  return `${y}-${String(m).padStart(2, '0')}-${String(d).padStart(2, '0')}`;
}
const normEmail = (v) => (typeof v === 'string' ? v.trim().toLowerCase() : '');

const hits = new Map();
function rateLimit(max, windowMs) {
  return (req, res, next) => {
    const key = `${req.path}|${req.ip}`;
    const now = Date.now();
    const arr = (hits.get(key) || []).filter((t) => now - t < windowMs);
    if (arr.length >= max) return res.status(429).json({ error: '요청이 너무 많습니다. 잠시 후 다시 시도하세요.' });
    arr.push(now);
    hits.set(key, arr);
    next();
  };
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of hits) if (!v.some((t) => now - t < 3600_000)) hits.delete(k);
  db.prepare('DELETE FROM pending_signups WHERE expires_at < ?').run(now);
}, 10 * 60 * 1000).unref();

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', process.env.TRUST_PROXY === 'true' ? 1 : false);
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Content-Security-Policy', "default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'");
  next();
});
app.use(express.json({ limit: '32kb' }));
app.use(express.static(path.join(__dirname, 'public')));

app.get('/healthz', (_req, res) => res.send('ok'));
app.get('/api/config', (_req, res) =>
  res.json({ site: SITE, brand: BRAND, countries: COUNTRIES, minYear: MIN_YEAR, maxYear: MAX_YEAR, codeLength: CODE_LEN,
             codeTtlSec: CODE_TTL_MS / 1000, resendSec: RESEND_COOLDOWN_MS / 1000 }));

app.post('/api/signup', rateLimit(10, 3600_000), async (req, res) => {
  const b = req.body || {};
  const email = normEmail(b.email);
  const name = typeof b.name === 'string' ? b.name.trim() : '';
  const password = typeof b.password === 'string' ? b.password : '';
  const nationality = typeof b.nationality === 'string' ? b.nationality : '';
  const birth = validBirth(Number(b.year), Number(b.month), Number(b.day));

  if (!COUNTRY_CODES.has(nationality)) return res.status(400).json({ error: '국적을 선택하세요.' });
  if (!birth) return res.status(400).json({ error: '생년월일이 올바르지 않습니다.' });
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
    return res.status(400).json({ error: '이메일 형식이 올바르지 않습니다.' });
  if (name.length < 1 || name.length > 60) return res.status(400).json({ error: '이름을 1~60자로 입력하세요.' });
  if (password.length < 8 || password.length > 128)
    return res.status(400).json({ error: '비밀번호는 8~128자여야 합니다.' });
  if (b.agreeNoSensitive !== true || b.agreeNonProfit !== true)
    return res.status(400).json({ error: '두 항목에 모두 동의해야 합니다.' });

  const ok = { ok: true, email };
  try {
    if (db.prepare('SELECT 1 FROM accounts WHERE email = ?').get(email)) return res.json(ok);
    const prev = db.prepare('SELECT last_sent_at FROM pending_signups WHERE email = ?').get(email);
    if (prev && Date.now() - prev.last_sent_at < RESEND_COOLDOWN_MS) return res.json(ok);

    const code = newCode();
    const now = Date.now();
    const passwordHash = await bcrypt.hash(password, 12);
    db.prepare(
      `INSERT INTO pending_signups (email, code_hash, attempts, expires_at, last_sent_at, password_hash, name, nationality, birth_date)
       VALUES (?, ?, 0, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(email) DO UPDATE SET code_hash=excluded.code_hash, attempts=0, expires_at=excluded.expires_at,
         last_sent_at=excluded.last_sent_at, password_hash=excluded.password_hash, name=excluded.name,
         nationality=excluded.nationality, birth_date=excluded.birth_date`
    ).run(email, hashCode(email, code).toString('hex'), now + CODE_TTL_MS, now, passwordHash, name, nationality, birth);
    try {
      await sendCode(email, name, code);
    } catch (e) {
      db.prepare('DELETE FROM pending_signups WHERE email = ?').run(email);
      throw e;
    }
    res.json(ok);
  } catch (err) {
    console.error('signup error:', err);
    res.status(500).json({ error: '서버 오류가 발생했습니다. 잠시 후 다시 시도하세요.' });
  }
});

app.post('/api/resend', rateLimit(10, 3600_000), async (req, res) => {
  const email = normEmail(req.body?.email);
  try {
    const row = db.prepare('SELECT * FROM pending_signups WHERE email = ?').get(email);
    if (!row) return res.json({ ok: true });
    const wait = RESEND_COOLDOWN_MS - (Date.now() - row.last_sent_at);
    if (wait > 0) return res.status(429).json({ error: `${Math.ceil(wait / 1000)}초 후에 다시 받을 수 있습니다.` });
    const code = newCode();
    const now = Date.now();
    db.prepare('UPDATE pending_signups SET code_hash=?, attempts=0, expires_at=?, last_sent_at=? WHERE email=?')
      .run(hashCode(email, code).toString('hex'), now + CODE_TTL_MS, now, email);
    try {
      await sendCode(email, row.name, code);
    } catch (e) {
      db.prepare('UPDATE pending_signups SET last_sent_at = 0 WHERE email = ?').run(email);
      throw e;
    }
    res.json({ ok: true });
  } catch (err) {
    console.error('resend error:', err);
    res.status(500).json({ error: '서버 오류가 발생했습니다.' });
  }
});

app.post('/api/verify', rateLimit(30, 3600_000), (req, res) => {
  const email = normEmail(req.body?.email);
  const code = typeof req.body?.code === 'string' ? req.body.code.trim().toUpperCase() : '';
  const bad = (msg) => res.status(400).json({ error: msg });
  if (!email || !new RegExp(`^[${CODE_ALPHABET}]{${CODE_LEN}}$`).test(code)) return bad('인증번호 형식이 올바르지 않습니다.');
  try {
    const row = db.prepare('SELECT * FROM pending_signups WHERE email = ?').get(email);
    if (!row || row.expires_at < Date.now()) return bad('인증번호가 만료되었거나 올바르지 않습니다. 다시 받아 주세요.');
    if (row.attempts >= MAX_ATTEMPTS) {
      db.prepare('DELETE FROM pending_signups WHERE email = ?').run(email);
      return bad('시도 횟수를 초과했습니다. 처음부터 다시 가입해 주세요.');
    }
    const given = hashCode(email, code);
    const stored = Buffer.from(row.code_hash, 'hex');
    if (stored.length !== given.length || !crypto.timingSafeEqual(stored, given)) {
      db.prepare('UPDATE pending_signups SET attempts = attempts + 1 WHERE email = ?').run(email);
      return bad(`인증번호가 올바르지 않습니다. (남은 시도 ${MAX_ATTEMPTS - row.attempts - 1}회)`);
    }
    db.transaction(() => {
      db.prepare(
        'INSERT INTO accounts (email, password_hash, name, nationality, birth_date, created_at) VALUES (?, ?, ?, ?, ?, ?)'
      ).run(row.email, row.password_hash, row.name, row.nationality, row.birth_date, Date.now());
      db.prepare('DELETE FROM pending_signups WHERE email = ?').run(email);
    })();
    res.json({ ok: true, message: '계정이 생성되었습니다.' });
  } catch (err) {
    if (String(err.code).startsWith('SQLITE_CONSTRAINT')) return bad('이미 생성된 계정입니다.');
    console.error('verify error:', err);
    res.status(500).json({ error: '서버 오류가 발생했습니다.' });
  }
});

// ---- 프록시 사기점수 검사 (ip-api.com + Scamalytics) -------------------------
// PROXYCHECK_TOKEN이 없으면 이 경로들은 503으로 꺼져 있고, 가입 화면은 그대로 돈다.
const PROXYCHECK_TOKEN = (process.env.PROXYCHECK_TOKEN || '').trim();
const MAX_TARGETS = 50;
const checker = new ProxyChecker(configFromEnv());
if (!PROXYCHECK_TOKEN) console.warn('[WARN] PROXYCHECK_TOKEN 미설정: /api/ip-api, /api/scamalytics, /api/proxy-check 꺼짐');

function requireToken(req, res, next) {
  if (!PROXYCHECK_TOKEN) return res.status(503).json({ error: 'proxy check disabled: set PROXYCHECK_TOKEN' });
  const m = /^Bearer (.+)$/.exec(req.get('authorization') || '');
  const given = crypto.createHash('sha256').update(m ? m[1] : '').digest();
  const want = crypto.createHash('sha256').update(PROXYCHECK_TOKEN).digest();
  if (!m || !crypto.timingSafeEqual(given, want)) return res.status(401).json({ error: 'unauthorized' });
  next();
}
const ipParam = (req, res) => {
  try { return validatePublicIp(req.query.ip || ''); }
  catch (e) { res.status(400).json({ error: `invalid ip: ${e.message}` }); return null; }
};

app.get('/api/ip-api', requireToken, async (req, res) => {
  const ip = ipParam(req, res); if (ip) res.json(await checker.checkIpApi({ ip }));
});
app.get('/api/scamalytics', requireToken, async (req, res) => {
  const ip = ipParam(req, res); if (ip) res.json(await checker.checkScamalytics(ip));
});
app.get('/api/proxy-check', requireToken, async (req, res) => {
  const ip = ipParam(req, res); if (ip) res.json(await checker.check({ ip }));
});
app.post('/api/proxy-check', requireToken, async (req, res) => {
  const targets = req.body?.targets;
  if (!Array.isArray(targets) || !targets.length || targets.length > MAX_TARGETS || !targets.every((t) => typeof t === 'string'))
    return res.status(400).json({ error: `targets must be 1-${MAX_TARGETS} strings` });
  const results = [];
  for (const target of targets) {
    try { results.push({ target: maskTarget(target), ...(await checker.checkTarget(target, true)) }); }
    catch (e) { results.push({ target: maskTarget(target), passed: null, error: `invalid_target: ${e.message}` }); }
  }
  res.json({ results });
});
// 응답에 프록시 비밀번호를 되돌려 보내지 않는다.
function maskTarget(t) {
  const s = String(t).trim();
  if (s.includes('://')) return s.replace(/\/\/[^@/]*@/, '//***@');
  const p = s.split(':');
  return p.length === 4 ? `${p[0]}:${p[1]}:${p[2]}:***` : s;
}

app.listen(PORT, '0.0.0.0', () => console.log(`${SITE} (${BRAND} signup + proxy check) listening on :${PORT}, db=${DB_PATH}`));
