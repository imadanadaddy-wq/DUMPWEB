// IP 평판 검사: ip-api.com 프록시 판정 + Scamalytics 사기점수(fraud score).
// CW 저장소의 proxycheck.py를 Node로 옮긴 것. 외부 패키지 없이 Node 표준 모듈만 쓴다.
//
// 근거로 쓴 API 사실:
// - ip-api.com 무료 JSON: http://ip-api.com/json/{query}, HTTP 전용, 호출 IP당 분당 45회,
//   헤더 X-Rl(남은 횟수) · X-Ttl(초기화까지 초), 초과 시 HTTP 429. https://ip-api.com/docs/api:json
// - Scamalytics v3: https://api11.scamalytics.com/v3/{username}?key=..&ip=.. (EU는 api12),
//   test=1 선택, 잘못된 키는 HTTP 401, 응답은 "scamalytics" 객체에 싸여 온다.
//   https://docs.scamalytics.com/ip-fraud-risk-api/v3/
// - 실제 응답으로 확인 못 한 것: status "error"일 때 오류 문구 필드 이름, "credits"가
//   "scamalytics" 객체 안에 있는지 밖에 있는지. 둘 다 너그럽게 읽는다.
import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const IP_API_FIELDS = 'status,message,query,country,countryCode,isp,org,as,mobile,proxy,hosting';
export const SCAMALYTICS_HOSTS = { us: 'api11.scamalytics.com', eu: 'api12.scamalytics.com' };
const MAX_BODY_BYTES = 1 << 20;

// ---- HTTP -----------------------------------------------------------------

// url(http://만)을 직접 또는 HTTP 프록시를 거쳐 GET. 결과: {status, headers(소문자), body(Buffer)}
export function httpGet(url, proxyUrl, timeoutMs) {
  return new Promise((resolve, reject) => {
    const target = new URL(url);
    let options;
    if (proxyUrl) {
      const p = new URL(proxyUrl);
      const headers = { Host: target.host };
      if (p.username) {
        const cred = `${decodeURIComponent(p.username)}:${decodeURIComponent(p.password)}`;
        headers['Proxy-Authorization'] = 'Basic ' + Buffer.from(cred).toString('base64');
      }
      options = { host: p.hostname, port: Number(p.port), method: 'GET', path: target.href, headers };
    } else {
      options = { host: target.hostname, port: Number(target.port) || 80, method: 'GET', path: target.pathname + target.search };
    }
    const req = http.request(options, (res) => {
      const chunks = [];
      let size = 0;
      res.on('data', (c) => { size += c.length; if (size <= MAX_BODY_BYTES) chunks.push(c); });
      res.on('end', () => resolve({ status: res.statusCode, headers: lowerKeys(res.headers), body: Buffer.concat(chunks) }));
      res.on('error', reject);
    });
    req.setTimeout(timeoutMs, () => req.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' })));
    req.on('error', reject);
    req.end();
  });
}

// https GET (Scamalytics). 프록시는 쓰지 않는다.
export async function httpsGet(url, timeoutMs) {
  const res = await fetch(url, { signal: AbortSignal.timeout(timeoutMs) });
  const body = Buffer.from(await res.arrayBuffer()).subarray(0, MAX_BODY_BYTES);
  return { status: res.status, headers: lowerKeys(Object.fromEntries(res.headers)), body };
}

const lowerKeys = (h) => Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toLowerCase(), v]));

// ---- 설정 -----------------------------------------------------------------

export function configFromEnv(env = process.env) {
  const region = (env.SCAMALYTICS_REGION || 'us').trim().toLowerCase();
  if (!SCAMALYTICS_HOSTS[region]) throw new Error('SCAMALYTICS_REGION must be us or eu');
  const maxText = (env.SCAMALYTICS_MAX_SCORE || '').trim();
  const maxScore = maxText ? Number(maxText) : null;
  if (maxScore !== null && !(Number.isInteger(maxScore) && maxScore >= 0 && maxScore <= 100))
    throw new Error('SCAMALYTICS_MAX_SCORE must be an integer between 0 and 100');
  return {
    scamalyticsUsername: (env.SCAMALYTICS_USERNAME || '').trim() || null,
    scamalyticsKey: (env.SCAMALYTICS_KEY || '').trim() || null,
    scamalyticsRegion: region,
    scamalyticsTestMode: (env.SCAMALYTICS_TEST_MODE || '0').trim() === '1',
    scamalyticsMaxScore: maxScore, // null = 점수만 보고, 통과/실패는 안 가린다
    timeoutMs: Number(env.PROXYCHECK_TIMEOUT_SECONDS || 10) * 1000,
    cacheTtlMs: Number(env.PROXYCHECK_CACHE_TTL_SECONDS || 600) * 1000,
  };
}

// KEY=VALUE 줄을 process.env에 넣는다(이미 있는 값은 덮지 않음).
export function loadEnvFile(file) {
  if (!fs.existsSync(file)) return;
  for (const raw of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || !line.includes('=')) continue;
    const i = line.indexOf('=');
    const key = line.slice(0, i).trim();
    if (!(key in process.env)) process.env[key] = line.slice(i + 1).trim().replace(/^["']|["']$/g, '');
  }
}

// ---- 입력 검사 ------------------------------------------------------------

// 공인 IP만 받는다(사설·루프백·예약 대역 거부).
export function validatePublicIp(text) {
  const ip = String(text).trim();
  const v = net.isIP(ip);
  if (!v) throw new Error('not an IP address');
  if (v === 4 ? isPrivateV4(ip) : isPrivateV6(ip)) throw new Error('not a public IP address');
  return ip;
}

function isPrivateV4(ip) {
  const [a, b, c] = ip.split('.').map(Number);
  return a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) || (a === 192 && b === 0 && (c === 0 || c === 2)) || (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113);
}

function isPrivateV6(ip) {
  const s = ip.toLowerCase();
  if (s === '::' || s === '::1') return true;
  const mapped = s.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return isPrivateV4(mapped[1]);
  const first = parseInt(s.split(':')[0] || '0', 16);
  // 전역 유니캐스트는 2000::/3 뿐. 2001:db8::/32(문서용)도 뺀다.
  return (first & 0xe000) !== 0x2000 || s.startsWith('2001:db8:') || s.startsWith('2001:0db8:');
}

// http://user:pass@host:port, host:port, host:port:user:pass 를 받는다. HTTP 프록시만(SOCKS 미지원).
export function normalizeProxy(text) {
  let t = String(text).trim();
  if (!t.includes('://')) {
    const parts = t.split(':');
    if (parts.length === 2) t = `http://${parts[0]}:${parts[1]}`;
    else if (parts.length === 4)
      t = `http://${encodeURIComponent(parts[2])}:${encodeURIComponent(parts[3])}@${parts[0]}:${parts[1]}`;
    else throw new Error('proxy must be host:port, host:port:user:pass or an http:// URL');
  }
  let u;
  try { u = new URL(t); } catch { throw new Error('proxy is not a valid URL'); }
  if (u.protocol !== 'http:') throw new Error('only http:// proxies are supported');
  if (!u.hostname || !u.port) throw new Error('proxy needs a host and a port');
  return t;
}

// ---- 응답 해석(순수 함수, 네트워크 없이 테스트) ---------------------------

const intHeader = (h, name) => { const n = parseInt(h[name] ?? '', 10); return Number.isNaN(n) ? null : n; };
function jsonObject(body) {
  try { const d = JSON.parse(body.toString('utf8')); return d && typeof d === 'object' && !Array.isArray(d) ? d : null; }
  catch { return null; }
}

export function parseIpApi(res) {
  const r = { source: 'ip-api.com', ok: false, passed: null };
  if (res.status === 429) return { ...r, error: 'rate_limited', retry_after_seconds: intHeader(res.headers, 'x-ttl') };
  if (res.status !== 200) return { ...r, error: `http_${res.status}` };
  const d = jsonObject(res.body);
  if (!d) return { ...r, error: 'invalid_json' };
  if (d.status !== 'success') return { ...r, error: String(d.message || 'status_not_success') };
  if (typeof d.proxy !== 'boolean' || typeof d.query !== 'string') return { ...r, error: 'unexpected_response_shape' };
  return {
    ...r, ok: true, ip: d.query, proxy: d.proxy, hosting: d.hosting ?? null, mobile: d.mobile ?? null,
    country: d.country ?? null, country_code: d.countryCode ?? null, isp: d.isp ?? null, org: d.org ?? null,
    asn: d.as ?? null, passed: d.proxy === false,
  };
}

export function parseScamalytics(res, maxScore) {
  const r = { source: 'scamalytics.com', ok: false, passed: null };
  if (res.status === 401) return { ...r, error: 'invalid_credentials' };
  const d = jsonObject(res.body);
  if (!d) return { ...r, error: res.status !== 200 ? `http_${res.status}` : 'invalid_json' };
  const b = d.scamalytics;
  if (!b || typeof b !== 'object') return { ...r, error: 'unexpected_response_shape' };
  if (b.status !== 'ok') return { ...r, error: String(b.error || b.message || 'status_error') };
  const score = b.scamalytics_score;
  if (!Number.isInteger(score) || score < 0 || score > 100) return { ...r, error: 'unexpected_response_shape' };
  const credits = b.credits && typeof b.credits === 'object' ? b.credits : d.credits;
  return {
    ...r, ok: true, ip: b.ip ?? null, mode: b.mode ?? null, fraud_score: score, risk: b.scamalytics_risk ?? null,
    report_url: b.scamalytics_url ?? null,
    credits_remaining: credits && typeof credits === 'object' ? credits.remaining ?? null : null,
    max_score: maxScore, passed: maxScore === null ? null : score <= maxScore,
  };
}

// 하나라도 실패면 false, 둘 다 성공하고 실패가 없으면 true, 그 밖에는 null.
export function overallVerdict(ipApi, scam) {
  if (ipApi.passed === false || scam.passed === false) return false;
  if (ipApi.passed === true && scam.ok) return true;
  return null;
}

// ---- 검사기 ---------------------------------------------------------------

export class ProxyChecker {
  constructor(config, { get = httpGet, getHttps = httpsGet, now = Date.now,
    sleep = (ms) => new Promise((r) => setTimeout(r, ms)) } = {}) {
    Object.assign(this, { config, get, getHttps, now, sleep });
    this.ipApiBlockedUntil = 0;
    this.cache = new Map();
  }

  cacheGet(key) {
    const e = this.cache.get(key);
    if (e && e.until > this.now()) return { ...e.value, cached: true };
    this.cache.delete(key);
    return null;
  }

  cachePut(key, value) {
    if (value.ok && this.config.cacheTtlMs > 0) this.cache.set(key, { until: this.now() + this.config.cacheTtlMs, value });
  }

  // 오류 문구에 URL을 넣지 않는다(API 키가 들어 있을 수 있음).
  async safe(fn) {
    try { return await fn(); }
    catch (e) { return { ok: false, passed: null, error: `network_error: ${e.code || e.name || 'Error'}` }; }
  }

  // ip를 직접 조회하거나, proxyUrl을 거쳐 보이는 출구 IP를 조회한다.
  async checkIpApi({ ip = null, proxyUrl = null, wait = false } = {}) {
    if ((ip === null) === (proxyUrl === null)) throw new Error('pass exactly one of ip or proxyUrl');
    if (ip !== null) {
      const cached = this.cacheGet(`ip-api|${ip}`);
      if (cached) return cached;
      // 분당 45회는 호출 IP 기준이라 직접 조회에만 걸린다(프록시로 나가는 요청은 아님).
      const delay = this.ipApiBlockedUntil - this.now();
      if (delay > 0) {
        if (!wait) return { source: 'ip-api.com', ok: false, passed: null, error: 'rate_limited',
          retry_after_seconds: Math.floor(delay / 1000) + 1 };
        await this.sleep(delay);
      }
    }
    const url = `http://ip-api.com/json/${ip ? encodeURIComponent(ip) : ''}?fields=${IP_API_FIELDS}`;
    const res = await this.safe(() => this.get(url, proxyUrl, this.config.timeoutMs));
    if (!('status' in res)) return { ...res, source: 'ip-api.com' };
    if (ip !== null) {
      const remaining = intHeader(res.headers, 'x-rl');
      if (res.status === 429 || remaining === 0) {
        const reset = intHeader(res.headers, 'x-ttl');
        this.ipApiBlockedUntil = this.now() + (reset ?? 60) * 1000;
      }
    }
    const result = parseIpApi(res);
    if (result.ok) this.cachePut(`ip-api|${result.ip}`, result);
    return result;
  }

  async checkScamalytics(ip) {
    const c = this.config;
    if (!c.scamalyticsUsername || !c.scamalyticsKey)
      return { source: 'scamalytics.com', ok: false, passed: null,
        error: 'not_configured: set SCAMALYTICS_USERNAME and SCAMALYTICS_KEY' };
    const cached = this.cacheGet(`scamalytics|${ip}`);
    if (cached) return cached;
    const params = new URLSearchParams({ key: c.scamalyticsKey, ip });
    if (c.scamalyticsTestMode) params.set('test', '1');
    const url = `https://${SCAMALYTICS_HOSTS[c.scamalyticsRegion]}/v3/${encodeURIComponent(c.scamalyticsUsername)}?${params}`;
    const res = await this.safe(() => this.getHttps(url, c.timeoutMs));
    if (!('status' in res)) return { ...res, source: 'scamalytics.com' };
    const result = parseScamalytics(res, c.scamalyticsMaxScore);
    this.cachePut(`scamalytics|${ip}`, result);
    return result;
  }

  async check({ ip = null, proxyUrl = null, wait = false } = {}) {
    const ipApi = await this.checkIpApi({ ip, proxyUrl, wait });
    const exitIp = ipApi.ok ? ipApi.ip : ip;
    const scam = exitIp
      ? await this.checkScamalytics(exitIp)
      : { source: 'scamalytics.com', ok: false, passed: null,
          error: 'skipped: exit IP unknown because the ip-api lookup failed' };
    return { target_type: ip !== null ? 'ip' : 'proxy', ip: exitIp, passed: overallVerdict(ipApi, scam), ip_api: ipApi, scamalytics: scam };
  }

  // target: 공인 IP 또는 HTTP 프록시. 둘 다 아니면 throw.
  async checkTarget(target, wait = false) {
    const t = String(target).trim();
    if (net.isIP(t)) return this.check({ ip: validatePublicIp(t), wait });
    return this.check({ proxyUrl: normalizeProxy(t), wait });
  }
}

// ---- CLI: node proxycheck.js 8.8.8.8 host:port:user:pass --------------------

async function main(argv) {
  const here = path.dirname(fileURLToPath(import.meta.url));
  let envFile = path.join(here, '.env');
  const targets = [];
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--env-file') envFile = argv[++i];
    else targets.push(argv[i]);
  }
  if (!targets.length) {
    console.error('usage: node proxycheck.js [--env-file .env] <IP | host:port[:user:pass] | http://...> ...');
    return 2;
  }
  loadEnvFile(envFile);
  const checker = new ProxyChecker(configFromEnv());
  let code = 0;
  for (const t of targets) {
    let r;
    try { r = await checker.checkTarget(t, true); }
    catch (e) { r = { passed: null, error: `invalid_target: ${e.message}` }; }
    if (r.passed !== true) code = 1;
    console.log(JSON.stringify(r));
  }
  return code;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then((c) => { process.exitCode = c; });
}
