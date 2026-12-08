// node --test tests/*.test.js  (네트워크 없이 돈다)
import test from 'node:test';
import assert from 'node:assert/strict';
import { parseIpApi, parseScamalytics, overallVerdict, normalizeProxy, validatePublicIp, ProxyChecker, configFromEnv } from '../proxycheck.js';

const res = (status, obj, headers = {}) => ({ status, headers, body: Buffer.from(typeof obj === 'string' ? obj : JSON.stringify(obj)) });

test('parseIpApi: clean / proxy / 429 / bad json', () => {
  const ok = parseIpApi(res(200, { status: 'success', query: '8.8.8.8', proxy: false, countryCode: 'US', isp: 'Google' }));
  assert.equal(ok.ok, true); assert.equal(ok.passed, true); assert.equal(ok.country_code, 'US');
  assert.equal(parseIpApi(res(200, { status: 'success', query: '1.1.1.1', proxy: true })).passed, false);
  const rl = parseIpApi(res(429, '', { 'x-ttl': '42' }));
  assert.equal(rl.error, 'rate_limited'); assert.equal(rl.retry_after_seconds, 42);
  assert.equal(parseIpApi(res(200, 'nope')).error, 'invalid_json');
  assert.equal(parseIpApi(res(200, { status: 'fail', message: 'reserved range' })).error, 'reserved range');
});

test('parseScamalytics: score, max score gate, credits, errors', () => {
  const body = { scamalytics: { status: 'ok', ip: '8.8.8.8', scamalytics_score: 30, scamalytics_risk: 'medium', credits: { remaining: 99 } } };
  const r = parseScamalytics(res(200, body), null);
  assert.equal(r.fraud_score, 30); assert.equal(r.passed, null); assert.equal(r.credits_remaining, 99);
  assert.equal(parseScamalytics(res(200, body), 25).passed, false);
  assert.equal(parseScamalytics(res(200, body), 30).passed, true);
  assert.equal(parseScamalytics(res(401, ''), null).error, 'invalid_credentials');
  assert.equal(parseScamalytics(res(200, { scamalytics: { status: 'error', error: 'bad ip' } }), null).error, 'bad ip');
  assert.equal(parseScamalytics(res(200, { scamalytics: { status: 'ok', scamalytics_score: 101 } }), null).error, 'unexpected_response_shape');
});

test('overallVerdict', () => {
  assert.equal(overallVerdict({ passed: true }, { ok: true, passed: null }), true);
  assert.equal(overallVerdict({ passed: false }, { ok: true }), false);
  assert.equal(overallVerdict({ passed: true }, { ok: true, passed: false }), false);
  assert.equal(overallVerdict({ passed: true }, { ok: false }), null);
});

test('normalizeProxy / validatePublicIp', () => {
  assert.equal(normalizeProxy('1.2.3.4:8080'), 'http://1.2.3.4:8080');
  assert.equal(normalizeProxy('1.2.3.4:8080:u@x:pw'), 'http://u%40x:pw@1.2.3.4:8080');
  assert.throws(() => normalizeProxy('socks5://1.2.3.4:1080'));
  assert.throws(() => normalizeProxy('1.2.3.4'));
  assert.equal(validatePublicIp(' 8.8.8.8 '), '8.8.8.8');
  for (const bad of ['10.0.0.1', '127.0.0.1', '192.168.1.1', '172.20.0.1', '100.64.0.1', '::1', 'fe80::1', '2001:db8::1', 'x'])
    assert.throws(() => validatePublicIp(bad), bad);
  assert.equal(validatePublicIp('2606:4700:4700::1111'), '2606:4700:4700::1111');
});

test('ProxyChecker: proxy target uses exit IP for Scamalytics, caches, hides key on network error', async () => {
  const calls = [];
  const cfg = configFromEnv({ SCAMALYTICS_USERNAME: 'me', SCAMALYTICS_KEY: 'SECRET' });
  const checker = new ProxyChecker(cfg, {
    get: async (url, proxyUrl) => { calls.push(['get', url, proxyUrl]); return res(200, { status: 'success', query: '9.9.9.9', proxy: false }, { 'x-rl': '44' }); },
    getHttps: async (url) => { calls.push(['https', url]); return res(200, { scamalytics: { status: 'ok', ip: '9.9.9.9', scamalytics_score: 5, scamalytics_risk: 'low' } }); },
  });
  const r = await checker.checkTarget('5.6.7.8:3128:user:pass');
  assert.equal(r.target_type, 'proxy'); assert.equal(r.ip, '9.9.9.9'); assert.equal(r.passed, true);
  assert.equal(calls[0][2], 'http://user:pass@5.6.7.8:3128');
  assert.match(calls[1][1], /^https:\/\/api11\.scamalytics\.com\/v3\/me\?key=SECRET&ip=9\.9\.9\.9$/);
  const again = await checker.checkScamalytics('9.9.9.9');
  assert.equal(again.cached, true); assert.equal(calls.length, 2);

  const failing = new ProxyChecker(cfg, { getHttps: async () => { throw Object.assign(new Error('boom SECRET'), { code: 'ECONNRESET' }); } });
  const e = await failing.checkScamalytics('1.1.1.1');
  assert.equal(e.error, 'network_error: ECONNRESET'); assert.doesNotMatch(JSON.stringify(e), /SECRET/);
});

test('ProxyChecker: ip-api rate limit blocks direct lookups', async () => {
  let t = 0;
  const checker = new ProxyChecker(configFromEnv({}), {
    now: () => t,
    get: async () => res(200, { status: 'success', query: '8.8.8.8', proxy: false }, { 'x-rl': '0', 'x-ttl': '30' }),
  });
  assert.equal((await checker.checkIpApi({ ip: '8.8.8.8' })).ok, true);
  const blocked = await checker.checkIpApi({ ip: '8.8.4.4' });
  assert.equal(blocked.error, 'rate_limited'); assert.equal(blocked.retry_after_seconds, 31);
  const sc = await checker.checkScamalytics('8.8.8.8');
  assert.match(sc.error, /^not_configured/);
});
