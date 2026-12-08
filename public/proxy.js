const $ = (id) => document.getElementById(id);
const TOKEN_KEY = 'hwhelper.proxycheck.token';
$('token').value = localStorage.getItem(TOKEN_KEY) || '';

const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
const pill = (v, yes, no) => v === true ? el('span', 'pill good', yes) : v === false ? el('span', 'pill bad', no) : el('span', 'pill muted', '?');
const setMsg = (t, ok = false) => { $('pcmsg').className = 'msg ' + (ok ? 'ok' : 'err'); $('pcmsg').textContent = t; };

function row(r) {
  const tr = document.createElement('tr');
  const a = r.ip_api || {}, s = r.scamalytics || {};
  const cell = (child) => { const td = document.createElement('td'); if (child instanceof Node) td.append(child); else td.textContent = child ?? ''; tr.append(td); return td; };
  cell(el('span', 'mono', r.target));
  cell(el('span', 'mono', r.ip || '-'));
  cell(pill(r.passed, '통과', '실패')).title = r.error || '';
  const p = a.ok ? (a.proxy ? el('span', 'pill bad', 'proxy') : el('span', 'pill good', 'clean')) : el('span', 'pill warn', a.error || '오류');
  cell(p);
  if (s.ok) {
    const sc = el('span', 'score', String(s.fraud_score));
    sc.style.color = s.fraud_score <= 25 ? 'var(--good)' : s.fraud_score <= 60 ? 'var(--warn)' : 'var(--bad)';
    cell(sc);
    cell(s.risk || '');
  } else {
    cell(el('span', 'pill warn', s.error || '오류')); cell('');
  }
  cell([a.country_code, a.isp].filter(Boolean).join(' · '));
  return tr;
}

$('pcform').addEventListener('submit', async (e) => {
  e.preventDefault();
  const token = $('token').value.trim();
  const targets = $('targets').value.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (!token) return setMsg('토큰을 넣으세요.');
  if (!targets.length) return setMsg('검사할 IP나 프록시를 넣으세요.');
  if (targets.length > 50) return setMsg('한 번에 최대 50개입니다.');
  localStorage.setItem(TOKEN_KEY, token);
  const btn = $('pcgo'); btn.disabled = true; setMsg(`${targets.length}개 검사 중…`, true);
  try {
    const r = await fetch('/api/proxy-check', {
      method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ targets }),
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) return setMsg(r.status === 401 ? '토큰이 맞지 않습니다.' : data.error || `오류 ${r.status}`);
    $('pcbody').replaceChildren(...data.results.map(row));
    $('pctable').classList.remove('hidden');
    const pass = data.results.filter((x) => x.passed === true).length;
    setMsg(`완료: ${data.results.length}개 중 ${pass}개 통과`, true);
  } catch { setMsg('서버에 연결할 수 없습니다.'); }
  finally { btn.disabled = false; }
});
