const $ = (id) => document.getElementById(id);
const MONTHS = ['January','February','March','April','May','June','July','August','September','October','November','December'];
const OK_CHAR = /[A-Z0-9]/;
let cfg, step1 = null, email = '', expiresAt = 0, resendAt = 0, tick = null;

const fill = (sel, items, ph) => { sel.replaceChildren(new Option(ph, '')); for (const [v, t] of items) sel.add(new Option(t, v)); };
const daysIn = (y, m) => new Date(y, m, 0).getDate();
function refreshDays() {
  const y = Number($('year').value), m = Number($('month').value), prev = $('day').value;
  const max = y && m ? daysIn(y, m) : 31;
  fill($('day'), Array.from({ length: max }, (_, i) => [i + 1, String(i + 1)]), '일');
  if (prev && Number(prev) <= max) $('day').value = prev;
}
const show = (id) => { for (const f of ['step1', 'step2', 'step3']) $(f).classList.toggle('hidden', f !== id); };
const post = async (url, body) => {
  const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  return { ok: r.ok, data: await r.json().catch(() => ({})) };
};
const setMsg = (id, text, ok = false) => { const el = $(id); el.className = 'msg ' + (ok ? 'ok' : 'err'); el.textContent = text; };

(async function init() {
  cfg = await (await fetch('/api/config')).json();
  document.title = `${cfg.brand} - 계정 생성`;
  $('title').textContent = `${cfg.brand} 계정 생성`;
  $('t1').textContent = `${cfg.brand}은(는) 가입 목적을 제외한 사용자 민감정보를 수집하지 않습니다.`;
  $('t2').textContent = `${cfg.brand}은(는) 비영리적 목적으로 운영됨을 이해합니다.`;
  fill($('nationality'), cfg.countries.map((c) => [c.code, c.name]), '국적 선택');
  const years = [];
  for (let y = cfg.minYear; y <= cfg.maxYear; y++) years.push([y, String(y)]);
  fill($('year'), years, '연도');
  fill($('month'), MONTHS.map((n, i) => [i + 1, `${i + 1} - ${n}`]), '월');
  refreshDays();
  $('year').addEventListener('change', refreshDays);
  $('month').addEventListener('change', refreshDays);
  for (let i = 0; i < cfg.codeLength; i++) {
    const inp = document.createElement('input');
    inp.maxLength = 1; inp.autocomplete = 'off'; inp.autocapitalize = 'characters'; inp.setAttribute('aria-label', `인증번호 ${i + 1}번째`);
    $('codebox').append(inp);
  }
  wireCodeBox();
})();

function wireCodeBox() {
  const boxes = [...$('codebox').children];
  boxes.forEach((b, i) => {
    b.addEventListener('input', () => {
      const c = b.value.toUpperCase().slice(-1);
      b.value = OK_CHAR.test(c) ? c : '';
      if (b.value && boxes[i + 1]) boxes[i + 1].focus();
    });
    b.addEventListener('keydown', (e) => {
      if (e.key === 'Backspace' && !b.value && boxes[i - 1]) { boxes[i - 1].value = ''; boxes[i - 1].focus(); }
      if (e.key === 'ArrowLeft' && boxes[i - 1]) boxes[i - 1].focus();
      if (e.key === 'ArrowRight' && boxes[i + 1]) boxes[i + 1].focus();
    });
    b.addEventListener('paste', (e) => {
      e.preventDefault();
      const chars = [...(e.clipboardData.getData('text') || '').toUpperCase()].filter((c) => OK_CHAR.test(c));
      chars.slice(0, boxes.length - i).forEach((c, k) => { boxes[i + k].value = c; });
      boxes[Math.min(i + chars.length, boxes.length - 1)].focus();
    });
  });
}
const readCode = () => [...$('codebox').children].map((b) => b.value).join('');
const clearCode = () => { const b = [...$('codebox').children]; b.forEach((x) => (x.value = '')); b[0].focus(); };

function startTimers() {
  clearInterval(tick);
  const render = () => {
    const left = Math.max(0, Math.ceil((expiresAt - Date.now()) / 1000));
    $('timer').textContent = left > 0
      ? `${String(Math.floor(left / 60)).padStart(2, '0')}:${String(left % 60).padStart(2, '0')} 안에 입력하세요`
      : '인증번호가 만료되었습니다. 다시 받아 주세요.';
    const wait = Math.max(0, Math.ceil((resendAt - Date.now()) / 1000));
    $('resend').textContent = wait > 0 ? `인증번호 다시 받기 (${wait}초)` : '인증번호 다시 받기';
  };
  render();
  tick = setInterval(render, 1000);
}
function armTimers() {
  expiresAt = Date.now() + cfg.codeTtlSec * 1000;
  resendAt = Date.now() + cfg.resendSec * 1000;
  startTimers();
}

$('step1').addEventListener('submit', (e) => {
  e.preventDefault();
  const v = { nationality: $('nationality').value, year: $('year').value, month: $('month').value, day: $('day').value };
  if (!v.nationality || !v.year || !v.month || !v.day) return setMsg('msg1', '국적과 생년월일을 모두 선택하세요.');
  step1 = v; setMsg('msg1', ''); show('step2');
});
$('back').addEventListener('click', () => show('step1'));

$('step2').addEventListener('submit', async (e) => {
  e.preventDefault();
  const em = $('email').value.trim(), password = $('password').value, name = $('name').value.trim();
  if (!em || !password || !name) return setMsg('msg2', '모든 칸을 입력하세요.');
  if (password.length < 8) return setMsg('msg2', '비밀번호는 8자 이상이어야 합니다.');
  if (!$('agree1').checked || !$('agree2').checked) return setMsg('msg2', '두 항목 모두 체크해야 합니다.');
  const btn = $('submit2'); btn.disabled = true; setMsg('msg2', '');
  try {
    const { ok, data } = await post('/api/signup', { ...step1, email: em, password, name, agreeNoSensitive: true, agreeNonProfit: true });
    if (!ok) return setMsg('msg2', data.error || '오류가 발생했습니다.');
    email = data.email; $('password').value = '';
    $('sent').textContent = `${email} 으로 인증번호가 발송되었습니다. ${cfg.codeLength}자리 인증번호(영문+숫자)를 입력하세요.`;
    setMsg('msg3', ''); clearCode(); armTimers(); show('step3'); $('codebox').firstChild.focus();
  } catch { setMsg('msg2', '서버에 연결할 수 없습니다.'); }
  finally { btn.disabled = false; }
});

$('step3').addEventListener('submit', async (e) => {
  e.preventDefault();
  const code = readCode();
  if (code.length !== cfg.codeLength) return setMsg('msg3', `${cfg.codeLength}자리를 모두 입력하세요.`);
  const btn = $('submit3'); btn.disabled = true;
  try {
    const { ok, data } = await post('/api/verify', { email, code });
    if (!ok) { setMsg('msg3', data.error || '오류가 발생했습니다.'); clearCode(); return; }
    clearInterval(tick);
    $('step3').innerHTML = '<p class="sub">가입이 완료되었습니다.</p><div class="msg ok">계정이 생성되었습니다.</div>';
  } catch { setMsg('msg3', '서버에 연결할 수 없습니다.'); }
  finally { btn.disabled = false; }
});

$('resend').addEventListener('click', async () => {
  if (Date.now() < resendAt) return;
  try {
    const { ok, data } = await post('/api/resend', { email });
    if (!ok) return setMsg('msg3', data.error || '오류가 발생했습니다.');
    setMsg('msg3', '인증번호를 다시 보냈습니다.', true); clearCode(); armTimers();
  } catch { setMsg('msg3', '서버에 연결할 수 없습니다.'); }
});
