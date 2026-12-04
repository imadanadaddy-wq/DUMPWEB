// Resend HTTP API로 인증번호 메일 발송 (Railway Hobby는 SMTP 포트가 막혀 있어 HTTP API 사용).
// RESEND_API_KEY가 없으면 발송하지 않고 서버 로그에만 출력한다(로컬 개발용).
const API_KEY = process.env.RESEND_API_KEY;
const FROM = process.env.MAIL_FROM || 'Violet <onboarding@resend.dev>';
const BRAND = process.env.BRAND || 'Violet';

const esc = (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

export async function sendCode(email, name, code) {
  if (!API_KEY) {
    console.log(`[VERIFY CODE - 메일 미발송] ${email} (${name}) -> ${code}`);
    return;
  }
  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: `Bearer ${API_KEY}`, 'Content-Type': 'application/json' },
    signal: AbortSignal.timeout(10_000),
    body: JSON.stringify({
      from: FROM,
      to: [email],
      subject: `[${BRAND}] 인증번호 ${code}`,
      text: `${name}님, 인증번호는 ${code} 입니다. 10분 안에 입력하세요.\n본인이 요청하지 않았다면 이 메일을 무시하세요.`,
      html: `<div style="font-family:system-ui,sans-serif">
<p>${esc(name)}님, 아래 인증번호를 입력하세요. (10분 유효)</p>
<p style="font-size:30px;font-weight:700;letter-spacing:8px;background:#f3eefe;color:#4c1d95;display:inline-block;padding:12px 20px;border-radius:8px">${code}</p>
<p style="color:#666">본인이 요청하지 않았다면 이 메일을 무시하세요.</p></div>`,
    }),
  });
  if (!res.ok) {
    const body = await res.text().catch(() => '');
    throw new Error(`Resend ${res.status}: ${body.slice(0, 300)}`);
  }
}
