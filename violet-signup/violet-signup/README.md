# Violet signup

3단계 가입: 국적/생년월일 → 이메일·비밀번호·이름·동의 → 6자리 인증번호(영문 대문자+숫자, 10분 유효, 5회 시도 제한, 재발송 60초 간격).

## 로컬
    npm install
    cp .env.example .env
    npm run dev          # RESEND_API_KEY 비어 있으면 인증번호가 콘솔에 출력됨

## Railway (Hobby)
Hobby 플랜은 SMTP 포트가 막혀 있어 Resend HTTP API로 발송한다.
1. resend.com 가입 → API Keys에서 키 생성. (가입에 쓴 이메일 = 테스트 수신 주소)
2. GitHub에 올린 뒤 Railway에서 Deploy from GitHub repo.
3. Variables:
   - CODE_SECRET = 랜덤 긴 값
   - TRUST_PROXY = true
   - BRAND = Violet
   - DB_PATH = /data/accounts.db
   - RESEND_API_KEY = (Resend 키)
   - MAIL_FROM = Violet <onboarding@resend.dev>
4. Settings → Volumes: 볼륨을 /data 에 마운트 (없으면 재배포 때 DB 삭제).
5. Settings → Networking → Generate Domain.
6. 아무 주소로나 보내려면 Resend에서 도메인을 인증하고 MAIL_FROM을 그 도메인 주소로 변경.
