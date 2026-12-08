# HW HELPER

Hyeong world(HW, 예전 CW)의 도우미 서버. HW 대시보드에서 떼어 낸 기능과 가입 페이지를 한곳에서 돌린다.

- **프록시 검사**: IP 또는 HTTP 프록시를 두 가지로 본다
  - ip-api.com: `proxy` 값이 `false`인지 확인
  - Scamalytics: fraud score(0~100)와 risk 조회
- **계정 생성**(Violet signup): 국적/생년월일 → 이메일·비밀번호·이름·동의 → 6자리 인증번호(영문 대문자+숫자, 10분 유효, 5회 시도 제한, 재발송 60초 간격)

Node 20 이상. 프록시 검사(`proxycheck.js`)는 Node 표준 모듈만 쓴다. 화면 색은 HW 대시보드(Violet 팔레트)와 같다.

## 로컬 실행

```
npm install
cp .env.example .env      # PROXYCHECK_TOKEN, SCAMALYTICS_USERNAME, SCAMALYTICS_KEY 입력
npm run dev               # http://127.0.0.1:3000  (프록시 검사: /proxy.html)
node proxycheck.js 8.8.8.8 host:port:user:pass
npm test
```

`RESEND_API_KEY`가 비어 있으면 인증 메일을 보내지 않고 인증번호를 콘솔에 찍는다.

## Railway 배포

저장소에 `Dockerfile`이 있어서 Railway가 그것으로 빌드한다. 서비스 변수에 아래를 넣는다.

| 변수 | 필수 | 설명 |
|---|---|---|
| `PROXYCHECK_TOKEN` | 예(프록시 검사) | 프록시 검사 화면과 API 접속 토큰. 없으면 그 경로만 503으로 꺼지고 가입 화면은 돈다 |
| `SCAMALYTICS_USERNAME` | 예(프록시 검사) | Scamalytics 계정 이름 |
| `SCAMALYTICS_KEY` | 예(프록시 검사) | Scamalytics API 키 |
| `SCAMALYTICS_REGION` | 아니오 | `us`(기본) 또는 `eu` |
| `SCAMALYTICS_MAX_SCORE` | 아니오 | 넣으면 이 점수 초과 시 실패 처리 |
| `SCAMALYTICS_TEST_MODE` | 아니오 | `1`이면 크레딧 차감 없는 테스트 모드 |
| `CODE_SECRET` | 예(가입) | 랜덤 긴 값. 없으면 재시작마다 진행 중인 인증번호가 무효 |
| `TRUST_PROXY` | 예(가입) | Railway에서는 `true` |
| `BRAND` | 아니오 | 가입 화면·메일에 쓰는 이름(기본 `Violet`) |
| `DB_PATH` | 아니오 | 기본 `/data/accounts.db` (Dockerfile) |
| `RESEND_API_KEY` | 예(가입) | Resend 키. Hobby 플랜은 SMTP 포트가 막혀 있어 HTTP API로 보낸다 |
| `MAIL_FROM` | 아니오 | 기본 `Violet <onboarding@resend.dev>`. 아무 주소로나 보내려면 Resend에서 도메인을 인증하고 그 주소로 |

- Settings → Volumes: 볼륨을 `/data`에 붙인다(없으면 재배포 때 가입 DB가 지워진다).
- Settings → Networking → Generate Domain.
- 서버는 플랫폼이 넣어주는 `PORT`를 읽어 `0.0.0.0`에서 연다. 상태 확인 경로는 `/healthz`.

`.env` 파일은 `.gitignore`에 들어 있다. 키를 저장소에 올리지 말 것.

## API

프록시 검사 경로는 `Authorization: Bearer <PROXYCHECK_TOKEN>` 헤더가 필요하다.

```
GET  /api/ip-api?ip=1.2.3.4
GET  /api/scamalytics?ip=1.2.3.4
GET  /api/proxy-check?ip=1.2.3.4
POST /api/proxy-check     {"targets": ["1.2.3.4", "host:port:user:pass"]}
```

프록시는 HTTP 프록시만 지원한다(SOCKS 미지원). 한 번에 최대 50개. 응답의 `target`에서 프록시 비밀번호는 `***`로 가린다.

가입 쪽:

```
GET  /api/config
POST /api/signup   {nationality, year, month, day, email, password, name, agreeNoSensitive, agreeNonProfit}
POST /api/resend   {email}
POST /api/verify   {email, code}
```

## 제한

- ip-api.com 무료판은 분당 45회, HTTP 전용. 이 한도는 서버의 IP 기준이라 Railway의 공유 출구 IP에서는 더 빨리 걸릴 수 있다.
- 프록시 검사 결과는 IP별로 10분간 메모리에 캐시된다(`PROXYCHECK_CACHE_TTL_SECONDS`).

## 파일

| 파일 | 내용 |
|---|---|
| `server.js` | Express 서버: 가입 API + 프록시 검사 API |
| `proxycheck.js` | ip-api.com · Scamalytics 검사기와 CLI (HW의 `proxycheck.py`를 옮긴 것) |
| `mailer.js` | Resend로 인증번호 메일 발송 |
| `public/` | `index.html`(가입), `proxy.html`(프록시 검사), 공용 `style.css`, 로고 |
| `tests/` | `node --test`로 도는 단위 테스트(네트워크 없음) |
