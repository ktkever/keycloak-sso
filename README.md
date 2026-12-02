# Keycloak SSO 실습

Keycloak 하나로 두 웹 서비스(A: TeamBoard 팀 게시판, B: PlanIt 일정 캘린더)에 SSO를 적용한 과제 프로젝트입니다.

| 구성 요소 | 주소 | 역할 |
|---|---|---|
| Keycloak 26.8.2 (Docker) | http://localhost:8080 | 인증 서버 (Realm `sso-lab`) |
| 서비스 A · TeamBoard | http://localhost:3001 | 카테고리별 게시글, 검색, 댓글. 작성자만 수정·삭제. 게시글 작성자 ECDSA 서명·변조 감지 |
| 서비스 B · PlanIt | http://localhost:3002 | 월간 달력, 일정 등록·수정·삭제, 다가오는 일정. 토큰 분석·ECDSA 검증 도구 |

두 서비스 모두 SQLite(`data.db`, 첫 실행 시 자동 생성)에 데이터를 저장하고, 모든 폼 요청에 CSRF 토큰을 검사합니다.

## 폴더 구조

| 경로 | 내용 |
|---|---|
| `docker-compose.yml` | Keycloak 컨테이너 (start-dev, 데이터는 `keycloak_data` 볼륨) |
| `requirements.txt` | Flask, Authlib, PyJWT 등 |
| `service-a/` | TeamBoard. `app.py`(게시판), `auth.py`(OIDC 로그인·로그아웃), `post_sign.py`(게시글 서명), `tamper.py`(변조 실험) |
| `service-b/` | PlanIt. `app.py`(캘린더, `/token`, `/ecdsa`), `auth.py` |
| `service-*/ecdsa_manual.py` | 수업 수식으로 직접 구현한 ECDSA 서명·검증 (두 서비스에 같은 파일) |

## 실행 방법 (Windows PowerShell)

```powershell
# 1. Keycloak (첫 실행 시 keycloak/sso-lab-realm.json 자동 import)
docker compose up -d

# 2. Python 가상환경 (프로젝트 루트에서 1회)
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt

# 3. 각 서비스의 .env 작성 (.env.example 복사 후 값 채우기)
copy service-a\.env.example service-a\.env
copy service-b\.env.example service-b\.env

# 4. 서비스 실행 (터미널 2개)
.venv\Scripts\python service-a\app.py
.venv\Scripts\python service-b\app.py
```

- 테스트 계정: `testuser` / `test1234` (Keycloak 관리 콘솔: `admin` / `admin`)
- `keycloak/sso-lab-realm.json`의 client secret(`service-*-dev-secret`)은 localhost 실습용 공개 값이며 `.env.example`과 같습니다. 실제 배포라면 관리 콘솔에서 재발급하세요.
- import는 realm이 없을 때만 실행됩니다. 이미 만든 볼륨에 다시 적용하려면 `docker compose down -v` 후 재실행.
- `.env`는 GitHub에 올리지 않습니다(`.gitignore`에 포함).

## 인증 흐름

- 로그인: Authorization Code Flow + PKCE(S256)
- 로그아웃: Keycloak `end_session_endpoint` 호출(RP-initiated logout) + 다른 서비스는 백채널 로그아웃(`/backchannel-logout`)으로 세션 삭제
- 토큰은 서버 메모리에만 저장하고, 브라우저 쿠키에는 로컬 세션 ID만 저장
- 두 서비스가 같은 localhost라 쿠키를 공유하므로 세션 쿠키 이름을 `session_service_a`, `session_service_b`로 구분

## 가점 #2: 암호학 기술 적용 (ECDSA, NIST P-256)

`ecdsa_manual.py`는 외부 암호 라이브러리 없이 `hashlib`(SHA-256)만 사용해 수업 수식을 그대로 구현합니다.

| 수업 내용 | 함수 |
|---|---|
| 확장 유클리드 알고리즘, 모듈러 역원 | `egcd`, `mod_inverse` |
| 점 덧셈·2배 연산(기울기 λ), 스칼라 곱(double-and-add) | `point_add`, `scalar_mult` |
| 키 생성 `Q = dG` | `generate_keypair` |
| 서명 `r = x(kG) mod n`, `s = k⁻¹(H(m) + dr) mod n` | `ecdsa_sign` |
| 검증 `w = s⁻¹`, `u₁ = H(m)w`, `u₂ = rw`, `X = u₁G + u₂Q`, `x(X) mod n == r` | `ecdsa_verify` |

### ① Keycloak 토큰 서명 직접 검증 (PlanIt)

- Keycloak Realm의 토큰 서명 알고리즘을 ES256으로 설정
- 서비스 B `/ecdsa` 화면 (세션 정보 → 보안 도구): 직접 검증 결과, PyJWT 검증 결과, 변조 토큰(사용자 이름 → attacker) 검증 결과를 비교하고 중간 계산값(H(m), w, u₁, u₂, X)을 표시

### ② 게시글 작성자 서명 (TeamBoard)

- 글을 저장·수정할 때 작성자(Keycloak `sub`)의 P-256 개인키로 서명 (`service-a/post_sign.py`)
  - 서명 대상 m: 글 번호, 분류, 제목, 본문, 작성자, 서명 시각을 정해진 순서로 묶은 JSON
- 글을 볼 때마다 작성자 공개키로 검증 → 목록·상세에 "✔ 서명" / "⚠ 변조" 표시
- `/posts/<글번호>/signature`: 검증 계산 과정을 수식 순서대로 표시
- 개인키 보관: `SIGNING_MASTER_KEY`(없으면 `FLASK_SECRET_KEY`)로 만든 HMAC-SHA256 마스크와 XOR해 DB에 저장 → DB만 고친 공격자는 개인키를 몰라 재서명 불가
- 서명 기능 도입 전에 작성된 글은 "서명 없음"으로 표시되고, 작성자가 수정하면 서명이 붙음
- 한계: 시연을 위해 서버가 사용자 대신 개인키를 보관합니다. 실제 서비스라면 사용자 기기(패스키 등)나 HSM에 두어야 부인 방지까지 성립합니다.

변조 실험 (프로젝트 루트에서, 서비스 A를 켠 상태로):

```powershell
.venv\Scripts\python service-a\tamper.py                      # 글 목록과 서명 여부
.venv\Scripts\python service-a\tamper.py 3 "바뀐 본문"          # 3번 글 본문을 DB에서 직접 변경
.venv\Scripts\python service-a\tamper.py 3 --title "바뀐 제목"  # 3번 글 제목을 DB에서 직접 변경
```

브라우저를 새로고침하면 해당 글에 "⚠ 변조 감지"가 표시됩니다. 작성자가 웹에서 글을 수정·저장하면 다시 서명됩니다.
