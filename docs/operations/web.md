# 관리자 웹 운영

<a id="web"></a>

관리자 화면은 컨트롤러 `/`(`/ui/` 정적 번들 내장)에서 제공하므로 운영 서버에 Node.js나 외부 CDN이 필요 없습니다.

<a id="authentication"></a>

## 접속과 인증

- TLS 주소로 접속해 관리자 토큰을 입력하면 같은 origin API에 `Bearer` 헤더를 전송합니다(토큰은 탭 `sessionStorage`에만 저장, 쿠키 미사용).
- 401 오류 시 `admin_tokens`를 확인하세요. 정적 화면이 열리는 것과 API 인증은 별개입니다.

<a id="pages"></a>

## 화면별 확인·조작

| 화면 | 주요 기능 |
| --- | --- |
| 개요 | 링 목표, 자동 보류, 빌더·호스트 전체 상태 |
| 작업 | 포함 패치, 빌드 로그, VM 모드·키·단계 증거 및 SHA, 일반·출시 전 승인 |
| 호스트 | 활성·전환 상태, 보안 신호, MOK 예약·비밀번호·펌웨어 웹 콘솔, 커널 준비·점프 |
| 패치 | 활성/비활성, diff, 연결 CVE(CVE 없이 등록된 Debian 파일 단위 패치는 트래커 기준 릴리스 CVE를 참고로 표시), 미해결·관리자 제외 (변경 후 새 빌드 필요), 빌드 기록(후보별 시험 빌드 통과·실패와 누적 빌드 작업, 최근 50건) |
| CVE 현황 | 공급사 목록 대조, 기준 패키지·포함 증거 |
| 설정 | 현재값(`settings.json` 우선)·파일값 비교, 공개 서명 키·만료·경고 |
| 감사 | 승인·승급·롤백·설정 변경·MOK 비밀번호 조회 기록 |

커널별 패치 목록은 Data Table에 최신 패치부터 한 페이지 최대 10건만 보여 주고, 나머지는 표 아래의 이전·다음(처음·마지막) 버튼으로 넘깁니다. 이 표의 페이지당 행 수는 바꿀 수 없습니다. 빌드 기록과 CVE 현황 표는 한 페이지에 10건씩 보여 주며 표 아래에서 10·20·30·40건 중 하나로 바꿀 수 있습니다. CVE 현황은 `GET /api/coverage`의 `limit`(10·20·30·40, 그 밖의 값은 10)으로 서버에서 나눕니다.

- **MOK 관리**: **호스트 → MOK 등록 관리**에서 예약 승인, 콘솔 비밀번호 보기, 펌웨어 웹 콘솔 주소 저장·열기를 처리합니다([절차](secure-boot.md#mok-enrollment)).
- **서명 화면**: 공개 메타데이터만 표시하며 개인키·서명 명령은 API로 편집하지 않습니다.

<a id="development"></a>

## 화면 변경·검증

```sh
make web       # React 빌드 → 내장 번들 갱신
make test-web  # 단위 시험 + 내장 번들 일치 검사
make build
```

- 브라우저·데모 시험: `make test-web-browser`, `make test-web-demo`, 가짜 데이터 개발 서버 `make dev-web`.
- 실제 API 프록시 개발: `KPCTL_DEV_URL=https://... npm run dev:api --prefix web`.

근거: [web.go](../../internal/controller/web.go), [api.js](../../web/src/api.js), [vite.config.js](../../web/vite.config.js), [data.js](../../web/dev/data.js), [Makefile](../../Makefile).
