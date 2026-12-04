# CVE 대조와 관리 화면

[기능 목차](README.md)

<a id="f13"></a>
## F13. Ubuntu OSV와 Debian Security Tracker 대조

```mermaid
flowchart LR
    OSV["Canonical 전체 OSV 아카이브"] --> INV["kpctl-cve-inventory.py: 형식·건수·릴리스 검증 및 축약 (비정상 축소 차단)"]
    INV --> VJ["data_dir/coverage/vendor.json"]
    VJ --> CMP["컨트롤러 Debian 버전 비교"]
    CMP --> BASE["기본 판정: affected · base_fixed · outside_range · unknown"]
    BASE --> JOIN["수집·활성 입력 · 승인 작업 · 호스트 실제 버전/모듈 대조"]
    JOIN --> OUT["최종 표시: 미수집 · 처리 대기 · 포함(included) · 일부 포함 · 관리자 제외"]
```

`kpctl-cve-inventory.py`는 Canonical의 전체 OSV 아카이브를 받아 Ubuntu 24.04·26.04 GA용 목록으로 축약합니다. 입력의 형식·건수·릴리스 자료를 검증하고 기존 목록의 비정상 축소를 차단합니다. 이 목록은 빌더가 수집한 커밋 목록에서 역으로 만드는 자료가 아닙니다.

컨트롤러는 Ubuntu 패키지 버전을 Debian 버전 비교로 대조해 affected, base_fixed, outside_range 또는 unknown을 구분합니다. 공식 수정 버전이 확인되지 않거나 범위 자료가 불완전하면 임의로 영향 없음으로 바꾸지 않습니다. 수집·활성 입력·승인 작업과, 호스트의 실제 버전·활성 모듈 상태를 함께 대조해 미수집, 처리 대기, 포함, 일부 포함, 관리자 제외 등을 표시합니다.

`included`는 해당 자료와 선택된 누적본에서 확인한 포함 상태입니다. 목록 전체의 공격 차단·실행 안전성이나 라이브패치 불가 커밋이 모두 해결됐다는 증명이 아닙니다. 빌더의 [CNA 수정 ID 매핑](prerelease-and-cna.md#f24)은 후보 발견 경로이며 이 독립 OSV 대조를 대체하지 않습니다.

입력 파일은 컨트롤러 data_dir의 `coverage/vendor.json`입니다. 갱신 서비스·타이머, 원본 자료 시각, 목록 상태와 unknown 행을 함께 확인해야 합니다.

Debian 네이티브 호스트를 선택하면 같은 API와 화면이 bookworm 또는 trixie의 공식 `linux` 소스 패키지를 조회합니다. 기준 패키지에 이미 수정됨, 새 공식 릴리스에서 수정됨, 처음부터 영향 없음, Debian 미수정, 판단 보류를 구분합니다. Debian은 심각도를 제공하지 않아 urgency와 no-dsa 사유를 따로 표시합니다. 각 행은 Debian 트래커 판정으로 오탐 가능성이 있으며, 네이티브 패치의 수정 릴리스 버전은 후보를 검토할 때의 참고 자료입니다. [Debian Security Tracker](https://security-tracker.debian.org/tracker/source-package/linux) · [상태와 캐시 운영](../operations/cve-coverage.md#debian-tracker)

구현: [kpctl-cve-inventory.py](../../deploy/kpctl-cve-inventory.py)의 `compact`; [coverage_inventory.go](../../internal/controller/coverage_inventory.go)의 `coverageBase`, `assessBase`, [coverage.go](../../internal/controller/coverage.go)의 `handleCoverage`; [lts.go](../../internal/model/lts.go)의 `SignatureVersion`. 검증: [inventory_test.py](../../test/inventory_test.py), [coverage_test.go](../../internal/controller/coverage_test.go).

<a id="f14"></a>
## F14. 웹·CLI에서 볼 수 있는 결과

```mermaid
flowchart LR
    WEB["React 웹 콘솔 (컨트롤러 내장 번들)"] --> AUTH["관리자 Bearer 토큰 인증"]
    CLI["관리자 CLI (kpctl status · hosts · jobs · signing 등)"] --> AUTH
    AUTH --> API["컨트롤러 관리자 API (승인·승급·재부팅·동의 서버 재검사)"]
    API --> READ["조회: 현황 · 빌드·VM 단계 · 호스트·서명·MOK · CVE 대조 · 설정"]
    API --> ACT["조작: 승인 · 승급 · 롤백 · MOK 예약·비밀번호 조회 → audit.log 기록"]
```

React 웹은 Go 컨트롤러에 포함한 번들로 제공됩니다. API 인증 후 현황, 빌드 작업·빌더, 호스트, 패치, CVE 대조, 설정과 감사 기록을 봅니다. 빌드 작업 검토에서는 diff·로그·승인 상태, 키·모드별 VM 단계와 출시 전 표시를 확인할 수 있습니다. Hosts는 실행 커널·보안 신호·서명 자격·등록 상태·경고와 제외 사유를 보여줍니다. Settings는 키 ID·활성 여부·만료·등록 호스트 수·경고를 표시합니다. 호스트의 **MOK 등록 관리**에서 대상 공개 인증서 지문을 확인하고 등록 예약을 승인할 수 있습니다. [웹 콘솔과 펌웨어 승인 절차](../operations/secure-boot.md#mok-enrollment)

서버의 승인·승급·재부팅 조건은 화면 버튼의 표시 여부와 별개로 API에서 다시 검사합니다. 출시 전 승인은 관리자 동의가 필요하며 즉시 업데이트에서는 제외합니다. 화면에서 검토해도 실제 커널 안전성 검증이 완료됐다는 뜻은 아닙니다.

CLI는 `kpctl status`, `kpctl hosts`, `kpctl jobs`, `kpctl patches`, `kpctl log`, `kpctl signing list`로 같은 운영 상태를 확인합니다. 호스트의 **콘솔 비밀번호 보기**와 `kpctl hosts mok-password` 조회는 감사 로그에 남습니다. 모든 관리 작업에는 관리자 토큰이 필요합니다.

UI 개발 서버의 가상 호스트·CVE·VM 결과는 실제 운영 결과로 사용하지 않습니다. `web/dev`는 독립된 가상 상태를 제공하며 문구에도 이를 표시합니다. 소스 변경 후에는 번들을 다시 만들고 소스·내장 번들 일치를 확인합니다.

구현: [App.jsx](../../web/src/App.jsx), [Hosts.jsx](../../web/src/pages/Hosts.jsx), [Jobs.jsx](../../web/src/pages/Jobs.jsx), [dialogs.jsx](../../web/src/dialogs.jsx), [Settings.jsx](../../web/src/pages/Settings.jsx), [status.go](../../cmd/kpctl/status.go), [signing.go](../../cmd/kpctl/signing.go). 검증: [app.test.jsx](../../web/src/test/app.test.jsx), [demo.test.js](../../web/src/test/demo.test.js). 개발 방법은 [웹 개발](../development/web.md)에 있습니다.
