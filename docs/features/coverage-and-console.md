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

- **Ubuntu GA**: `kpctl-cve-inventory.py`가 Canonical 전체 OSV를 `coverage/vendor.json`으로 축약(비정상 축소 차단)하고, 컨트롤러가 `dpkg` 버전 비교와 실제 활성 모듈을 대조합니다. 빌더의 [CNA 매핑](prerelease-and-cna.md#f24)과 분리된 독립 대조입니다.
- **Debian 12·13**: [Debian Security Tracker](https://security-tracker.debian.org/tracker/source-package/linux)의 `linux` 소스 패키지 판정과 `urgency`·`no-dsa`를 표시합니다([상태·캐시 운영](../operations/cve-coverage.md#debian-tracker)).

구현: [kpctl-cve-inventory.py](../../deploy/kpctl-cve-inventory.py), [coverage_inventory.go](../../internal/controller/coverage_inventory.go), [coverage.go](../../internal/controller/coverage.go), [lts.go](../../internal/model/lts.go). 검증: [inventory_test.py](../../test/inventory_test.py), [coverage_test.go](../../internal/controller/coverage_test.go).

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

- React 번들은 Go 컨트롤러에 내장됩니다. 승인·승급·재부팅·출시 전 동의는 UI와 별개로 서버 API에서 재검사합니다.
- CLI(`kpctl status`, `kpctl hosts`, `kpctl jobs`, `kpctl patches`, `kpctl log`, `kpctl signing list`, `kpctl hosts mok-password`)와 웹 모두 관리자 토큰을 사용하며 MOK 예약·비밀번호 조회는 [Secure Boot 절차](../operations/secure-boot.md#mok-enrollment)와 감사 로그를 따릅니다.
- `web/dev`의 가상 데이터는 개발 전용이며 운영 증거로 사용하지 않습니다([웹 개발](../development/web.md)).

구현: [App.jsx](../../web/src/App.jsx), [Hosts.jsx](../../web/src/pages/Hosts.jsx), [Jobs.jsx](../../web/src/pages/Jobs.jsx), [dialogs.jsx](../../web/src/dialogs.jsx), [Settings.jsx](../../web/src/pages/Settings.jsx), [status.go](../../cmd/kpctl/status.go), [signing.go](../../cmd/kpctl/signing.go). 검증: [app.test.jsx](../../web/src/test/app.test.jsx), [demo.test.js](../../web/src/test/demo.test.js).
