# 실행 커널과 CVE 후보 수집

[기능 목차](README.md)

<a id="f01"></a>
## F01. 실행 커널, GA 범위와 정식 상한

```mermaid
flowchart TD
    A["에이전트 보고 (실행 ABI + /proc/version_signature)"] --> B["컨트롤러 호스트 커널 목록"]
    B --> C["빌더 GET /api/builder/kernels?family=ubuntu"]
    C --> D{"Debian·RHEL / native__ / HWE 여부"}
    D -->|제외 대상| X1["수집·배포 제외 (로그 기록)"]
    D -->|"지원 LTS GA -generic"| E["APT main 정식·updates·security 색인 조회"]
    E --> F{"publishedKernelVersion과 일치하는 공식 Git 태그 존재?"}
    F -->|실패·불일치| X2["수집 중단 (개발 태그로 대체 안 함)"]
    F -->|일치| G["officialTargetTag 확정"]
    G --> H{"max_kernels 제한 확인"}
    H -->|범위 내| I["수집 대상 커널 확정"]
    H -->|범위 밖| J["범위 밖 호스트 별도 보고"]
```

- 기본 GA 범위([SupportedLTS](../../internal/model/lts.go)): `jammy` 5.15.0, `noble` 6.8.0, `resolute` 7.0.0 `-generic`. HWE는 `version_signature`로 가려 배포하지 않습니다.
- Ubuntu 빌더는 `family=ubuntu`로 배포판 트랙(`native__`)을 제외하며, APT 공식 색인의 정식 버전과 정확히 일치하는 Git 태그만 상한으로 인정합니다.
- `max_kernels` 기본값은 `-1`(무제한)이며 양수 지정 시 최근 ABI 범위만 수집하고 범위 밖 호스트를 별도 보고합니다.

구현: [config.go](../../internal/builder/config.go), [kernels.go](../../internal/builder/kernels.go), [published.go](../../internal/builder/published.go), [lts.go](../../internal/model/lts.go), [discover.go](../../internal/builder/discover.go). 검증: [published_test.go](../../internal/builder/published_test.go), [kernels_window_test.go](../../internal/builder/kernels_window_test.go), [lts_test.go](../../internal/model/lts_test.go).

<a id="f02"></a>
## F02. 후보 선택, 선행 수정과 검토 보류

```mermaid
flowchart TD
    S["discoverRange: 오래된 커밋부터 순회"] --> P{"허용 경로 변경 + CVE 표기 또는 CNA 매핑?"}
    P -->|아니오| SKIP1["건너뜀"]
    P -->|예| K{"이미 처리됨 또는 관리자 제외?"}
    K -->|예| SKIP2["건너뜀"]
    K -->|아니오| PR["resolvePatchSet: 선행 수정 탐색 (최대 12개)"]
    PR --> CTX["independentPatchSet: 누적 문맥 확인"]
    CTX --> TB{"skip_trial_build=true?"}
    TB -->|"아니오 (기본, 주기당 최대 10개)"| BUILD["후보별 시험 빌드 (문맥 불일치 시 활성 패치 포함 재시험)"]
    TB -->|"예 (허용 수정본만)"| REG["패치 후보 등록 (최종 누적 빌드에서 검증)"]
    BUILD -->|성공| REG
    BUILD -->|실패| HOLD["원문·입력 보존 및 검토 보류 (자동 제외 금지)"]
    HOLD --> RESUME["원인 해결 후 kpctl auto clear로 재개"]
```

- 기본 허용 경로: `kernel/`, `mm/`, `fs/`, `net/`, `security/`, `ipc/`, `io_uring/`, `crypto/`, `block/`, `lib/`, `arch/x86/`(`drivers/` 기본 제외, [CNA 매핑](prerelease-and-cna.md#f24) 선택 지원).
- 선행 수정은 최대 12개, 주기당 시험 빌드는 기본 10개 한도입니다. 실패 시 원문·입력을 보존하고 검토 보류하며 자동 제외하지 않습니다(해결 후 `kpctl auto clear`).
- `skip_trial_build=true`는 후보별 시험을 생략하되 최종 누적 빌드·검증은 그대로 수행합니다.

<a id="diverged"></a>
### 갈라진 이력 (보안 전용 브랜치 태그)

Ubuntu는 보안 전용 업데이트를 본선과 다른 브랜치(`master-next--s<날짜>`)에서 만들기도 합니다. 그 태그(예: `Ubuntu-7.0.0-51.51`)로 부팅한 호스트의 기준 태그는 다음 정식 배포(`57.57`)의 조상이 아닙니다. 순방향 이력이면 기존 수집 그대로이고, 갈라진 경우에만 아래 경로를 씁니다.

```mermaid
flowchart TD
    A["호스트 태그 → APT 정식 배포 태그"] --> B{"순방향 이력?"}
    B -->|예| F["기존 수집 (base..latest)"]
    B -->|아니오| C{"같은 계열·기준이 더 오래된 버전·공통 조상 있음?"}
    C -->|아니오| X["수집 중단 (역방향·다른 계열 차단)"]
    C -->|예| M["git log --cherry-mark --right-only 호스트...배포 (전체 비교)"]
    M --> D{"CVE 커밋이 '=' (호스트 쪽에 같은 내용)?"}
    D -->|아니오| T["후보 → 기존 선행 탐색·시험 빌드"]
    D -->|예| P{"호스트 태그 소스에 실제 반영?"}
    P -->|"역적용 가능"| E["제외 (반영됨)"]
    P -->|"정적용 가능 (되돌림 등)"| T2["후보, 제목에 '[호스트 갈래에서 빠진 동등 커밋]'"]
    P -->|둘 다 안 됨| R["검토 대기로 수집 멈춤"]
```

- 후보 목록은 순방향과 같은 `호스트..배포` 범위이고, 시험 빌드 기준은 언제나 호스트 태그입니다. 선행 커밋 탐색도 반영이 확인된 커밋은 다시 넣지 않습니다.
- `--cherry-mark`의 `=`는 같은 내용의 커밋이 있다는 뜻일 뿐이라(되돌렸을 수 있음) 반영 여부를 소스에서 확인한 뒤에만 제외합니다. 다른 변경과 묶여 이미 들어간 커밋은 후보로 남고 적용 검사·시험 빌드가 거릅니다.
- 출시 전 채널은 기존처럼 순방향 이력만 수집합니다.
- 모의 수집(컨트롤러·시험 빌드 없음, 저장소 무변경): `sudo -u <빌드 계정> kpctl-builder -plan-range /srv/ubuntu-resolute Ubuntu-7.0.0-51.51 Ubuntu-7.0.0-57.57`. 메시지의 CVE 표기로만 거르므로 CNA 매핑을 켠 빌더의 실제 후보보다 적을 수 있습니다.

구현: [filter.go](../../internal/builder/filter.go), [discover_diverged.go](../../internal/builder/discover_diverged.go), [prereq.go](../../internal/builder/prereq.go), [trial_retry.go](../../internal/builder/trial_retry.go), [failure.go](../../internal/builder/failure.go), [commit_decisions.go](../../internal/controller/commit_decisions.go). 검증: [dependency_test.go](../../internal/builder/dependency_test.go), [discover_diverged_test.go](../../internal/builder/discover_diverged_test.go), [trial_retry_test.go](../../internal/builder/trial_retry_test.go), [build_safety_test.go](../../internal/controller/build_safety_test.go).
