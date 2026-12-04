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

에이전트는 실행 ABI와 `/proc/version_signature`를 보고합니다. 빌더 설정의 `kernels`가 비어 있으면 컨트롤러의 호스트 커널 목록에서 자기 LTS 시리즈를 고릅니다. [SupportedLTS](../../internal/model/lts.go)에 정의된 기본 범위는 jammy의 5.15.0, noble의 6.8.0, resolute의 7.0.0이며 `-generic`을 대상으로 합니다.

Ubuntu 빌더는 `GET /api/builder/kernels?family=ubuntu`로 목록을 가져오고, 응답에서도 Debian·RHEL 형식의 커널과 `native__` 트랙을 제외합니다. 쿼리를 생략한 빌더에도 같은 목록을 반환합니다. `family=distribution`은 배포판 트랙만, `family=all`은 두 계열 모두를 반환합니다. 수동 `kernels[]`의 배포판 항목은 설정을 읽을 때 경고 후 제외합니다. Ubuntu 파생 커널과 HWE의 기존 수집 보류 사유는 빌더 로그에서 확인할 수 있습니다.

자동 수집에서 최신 Git 태그의 정렬 결과만으로 배포 여부를 판단하지 않습니다. `publishedKernelVersion`은 APT가 신뢰하는 Ubuntu main의 정식·updates·security 색인을 읽고 GA 이미지의 linux 소스 버전을 비교합니다. `officialTargetTag`는 그 버전과 정확히 같은 Ubuntu 태그가 있는지 확인합니다. 색인·태그 확인 실패는 개발 태그로 대체하지 않습니다.

`max_kernels`의 기본값은 -1로 제한이 없습니다. 양수를 지정하면 최근 ABI 범위를 고르고 범위 밖 호스트를 별도 보고합니다. 설정 예시의 값은 로더 기본값과 다를 수 있습니다. 관리자가 `kernels[]`를 직접 지정하는 빌드 입력 경로도 있지만, 이것이 HWE나 파생 커널의 운영 배포 지원을 뜻하지는 않습니다.

GA와 같은 ABI 이름을 가진 HWE는 Ubuntu 버전 서명으로 가려 배포하지 않습니다. 버전 서명이 없는 이전 보고는 이 구분에 필요한 정보가 부족합니다. 해당 호스트의 에이전트를 갱신하고 실제 커널 패키지를 확인해야 합니다.

| 설정/입력 | 판단 위치 |
|---|---|
| `series`, `kernels[]`, `max_kernels` | [config.go](../../internal/builder/config.go), [kernels.go](../../internal/builder/kernels.go) |
| 정식 APT 버전·정확한 태그 | [published.go](../../internal/builder/published.go)의 `publishedKernelVersion`, `officialTargetTag` |
| GA/HWE 식별 | [lts.go](../../internal/model/lts.go)의 `LTSForKernel`, `HWEWithGAName` |
| 수집 준비·최신 정보 보고 | [discover.go](../../internal/builder/discover.go)의 `discoverWithForce`, `reportUpstream` |

검증: [published_test.go](../../internal/builder/published_test.go), [kernels_window_test.go](../../internal/builder/kernels_window_test.go), [lts_test.go](../../internal/model/lts_test.go).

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

기본 경로는 `kernel/`, `mm/`, `fs/`, `net/`, `security/`, `ipc/`, `io_uring/`, `crypto/`, `block/`, `lib/`, `arch/x86/`입니다. 전체 `drivers/`는 기본 목록에 없습니다. `paths`와 `kernels[].paths`로 범위를 지정할 수 있습니다. 기본 후보는 이 경로를 변경한 CVE 표기 커밋이며, 선택적인 [CNA 매핑](prerelease-and-cna.md#f24)을 켜면 명시적 upstream 수정 ID도 대조합니다.

`discoverRange`는 오래된 커밋부터 확인하고 이미 처리한 커밋과 관리자 제외를 조회합니다. `resolvePatchSet`은 필요한 선행 수정을 찾고, `independentPatchSet`은 현재 누적 입력과의 적용 문맥을 확인합니다. 기본 선행 수정 상한은 12개입니다. 단독 문맥이 맞지 않으면 이미 활성인 패치와 앞서 시험을 마친 후보를 포함해 재시험할 수 있습니다.

기본적으로 후보별 시험 빌드를 하고, 최종 누적 빌드도 별도로 수행합니다. 한 주기의 기본 시험 한도는 10개이며 나머지는 후속 주기에 이어집니다. 인증서·컴파일러·의존성·도구 제약·원인 미확인 실패는 원문과 입력을 남겨 검토를 기다립니다. 새 영구적인 ‘라이브패치 불가’ 판정을 만들어 보안 수정을 자동 제외하지 않습니다. 이미 시험한 앞부분을 등록할 수 있어도 전체 상한까지 수집했다고 보고하지 않습니다.

같은 실패 입력의 불필요한 재시험은 보류할 수 있습니다. 입력이 달라지거나 관리자가 다시 수집을 요청하면 재검토합니다. 커밋 제외는 사유와 현재 문제 참조를 요구하는 관리자 동작이며, 제외 취소나 나중 빌드 성공만으로 자동 배포 보류가 해제되지는 않습니다. 원인을 해결한 뒤 운영자가 `kpctl auto clear`로 해당 커널을 재개합니다.

`skip_trial_build=true`는 후보별 컴파일을 생략하는 명시적 선택입니다. 최종 누적 빌드와 산출물 검사는 계속 수행하며, 일부 검토된 수정본은 이 생략을 허용하지 않습니다. 후보 수집은 모든 CVE의 영향 판정이나 공격 차단 시험을 대신하지 않습니다.

구현: [filter.go](../../internal/builder/filter.go), [prereq.go](../../internal/builder/prereq.go), [trial_retry.go](../../internal/builder/trial_retry.go), [failure.go](../../internal/builder/failure.go), [commit_decisions.go](../../internal/controller/commit_decisions.go). 검증: [dependency_test.go](../../internal/builder/dependency_test.go), [trial_retry_test.go](../../internal/builder/trial_retry_test.go), [build_safety_test.go](../../internal/controller/build_safety_test.go).
