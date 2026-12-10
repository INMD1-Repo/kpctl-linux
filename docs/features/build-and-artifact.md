# 누적 빌드와 산출물

[기능 목차](README.md)

<a id="f03"></a>
## F03. 소스, 도구와 대상 GCC 환경

```mermaid
flowchart TD
    I["공식 기준 태그 + config + vmlinux + 헤더·심볼 준비"] --> CI["controller_kernel_inputs 사용 시 크기·SHA256 검증"]
    CI --> T{"대상 config에 CONFIG_KLP_BUILD=y?"}
    T -->|예| KLP["native klp-build 선택"]
    KLP --> CUM["cumulativeKLPPatches: 비공개 Git index에서 단일 누적 diff 생성"]
    T -->|아니오| KP["kpatch-build 선택"]
    CUM --> SB{"sandbox 설정 여부"}
    KP --> SB
    SB -->|설정됨| CONT{"대상 커널 GCC 프로파일·컨테이너 준비됨?"}
    CONT -->|예| RUN_S["고정 컨테이너 이미지로 격리 빌드"]
    CONT -->|"아니오 / 실패"| STOP["준비·검토 단계에서 중단 (호스트 빌드 우회 금지)"]
    SB -->|생략| RUN_H["호스트 빌드 경로 실행"]
```

- `build_tool=auto`는 커널 번호가 아니라 대상 config의 `CONFIG_KLP_BUILD=y` 여부로 도구를 선택합니다.
- 공식 기준 태그·config·인증서·vmlinux·헤더를 유지하며, `sandbox` 설정 시 오류를 호스트 빌드로 우회하지 않습니다.

구현: [klp.go](../../internal/builder/klp.go), [cumulative.go](../../internal/builder/cumulative.go), [sandbox_profiles.go](../../internal/builder/sandbox_profiles.go), [sandbox_prepare.go](../../internal/builder/sandbox_prepare.go), [integrity.go](../../internal/builder/integrity.go). 검증: [klp_test.go](../../internal/builder/klp_test.go), [cumulative_test.go](../../internal/builder/cumulative_test.go), [sandbox_profiles_test.go](../../internal/builder/sandbox_profiles_test.go), [sandbox_prepare_test.go](../../internal/builder/sandbox_prepare_test.go).

<a id="f04"></a>
## F04. ELF, vermagic와 심볼 CRC

```mermaid
flowchart LR
    B["빌더 컴파일 완료 (.ko)"] --> V1["재배치 ELF · 아키텍처 · 이름 · ABI · livepatch 표시"]
    V1 --> V2["klpcheck + config vermagic 플래그 대조"]
    V2 --> V3["MODVERSIONS: 공식 vermagic · Module.symvers 심볼 CRC 대조"]
    V3 -->|실패| REJ["배포 불가 처리 (업로드 거부)"]
    V3 -->|통과| UP["컨트롤러 업로드 (빌더 토큰 신뢰 경계)"]
    UP --> ST["미서명 원본 + unsigned_sha256 저장"]
    ST --> AG["에이전트 다운로드: SHA256 + klpcheck 재검사 후 kpatch load"]
```

- 빌더 `verifyModule`은 재배치 ELF, 아키텍처·모듈명·ABI·livepatch 표식, `klpcheck`, `vermagic` 플래그, `Module.symvers` 심볼 CRC를 모두 검사합니다.
- 컨트롤러는 빌더 토큰을 신뢰 경계로 미서명 원본과 `unsigned_sha256`을 저장하며, 에이전트는 다운로드 시 SHA256과 `klpcheck`를 재검사합니다.

구현: [module.go](../../internal/builder/module.go), [module_versions.go](../../internal/builder/module_versions.go), [klpcheck/check.go](../../internal/klpcheck/check.go), [agent/patch.go](../../internal/agent/patch.go). 검증: [module_test.go](../../internal/builder/module_test.go), [build_safety_test.go](../../internal/controller/build_safety_test.go).

<a id="f05"></a>
## F05. 누적 작업, 배정과 결과 저장

```mermaid
stateDiagram-v2
    [*] --> queued : createJobChannel (활성 입력 고정·버전 부여)
    queued --> running : 빌더 배정 (긴급 우선 → 선입선출)
    running --> queued : 하트비트 끊김 (기본 180분 초과 시 재대기열)
    running --> built : verifyModule 통과 + 모듈·unsigned_sha256 저장
    running --> failed : 빌드 실패 (입력 보존, 자동 제외 안 함)
    built --> released : 서명·VM 시험(별도 vm_test 기록)·승인 완료
    queued --> superseded : 같은 채널의 새 누적 작업 생성
    running --> superseded : 같은 채널의 새 누적 작업 생성
    built --> superseded : 같은 채널의 새 누적 작업 생성
```

- 컨트롤러 `createJobChannel`이 활성 패치를 고정하고 커널별 양수 버전을 부여합니다(출시 전은 [별도 채널](prerelease-and-cna.md#f23)).
- 빌더는 긴급 우선·선입선출로 작업을 받아 선행 커밋을 중복 제거한 누적 모듈을 생성합니다. 빌드 실패 시 입력을 보존하며 보안 패치를 자동 제외하지 않습니다.

구현: [jobs.go](../../internal/controller/jobs.go), [handlers_builder_tasks.go](../../internal/controller/handlers_builder_tasks.go), [handlers_builder_results.go](../../internal/controller/handlers_builder_results.go), [worker.go](../../internal/builder/worker.go). 검증: [jobs_test.go](../../internal/controller/jobs_test.go), [task_test.go](../../internal/controller/task_test.go), [result_retry_test.go](../../internal/builder/result_retry_test.go).
