# 승인, 링 배포와 호스트 적용

[기능 목차](README.md)

<a id="f06"></a>
## F06. 승인과 링 승급

```mermaid
flowchart TD
    A["kpctl approve (built 작업)"] --> B["키별 서명 사본 준비 (unsigned_sha256 원본 기준)"]
    B --> C{"test_vm.enabled?"}
    C -->|예| D["실제 서명 사본별·필요 모드별 VM 검사 실행"]
    C -->|아니오| E["직전 재확인: 상태 · 동의 · fleet 모드 · 해시"]
    D -->|통과| E
    D -->|실패| FAIL1["승인 중단"]
    E --> F["Store.UpdateAtomic: 복제 상태 적용 + state.json 저장"]
    F --> G["첫 번째 링 목표 공개 + 키 교체 이전 사본 연결"]
    G --> H["kpctl promote (다음 링 승급 요청)"]
    H --> I{"관찰 시간 · 신선도 · 오류 · 목표 버전 · 전환 완료 · 활성 모듈 확인"}
    I -->|"정상 (서명 제외 호스트는 분리)"| J["다음 링으로 목표 이동"]
    I -->|문제 발견| K["승급 차단 (-force로만 우회)"]
```

- `kpctl approve`는 서명([F21](signing.md#f21))과 VM 검사([F22](test-vm.md#f22))를 통과한 뒤 `Store.UpdateAtomic`으로 복제 상태를 저장하고 첫 링에 공개합니다.
- `kpctl promote`는 이전 링의 관찰 시간·신선도·오류·목표 버전·전환 완료·활성 모듈을 확인합니다(서명 제외 호스트는 분리, `-force`만 우회, 출시 전 목표는 명시 동의 필요).

구현: [handlers_admin_approval.go](../../internal/controller/handlers_admin_approval.go), [handlers_admin_rollout.go](../../internal/controller/handlers_admin_rollout.go), [rollout.go](../../internal/controller/rollout.go), [state_atomic.go](../../internal/controller/state_atomic.go). 검증: [rollout_test.go](../../internal/controller/rollout_test.go), [testvm_test.go](../../internal/controller/testvm_test.go), [state_atomic_test.go](../../internal/controller/state_atomic_test.go).

<a id="f07"></a>
## F07. 보고, 적용과 부팅용 설치

```mermaid
sequenceDiagram
    participant AG as 에이전트
    participant CT as 컨트롤러

    loop 기본 60초 주기
        AG->>CT: 보고 (커널 · 로컬 버전 · 활성/전환 모듈 · 보안 신호 · module_sha256)
        CT->>CT: desired 계산 (링 목표 · 즉시 업데이트 · 출시 전 overlay · 서명 자격)
        CT-->>AG: 목표 응답 (선택된 사본 URL/SHA256 또는 blocked=true)
        alt blocked=true
            AG->>AG: 기존 보호 유지 (v0 롤백으로 처리 안 함)
        else 새 버전 적용 필요
            AG->>AG: 타 공급자 활성/전환 패치 확인
            AG->>CT: 선택된 서명 사본 다운로드
            AG->>AG: SHA256 + ELF 검사 후 kpatch load
            AG->>AG: enabled=1 및 transition=0 확인
            alt 전환 완료
                AG->>AG: 부팅용 설치 + 버전 기록 + 이전 설치본 정리
            else 전환 실패
                AG->>AG: 이전 부팅용 설치본 유지 + 오류 보고
            end
        end
    end
```

- 다운로드 전과 load 직전에 타 공급자 활성·전환 패치를 검사하며 외부 모듈을 자동으로 내리지 않습니다.
- `blocked=true`는 기존 보호 유지 지시이며 v0 롤백으로 처리하지 않습니다.

구현: [agent.go](../../internal/agent/agent.go), [patch.go](../../internal/agent/patch.go), [kpatch.go](../../internal/agent/kpatch.go), [handlers_agent_report.go](../../internal/controller/handlers_agent_report.go), [rollout.go](../../internal/controller/rollout.go), [rollout_eligibility.go](../../internal/controller/rollout_eligibility.go). 검증: [agent_test.go](../../internal/agent/agent_test.go), [signing_identity_test.go](../../internal/controller/signing_identity_test.go).

<a id="f08"></a>
## F08. 롤백, 입력 제외와 즉시 업데이트

```mermaid
flowchart LR
    RB["kpctl rollback"] --> RB1["모든 링 목표를 지정 버전으로 되돌림 (v0은 제거)"]
    RB1 --> RB2["호스트 즉시 업데이트 해제 + 자동 배포 수동 보류"]

    PD["kpctl patch disable"] --> PD1["다음 누적 빌드 입력에서만 제외"]
    PD1 --> PD2["실행 중 모듈 유지 (반영 시 재빌드·검토·승인 필요)"]

    UN["호스트 즉시 업데이트 API"] --> UN1{"출시 전 버전·목표 사용 중?"}
    UN1 -->|예| UNX["적용 거부"]
    UN1 -->|아니오| UN2["해당 호스트에 최신 승인 정식 누적본 지정 (취소 시 링 복귀)"]
```

- `kpctl rollback`은 출시 전 음수 버전일 때 `--prerelease` 동의가 필요합니다.
- `kpctl patch disable`은 실행 중 모듈을 즉시 바꾸지 않으며 새 누적 빌드·승인이 필요합니다.

구현: [handlers_admin_rollout.go](../../internal/controller/handlers_admin_rollout.go), [handlers_admin_patches.go](../../internal/controller/handlers_admin_patches.go), [handlers_admin_hosts.go](../../internal/controller/handlers_admin_hosts.go). 검증: [auto_test.go](../../internal/controller/auto_test.go), [prerelease_integration_test.go](../../internal/controller/prerelease_integration_test.go).

<a id="f09"></a>
## F09. 자동 배포와 검토 보류

```mermaid
flowchart TD
    T["autoTick 루프 (기본 60초)"] --> ON{"auto_rollout 활성 및 전체 pause 아님?"}
    ON -->|아니오| IDLE["대기"]
    ON -->|예| HOLD{"보류 사유 존재? (호스트 오류 · 빌드 실패 · 수집 검토 · 롤백 · 출시 전 목표)"}
    HOLD -->|예| STOP["커널 자동화 보류 (수동 해결 후 kpctl auto clear 필요)"]
    HOLD -->|아니오| ELIG{"built 작업이 자동 승인 대상? (수동 제출 · 패치 없는 재빌드 제외)"}
    ELIG -->|예| APP["관리자 승인과 동일 경로로 자동 approve"]
    ELIG -->|아니오| PRM
    APP --> PRM{"approve_only 꺼짐 + 관찰 시간(기본 1440분) · 건강 검사 통과?"}
    PRM -->|예| NEXT["다음 링 자동 promote"]
    PRM -->|아니오| WAIT["관찰 대기 또는 수동 승급 유지"]
```

- 기본 꺼짐. 수동 검토 보류는 후속 성공만으로 자동 해제되지 않으며 원인 해결 후 `kpctl auto clear`로 해제합니다(전역 제어: `kpctl auto pause` / `kpctl auto resume`).
- 출시 전 목표가 활성인 커널은 정식 자동 승인·승급을 보류합니다.

구현: [auto.go](../../internal/controller/auto.go), [auto_loop.go](../../internal/controller/auto_loop.go), [auto_hold.go](../../internal/controller/auto_hold.go), [settings.go](../../internal/controller/settings.go). 검증: [auto_test.go](../../internal/controller/auto_test.go), [settings_test.go](../../internal/controller/settings_test.go).
