# 디스크 커널 준비와 승인 재부팅

[기능 목차](README.md)

<a id="f10"></a>
## F10. 새 GA 커널 준비

```mermaid
flowchart LR
    C["컨트롤러 커널 준비 요청"] --> A["에이전트 maybePrepareKernel"]
    A --> H["kpctl-prepare-kernel.py 실행"]
    H --> APT["신뢰 APT 범위에서 더 새로운 동일 계열 GA generic 커널 선택·설치"]
    APT --> V{"소유자·권한 · 부팅 파일 해시 · GRUB · 현재 기본 부팅 일치?"}
    V -->|예| OK["대상 ID 생성 및 prepared 보고 (재부팅 안 함)"]
    V -->|아니오| ERR["준비 대상으로 불인정 (실패·재시도 상태 보고)"]
```

- 라이브패치는 실행 ABI를 바꾸지 않으므로 새 커널 전환은 별도 준비 도우미(`kpctl-prepare-kernel.py`)로 이미지·initrd·config·GRUB 항목을 준비하고 SHA256·소유자·권한을 검증합니다(재부팅 미실행).
- `auto_prepare_kernel` 기본 `false`.

구현: [kernel_prepare.go](../../internal/agent/kernel_prepare.go), [kpctl-prepare-kernel.py](../../deploy/kpctl-prepare-kernel.py), [boot_target.go](../../internal/agent/boot_target.go), [kernel_jump.go](../../internal/controller/kernel_jump.go). 검증: [kernel_prepare_test.go](../../internal/agent/kernel_prepare_test.go), 로컬 `test/kernel_prepare_test.py`.

<a id="f11"></a>
## F11. 드레인과 한 번의 대상별 승인

```mermaid
sequenceDiagram
    participant OP as 운영자 / 자동 점프
    participant CT as 컨트롤러
    participant AG as 에이전트

    OP->>CT: kpctl host cordon 및 재부팅 승인 요청
    CT->>CT: 사전 검사 (drain 정책 · cordon · VM 0대 · 보고 신선도 · 오류 없음 · 준비 대상 ID)
    CT->>CT: 대상 ID + 현재 boot_id를 5분 일회성 승인에 고정
    AG->>CT: 보고 및 일회성 승인 claim 요청
    CT-->>AG: 일회성 승인 전달 (대상 ID · boot_id · 만료 시각)
    AG->>AG: 실행 직전 재확인 (claim · 로컬 VM 수 · 실행 커널 · boot_id · 파일 · 잠금 · 만료)
    AG->>AG: 일회성 GRUB 항목 설정 후 재부팅 훅 실행
```

- `kpctl host cordon`, `kpctl host reboot`, `kpctl host uncordon`은 별개 조작이며 MOK 등록 예약은 이 경로를 호출하지 않습니다([Secure Boot 운영](../operations/secure-boot.md)).
- 자동 점프는 `auto_prepare_kernel`, `auto_jump_kernel_hosts`의 정확한 호스트 ID, 기존 cordon과 [장치별 이동 후보 판정](../operations/reboot-approval.md#device-roles)이 모두 필요합니다. 자동 배치 차단·해제와 VM 이동은 외부 스케줄러가 담당합니다.

구현: [controller/reboot.go](../../internal/controller/reboot.go), [drain.go](../../internal/controller/drain.go), [kernel_jump.go](../../internal/controller/kernel_jump.go), [agent/reboot.go](../../internal/agent/reboot.go). 검증: [reboot_test.go](../../internal/controller/reboot_test.go), [kernel_jump_test.go](../../internal/controller/kernel_jump_test.go), [agent/reboot_test.go](../../internal/agent/reboot_test.go).

<a id="f12"></a>
## F12. 실제 부팅 확인과 선택 정리

```mermaid
flowchart TD
    R["재부팅 후 에이전트 보고"] --> REC["컨트롤러 reconcileReboot"]
    REC --> CHK{"승인 실행 기록 + 새 boot_id + 대상 ABI·패키지 버전 일치?"}
    CHK -->|일치| B["booted 결과 기록 및 에이전트에 전달"]
    B --> H["에이전트: 목표 패치·건강 관찰 → 준비 파일 해시 재확인 → 새 GRUB 기본 항목 확정 · 확인 ID 보고"]
    H --> KEEP["cordon 유지 (운영자 확인 후 수동 kpctl host uncordon)"]
    CHK -->|"취소 · 만료 · 불일치"| CLR["에이전트: 자신이 설정한 일회성 GRUB 항목만 정리"]
```

- 컨트롤러는 `boot_id` 변경뿐 아니라 승인 기록·대상 ABI·패키지 버전 일치까지 확인한 뒤 `booted`를 기록합니다.
- [기본값 확정](../../internal/agent/boot_commit.go) 중 중단되면 기록과 실제 GRUB 값을 대조해 확정 전에는 이전 기본값을 복구하고 확정 후에는 준비 기록 정리를 마칩니다.
- 부팅 후에도 자동 `uncordon`하지 않으며, 취소·만료 시 에이전트가 자신이 설정한 일회성 GRUB 항목만 정리합니다.

구현: [controller/reboot.go](../../internal/controller/reboot.go), [agent/boot_target.go](../../internal/agent/boot_target.go). 검증: 로컬 `test/reboot_hook_test.py`, [agent/reboot_test.go](../../internal/agent/reboot_test.go).
