# 승인 전에 실행하는 VM 검사

[기능 목차](README.md) · [서명 자격](signing.md#f21)

<a id="f22"></a>
## F22. 실제 산출물의 부팅·거부·교체·롤백 검증

```mermaid
flowchart TD
    S["승인 대상 실제 서명 사본 (키별)"] --> M["모드 선택 (auto: fleet 기준 sb_on · sb_off · bios)"]
    M --> VM["고정 VM 직렬화 또는 일회용 VM 생성 + 기준 boot_id·dmesg 캡처"]
    VM --> S1["1. boot: 커널·펌웨어·SB·lockdown·sig_enforce 확인"]
    S1 --> S2{"2. negative_signature (sb_on 전용)"}
    S2 -->|"미서명 원본 로드 거부 확인"| S3["3. load_previous (이전 사본 활성·전환 확인, 없으면 skipped)"]
    S2 -->|"원본 로드 허용됨"| FAIL["즉시 unload 후 서명 강제 실패"]
    S3 --> S4["4. load_new: 새 모듈 enabled=1, transition=0"]
    S4 --> S5["5. replace: 이전 모듈 제거·비활성 확인"]
    S5 --> S6["6. smoke: smoke_cmd 종료 코드 0 확인"]
    S6 --> S7["7. rollback: 이전 모듈 복원·새 모듈 제거 확인"]
    S7 --> S8["8. cleanup: 시험 모듈·작업 디렉터리 정리 (EXIT trap + 후속 SSH 정리)"]
    S8 --> S9["9. kernel_log: dmesg prefix 연속성 + 새 Oops/BUG/WARNING 없음 확인"]
    S9 -->|통과| OK["작업에 키·모드별 SHA256 및 단계 증거 기록"]
    S9 -->|실패·초과| ERR["승인 차단 (미정리 고정 VM은 수동 복구 표시)"]
```

- `test_vm.enabled` 기본 `false`. 활성화 시 배포할 **동일 서명 바이트**를 키·모드별로 시험해 SHA256과 단계 증거를 기록합니다.
- **모드·게스트**: `fixed`(고정 VM) 또는 `images`(일회용 VM)를 커널·모드별로 지정합니다. 고정 VM 게스트는 `kpctl testvm setup`이 지정한 SSH 접속으로 준비·확인하고 `test_vm.fixed` 조각을 출력하며, 설정 반영은 운영자가 수동으로 합니다([운영](../operations/test-vm.md#ssh-setup)). `modes="auto"`는 fleet 보고를 바탕으로 선택하며 정보 부족 시 3모드 전체를 요구합니다.
- **`sb_on` 검증**: Secure Boot on + `lockdown(integrity|confidentiality)` 또는 `sig_enforce=on`이 필수이며, `negative_sig_test`(기본 `true`)는 서명 전 원본 로드 거부를 확인합니다.
- **로그·정리**: 기준 `boot_id`·`dmesg` prefix 연속성과 새 커널 오류 없음(일회용 serial console panic 포함)을 검사합니다. 실패·타임아웃에도 EXIT trap과 후속 SSH 정리로 제공된 시험 모듈만 제거하며, 미정리 고정 VM은 수동 복구 상태로 표시합니다.

<!-- config-example: testvm -->
```json
{
  "enabled": false,
  "modes": "auto",
  "negative_sig_test": true,
  "smoke_cmd": ["/usr/bin/true"],
  "test_timeout": "5m"
}
```

전체 설정 형태는 [고정 VM](../../configs/testvm.example.json) · [일회용 QEMU](../../configs/testvm-qemu.example.json) 예제를 참고하세요.

구현: [run.go](../../internal/testvm/run.go), [testvm_guest.go](../../internal/remote/testvm_guest.go), [cmd testvm.go](../../cmd/kpctl/testvm.go), [guest.go](../../internal/testvm/guest.go), [kernel_log.go](../../internal/testvm/kernel_log.go), [config_validate.go](../../internal/testvm/config_validate.go), [config.go](../../internal/testvm/config.go), [controller/testvm.go](../../internal/controller/testvm.go), [model/testvm.go](../../internal/model/testvm.go). 검증: [security_test.go](../../internal/testvm/security_test.go), [testvm_guest_test.go](../../internal/remote/testvm_guest_test.go), [cmd testvm_test.go](../../cmd/kpctl/testvm_test.go), [fixed_test.go](../../internal/testvm/fixed_test.go), [manager_test.go](../../internal/testvm/manager_test.go), [testvm_test.go](../../internal/controller/testvm_test.go), [qemu_scripts_test.py](../../test/qemu_scripts_test.py).
