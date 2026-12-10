# 승인용 VM 시험 운영

<a id="test-vm"></a>

`test_vm.enabled=true`이면 일반·자동 승인 모두 운영에 제공할 **동일 서명 사본**의 VM 통과가 필요합니다(출시 전 승인은 필수).

<a id="guests"></a>

## 게스트 준비와 모드

대상 `uname -r`와 일치하고 SSH 키 로그인·비대화식 sudo·`kpatch`가 준비된 깨끗한 게스트(외부 라이브패치·에이전트 자동 적용 없음)를 사용합니다.

| 모드 | 실제 부팅 검증 조건 |
| --- | --- |
| `sb_on` | UEFI·Secure Boot on + lockdown(`integrity`/`confidentiality`) 또는 `sig_enforce=on`, 운영 공개 DER 등록 |
| `sb_off` | UEFI·Secure Boot off |
| `bios` | BIOS·Secure Boot off |

- `modes="auto"`는 해당 커널 호스트 보고에서 필요한 모드를 합칩니다(정보 부족·호스트 없음 시 3모드 전체).
- **고정 VM**([예제](../../configs/testvm.example.json)): 모드별 잠금으로 직렬 실행하고 시험 후 모듈·임시 파일을 정리합니다.
- **일회용 QEMU**([예제](../../configs/testvm-qemu.example.json)): 원본 디스크·OVMF VARS의 overlay 사본으로 실행 후 삭제합니다(`allow_tcg=false` 기본, `images`에는 실제 존재하는 파일만 등록).

<a id="evidence"></a>

## 승인과 검사 단계

```sh
sudo kpctl log 12
sudo kpctl approve 12
sudo kpctl jobs
```

| 단계 | 통과 조건 |
| --- | --- |
| `boot` | 정확한 커널·펌웨어·보안 상태 |
| `negative_signature` | `sb_on`에서 서명 전 원본 로드 거부·미잔류 |
| `load_previous` | 이전 배포본이 있으면 같은 키 사본 활성·전환 완료 (없으면 `skipped`) |
| `load_new` · `replace` | 새 사본 활성·전환 완료, 이전본 비활성·제거 |
| `smoke` | `smoke_cmd` 종료 코드 0 (미설정 시 `skipped`) |
| `rollback` | 이전 사본 복원·새 사본 비활성 |
| `cleanup` · `kernel_log` | 정리 완료, `boot_id` 불변, 시험 후 새 Oops/BUG/WARNING/livepatch 오류 없음 |

- 같은 키의 이전 사본이 없으면 [키 교체 절차](secure-boot.md#key-rotation)의 원본 pin 기반 비공개 재서명이 필요합니다.

<a id="recovery"></a>

## 실패·재시작 복구

- 로그 경로: `data_dir/testlogs/kpctl-test-<작업>-<모드>-<키>.*`.
- 일회용 VM은 실패·타임아웃·컨트롤러 재시작 시에도 잔류 VM을 정리합니다.
- 고정 VM 정리에 실패하면 수동 복구 전까지 재사용하지 마세요.

근거: [config.go](../../internal/testvm/config.go), [guest.go](../../internal/testvm/guest.go), [kernel_log.go](../../internal/testvm/kernel_log.go), [controller/testvm.go](../../internal/controller/testvm.go), [create.sh](../../deploy/testvm/qemu/create.sh), [F22](../features/test-vm.md#f22).
