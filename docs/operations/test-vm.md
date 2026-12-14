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
- **고정 VM**([예제](../../configs/testvm.example.json)): 모드별 잠금으로 직렬 실행하고 시험 후 모듈·임시 파일을 정리합니다. 게스트 준비는 [`kpctl testvm setup`](#ssh-setup)으로 SSH 접속해 할 수 있습니다.
- **일회용 QEMU**([예제](../../configs/testvm-qemu.example.json)): 원본 디스크·OVMF VARS의 overlay 사본으로 실행 후 삭제합니다(`allow_tcg=false` 기본, `images`에는 실제 존재하는 파일만 등록).

<a id="ssh-setup"></a>

## SSH로 고정 VM 준비 (수동 전용)

시험할 커널로 부팅한 깨끗한 게스트에 운영자가 지정한 SSH 접속으로 들어가 준비합니다. **시험 VM 설정은 수동으로만** 합니다.

```sh
sudo kpctl testvm setup -check -ssh-user admin 192.0.2.31          # 점검만 (게스트·로컬 키 무변경)
sudo kpctl testvm setup -mode sb_on -ssh-user admin 192.0.2.31     # 준비 + 컨트롤러 접속으로 재확인
```

| 단계 | 동작 |
| --- | --- |
| 점검 | root 또는 NOPASSWD sudo, VM(컨테이너 아님), `CONFIG_LIVEPATCH`, `/lib/modules/<커널>`, 에이전트·컨트롤러·빌더 아님, 올라간 라이브패치 없음. 문제가 있으면 게스트를 바꾸지 않음 |
| 준비 | 시험 계정(`-test-user`, 기본 `ubuntu`) 생성, `-test-key`의 공개키를 `restrict`(`-from` 시 `from=`)로 등록, NOPASSWD sudo(`/etc/sudoers.d/kpctl-testvm-<계정>`), `kpatch`·`mokutil`(EFI)·`sudo` 설치(저장소에 없으면 묶음 `kpatch`), Canonical Livepatch 끄기, 커널 패키지 hold, `/etc/kpctl/testvm-guest` 표시 |
| 확인 | 컨트롤러와 같은 접속(시험 계정 + `-test-key`, `-ssh-opt` 없이 직접)으로 커널·펌웨어·Secure Boot·서명 강제(`-mode`, 생략 시 게스트 값)와 `sudo -n kpatch` 확인 |

- 게스트 관리자 접속은 지정한 `-ssh-user`·`-ssh-key` 다음으로 시험 VM 전용 저장 키(`kpctl ssh-key add -role test`)를 시도합니다. 이 키는 에이전트 설치·자동 등록·빌더 설치에는 쓰지 않습니다.
- `-test-key`(기본 `/etc/kpctl/testvm/id_ed25519`)가 없으면 만들고, `kpctl` 계정이 있으면 컨트롤러가 읽도록 그 계정 소유로 둡니다.
- **컨트롤러 설정은 바꾸지 않습니다.** 마지막에 출력되는 `test_vm` 조각(`ssh_user`·`ssh_key`·`fixed`)을 `controller.json`에 직접 합치고, 필요하면 `enabled`도 직접 켠 뒤 컨트롤러를 재시작하세요.
- 게스트 한 대씩만 지정합니다(`-hosts-file`·`-from-dhcp`·질문형 없음). `testvm-guest` 표시가 있는 게스트는 `kpctl install`·`install-builder`·[자동 등록](auto-enroll.md)이 설치하지 않고 건너뜁니다.
- 배포판 트랙 커널은 부팅 확인에 게스트의 `/usr/local/bin/kpctl-agent -identify`가 필요하므로 바이너리를 직접 두고(`-kernel` 지정) 실행하세요.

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

근거: [testvm.go](../../cmd/kpctl/testvm.go), [testvm_guest.go](../../internal/remote/testvm_guest.go), [config.go](../../internal/testvm/config.go), [guest.go](../../internal/testvm/guest.go), [kernel_log.go](../../internal/testvm/kernel_log.go), [controller/testvm.go](../../internal/controller/testvm.go), [create.sh](../../deploy/testvm/qemu/create.sh), [F22](../features/test-vm.md#f22).
