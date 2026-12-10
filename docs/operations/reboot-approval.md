# 디스크 커널 준비와 재부팅 승인

<a id="reboot-approval"></a>

커널 준비(`kpctl-prepare-kernel`)는 재부팅을 실행하지 않습니다. 실제 재부팅에는 검증된 새 GA 대상, `drain` 정책, `cordon`, 최근 120초 내 정상 보고·VM 0대 확인, 현재 `boot_id`에 묶인 5분짜리 일회 승인이 필요합니다.

<a id="prepare"></a>

## 새 GA 커널 준비

패치 대상 호스트에서 직접 실행하거나 컨트롤러에서 요청합니다.

```sh
sudo kpctl-prepare-kernel
```

- 지원 Ubuntu GA generic 커널만 처리하며 서명된 공식 APT 색인에서 더 새로운 ABI를 선택합니다.
- 비커널 패키지 변경·기존 패키지 제거·미설정 dpkg·`/boot` 256MB 미만·비-ext2/3/4(LVM·RAID) 환경은 중단합니다.
- 완료 시 `/var/lib/kpctl-agent/boot-target.json`에 대상 버전·GRUB 항목·파일 SHA256을 저장하며 에이전트가 소유자·해시를 재검증해 보고합니다.

## 드레인과 일회 승인

```sh
sudo kpctl host set node-01 -policy drain
sudo kpctl host cordon node-01
sudo kpctl hosts
sudo kpctl host reboot node-01 -kernel 6.8.0-86-generic
sudo kpctl host cancel-reboot node-01   # claim 전 취소
```

- 컨트롤러와 에이전트 양쪽에서 VM 0대, APT/준비 잠금 없음, 파일 SHA, `boot_id`, `next_entry` 없음을 재확인하고 `/api/agent/reboot/claim` 통과 뒤에만 `grub-reboot`과 재부팅 훅을 실행합니다.
- 재부팅 후 새 `boot_id`·커널 ABI·패키지 버전이 일치해야 새 기본 부팅을 확정하며, 운영자가 확인 후 수동으로 `uncordon`합니다.

<a id="web-jump"></a>

### 웹·CLI 커널 점프 요청

- **1단계 준비 요청**: `sudo kpctl host prepare-kernel node-01` 또는 웹 **새 커널 준비 → `<커널>`**(최신 공식 GA ABI가 더 새롭고 `drain` 정책이며 준비 기록이 없을 때 표시). 실패 시 6시간 뒤 재시도하며 **원인 해결 후 다시 준비**로 즉시 재시도할 수 있습니다([오류 해결](install-troubleshooting.md#prepare)).
- **2단계 점프 실행**: 준비 완료 + `drain` + VM 0대 + 2분 내 정상 보고 시 웹 **커널 점프 → `<커널>`** 버튼으로 cordon과 일회 재부팅 승인을 함께 요청합니다(승인 실패 시 cordon은 유지).

<a id="automatic-jump"></a>

## 선택적 자동 준비·자동 점프

- `auto_prepare_kernel`(기본 `false`): 지원 범위 밖 호스트의 공식 GA 준비만 요청합니다(자동 재부팅 안 함).
- `auto_jump_kernel_hosts`: **정확한 등록 ID**로 명시하고 이미 `cordon`된 전용 호스트만 순차 자동 점프합니다(자체 cordon/uncordon 안 함, 실패한 동일 부팅·패키지 자동 재시도 안 함).
- MOK 콘솔 승인이 필요한 유지보수는 무인 자동 점프 대신 [Secure Boot 절차](secure-boot.md#mok-enrollment)와 함께 계획하세요.

근거: [kpctl-prepare-kernel.py](../../deploy/kpctl-prepare-kernel.py), [reboot.go](../../internal/controller/reboot.go), [kernel_jump.go](../../internal/controller/kernel_jump.go), [agent/reboot.go](../../internal/agent/reboot.go), [reboot-hook.example.sh](../../configs/reboot-hook.example.sh).
