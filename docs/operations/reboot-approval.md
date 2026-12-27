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

<a id="device-roles"></a>

## 여러 NIC와 패스스루 장치 설정

컨트롤러와 에이전트를 함께 갱신하고 새 장치 보고를 기다리세요. 웹 **호스트 → 해당 서버 → NIC·PCI 설정**에서 인터페이스명, PCI 주소와 드라이버를 확인하고 주소마다 용도를 선택한 뒤 **용도 저장**을 누릅니다. 같은 PCI 기능에 속하는 인터페이스는 함께 표시합니다. 설정은 호스트 등록 ID와 PCI 주소에 연결됩니다. 재등록·카드 교체·슬롯 변경 후 다시 확인하세요.

| 관찰한 구성 | 웹 선택 | 점프 전 할 일 |
|---|---|---|
| 호스트 브리지에 연결된 Ethernet 두 개 | 두 주소 모두 **호스트 · 브리지** | 이동 후보이면 외부 스케줄러로 VM을 옮기고 목적지 인수와 출발지 0대를 확인합니다. |
| 관리용 NIC와 VM 전용 10G PF 또는 GPU | 관리용은 **호스트 · 브리지**, 전용 장치는 **VM 패스스루** | 수동 드레인으로 유지합니다. 작업 종료 또는 HA 인계 후 한 대씩 승인합니다. |
| 100G·400G IB 또는 RoCE와 GPU 혼합 | HCA는 **InfiniBand · RDMA**, 할당 GPU는 **VM 패스스루** | QP와 기기 사용 작업을 종료·인계하고 장치 반환을 확인합니다. |

미지정·사라진 장치, VFIO 바인딩, RDMA, 드라이버·포트·목록 미확인은 모두 자동 점프를 막습니다. **호스트 · 브리지** 선택으로 이 제한을 해제할 수 없습니다. 사라진 주소는 확인란을 선택해야 삭제됩니다. 재부팅 승인 중에는 설정을 잠급니다. 이 기능은 드라이버나 VM 배치를 바꾸지 않습니다. 베어메탈 작업, 컨테이너와 호스트 GPU 사용은 별도 스케줄러에서 확인하세요.

## 드레인과 일회 승인

```sh
sudo kpctl host set node-01 -policy drain
sudo kpctl host cordon node-01
sudo kpctl hosts
sudo kpctl host reboot node-01 -kernel 6.8.0-86-generic
sudo kpctl host cancel-reboot node-01   # claim 전 취소
```

- 컨트롤러와 에이전트 양쪽에서 VM 0대, APT/준비 잠금 없음, 파일 SHA, `boot_id`, `next_entry` 없음을 재확인하고 `/api/agent/reboot/claim` 통과 뒤에만 `grub-reboot`과 재부팅 훅을 실행합니다.
- 재부팅 후 컨트롤러의 `booted`는 실행 대상 일치 신호입니다. 에이전트는 같은 승인·새 부팅·목표에서 오류, taint, 전환과 목표 적용을 점검하고 1분 이상 간격을 둔 정상 관찰 후에만 GRUB 기본값을 확정합니다. 확정 ID와 실제 업무 건강을 확인한 뒤 수동으로 `uncordon`합니다.
- 정지한 호스트에는 외부 감시 장치나 BMC 리셋이 필요합니다. 이전 기본값과 일회 선택 소비를 검증하고 콘솔 복구 수단을 확보하세요. 조건 실패 시 자동으로 전원을 다시 켜지 않습니다.

<a id="web-jump"></a>

### 웹·CLI 커널 점프 요청

- **1단계 준비 요청**: `sudo kpctl host prepare-kernel node-01` 또는 웹 **새 커널 준비 → `<커널>`**(최신 공식 GA ABI가 더 새롭고 `drain` 정책이며 준비 기록이 없을 때 표시). 실패 시 6시간 뒤 재시도하며 **원인 해결 후 다시 준비**로 즉시 재시도할 수 있습니다([오류 해결](install-troubleshooting.md#prepare)).
- **2단계 점프 실행**: 준비 완료 + `drain` + VM 0대 + 2분 내 정상 보고 시 웹 **커널 점프 → `<커널>`** 버튼으로 cordon과 일회 재부팅 승인을 함께 요청합니다(승인 실패 시 cordon은 유지).

<a id="automatic-jump"></a>

## 선택적 자동 준비·자동 점프

- `auto_prepare_kernel`(기본 `false`): 지원 범위 밖 호스트의 공식 GA 준비만 요청합니다(자동 재부팅 안 함).
- 위 장치 설정에서 **이동 후보**를 확인한 뒤 `auto_jump_kernel_hosts`에 **정확한 등록 ID**를 명시합니다. 컨트롤러는 이미 `cordon`된 전용 호스트만 순차 자동 점프합니다(자체 cordon/uncordon 안 함, 실패한 동일 부팅·패키지 자동 재시도 안 함).
- MOK 콘솔 승인이 필요한 유지보수는 무인 자동 점프 대신 [Secure Boot 절차](secure-boot.md#mok-enrollment)와 함께 계획하세요.

근거: [kpctl-prepare-kernel.py](../../deploy/kpctl-prepare-kernel.py), [reboot.go](../../internal/controller/reboot.go), [kernel_jump.go](../../internal/controller/kernel_jump.go), [agent/reboot.go](../../internal/agent/reboot.go), [reboot-hook.example.sh](../../configs/reboot-hook.example.sh).

## 부팅 사본과 격리 복구

Ubuntu 기존 호스트에는 새 설치 묶음으로 에이전트 설치를 다시 실행합니다. 바이너리만 바꾸면 이전 서비스의 일괄 적재가 남습니다. 설치 전 사용자 설정을 백업하고 처리 중인 승인을 정리하세요. 설치 후 다음 두 명령으로 실제 서비스와 마지막 적재 로그를 확인합니다.

```sh
systemctl cat kpatch.service
journalctl -b -u kpatch.service -u kpctl-agent.service --no-pager
```

- `90-kpctl.conf`가 `ExecStart`를 `/usr/local/bin/kpctl-agent -load-cached`로 바꾸고 libvirt 관련 서비스보다 먼저 실행합니다. 성공 의존성을 보장하지 않으므로 보호가 필수인 환경은 별도 배치 차단을 유지하세요. 설치가 중단되면 `kpctl-disabled`가 남습니다. 충돌하는 서비스 설정이나 등록 오류를 해결하고 설치를 다시 완료하세요.
- 컨트롤러 동기화 후에만 커널별로 기록된 한 사본을 복구합니다. 적재 전 SHA256과 부팅 ID를 기록하며, 같은 부팅의 에이전트가 2분 이상 활성·전환 완료를 관찰해야 기록을 지웁니다. 관찰 중에는 계획된 재부팅을 보류합니다. 반복적인 `-once` 실행은 연속 관찰을 충족하지 않습니다.
- 관찰 중 중단되면 다음 부팅에서 같은 SHA를 차단합니다. 긴급 진단 시 커널 명령행에 `kpatch.enable=0`을 사용하세요. 에이전트 제거 후에도 격리 기록과 서비스 차단 표식을 유지합니다. 상태 파일에는 인증 정보가 있으므로 내용을 그대로 공유하거나 임의로 지우지 마세요.
- 격리된 사본은 우선 안전한 버전으로 롤백합니다. 정전 등 별개 원인이 확인된 경우에만 아래와 같이 로그에서 확인한 SHA 한 건을 해제합니다. 해제 자체는 적재하지 않으며 에이전트 재시작 후 컨트롤러가 여전히 해당 사본을 지시하면 다시 적재할 수 있습니다.

```sh
sudo systemctl stop kpctl-agent.service
sudo /usr/local/bin/kpctl-agent -clear-quarantine "$REVIEWED_SHA256"
sudo systemctl start kpctl-agent.service
```
