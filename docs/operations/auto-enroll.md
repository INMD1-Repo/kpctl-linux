# 클라이언트 자동 등록

<a id="auto-enroll"></a>

`kpctl autoenroll`은 관리망 DHCP 동적 임대와 `/etc/kpctl/autoenroll-hosts`의 미등록 호스트 중 클라이언트 SSH 키로 접속 가능한 대상에 에이전트를 자동 설치합니다(`kpctl-autoenroll.timer` 기본 1분 주기).

```sh
echo 192.0.2.21 | sudo tee -a /etc/kpctl/autoenroll-hosts   # DHCP 없이 대상 추가
sudo kpctl dhcp leases
sudo kpctl autoenroll -dry-run
sudo systemctl status kpctl-autoenroll.timer
sudo journalctl -u kpctl-autoenroll.service --since today
```

- **DHCP 자동 고정**: 관리망 DHCP로 등록한 클라이언트는 매 실행 끝에 현재 IP로 무기한 고정(`MAC,IP,이름,infinite`, 해제는 `kpctl dhcp unreserve`)합니다.
- 등록 완료 대상은 `enrolled`에 기록해 재접속을 생략합니다. `kpctl host delete`로 삭제한 호스트를 영구 제외하려면 `/etc/kpctl/autoenroll-ignore`(IP·MAC·이름, 줄당 하나)에 적습니다.
- `-dry-run`은 SSH 로그인만 확인하고 설치하지 않습니다. 컨트롤러 상태 조회 실패 시 즉시 중단합니다.

<a id="access"></a>

## SSH 키와 제외 규칙

- 클라이언트 키(`-k` 또는 `kpctl ssh-key add`)만 사용합니다. 빌더 전용 키(`-b` 또는 `-role builder`)와 시험 VM 전용 키(`-role test`)는 사용하지 않아 빌더 서버·시험 VM에 에이전트가 잘못 설치되지 않습니다.
- `/etc/kpctl/controller.json`·`builder.json`이 있는 서버와 `kpctl testvm setup`으로 준비한 시험 VM(`/etc/kpctl/testvm-guest`)은 자동 제외됩니다([시험 VM은 수동 전용](test-vm.md#ssh-setup)). 바뀐 SSH 호스트 키는 자동 수락하지 않습니다.

```sh
sudo kpctl ssh-key list
sudo kpctl ssh-key copy node-01                          # 기존 호스트 키 등록
sudo kpctl ssh-key show -cloud-init > kpctl-client.yaml  # 새 VM user-data (토큰 없음)
```

<a id="groups"></a>

## 그룹 배정과 수동 제어

- 기본으로 커널별 첫 호스트를 `canary`, 나머지를 `server` 그룹에 순차 배정합니다.
- 일시 중단·수동 설치:
  ```sh
  sudo systemctl disable --now kpctl-autoenroll.timer
  sudo kpctl install -check -group canary node-01
  sudo kpctl install -group canary node-01
  sudo systemctl enable --now kpctl-autoenroll.timer
  ```
- SSH가 없는 VM은 [에이전트 설치](../install/agent.md)의 bootstrap/cloud-init을 사용하세요. MOK 자동 예약은 [Secure Boot 운영](secure-boot.md#mok-enrollment)을 따릅니다.

근거: [autoenroll.go](../../cmd/kpctl/autoenroll.go), [autoenroll_dhcp.go](../../cmd/kpctl/autoenroll_dhcp.go), [kpctl-autoenroll.timer](../../deploy/systemd/kpctl-autoenroll.timer), [install-agent.sh](../../deploy/install-agent.sh).
