# 관리망 DHCP·DNS와 자동 등록

[설치 순서](README.md)

`setup-controller.sh -N <NIC>`는 해당 NIC에서만 DHCP(기본 임대 24시간, 기본 경로 미배포)와 관리망 전용 DNS를 제공하도록 `dnsmasq`를 구성합니다(NIC 고정 IP 사전 설정 필요, 단일 컨트롤러 서비스 범위).

| 옵션 | 기본 계산값 |
|---|---|
| `-i` 컨트롤러 IP | NIC의 IPv4 주소 |
| `-r` 동적 범위 | /24의 `.100`~`.250` (충돌 시 `.20`~`.99`; 좁은 망은 직접 지정) |
| `-d` 도메인 / `-n` 이름 | `mgmt.internal` / `ctl.<도메인>` |

```sh
sudo ./setup-controller.sh -N eno2 -D     # 계산 결과만 확인
sudo ./setup-controller.sh -N eno2
```

호스트 DNS 설정은 [netplan 예시](../../configs/host-mgmt-netplan.example.yaml)를 참고하세요.

## 임대·예약·자동 등록

```sh
sudo kpctl dhcp leases
sudo kpctl autoenroll -dry-run
sudo kpctl dhcp reserve node-01           # 무기한 고정 예약
sudo kpctl dhcp restart                   # 설정 검증 통과 후 재시작
sudo kpctl ssh-key show -cloud-init > kpctl-client.yaml   # 새 VM용 공개키 user-data (토큰 없음)
```

- `-N` 또는 클라이언트 키(`-k`) 설치 시 `kpctl-autoenroll.timer`가 활성화되어 동적 임대(또는 `/etc/kpctl/autoenroll-hosts`)의 미등록 호스트 중 클라이언트 SSH 키로 접속되는 대상에 에이전트를 자동 설치하고 IP를 무기한 고정합니다(빌더 키 미사용, 제외 목록 `/etc/kpctl/autoenroll-ignore`).

근거: [setup-controller.sh](../../deploy/setup-controller.sh), [dhcp.go](../../internal/dhcp/dhcp.go), [dhcp_service.go](../../cmd/kpctl/dhcp_service.go), [autoenroll_targets.go](../../cmd/kpctl/autoenroll_targets.go), [ssh_probe.go](../../cmd/kpctl/ssh_probe.go).
