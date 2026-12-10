# 에이전트 설치와 관리망

[기능 목차](README.md)

<a id="f15"></a>
## F15. SSH 설치·제거·bootstrap

```mermaid
sequenceDiagram
    participant OP as 운영자 (kpctl install / bootstrap)
    participant H as 대상 호스트
    participant CT as 컨트롤러

    OP->>H: SSH 접속 및 Session.Preflight (Ubuntu·커널·연결·충돌 점검)
    OP->>H: 설치 묶음 전송 · 설정 작성 · 에이전트 서비스 배치
    H->>CT: 그룹 등록 토큰(enroll token)으로 최초 등록 요청
    CT-->>H: 초기 링·재부팅 정책 부여 + 전용 호스트 토큰 발급
    loop 정기 보고
        H->>CT: 전용 호스트 토큰으로 상태·보안 신호 보고
    end
    Note over H,CT: UEFI 서명 필요 + 미등록·대기 없음 + 정책 허용 시 MOK 예약 (자동 재부팅 안 함)
```

- `kpctl install`은 사전 점검(`-check`) 후 설치 묶음을 배치하고, `kpctl uninstall`은 에이전트 제거(패치 제거는 `-remove-patches` 명시 시)를 수행합니다.
- `kpctl bootstrap`은 등록 토큰이 포함된 스크립트·cloud-init을 생성하므로 파일 권한을 제한해야 합니다.
- `deploy/install-agent.sh --enroll-mok`는 해당 호스트에 `mok_auto_import=true`를 설정합니다(재부팅 미실행, [서명 운영](../operations/secure-boot.md)).

구현: [install.go](../../cmd/kpctl/install.go), [bootstrap.go](../../cmd/kpctl/bootstrap.go), [preflight.go](../../internal/remote/preflight.go), [agent_install.go](../../internal/remote/agent_install.go), [install-agent.sh](../../deploy/install-agent.sh). 검증: [e2e.sh](../../test/e2e.sh), [agent/signing_test.go](../../internal/agent/signing_test.go). 배포 순서는 [설치 목차](../install/README.md).

<a id="f16"></a>
## F16. 관리자 키, DHCP와 자동 등록

```mermaid
flowchart TD
    DHCP["dnsmasq 임대·예약 파일 (kpctl dhcp leases · reserve)"] --> TM["kpctl-autoenroll.timer (약 1분 주기)"]
    TM --> FLT["미등록·유효 임대 중 설치 대상 필터링"]
    KEYS["키 저장소 (/etc/kpctl/ssh/keys · kpctl ssh-key)"] --> PRB["pickLogin: 후보 키·계정 순차 SSH 점검"]
    FLT --> PRB
    PRB -->|"접속 성공"| INST["에이전트 자동 설치·등록 수행"]
    PRB -->|"키 없음 · 인증 실패"| WAIT["대기 상태 유지 (설치 완료로 처리 안 함)"]
```

- **SSH 키 저장소**(`/etc/kpctl/ssh/keys`, `KPCTL_SSH_KEY_DIR`): `kpctl ssh-key`로 관리하며 자동 설치는 접속 가능한 클라이언트 키·계정 조합을 순차 탐색합니다.
- **DHCP 관리**: `kpctl dhcp leases`·`reserve`·`unreserve`·`restart`로 dnsmasq 임대·예약을 관리합니다(자동 등록된 클라이언트는 자동 고정, 단일 컨트롤러 서비스 범위).

구현: [keystore.go](../../cmd/kpctl/keystore.go), [keystore_login.go](../../cmd/kpctl/keystore_login.go), [autoenroll_targets.go](../../cmd/kpctl/autoenroll_targets.go), [ssh_probe.go](../../cmd/kpctl/ssh_probe.go), [dhcp.go](../../internal/dhcp/dhcp.go), [cmd/kpctl/dhcp.go](../../cmd/kpctl/dhcp.go), [kpctl-autoenroll.timer](../../deploy/systemd/kpctl-autoenroll.timer). 검증: [autoenroll_test.go](../../cmd/kpctl/autoenroll_test.go), [dhcp_test.go](../../internal/dhcp/dhcp_test.go).
