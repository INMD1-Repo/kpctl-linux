# 대상 에이전트 설치

[설치 순서](README.md)

에이전트는 컨트롤러로 단방향 HTTPS 보고만 수행하며 수신 포트를 열지 않습니다(모듈·부팅 설정을 위해 root로 실행).

## SSH 설치 (권장)

```sh
sudo kpctl install                           # 질문형
sudo kpctl install -check -group canary node-01
sudo kpctl install -group canary node-01
sudo kpctl hosts
```

- `-group`은 컨트롤러 등록 토큰의 링·재부팅 정책을 선택합니다. SSH 키 관리는 `kpctl ssh-key list` / `kpctl ssh-key add`.
- Debian 사전 점검은 `apt-get update` 실패 시 중단합니다. 미지원 OS는 `-force`로도 설치할 수 없습니다. 상세 증상은 [설치·커널 준비 문제 해결](../operations/install-troubleshooting.md).

| 구분 | 주요 점검 항목 | 대응 |
|---|---|---|
| 차단 | 컨테이너, 비-systemd, `CONFIG_LIVEPATCH` 없음, `/lib/modules` 없음, `/var` 500MB 미만, 인프라 서버 | VM·물리 livepatch 커널 대상 선택·공간 확보 |
| 경고 | HWE·파생 커널, Secure Boot/lockdown, 외부 라이브패치 활성, GRUB·ext 외 `/boot`, `/boot` 300MB 미만, 시계 5분 초과 오차 | GA 전환·MOK 등록·재부팅·`/boot` 정리·NTP 동기화 |
| 자동 | 공식 저장소만 차단, dpkg 중단, python3 없음 | 한국 미러 전환([미러 목록](../operations/install-troubleshooting.md#mirrors))·`dpkg --configure -a`·python3 설치 |

## 로컬 설치

```sh
cd dist/agent
sudo ./install-agent.sh https://ctl.mgmt.example.test:8443 @/secure/enroll-canary.token /secure/ca.crt
```

- `@파일`은 토큰이 프로세스 인자에 노출되지 않게 읽습니다. 재실행 시 등록·적용 패치·재부팅 훅은 유지되고 `agent.json`은 재생성됩니다.
- **기계 식별자 보호**: `/etc/machine-id` 기반 HMAC-SHA256으로 동일 호스트명 재등록을 검증합니다. 값이 다르면 HTTP 409로 거부하므로 실제 서버 교체 시 `kpctl host delete <호스트>` 후 설치하세요.
- **MOK 자동 예약**: 서명이 필요한 UEFI 호스트는 기본으로 MOK 등록을 예약합니다(재부팅 미실행, 호스트별 수동 전환은 `mok_auto_import: false`, [Secure Boot 절차](../operations/secure-boot.md)).

## 직접 설정 예시

<!-- config-example: agent -->
```json
{
  "controller_url": "https://ctl.mgmt.example.test:8443",
  "enroll_token": "replace-with-canary-token-0123456789",
  "ca_file": "/etc/kpctl/ca.crt",
  "state_dir": "/var/lib/kpctl-agent",
  "interval_seconds": 60,
  "reboot_hook": "/etc/kpctl/reboot-hook.sh"
}
```

- 기본 보고 간격은 60초이며 동일 버전 적용 실패 시 10분 백오프가 적용됩니다.
- 제거(`kpctl uninstall`)는 기본으로 적용 중인 라이브패치를 유지합니다(제거 포함 시 `-remove-patches`).

근거: [install-agent.sh](../../deploy/install-agent.sh), [uninstall-agent.sh](../../deploy/uninstall-agent.sh), [config.go](../../internal/agent/config.go), [agent.go](../../internal/agent/agent.go), [patch.go](../../internal/agent/patch.go), [reboot.go](../../internal/agent/reboot.go), [preflight.go](../../internal/remote/preflight.go), [agent_install.go](../../internal/remote/agent_install.go).
