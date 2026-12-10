# 파일과 상태 위치

[목차](../README.md)

기본 설정·설치 스크립트 기준 경로입니다.

| 구성 요소 | 경로 | 용도 |
|---|---|---|
| 컨트롤러 | `/etc/kpctl/controller.json`, `kpctl.env` | 프로그램 설정, CLI 환경 기본값 |
| 컨트롤러 | `/etc/kpctl/tls/`, `/etc/kpctl/tokens/` | 사설 CA·TLS 인증서, 관리자·빌더·등록 토큰 |
| 컨트롤러 | `/var/lib/kpctl/state.json`, `settings.json` | 운영 상태·인증서 pin·MOK 원문 비밀번호(0600), 웹 운영 설정 |
| 컨트롤러 | `/var/lib/kpctl/{patches,artifacts,logs,testlogs,audit.log}` | 패치 본문, 원본(`.unsigned-*`)·키별 사본, 빌드/VM/감사 로그 |
| 빌더 | `/etc/kpctl/builder.json`, `/var/lib/kpctl-builder/` | 빌더 설정, 작업 공간·시험 실패·출시 전·CNA 캐시 |
| 빌더 | `/srv/ubuntu-<series>`, `/usr/lib/debug/boot/` | 커널 Git 소스, 대상 `vmlinux` 입력 |
| 에이전트 | `/etc/kpctl/agent.json`, `ca.crt`, `reboot-hook.sh`, `mirrors.list` | 접속 설정·CA, 재부팅 훅, 미러 순서([mirrors.list](../../deploy/mirrors.list)) |
| 에이전트 | `/var/lib/kpctl-agent/{state.json,modules/}`, `/var/lib/kpatch/` | 호스트 상태(0600, MOK 비밀번호 미저장)·다운로드 모듈, 부팅용 설치본 |

- 서명 개인키·DER 위치는 `signing.keys`가 지정하며 API로 노출하지 않습니다.
- 백업 시 `state.json`과 `artifacts`(`.unsigned-*` 포함)·원본 pin을 반드시 같은 시점으로 보존하세요.

근거: [state_store.go](../../internal/controller/state_store.go), [server.go](../../internal/controller/server.go), [signing_artifacts.go](../../internal/controller/signing_artifacts.go), [signing_mok.go](../../internal/controller/signing_mok.go), [agent/state.go](../../internal/agent/state.go).
