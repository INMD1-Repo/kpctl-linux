# 배포를 판단하는 규칙

[목차](../README.md) · [구조](architecture.md)

## 핵심 안전 조건

| 조건 | 확인 내용 |
|---|---|
| 누적 보호 | 커널 활성 패치 전체를 하나의 atomic replace 모듈로 빌드·교체 |
| 단일 버전 카운터 | 컨트롤러가 정식/출시 전 버전을 부여하고 같은 채널의 미배포 이전 작업을 superseded 처리 |
| 링 승급 증거 | 이전 링의 목표·활성 모듈·전환·보고 신선도·관찰 시간 확인 (서명 제외 호스트는 분리) |
| 외부 패치 보호 | 타 공급자 활성·전환 패치 존재 시 다운로드·적용 거부 |
| 대상 고정 재부팅 | 현재 `boot_id` + 검증된 새 커널에 묶인 5분 일회 승인, 실행 직전 VM·잠금·파일 재확인 |
| 빌드 입력 일치 | LTS·GCC·공식 config·인증서·vermagic·CRC 유지, sandbox 오류 우회 금지 |

- **예외 조작**: `promote -force`와 호스트 즉시 업데이트는 관리자 판단 조작이며, 출시 전 누적본은 `--prerelease` 명시 동의와 VM 시험이 필수입니다.
- **수집·자동화 보류**: 정식 APT·Git 태그 불일치 시 개발 태그로 대체하지 않으며, 빌드·수집·호스트 오류·롤백 보류는 원인 해결 후 `kpctl auto clear`로 수동 해제합니다.
- **보안·재부팅 분리**: 보안 신호 미확인 시 서명 필요로 보수 판정합니다. MOK 예약은 재부팅하지 않으며, 자동 커널 점프는 `auto_prepare_kernel` + `auto_jump_kernel_hosts` 허용 목록과 cordon 조건을 모두 요구합니다.

근거: [jobs.go](../../internal/controller/jobs.go), [auto.go](../../internal/controller/auto.go), [rollout.go](../../internal/controller/rollout.go), [rollout_eligibility.go](../../internal/controller/rollout_eligibility.go), [model/signing.go](../../internal/model/signing.go), [agent/kpatch.go](../../internal/agent/kpatch.go), [reboot.go](../../internal/controller/reboot.go), [kernel_jump.go](../../internal/controller/kernel_jump.go).
