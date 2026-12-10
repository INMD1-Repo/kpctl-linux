# 증상별 확인 순서

[목차](../README.md) · [파일 위치](files.md) · [설치·커널 준비 문제 해결](../operations/install-troubleshooting.md)

## 시작 실패·재시작 후 연결 거부

- **설정 거부**: 알 수 없는 키, `signing`·`sign_command` 동시 사용, `active` 키 수 오류, DER 읽기 실패·같은 키 ID의 DER 변경은 로더가 차단합니다. `journalctl -u kpctl-controller`와 [controller.example.json](../../configs/controller.example.json)을 대조하세요.
- **재시작 후 연결 거부**: 컨트롤러에서 `kpctl status`로 비활성 유닛을 먼저 확인합니다. cloud-init·DNS·DHCP 문제는 [전체 재시작 후 연결 안 될 때](../operations/install-troubleshooting.md#after-reboot)를 참고하세요.

## 호스트가 패치를 받지 않음 (`kpctl hosts`)

| 표시·오류 | 확인·조치 |
|---|---|
| `blocked_mok_missing` / MOK pending | [MOK 예약·콘솔 승인](../operations/secure-boot.md#mok-enrollment) 완료 후 다음 보고 확인 (웹 **MOK 등록 관리** 또는 `kpctl hosts mok-password`) |
| 등록 상태 미확인 (`unknown`) | `mokutil`·EFI·구 에이전트 확인 (`unknown`을 등록 완료·서명 불필요로 취급 안 함) |
| `blocked_artifact` | 등록 키의 검증된 서명본 없음 → 새 누적 빌드·승인 |
| HWE 미지원 / 외부 라이브패치 활성 | 공식 GA 커널 전환 또는 재부팅으로 외부 모듈 제거 |

> 제외(`blocked`)는 기존 보호를 유지합니다. v0 롤백은 보호를 제거하므로 동일시하지 마세요.

## 빌드·승인·자동 배포·재부팅이 멈춤

- **빌드 실패**: `kpctl log`·빌더 로그에서 GCC·config·디버그 입력·심볼 CRC를 확인합니다(입력을 자동 제외하거나 ABI 검사를 완화하지 않음).
- **VM 시험 실패**: `testlogs`에서 이미지 설정 오류(서명 강제 미동작)와 모듈 결함을 구분하고, 정리 실패 고정 VM은 수동 복구합니다.
- **출시 전 승인·키 교체**: 출시 전은 `--prerelease`와 `test_vm.enabled=true`가 필수입니다. 키 교체 시 원본·pin 누락은 기존 키로 새 누적본을 먼저 승인해 확보하세요.
- **자동 배포·재부팅**: `kpctl auto`에서 보류 사유 확인 후 원인 해결·`kpctl auto clear`로 해제합니다(출시 전 overlay가 있으면 자동화 보류가 정상). 재부팅은 cordon·VM 0대·검증 대상·`boot_id`·5분 만료 조건을 모두 검사합니다.

근거: [signing.go](../../internal/controller/signing.go), [rollout.go](../../internal/controller/rollout.go), [rollout_eligibility.go](../../internal/controller/rollout_eligibility.go), [testvm/run.go](../../internal/testvm/run.go), [buildlog/failure.go](../../internal/buildlog/failure.go), [auto_hold.go](../../internal/controller/auto_hold.go), [reboot.go](../../internal/controller/reboot.go).
