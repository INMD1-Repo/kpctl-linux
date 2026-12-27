# 지원과 검증의 한계

[목차](../README.md)

## 커널과 보호 범위

- 기본 대상은 [지원 모델](../../internal/model/lts.go)의 GA generic 계열입니다(구 에이전트는 `version_signature`가 없어 HWE 구분 불가 → 에이전트 갱신 필요).
- 수집은 허용 경로·CVE/CNA 조건을 통과한 수정에 한정되며, OSV 대조 결과는 전체 공격 차단 증명이 아닙니다.
- 라이브패치는 디스크 커널·`uname -r`을 바꾸지 않으며 ABI 변화·미지원 수정은 준비·드레인·승인 재부팅으로 전환합니다.
- `klp-build` 선택은 대상 config의 `CONFIG_KLP_BUILD=y` 기준입니다.

## 실행·보안·복구

- 단위·누적 빌드·VM 통과가 모든 실제 호스트·업무 경로 안정성을 대체하지 않습니다.
- 에이전트는 같은 상태 디렉터리의 프로세스끼리 잠급니다. 다른 공급자나 직접 실행한 모듈 명령까지 제어할 수 없습니다.
- Ubuntu 설치기의 `kpatch.service` 재정의가 있어야 검증된 한 사본만 복원합니다. [재부팅 절차](../operations/reboot-approval.md)에서 적용 여부를 확인하세요. 직접 실행한 QEMU나 서비스 실패 후 게스트 기동을 막아 주지 않습니다.
- 적재 뒤 2분 관찰 중 전원이 꺼져도 해당 SHA를 격리합니다. 관찰 종료 후 발생한 패닉이나 같은 코드의 다른 서명 사본은 식별하지 못합니다. 자동 전원 재인가, 물리 카나리 의무화, 함수별 probe 충돌 검사는 제공하지 않습니다.
- 서명 제외 호스트는 기존 모듈을 유지하며, 원본·pin이 없는 과거 배포본으로 새 키의 이전 사본을 추정 생성하지 않습니다.

## 재부팅·인프라

- 5분 재부팅 승인은 에이전트 재확인 권한이며 GRUB 자체 만료 기능이 아닙니다. 커널 준비는 확인된 GA generic·GRUB·plain ext2/3/4에 한정됩니다.
- 컨트롤러는 JSON 파일 기반 단일 프로세스이며 다중 컨트롤러 클러스터·DB 트랜잭션·빌더별 개별 인증을 제공하지 않습니다.
- 출시 전 누적본은 명시 조작(`--prerelease`)이 필요하며 정식 배포 검증과 동일시하지 않습니다.

근거: [agent/patch.go](../../internal/agent/patch.go), [kpctl-prepare-kernel.py](../../deploy/kpctl-prepare-kernel.py), [agent/reboot.go](../../internal/agent/reboot.go), [rollout_eligibility.go](../../internal/controller/rollout_eligibility.go), [prerelease.go](../../internal/controller/prerelease.go), [state.go](../../internal/controller/state.go).
