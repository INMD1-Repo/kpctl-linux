# 지원과 검증의 한계

[목차](../README.md)

## 커널과 보호 범위

- 기본 대상은 [지원 모델](../../internal/model/lts.go)의 GA generic 계열입니다(구 에이전트는 `version_signature`가 없어 HWE 구분 불가 → 에이전트 갱신 필요).
- 수집은 허용 경로·CVE/CNA 조건을 통과한 수정에 한정되며, OSV 대조 결과는 전체 공격 차단 증명이 아닙니다.
- 라이브패치는 디스크 커널·`uname -r`을 바꾸지 않으며 ABI 변화·미지원 수정은 준비·드레인·승인 재부팅으로 전환합니다.
- `klp-build` 선택은 대상 config의 `CONFIG_KLP_BUILD=y` 기준입니다.

## 실행·보안·복구

- 단위·누적 빌드·VM 통과가 모든 실제 호스트·업무 경로 안정성을 대체하지 않습니다.
- 타 라이브패치 공급자와의 동시 운영을 지원하지 않으며 전역 데몬 잠금을 제공하지 않습니다.
- 부팅용 설치와 구 설치본 정리는 다중 파일 작업이며, 부팅 시 `kpatch.service` 일괄 로드는 다운로드 ELF 검사 경로와 별개입니다.
- 서명 제외 호스트는 기존 모듈을 유지하며, 원본·pin이 없는 과거 배포본으로 새 키의 이전 사본을 추정 생성하지 않습니다.

## 재부팅·인프라

- 5분 재부팅 승인은 에이전트 재확인 권한이며 GRUB 자체 만료 기능이 아닙니다. 커널 준비는 확인된 GA generic·GRUB·plain ext2/3/4에 한정됩니다.
- 컨트롤러는 JSON 파일 기반 단일 프로세스이며 다중 컨트롤러 클러스터·DB 트랜잭션·빌더별 개별 인증을 제공하지 않습니다.
- 출시 전 누적본은 명시 조작(`--prerelease`)이 필요하며 정식 배포 검증과 동일시하지 않습니다.

근거: [agent/patch.go](../../internal/agent/patch.go), [kpctl-prepare-kernel.py](../../deploy/kpctl-prepare-kernel.py), [agent/reboot.go](../../internal/agent/reboot.go), [rollout_eligibility.go](../../internal/controller/rollout_eligibility.go), [prerelease.go](../../internal/controller/prerelease.go), [state.go](../../internal/controller/state.go).
