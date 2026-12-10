# 제안: 직접 빌드한 커널을 기준으로 사용하는 경우

[문서 목차](../README.md) · [현재 빌드 경로](../features/build-and-artifact.md#f03)

향후 설계 검토안이며 현재 구현에는 포함되지 않았습니다(현재 운영 기준: 공식 GA generic + 시리즈별 격리 빌드 환경).

## 변경이 필요한 계약

| 항목 | 현재 구현 | custom base 도입 시 결정 필요 |
|---|---|---|
| 대상 식별·상한 | `SupportedLTS`, APT 공식 버전·Git 태그 | 소스 commit·config·도구·이미지 해시 기준 및 별도 보안 상한 |
| 빌드 환경·도구 | 대상 GCC 프로파일, `CONFIG_KLP_BUILD=y` 자동 선택 | 베이스·모듈 공통 컴파일러·config 고정 (ELF·vermagic·CRC 유지) |
| 부팅·Secure Boot | 공식 서명 이미지 + 모듈 `sign-file` | EFI 이미지 서명(`sbsign`)과 모듈 MOK 분리, 자체 부트·복구 경로 |
| CVE·베이스 이월 | OSV 대조, ABI별 누적 | 자체 소스 CVE 추적, 새 베이스 전환 시 미포함 패치 재빌드 |

- **Secure Boot**: 모듈용 `sign-file`/MOK와 EFI 커널 이미지용 `sbsign`([man page](https://manpages.ubuntu.com/manpages/noble/man1/sbsign.1.html))·[Ubuntu 부트 체인](https://documentation.ubuntu.com/security/security-features/platform-protections/secure-boot/) 검증 경로는 서로 다릅니다.
- **TuxMake 검토**: [TuxMake](https://tuxmake.org/)는 다중 아키텍처·config 빌드 표준화에 유용하나, 자체 커널 보안 추적·부트 서명·실기 검증 비용을 대체하지 않습니다.
- 공식 GA 커널의 CVE 누적 목적이면 현재 격리 빌드 구조로 충분하며, 커스텀 config·아키텍처의 전체 수명주기를 직접 운영할 때 별도 정책·검증과 함께 채택을 검토합니다([커널 atomic replace](https://docs.kernel.org/livepatch/cumulative-patches.html)).

근거: [lts.go](../../internal/model/lts.go), [published.go](../../internal/builder/published.go), [sandbox_profiles.go](../../internal/builder/sandbox_profiles.go), [kernel_inputs.go](../../internal/model/kernel_inputs.go).
