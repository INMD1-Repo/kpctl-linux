# 선택적인 출시 전 수집과 커널 CNA 대조

[기능 목차](README.md)

<a id="f23"></a>
## F23. 출시 전 후보와 별도 수동 배포

```mermaid
flowchart TD
    H["기준 커널 → 정식 APT 상한 (officialTargetTag) → 개발 브랜치 tip 순방향 이력 확인"] --> CAND["정식 상한 이후 경로·CVE 후보만 선택"]
    CAND --> CH["별도 출시 전 채널 누적 (정식 활성 입력 + 미정식 출시 전 입력)"]
    CH --> VER["전용 음수 ID 부여 (-1, -2 / pre1, pre2 · 정식 next_version 미소비)"]
    VER --> BLD["can_prerelease 선언 빌더에 작업 배정"]
    BLD --> GATE{"--prerelease 명시 동의 + test_vm.enabled=true + 최신 정식 입력 누락 없음?"}
    GATE -->|아니오| STOP["승인 거부 또는 재빌드 요구"]
    GATE -->|예| OVL["링별 출시 전 overlay 배포 (정식 자동화 보류 · 즉시 업데이트 제외)"]
    OVL -.->|"동일 SHA 정식 배포 수집 시"| PROM["별도 정식 Patch 생성 · 출시 전 기록 보존 및 중복 제외"]
```

- `kernels[].prerelease.enabled=true`를 명시한 커널만 동작합니다(기본 꺼짐, `branch`: `master-next`, 주기 30분). 정식 `collected_tag`를 개발 tip으로 덮어쓰지 않습니다.
- 공식 Ubuntu 커널 Git: [jammy](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/jammy) · [noble](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble) · [resolute](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/resolute).
- **채널 분리**: 음수 버전(`-1`, `-2` / `pre1`, `pre2`)은 `can_prerelease` 빌더만 처리하며, 승인·승급·롤백 모두 `--prerelease` 동의와 `test_vm.enabled=true`가 필수입니다.
- **정식 승격·중복 방지**: 동일 SHA가 나중에 정식 배포로 수집되면 별도 정식 Patch를 생성하고 출시 전 활성 입력에서 중복 제외합니다. 정식 경로의 관리자 제외는 우회하지 않습니다.

<!-- config-example: builder -->
```json
{
  "controller_url": "https://controller.example:8443",
  "token": "example-builder-token-0123456789",
  "series": "noble",
  "work_dir": "/var/lib/kpctl-builder",
  "kernels": [{
    "kernel": "6.8.0-85-generic",
    "git_dir": "/srv/ubuntu-noble",
    "base_tag": "Ubuntu-6.8.0-85.85",
    "tag_glob": "Ubuntu-6.8.0-*",
    "prerelease": {"enabled": false, "branch": "master-next", "poll_minutes": 30}
  }],
  "cve_feed": {"enabled": false}
}
```

구현: [builder/prerelease.go](../../internal/builder/prerelease.go), [discover_range.go](../../internal/builder/discover_range.go), [controller/prerelease.go](../../internal/controller/prerelease.go), [jobs.go](../../internal/controller/jobs.go), [model/prerelease.go](../../internal/model/prerelease.go). 검증: [builder/prerelease_test.go](../../internal/builder/prerelease_test.go), [prerelease_integration_test.go](../../internal/controller/prerelease_integration_test.go).

<a id="f24"></a>
## F24. 커널 CNA의 수정 커밋 매핑

```mermaid
flowchart LR
    GIT["vulns.git bare 캐시 원격 HEAD 갱신·고정"] --> VAL{"형식·경로·연도·크기·symlink 검증"}
    VAL -->|실패| ERR["검토 오류로 중단 (이전 캐시 재사용 안 함)"]
    VAL -->|통과| PARSE["published/ 아래 .sha1 fixing ID + .dyad 4열 fixed ID 추출 (0:0·introduced 제외)"]
    PARSE --> MATCH["Ubuntu 커밋 40자리 upstream trailer와 대조 (cherry picked / backported / Upstream commit)"]
    MATCH --> MERGE["커밋 기존 CVE + 매핑 CVE 중복 제거 병합"]
    MERGE --> F02["F02 경로 필터·정식 상한·선행 수정·시험 빌드로 전달 (F13 OSV 대조와 분리)"]
```

- `cve_feed.enabled` 기본 `false`. 기본 원본은 [Linux vulns](https://git.kernel.org/pub/scm/linux/security/vulns.git/)([schema](https://git.kernel.org/pub/scm/linux/security/vulns.git/tree/cve/schema))이며 HTTPS 또는 로컬 절대 경로/`file://`을 허용합니다.
- 본문 단순 인용, 짧은 SHA, `Fixes:` 도입 ID는 대조하지 않으며, 경로 필터·정식 상한·선행 수정·시험 빌드 규칙은 그대로 유지합니다.
- 후보 발견 보조 수단이며 [독립 OSV 대조](coverage-and-console.md#f13)와 분리됩니다.

구현: [cve_feed.go](../../internal/builder/cve_feed.go), [cve_feed_archive.go](../../internal/builder/cve_feed_archive.go), [config.go](../../internal/builder/config.go), [discover_range.go](../../internal/builder/discover_range.go). 검증: [cve_feed_test.go](../../internal/builder/cve_feed_test.go), [cve_feed_integration_test.go](../../internal/builder/cve_feed_integration_test.go).
