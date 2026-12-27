# 시험과 증거 범위

[개발 안내](README.md) · [기능 F20](../features/updates-and-validation.md#f20)

```bash
make test             # vet · docs-check · Go · Python · e2e · race · lint-scripts · test-web
make docs-check       # 설정 예제·CLI·링크·코드 지도 검사
go test -race ./internal/...
make lint-scripts
make test-web
```

| 계층 | 위치 | 입증 범위 |
|---|---|---|
| Go | [internal/](../../internal/), [cmd/kpctl/](../../cmd/kpctl/) | 상태·서명·배정·승인·복구·해시·전환 규칙 |
| VM 셸 계약 | [security_test.go](../../internal/testvm/security_test.go) | 가짜 sysfs/kpatch 기반 거부·교체·롤백·smoke·정리 |
| Debian 커밋 수집 | [수집 시험](../../deploy/debian_collector_test.py), [Git 범위](../../internal/builder/debian_range_test.go), [영수증](../../internal/controller/debian_commits_test.go) | 합성 이력·CVE 연결·선행 변경·채널·캐시·위변조 거부 |
| Python · e2e | 로컬 `test/`, `test/e2e.sh` | 패키지 입력·커널 준비·설치·QEMU 계약·전체 흐름 |
| 웹 · 번들 | [web/src/test/](../../web/src/test/), [check-build.mjs](../../web/scripts/check-build.mjs) | UI·가상 API·Go 내장 번들 바이트 일치·개발 표식 차단 |
| 문서 | [docscheck](../../internal/docscheck/) | `ParseConfig` 예제, CLI AST, 상대 링크·앵커, 코드 지도 |

- 위 자동 시험은 실제 커널·펌웨어 실행을 대체하지 않습니다.
- Go 시험과 `make test`에 필요한 [가짜 도구](../../test/fake/)와 [E2E 스크립트](../../test/e2e.sh)는 저장소에 포함합니다. `test/`의 추가 Python 시험은 각 작업 환경에 따라 존재 여부가 다릅니다.
- [실물 카나리 절차](../review/claude-codex-architecture-review.md#canary)는 모듈·장치·업무 검증을 분리합니다. [관찰 스크립트](../../deploy/kpctl-cve-check.py)는 모듈을 적재하거나 호스트를 재부팅하지 않습니다.

## Debian 커밋 수집 회귀 시험

```sh
python3 -B -m unittest discover -s deploy -p '*_test.py'
go test -race ./internal/controller ./internal/builder ./internal/model ./internal/remote -run 'Debian|Distribution|CommitTrial|Native'
npm test --prefix web
```

Git, Go, GnuPG, `gpgv`, `dpkg-source`가 있는 환경에서 실행합니다. 서명 이력 시험은 임시 키로 서명한 태그와 작은 quilt 소스 패키지를 만듭니다. 같은 파일의 무관한 변경을 분리하는지, 로컬 CNA 자료로 수정 SHA를 찾는지, 비교·시험 전용에서 등록을 막는지 확인합니다. Debian 아카이브 준비, 컨트롤러 요청과 실제 `kpatch-build` 호출은 이 시험에서 대역을 씁니다. 운영 전에는 [비교 모드](../operations/distribution-kernels.md#debian-commits)로 실제 서명 입력을 확인하고 전용 VM에서 누적 모듈의 로드·전환·롤백을 검증하세요.

## 선택 검증과 문서 계약

```bash
make test-web-browser
make test-web-demo
KPCTL_TEST_CVE_FEED_REPO=/absolute/path/to/vulns go test ./internal/builder -run '^TestSystemCVEFeedCloneParser$' -count=1 -v
```

- 로컬 `test/acceptance.py`는 전용 호스트의 고정 manifest 관찰·수용 검증용입니다.
- `<!-- config-example: controller|builder|agent|testvm -->` JSON 블록과 `configs/*.example.json`은 실제 `ParseConfig`로 검증하고, CLI 참조는 [main.go](../../cmd/kpctl/main.go) AST와 대조합니다([check_test.go](../../internal/docscheck/check_test.go)).
