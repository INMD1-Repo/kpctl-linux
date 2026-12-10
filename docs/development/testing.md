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
| Python · e2e | [test/](../../test/), [e2e.sh](../../test/e2e.sh) | 패키지 입력·커널 준비·설치·QEMU 계약·전체 흐름 |
| 웹 · 번들 | [web/src/test/](../../web/src/test/), [check-build.mjs](../../web/scripts/check-build.mjs) | UI·가상 API·Go 내장 번들 바이트 일치·개발 표식 차단 |
| 문서 | [docscheck](../../internal/docscheck/) | `ParseConfig` 예제, CLI AST, 상대 링크·앵커, 코드 지도 |

- 위 자동 시험은 실제 커널·펌웨어 실행을 대체하지 않습니다.

## 선택 검증과 문서 계약

```bash
make test-web-browser
make test-web-demo
KPCTL_TEST_CVE_FEED_REPO=/absolute/path/to/vulns go test ./internal/builder -run '^TestSystemCVEFeedCloneParser$' -count=1 -v
```

- [test/acceptance.py](../../test/acceptance.py)는 전용 호스트의 고정 manifest 관찰·수용 검증용입니다.
- `<!-- config-example: controller|builder|agent|testvm -->` JSON 블록과 `configs/*.example.json`은 실제 `ParseConfig`로 검증하고, CLI 참조는 [main.go](../../cmd/kpctl/main.go) AST와 대조합니다([check_test.go](../../internal/docscheck/check_test.go)).
