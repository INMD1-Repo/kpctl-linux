# 구성과 처리 경계

[목차](../README.md)

컨트롤러가 운영 상태를 소유하고 빌더·에이전트가 단방향 HTTPS로 통신합니다(빌더는 대상 호스트에 직접 접속하지 않고, 에이전트는 수신 포트를 열지 않음).

| 실행 주체 | 입력 | 출력·저장 |
|---|---|---|
| 컨트롤러 | 관리자 요청, 빌더 결과, 호스트 보고 | `state.json`, 패치·산출물·로그, 호스트별 목표 |
| 빌더 | 고정 패치 목록, 대상 커널 입력 | 미서명 누적 모듈, 빌드 로그, 수집 결과 |
| 에이전트 | 호스트별 목표, 공개 인증서 | 적용·보안·부팅 상태 보고, 로컬 상태 파일 |
| CLI·웹 | 관리자 토큰 | 동일 관리자 API 조회·조작 |

- **수집·빌드**: APT 정식 버전과 일치하는 Git 태그까지 후보를 수집해 시험 빌드합니다. `CONFIG_KLP_BUILD=y`이면 `klp-build`, 아니면 `kpatch-build`를 쓰며 `sandbox` 실패를 호스트 빌드로 우회하지 않습니다. ELF·vermagic·심볼 CRC 통과 후 업로드합니다. 출시 전 후보는 별도 음수 버전·링 overlay로 분리합니다.
- **승인·적용**: 미서명 원본(`unsigned_sha256`)에서 키별 사본을 서명하고 VM 검사 통과 후 `desired`가 호스트별 목표를 계산합니다. 에이전트는 SHA256·ELF 검증과 `enabled=1`/`transition=0` 확인 뒤 부팅용으로 설치합니다.
- **상태·인증**: 단일 컨트롤러 mutex + 임시 파일·fsync·rename으로 저장하며, 관리자·빌더·그룹 등록·호스트 전용 토큰 역할을 분리합니다.

근거: [server.go](../../internal/controller/server.go), [jobs.go](../../internal/controller/jobs.go), [discover_range.go](../../internal/builder/discover_range.go), [klp.go](../../internal/builder/klp.go), [rollout.go](../../internal/controller/rollout.go), [agent/patch.go](../../internal/agent/patch.go), [state_store.go](../../internal/controller/state_store.go).
