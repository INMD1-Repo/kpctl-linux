# 설정, JSON 저장과 API 권한

[기능 목차](README.md)

<a id="f17"></a>
## F17. 설정 로더와 상태 저장

```mermaid
flowchart TD
    subgraph Config["설정 병합 (알 수 없는 키 거부)"]
        C1["controller.json (기본 설정)"] --> CM["운영 설정 병합"]
        C2["data_dir/settings.json (자동 배포·관찰·신선도·작업 제한만 덮어쓰기)"] --> CM
    end

    subgraph State["단일 Store mutex 직렬화 저장 (state.json)"]
        U1["일반 Update: callback → 임시 파일 → fsync → rename → dir fsync"]
        U2["승인 UpdateAtomic: JSON 깊은 복제 → 승인·키 metadata 적용 → 임시 파일·fsync·rename·dir fsync"]
        U2 -->|저장 성공| LIVE["live 상태 교체"]
        U2 -->|dir fsync 실패| REC["이전 inode 복구 시도 및 상태 명시"]
    end
```

- 컨트롤러·빌더·에이전트는 `ParseConfig`에서 알 수 없는 키를 거부합니다(빌더 `min_kernels` 호환 예외 제외).
- 웹 Settings API는 자동 배포·관찰·보고 신선도·작업 제한만 `settings.json`으로 덮어쓰며 서명 키·명령은 편집 대상이 아닙니다.
- `state.json`(0600)은 단일 프로세스 mutex로 직렬화하며 MOK 원문 비밀번호·인증서 pin을 포함합니다. 백업 시 패치·모듈·원본(`.unsigned-*`)과 한 시점으로 묶어야 합니다.

구현: [controller/config.go](../../internal/controller/config.go), [builder/config.go](../../internal/builder/config.go), [agent/config.go](../../internal/agent/config.go), [settings.go](../../internal/controller/settings.go), [state_store.go](../../internal/controller/state_store.go), [state_atomic.go](../../internal/controller/state_atomic.go), [main.go](../../cmd/kpctl/main.go). 검증: [settings_test.go](../../internal/controller/settings_test.go), [state_atomic_test.go](../../internal/controller/state_atomic_test.go).

<a id="f18"></a>
## F18. API 역할과 감사

```mermaid
flowchart LR
    ADM["관리자 (이름별 Bearer 토큰)"] --> R_ADM["상태·설정·승인·승급·호스트·재부팅·서명·MOK 비밀번호(no-store)"]
    BLD["빌더 (builder Bearer 토큰)"] --> R_BLD["/api/builder/next · 커밋 수집 · 결과 · 하트비트 · 바이너리 업데이트"]
    NEW["신규 호스트 (그룹 등록 토큰)"] --> R_NEW["최초 등록 · 설치 묶음 취득"]
    AGT["등록 호스트 (전용 Bearer 토큰, 해시 저장)"] --> R_AGT["/api/agent/report · 재부팅 claim · 승인 산출물 조회"]
    PUB["공개"] --> R_PUB["healthz · 로그인 · 정적 웹"]

    R_ADM --> AUD["audit.log (승인·승급·롤백·키 예약·MOK 조회·만료/제거 경고)"]
```

- 호스트 토큰은 해시로 저장하고, 산출물 조회는 관리자 또는 유효 호스트 토큰으로 승인 metadata·파일 SHA를 확인합니다.
- 주요 경로: `/api/agent/report`, `/api/builder/next`, `/api/jobs/{id}/approve`, `/api/kernels/{kernel}/promote`, `/api/signing`, `/api/settings`([routes](../../internal/controller/server.go), [model](../../internal/model/)).
- `audit.log`는 관리자 조작, MOK 비밀번호 조회(`no-store`), 인증서 만료 30일·삭제 키 경고를 기록합니다.

구현: [server.go](../../internal/controller/server.go), [client.go](../../internal/client/client.go), [signing_mok.go](../../internal/controller/signing_mok.go), [signing_admin.go](../../internal/controller/signing_admin.go), [handlers_agent_download.go](../../internal/controller/handlers_agent_download.go). 검증: [auto_test.go](../../internal/controller/auto_test.go), [signing_admin_test.go](../../internal/controller/signing_admin_test.go), [signing_rotation_test.go](../../internal/controller/signing_rotation_test.go).
