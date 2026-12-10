# 실행 파일 업데이트와 검증 범위

[기능 목차](README.md)

<a id="f19"></a>
## F19. 빌더 실행 파일 업데이트

```mermaid
sequenceDiagram
    participant B as 빌더 (빌더 사용자)
    participant CT as 컨트롤러
    participant SD as systemd root 사전 단계

    Note over B: 시작 시 및 약 10분마다 작업 사이에서 확인 (KPCTL_BUILDER_UPDATE_PATH 존재 시)
    B->>CT: 빌더 바이너리 SHA256 확인
    alt 해시 변경됨
        B->>CT: 임시 파일로 새 바이너리 다운로드
        B->>B: SHA256 검증 + 빌더 권한으로 -h 제한 시간 실행 시험
        alt 검증 통과
            B->>B: 업데이트 경로로 이동 후 종료 코드 75로 종료
            SD->>SD: 소유자·형식·링크 검증 (root 사전 실행 안 함) → 설치 경로 복사
            SD->>B: 빌더 사용자로 서비스 재시작
        else 확인·다운로드·해시·시험 실패
            B->>B: 기존 실행 파일로 계속 동작
        end
    end
```

- `self_update` 기본 `true`. `KPCTL_BUILDER_UPDATE_PATH`가 있을 때만 동작하며 빌더 바이너리만 교체합니다(실패 시 기존 바이너리 유지).

구현: [selfupdate.go](../../internal/builder/selfupdate.go), [worker.go](../../internal/builder/worker.go), [builder_update.go](../../internal/controller/builder_update.go), [kpctl-builder.service](../../deploy/systemd/kpctl-builder.service). 검증: [selfupdate_test.go](../../internal/builder/selfupdate_test.go).

<a id="f20"></a>
## F20. 개발 시험과 전용 호스트 검증

```mermaid
flowchart LR
    subgraph Dev["개발·CI 검증 (make test)"]
        D1["Go 단위·회귀·race + docs-check"]
        D2["Python·셸·가짜 도구 e2e · guest 가짜 kpatch"]
        D3["React·브라우저·개발 서버 시험"]
    end

    subgraph Host["전용 호스트 실측 검증 (test/acceptance.py)"]
        H1["고정 manifest (대상·버전·해시)"] --> H2{"실행 모드"}
        H2 -->|"acceptance (24h+ 및 운영 관찰 시간)"| H3["신선 보고·부팅 불변·VM·부하 관찰 → 승급·회귀·롤백·복구"]
        H2 -->|"observe (관리 API GET 전용)"| H4["지정 배포 관찰 (조작 안 함)"]
        H3 --> PUB["공개 validation-state.json (허용된 진행 정보만 노출)"]
        H4 --> PUB
    end

    Dev -.->|"실제 커널·하드웨어 실행 검증과 구분"| Host
```

| 시험 | 확인 범위 | 한계 |
|---|---|---|
| Go·Python·e2e·가짜 guest | 규칙·상태·권한·QEMU 계약·교체/롤백 스크립트 흐름 | 실제 커널·Secure Boot 하드웨어 실행을 대신하지 않음 |
| React·브라우저 (`make test-web*`) | 경고·명시 동의·CSP·내장 번들 일치 | 가상 API 결과는 운영 검증이 아님 |
| 전용 호스트 실측 (`test/acceptance.py`) | 고정 manifest 대상·버전·해시의 24h+ 관찰·승급·롤백 (`observe`는 GET 전용) | 시험하지 않은 커널·기종으로 일반화 불가 |

상세 명령은 [개발 시험](../development/testing.md)을 참고하세요.

구현: [Makefile](../../Makefile), [acceptance.py](../../test/acceptance.py), [coverage.go](../../internal/controller/coverage.go), [kpctl-acceptance@.service](../../deploy/systemd/kpctl-acceptance@.service). 검증: [acceptance_test.py](../../test/acceptance_test.py), [security_test.go](../../internal/testvm/security_test.go), [app.test.jsx](../../web/src/test/app.test.jsx).
