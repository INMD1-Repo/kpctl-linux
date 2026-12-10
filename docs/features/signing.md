# 서명 키, MOK와 호스트별 배포 자격

[기능 목차](README.md) · [운영 절차](../operations/secure-boot.md)

<a id="f21"></a>
## F21. 여러 서명 키와 혼합 보안 상태

- **서명 필요 판단**: `model.SignaturePolicy`는 `secure_boot=on`, `lockdown=integrity|confidentiality`, `sig_enforce=on` 또는 세 신호 중 누락/`unknown`이 있으면 서명 필요로 판단합니다(BIOS 포함).
- **등록 상태 수집**: 에이전트가 공개 DER 무결성·X.509를 확인하고 `mokutil --test-key`로 `enrolled`/`not_enrolled`/`in_db`/`unknown`을 보고합니다(`in_db`는 미확인 경고, 수집 실패가 보고 주기를 중단시키지 않음).

### 설정과 키 준비

- `kpctl signing init-key prod-2026`은 로컬에서 RSA-3072 개인키와 Ubuntu shim 모듈 EKU가 포함된 DER 인증서를 생성합니다([설치 절차](../install/controller.md#module-signing-key)).
- `signing` 블록은 유일한 키 ID와 정확히 하나의 `active` 키가 필요합니다(`mode`: `always` 기본 / `when_required` / `never`). `signing`과 구 최상위 `sign_command` 동시 지정은 오류입니다.
- 서명 설정이 비어 있으면 컨트롤러가 `<data_dir>/signing/kpctl-managed/`를 자동 생성·재사용합니다(`auto_signing_key: false`로 비활성화).

<!-- config-example: controller -->
```json
{
  "admin_tokens": {"operator": "example-admin-token-0123456789"},
  "builder_token": "example-builder-token-0123456789",
  "rings": [1, 2],
  "signing": {
    "mode": "always",
    "keys": [{
      "id": "prod-2026",
      "active": true,
      "cert": "/etc/kpctl/signing/prod-2026/module.der",
      "sign_command": [
        "/usr/src/linux-headers-{kernel}/scripts/sign-file",
        "sha256",
        "/etc/kpctl/signing/prod-2026/module.priv",
        "/etc/kpctl/signing/prod-2026/module.der",
        "{module}"
      ]
    }]
  }
}
```

### 사본 선택과 기존 보호 유지

```mermaid
flowchart TD
    SIG["에이전트 보안 신호 (Secure Boot · lockdown · sig_enforce)"] --> POL{"SignaturePolicy: 서명 필요? (누락·unknown 포함)"}
    POL -->|불필요| DEF["승인 작업의 기본 사본 제공"]
    POL -->|필요| CFG{"컨트롤러 서명 명령 활성? (mode != never)"}
    CFG -->|아니오| BLK1["blocked_signing_disabled (기존 보호 유지, 링 승급 미차단)"]
    CFG -->|예| MOK{"에이전트 mokutil 키별 등록 상태"}
    MOK -->|"등록 키 + 검증된 사본 존재"| SEL["등록 키 사본 선택 (새 적용은 active 우선, 동일 버전은 기존 module_sha256 유지)"]
    MOK -->|"모든 키 not_enrolled"| BLK2["blocked_mok_missing (mok_pending 시 계획된 재부팅 콘솔 승인 대기)"]
    MOK -->|"새 에이전트 unknown"| UNK["active 서명 사본 제공 + 경고"]
    MOK -->|"필요 서명 사본 없음"| BLK3["blocked_artifact (새 누적 빌드·승인 필요)"]
```

- **서명 검증**: 승인 시 서명 전 원본(`unsigned_sha256`)에서 키별 사본을 생성하고 Linux 모듈 trailer·PKCS#7 길이·원본 SHA256·`openssl cms` 단일 서명자 분리 서명을 검증합니다(signed attributes 거부).
- **동일 버전 SHA 유지**: 같은 버전에서 `active` 키가 바뀌어도 기존 `module_sha256`과 맞는 허용 서명본을 유지하며 새 버전부터 `active`를 반영합니다.
- **제외(`blocked`)**: v0 롤백이 아니므로 기존 보호를 유지하며 다른 건강한 호스트의 링 승급을 막지 않습니다. 보안 필드가 없는 구 에이전트에는 기본 사본과 미확인 경고를 전달합니다.

### 키 교체와 MOK 예약

```mermaid
flowchart LR
    K1["1. 새 키 추가 (키 ID는 DER pin 고정)"] --> K2["2. canary부터 kpctl signing rollout-cert 예약"]
    K2 --> K3["3. 에이전트에 해시 전달 → mokutil --import (자동 재부팅 안 함)"]
    K3 --> K4["4. 계획된 재부팅에서 5자 비밀번호로 콘솔 승인 + 시험 VM 신뢰 구성"]
    K4 --> K5["5. 기존 키 유지 상태로 새 누적본 빌드·VM 교체/롤백 검증 (이전 unsigned 원본 비공개 재서명)"]
    K5 --> K6["6. 원자 승인으로 이전 작업 variant 함께 게시"]
    K6 --> K7["7. active 전환 → 전체 적용 확인 후 옛 키 제거"]
```

- **DER pin 보존**: 삭제된 키 ID의 DER pin도 보존해 같은 ID의 인증서 교체를 차단합니다.
- **이전 누적본 재서명**: VM 시험 환경에서 이전 버전에 새 키 사본이 없으면 pin된 이전 `.unsigned-*.ko`로 비공개 서명해 교체·롤백을 통과한 뒤 최종 원자 승인에서 이전 작업 variant로 게시합니다.
- **MOK 예약·비밀번호**: 호스트별 5자 원문 비밀번호는 `state.json`(0600)에만 보관하고 에이전트에는 SHA512-crypt 해시만 전달합니다. 비밀번호 조회(`kpctl hosts mok-password`·웹)와 만료 30일 이내 경고는 감사 로그에 남깁니다([예약 복구 조건](../operations/secure-boot.md#mok-enrollment)).

구현: [model/signing.go](../../internal/model/signing.go), [signing.go](../../internal/controller/signing.go), [signing_artifacts.go](../../internal/controller/signing_artifacts.go), [signing_trials.go](../../internal/controller/signing_trials.go), [signing_rotation.go](../../internal/controller/signing_rotation.go), [rollout_eligibility.go](../../internal/controller/rollout_eligibility.go), [signing_mok.go](../../internal/controller/signing_mok.go), [signing_admin.go](../../internal/controller/signing_admin.go), [agent/signing.go](../../internal/agent/signing.go).
검증: [signing_test.go](../../internal/controller/signing_test.go), [signing_identity_test.go](../../internal/controller/signing_identity_test.go), [signing_rotation_test.go](../../internal/controller/signing_rotation_test.go), [signing_rotation_retention_test.go](../../internal/controller/signing_rotation_retention_test.go), [agent/signing_test.go](../../internal/agent/signing_test.go).
