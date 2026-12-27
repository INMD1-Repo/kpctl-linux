# Secure Boot·서명·MOK 운영

<a id="secure-boot"></a>

[운영 목차](README.md) · [서명 기능 명세(F21)](../features/signing.md#f21) · [Debian canary](distribution-kernels.md#실제-대상-설치-및-secure-boot-canary)

서명 필요 여부는 에이전트가 보고한 `firmware`, `secure_boot`, `lockdown`, `module.sig_enforce`를 공통 정책(`model.SignaturePolicy`)으로 판정합니다. 수집 실패는 보고를 중단시키지 않고 `unknown`과 경고로 표시합니다.

<a id="policy-table"></a>

## 서명 필요 조건표

위에서부터 처음 일치하는 행을 적용합니다(`*` = 모든 값, `signature_required=true` 보고와 OR).

| firmware | secure_boot | lockdown | sig_enforce | 서명 필요 | 비고 |
| --- | --- | --- | --- | --- | --- |
| * | unknown·누락·오류 | * | * | 예 | 미확인 신호 경고 |
| * | on·off | unknown·누락·오류 | * | 예 | 미확인 신호 경고 |
| * | on·off | none·integrity·confidentiality | unknown·누락·오류 | 예 | `sig_enforce` 미확인 경고 |
| * | on | * | * | 예 | 정상 판정 |
| * | off | integrity·confidentiality | * | 예 | BIOS 포함 |
| * | off | none | on | 예 | BIOS 포함 |
| * | off | none | off | 아니요 | 기본 사본 사용 |

- **UEFI + 서명 필요**: shim/MOK 환경에서는 신뢰할 인증서 등록이 필요합니다.
- **BIOS/`unknown` + 서명 필요**: 자동 MOK 미지원(`unsupported`). 커널이 신뢰하는 키링과 배포 방식을 별도 확인하세요.

## 서명 모드와 사본 선택

| `signing.mode` | 새 누적본 서명 | 서명 필요 호스트·VM 동작 |
| --- | --- | --- |
| `always` (기본) | 필요한 키별 사본 항상 서명 | 등록 상태에 따라 호스트별 사본 선택 |
| `when_required` | 호스트 또는 `sb_on` VM이 요구할 때만 서명 | 이전 unsigned 사본을 서명본으로 대체하지 않음 |
| `never` | 서명 안 함 | 호스트 `blocked_signing_disabled`, `sb_on` VM 승인 거부 |

서명 필요 호스트의 사본 선택 규칙(동일 버전 SHA 유지 우선):

| 상태 | 결과 |
| --- | --- |
| `mode=never` 또는 서명 키·명령 없음 | `blocked_signing_disabled` (기존 보호 유지) |
| 동일 버전·설치 `module_sha256`과 일치하는 허용 서명본 존재 | 기존 서명본 유지 (active 변경은 다음 버전부터 반영) |
| 등록된(`enrolled`) 키의 서명본 존재 | 새 버전은 active 등록 키 우선, 없으면 다른 등록 키 선택 |
| 모든 설정 키가 `not_enrolled` | `blocked_mok_missing` (`mok_pending`이면 콘솔 승인 대기 안내) |
| 새 에이전트 등록 상태 `unknown` | active 서명본 전달 + 경고 (unsigned·누락 사본은 차단) |
| 구 에이전트(보안·서명 필드 없음) | 작업 기본 사본 전달 + 미확인 경고 |
| 필요한 서명본 없음 | `blocked_artifact` (재승인 또는 새 누적본 필요) |

- `mokutil --test-key <DER> --ignore-keyring`으로 `MokListRT` 등록을 확인한 경우만 `enrolled`입니다(`in_db`는 미확인 경고).
- 제외(`blocked`)된 호스트는 기존 보호를 유지하고 링 건강 검사에서 빠집니다. 이전 링에 적격 호스트가 한 대도 없으면 다음 링으로의 기본 승급을 막습니다. 관리자 강제 승급은 이 검사를 우회합니다.

<a id="mok-enrollment"></a>

## 인증서 등록 예약과 콘솔 승인

UEFI + shim/MokManager 환경 전용 절차입니다. 예약 자체는 재부팅을 실행하지 않습니다.

1. **키 확인**: `sudo kpctl signing list` (미설정 시 컨트롤러가 `kpctl-managed` 자동 생성). 대상에 `mokutil`이 없으면 설치합니다.
2. **예약 승인**: 컨트롤러 기본값(`auto_enroll_mok=true`)에서는 미등록 UEFI 호스트에 자동 예약됩니다. 수동 예약은 웹 **호스트 → MOK 등록 관리 → MOK 등록 예약 승인** 또는 `sudo kpctl signing rollout-cert -host node-01 <키ID>`.
   - 호스트별 수동 전환은 에이전트 `mok_auto_import: false`로 지정합니다.
3. **비밀번호 조회**: 상태가 `pending`이면 웹 **콘솔 비밀번호 보기** 또는 `sudo kpctl hosts mok-password node-01`(감사 로그 기록, 새 예약은 A–Z/2–7 5자).
   - `pending_existing`은 최초 예약자의 비밀번호가 필요하며 새 비밀번호를 표시하지 않습니다.
4. **콘솔 승인**: 별도로 승인한 재부팅 중 MokManager에서 **Enroll MOK → View key**로 지문(SHA-1/SHA-256)을 대조한 뒤 **Continue → Yes**와 비밀번호 입력.
5. **완료 확인**: 부팅 후 `mokutil --sb-state` 및 `sudo kpctl hosts mok-status node-01`에서 해당 키가 `enrolled`인지 확인합니다.

```sh
sudo kpctl install -check -group canary node-01
sudo kpctl install -group canary node-01
sudo kpctl signing list
sudo kpctl hosts mok-status node-01
```

### MOK 예약 복구·트러블슈팅

- **중복 요청 시 `scheduled_hosts: 0` / HTTP 409**: 기존 예약과 비밀번호를 보존하기 위한 동작입니다. `mok-status`에서 상태와 요청 ID를 확인하세요.
- **퇴역 키·만료된 이전 요청 교체**: 대상에서 `sudo mokutil --list-new`가 비었는지 확인하고, `mok-status`에 `MokNew 빈 목록 확인: true`와 처리 결과가 보고된 뒤 교체합니다.
  ```sh
  read -r -p '교체할 기존 MOK 요청 ID: ' REQ
  sudo kpctl signing rollout-cert -host node-01 -replace-request "$REQ" prod-2026
  ```
- **긴 비밀번호를 5자로 재발급**: `sudo mokutil --list-new`에 해당 인증서 하나만 있을 때 `sudo mokutil --revoke-import` 후 빈 MokNew 보고를 기다려 위 `-replace-request`로 재예약합니다.
- **`awaiting_agent` 지속**: `systemctl status kpctl-agent`·`journalctl -u kpctl-agent -b` 확인, 구 에이전트면 갱신.
- **Debian 12 OVMF shim 15.7 멈춤**: `shim-signed`·`grub-efi-amd64-signed` 16.1 이상 및 ESP 부팅 파일을 확인하세요.
- **비밀번호 보안**: 원문은 `state.json`(0600)에만 보관하고 에이전트에는 SHA512-crypt 해시만 전달합니다.

<a id="verify-signed-module"></a>

## 첫 서명 패치 적용 확인

canary의 MOK 등록 확인 후 자동 승인을 끈 상태로 첫 패치를 검증합니다(`test_vm` 사용 시 시험 VM에도 동일 공개 DER 등록 필요).

```sh
K=6.8.0-85-generic
sudo kpctl patches -kernel "$K"
sudo kpctl build -kernel "$K"
sudo kpctl jobs
read -r -p '승인할 작업 번호: ' JOB
sudo kpctl log "$JOB"
sudo kpctl approve "$JOB"
sudo kpctl hosts
```

대상 호스트에서 적용 결과와 SHA256(`/var/lib/kpctl/artifacts/$K/signed-<키>/$MOD.ko`와 대조)을 확인합니다.

```sh
sudo kpatch list
read -r -p '승인된 모듈 이름 (.ko 제외): ' MOD
KO="/var/lib/kpatch/$(uname -r)/$MOD.ko"
sudo sha256sum "$KO"
sudo modinfo -F signer "$KO"
cat "/sys/kernel/livepatch/$MOD/enabled"       # 1
cat "/sys/kernel/livepatch/$MOD/transition"    # 0
sudo journalctl -k -b --no-pager | tail -100
```

- `Key was rejected by service` / `Required key not available`: DER 지문·shim 부팅·MOK 등록·커널 로그 확인.
- `invalid module format`: `uname -r`과 `modinfo -F vermagic "$KO"` 비교(로드 실패 시 `/var/lib/kpctl-agent/modules/$MOD.ko` 확인).

<a id="key-rotation"></a>

## 키 교체

기존 키 ID에 덮어쓰지 않고 새 ID로 추가합니다(삭제한 ID의 DER pin도 보존). 만료 30일 이내에는 CLI·웹·감사 로그로 경고합니다.

1. 새 키 생성(`sudo -u kpctl -- kpctl signing init-key prod-next`) 후 기존 설정·`data_dir`을 일관 백업합니다.
2. 새 키를 `inactive`로 추가하고 기존 키를 `active`로 유지합니다. 호스트와 시험 VM에 새 키를 등록(`enrolled`)합니다.
3. VM 시험을 켠 상태로 새 누적본을 빌드·승인합니다. 컨트롤러가 보존된 이전 `.unsigned-*.ko` 원본으로 이전 버전을 비공개 재서명해 교체·롤백을 시험한 뒤 원자 승인에서 이전 작업의 키별 사본을 게시합니다.
   - 과거 released 작업에 unsigned pin/원본이 없으면 먼저 기존 키로 새 누적본을 승인해 pin을 확보하세요.
4. 양쪽 사본과 호스트 등록을 확인한 뒤 새 키를 `active`로 전환하고 컨트롤러를 재시작합니다. 다음 누적본 적용·롤백 관찰 후 기존 키를 제거합니다.

<a id="vm-evidence"></a>

## VM 증거와 혼재 운영

- VM에는 운영과 동일한 서명 바이트를 전달합니다(`sb_on`의 `negative_signature`는 서명 전 원본 사용).
- `boot`, `negative_signature`, `load_previous`, `load_new`, `replace`, `smoke`, `rollback`, `cleanup`, `kernel_log` 중 하나라도 실패하면 승인이 중단됩니다.
- 구 에이전트는 기본 URL·SHA 경로와 `unknown` 경고를 유지합니다. 출시 전 상태가 있는 컨트롤러 다운그레이드는 [업그레이드·복구](upgrade.md#downgrade)를 따르세요.

근거: [공통 정책](../../internal/model/signing.go), [수집](../../internal/agent/security.go), [MOK 처리](../../internal/agent/signing.go), [배포 선택](../../internal/controller/rollout.go), [서명·이전 variant](../../internal/controller/signing_trials.go), [최종 승인](../../internal/controller/handlers_admin_approval.go), [키 상태](../../internal/controller/signing_admin.go)·[예약](../../internal/controller/signing_mok.go), [VM 실행](../../internal/testvm/run.go).
