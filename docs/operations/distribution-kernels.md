# Debian 공식 기본 AMD64 커널

Ubuntu 컨트롤러가 서명·VM 검사·MOK 선택·링 배포를 담당하고, 대상과 같은 배포판의 전용 빌더가 공식 패키징 Git·서명 패키지·실행 커널의 GNU build ID를 대조합니다.

| 대상 | 지원 범위 | 비고 |
|---|---|---|
| Debian 12 `bookworm` / `bookworm-security` | `6.1.0-*-amd64` 식별·수집·빌드·서명·배포 | `LIVEPATCH=y`, `MODVERSIONS=y`, 전용 빌더 사용 |
| Debian 13 `trixie` / `trixie-security` | `6.12.*+deb13-amd64` 식별·공식 소스 조사만 지원 | [IBT 제약](#debian13-ibt)으로 라이브패치 빌드·배포 차단 |

- backports, testing, RT, cloud, 타 아키텍처, `linux-6.12`(bookworm) 등은 대상 밖입니다.
- 서명된 `InRelease`·`Packages`·`Sources`의 SHA256과 `Built-Using: linux (= <버전>)`, Salsa Git 태그·조상 관계를 모두 대조합니다.
- 웹 **CVE 현황**은 Debian 공식 [Security Tracker](https://security-tracker.debian.org/tracker/source-package/linux)로 판정합니다([상태 해석](cve-coverage.md#debian-tracker)).

<a id="debian13-ibt"></a>

### Debian 13 기본 커널: 정식 보안 업데이트 사용

Debian 13 기본 AMD64 커널(`6.12`)은 `CONFIG_X86_KERNEL_IBT=y`이고 `CONFIG_KLP_BUILD`가 없어 `kpatch-build`로 라이브패치를 빌드할 수 없습니다([Debian #1070494](https://bugs.debian.org/cgi-bin/bugreport.cgi?bug=1070494#12), [kpatch #1320](https://github.com/dynup/kpatch/issues/1320)).

- 보안 수정은 `apt-get update && apt-get install --only-upgrade linux-image-amd64` 후 계획된 재부팅으로 적용합니다.
- `discover`·`history`·`changes`·`candidate`·`inspect` 조사 명령만 허용되며 `prepare`·`collect`·`work`·배포 승인은 차단됩니다.

## 빌더 준비와 입력 고정

Debian 12 AMD64 전용 VM(systemd, `/var` 40 GiB 이상 권장, 에이전트 미설치)을 준비하고 컨트롤러에서 설치합니다.

```sh
sudo kpctl install-builder build-bookworm 6.1.0-57-amd64
```

- 커널을 생략하면 같은 릴리스의 등록 호스트에서 선택합니다. 재설치 시 실행 중인 빌더는 `-stop-running`이 필요합니다.
- 설치 위치: `/opt/kpctl/native-builder/`(드라이버·스크립트), `/usr/local/bin/kpctl-builder`(검증기), `/var/lib/kpctl-native/`(`inputs/`·`cache/`·`work/`·`tracks/`), `/etc/kpctl/native-builder/`(`worker.json`·`token`).
- 설치 후 `kpctl-native-builder.timer`가 작업을 주기 조회합니다(`-- --no-start` 사용 시 수동 시작).

### 독립 검증 모드(기본) vs `-auto-pin`

| 모드 | 동작 | 신뢰 경계 |
|---|---|---|
| 수동 독립 검증 (기본) | 독립 신뢰 환경에서 `prepare`·`fixed-proof`·`candidate-proof`를 생성해 컨트롤러 `data_dir/distribution-proofs/`에 직접 배치 | 빌더 토큰에 승인 핀 쓰기 권한 없음 |
| `kpctl install-builder -auto-pin` | `base-proof.json` 자동 등록 + `native_auto_pin` 활성화. 새 공식 릴리스의 `.c` 변경을 자동 시험·핀 등록·누적 빌드 | 빌더 호스트·토큰까지 신뢰 경계 확장 (후보는 CVE 없이 파일 단위 제출) |

시험 빌드에 실패한 후보는 패치로 남지 않습니다. 빌더는 후보마다 통과·실패를 `POST /api/builder/kernels/{track}/trials`로 보고하고, 컨트롤러는 커널마다 최근 100건을 보관합니다. 웹 **패치** 화면의 **빌드 기록**(`GET /api/kernels/{track}/trials`)에서 무엇을 시험했고 왜 실패했는지 확인합니다. 이 보고가 실패해도 수집은 계속됩니다.

한 번의 수집에서 후보 여러 개를 시험할 때는 패치 없는 기준 커널을 먼저 한 번 빌드해(`KPCTL_BASELINE_ONLY`, [kpatch 수정](../../deploy/kpatch-fixes/0003-baseline-cache.patch)) 읽기 전용으로 두고, 후보마다 그 복사본(가능하면 reflink)에서 바뀐 파일만 다시 컴파일합니다. 첫 후보만 전체 빌드 시간이 들고, 이후 후보는 수 분 안에 판정됩니다. 전체 복사할 디스크 여유가 없거나 설치된 kpatch-build에 이 기능이 없으면 예전처럼 후보마다 전체 빌드합니다. `.init.text`·`.exit.text`·`.altinstr_*` 같은 `unsupported section change(s)` 실패는 kpatch가 거부한 라이브패치 불가 변경이라 다시 시도하지 않습니다.

### 수동 기준 계획 (`base.json`)

```sh
git clone --no-checkout https://salsa.debian.org/kernel-team/linux.git /inputs/debian-linux
git -C /inputs/debian-linux fetch origin refs/tags/debian/6.1.192-3:refs/tags/debian/6.1.192-3
git -C /inputs/debian-linux rev-parse 'refs/tags/debian/6.1.192-3^{commit}'
```

```json
{
  "distro": "debian", "release": "12", "suite": "bookworm",
  "abi": "6.1.0-50-amd64", "version": "6.1.176-1",
  "revision": "1e55d42705efc34abffa49deeb9c434397315899",
  "git": "/inputs/debian-linux", "keyring": "/usr/share/keyrings/debian-archive-keyring.gpg",
  "jobs": 4, "build_dirs": ["kernel/time"]
}
```

- `build_dirs`는 기존 `.c` 변경만 포함할 때 제한 컴파일용이며, 헤더·추가/삭제/rename이 있으면 전체 빌드가 필요합니다.
- `discover`를 쓰면 커밋·ABI 없이 `suite.json`(`distro`, `release`, `suite`, `git`, `keyring`)만으로 공식 릴리스 계획(`plans.jsonl`)을 추출할 수 있습니다.

## 후보 검토와 작업 실행

```sh
umask 077 && mkdir -p /work/cache /work/tmp
driver=/opt/kpctl/native-builder/kpctl-native-builder.py
args=(--plan base.json --cache /work/cache --work-dir /work/tmp)

python3 "$driver" discover --plan suite.json --cache /work/cache --work-dir /work/tmp --fetch > plans.jsonl
python3 "$driver" prepare "${args[@]}" --fetch > base-proof.json
python3 "$driver" fixed-proof "${args[@]}" --fixed fixed.json --fetch > fixed-proof.json
python3 "$driver" changes "${args[@]}" --fixed fixed.json
python3 "$driver" candidate-proof "${args[@]}" --fixed fixed.json --path fs/ext4/mballoc.c --title '검토한 수정' > candidate.json
python3 "$driver" collect "${args[@]}" --fixed fixed.json --path fs/ext4/mballoc.c --title '검토한 수정' --controller worker.json
python3 "$driver" work "${args[@]}" --controller worker.json --proof base-proof.json
```

독립 검토한 영수증 배치 경로(`$DATA` = 컨트롤러 `data_dir`):

| 영수증 | 컨트롤러 배치 경로 |
|---|---|
| 기준 (`base-proof.json`) | `$DATA/distribution-proofs/<track>.json` |
| 수정 릴리스 (`fixed-proof.json`) | `$DATA/distribution-proofs/<track>/<fixed-commit>.json` |
| 후보 본문 (`candidate.json`) | `$DATA/distribution-proofs/<track>/<fixed-commit>/<diff-sha256>.json` |

- 같은 파일의 후속 업데이트는 `--previous fixed.json --parent-pin candidate.json --fixed next.json`으로 증분 diff를 만듭니다.
- `--fetch`는 최신 릴리스 누락을 막기 위해 `InRelease`를 매번 다시 받아 검증합니다.
- 타이머 활동 기록은 `/var/lib/kpctl-native/work/activity.log`, `journalctl -u kpctl-native-builder.service`, 웹 빌드 서버 **실시간 상태·로그**에서 확인합니다.

## 실제 대상 설치 및 Secure Boot canary

에이전트는 `/boot/vmlinuz-<ABI>`의 GNU build ID를 실행 메모리와 대조합니다. 식별 실패 시 보고는 유지하되 적용·롤백·커널 준비·재부팅은 보류합니다.

1. **에이전트 설치**: `sudo kpctl install -check -group canary node-01` → `sudo kpctl install -group canary node-01`.
   - Debian 12에서 실행 커널의 기준 핀이 없고 더 새 검증 커널이 있으면 웹에 **커널 점프 가능**이 표시되며 `kpctl host prepare-kernel node-01`로 준비 후 승인 재부팅할 수 있습니다.
2. **서명·MOK 등록**: 컨트롤러 공통 키의 `sign_command`를 고정 절대 경로(예: `/usr/bin/kmodsign`)로 지정합니다. `sudo kpctl signing list` 확인 후 `sudo kpctl signing rollout-cert -host node-01 prod-2026` → 계획된 재부팅 때 콘솔 MokManager 승인 → `sudo kpctl hosts mok-status node-01`로 `enrolled` 확인([절차](secure-boot.md#mok-enrollment)).
3. **시험 VM·승인**: `testvm` 이미지 키로 전체 `track`을 지정합니다. `kpctl patches -kernel "$TRACK"`, `kpctl jobs`, `kpctl log "$JOB"` 확인 후 `sudo kpctl approve "$JOB"`.
4. **canary 검증**: `kpctl hosts`, `kpatch list`, `/sys/kernel/livepatch/$MOD/transition`, `modinfo -F signer`와 SHA256을 대조한 뒤 다음 링으로 승급합니다.

> 검증 범위: `make test`는 오프라인 서명 아카이브·Git·CMS·MOK E2E를 검증합니다. 실제 UEFI MOK 등록, 커널 로드·전환·롤백은 canary 실기/VM에서 확인합니다.

근거: [배포판 모델](../../internal/model/distribution.go), [컨트롤러 검증](../../internal/controller/distribution.go), [네이티브 빌더](../../deploy/kpctl-native-builder.py), [입력 검증](../../deploy/native_inputs.py), [에이전트 식별](../../internal/agent/distribution.go).
