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
| `kpctl install-builder -auto-pin` | `base-proof.json` 자동 등록 + `native_auto_pin` 활성화. 설정한 수집기의 후보를 자동 시험·핀 등록·누적 빌드 | 빌더 호스트·토큰까지 신뢰 경계 확장 |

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

<a id="debian-commits"></a>

## Debian 12 커밋 단위 CVE 수집

한 후보에는 CVE 수정 커밋과 적용에 필요한 선행·보완 커밋을 담습니다. 같은 파일의 다른 변경은 자동으로 따라오지 않습니다. 배포 단위는 기존과 같이 커널별 활성 패치를 합친 replace 모듈 하나입니다.

| 빌더의 `debian_collector` | 자동 수집 동작 |
|---|---|
| `files` 또는 생략 | 기존 방식으로 변경된 `.c` 파일별 후보를 만듭니다. |
| `compare` | 기존 방식의 변경 파일 수를 세고 커밋 후보를 시험합니다. 수집 결과와 요약만 보고합니다. 후보 핀·활성 패치·빌드 작업을 만들지 않습니다. 기존 대기 작업은 계속 처리합니다. |
| `commits` | 단독·누적 시험을 통과한 정식 또는 출시 전 후보를 등록합니다. 기존 기준 영수증과 컨트롤러의 `native_auto_pin`이 필요합니다. |

### 비교 모드 시작

1. 컨트롤러와 Debian 빌더 묶음을 함께 갱신합니다. 설치된 기준 계획과 `base-proof.json`이 일치해야 합니다. 타이머로 비교할 때도 컨트롤러에 기준 영수증이 필요합니다. 비교만 할 때는 `native_auto_pin`을 켤 필요가 없습니다.
2. 빌더 계정이 읽을 수 있는 linux-stable 저장소와 **독립적으로 지문을 확인한 stable 릴리스 서명자 전용 공개 키링**을 준비합니다. Debian 아카이브 키링은 기존 설정에 둡니다. 아래는 기본 빌더 계정으로 이력과 태그를 준비하는 예입니다. 커널 전체 이력과 임시 소스 트리를 저장할 여유가 필요합니다.

   ```sh
   sudo -u kpbuild git clone --bare --single-branch --branch linux-6.1.y \
     https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git \
     /var/lib/kpctl-native/inputs/linux-stable.git
   ```

3. `/etc/kpctl/native-builder/worker.json`의 기존 접속·인증 설정을 유지하면서 다음 필드를 병합합니다. 트랙의 `base.json`에도 지정할 수 있고, 같은 필드가 양쪽에 있으면 `worker.json`을 우선합니다.

   ```json
   {
     "debian_collector": "compare",
     "stable_git": "/var/lib/kpctl-native/inputs/linux-stable.git",
     "stable_keyring": "/etc/kpctl/native-builder/linux-stable.gpg"
   }
   ```

4. 다음 수집 주기나 웹의 수집 요청 뒤 **패치 → 빌드 기록**을 봅니다. 특정 버전 쌍을 한 번만 확인하려면 빌더 계정으로 아래 명령을 실행합니다. `fixed.json`은 기준보다 새 릴리스의 `discover` 계획입니다. 이 명령은 선택한 두 Debian 릴리스만 비교하며 타이머의 수집 모드를 바꾸지 않습니다.

   ```sh
   python3 /opt/kpctl/native-builder/kpctl-native-builder.py compare-commits \
     --plan base.json --proof base-proof.json --fixed fixed.json \
     --cache /var/lib/kpctl-native/cache --work-dir /var/lib/kpctl-native/work \
     --controller /etc/kpctl/native-builder/worker.json --fetch
   ```

`--fetch`는 로컬에 없는 stable 태그만 위 공식 원본에서 가져옵니다. 기존 태그를 덮어쓰거나 서명 키를 자동으로 추가하지 않습니다. 별도 미러에서는 필요한 서명 태그와 이력을 미리 준비합니다. 과거 버전이 유효한 Debian 서명 색인에서 사라졌다면 해당 입력을 검증할 수 없습니다. 만료 검사와 소스 검증은 계속 적용됩니다. CNA 피드는 기본으로 kernel.org의 `vulns.git`을 갱신하며 `vulns_git`에 HTTPS 주소 또는 로컬 Git 저장소의 절대 경로를 지정할 수 있습니다.

### 후보와 시험 결과 해석

- 빌더는 예를 들어 `6.1.177-1`의 서명된 `v6.1.177` 태그와 Debian 원본 소스를 대조합니다. 삭제만 허용하는 DFSG 커밋 위에 `debian/patches/series`를 순서대로 쌓고 DEP-3 `Origin`에서 확인한 상류 SHA를 기록합니다. `debian/`과 `.pc/`를 제외한 파일 내용·실행 비트·링크가 `dpkg-source -x` 결과와 같아야 임시 저장소에 릴리스 태그가 생깁니다. 지원하지 않는 quilt 옵션이나 트리 불일치는 수집을 중단합니다.
- CNA의 수정 SHA와 명시된 CVE·상류 커밋을 대조합니다. CVE가 없는 커밋은 선행 변경으로 필요할 때만 포함합니다. 동일 상류 SHA라도 패치 내용이 다르면 검토 대상으로 남깁니다. 기호와 적용 실패 줄을 추적해 선행 커밋을 최대 12개까지 찾습니다. 필요한 변경을 확인할 수 없거나 되돌린 수정은 자동 등록하지 않습니다.
- [Debian 트래커](cve-coverage.md#debian-tracker)에서 기준에 없고 선택한 릴리스에 포함된 수정은 정식, 아직 열린 수정은 출시 전으로 분류합니다. `unimportant`와 `no-dsa`는 시험 전용입니다. 판단이 불명확하면 검토를 요구합니다. 24시간 이내에 받은 목록이 필요하며 등록 직전에 목록 해시와 채널을 다시 대조합니다.
- 어셈블리·빌드 설정만 바뀌거나 `__init` 전용이면 건너뜁니다. 전체 기준 빌드에서 모든 대상 C 파일에 대응하는 오브젝트와 다른 컴파일 단위의 참조가 모두 없을 때도 건너뜁니다. 부분 빌드나 기준 트리가 없는 경우에는 이 검사를 생략합니다. 구조체·정적 데이터·헤더 변경 가능성이 있으면 시험만 합니다. 이 분류는 diff 문맥을 이용한 사전 검사이므로 실제 모듈 검증과 VM 시험이 여전히 필요합니다.
- 단독 시험을 통과하면 기존 활성 순서대로 누적 시험을 합니다. 입력이 같으면 시험 결과를 재사용합니다. 누적 실패 시 의존성과 순서를 유지하며 최대 16회 범위를 줄여 같은 오류가 재현된 후보 목록을 표시합니다. 여러 패치가 함께 원인일 수 있습니다. 시험 캐시는 `cache/commit-trials/`에 두며 기준 영수증·설정·심볼·도구·순서가 있는 패치 본문을 키에 반영합니다.
- 요약의 `files`는 파일 방식에서 조사할 변경 파일 수입니다. 파일 방식 전체를 다시 컴파일하지 않습니다. `mapped`는 연결된 고유 CVE 수, `missing`은 트래커가 두 버전 사이에 해결됐다고 판정했으나 연결되지 않은 CVE 수입니다. 상세 누락 목록은 100개까지 보고합니다. `eligible`은 정식 후보 시험을 통과한 고유 CVE 수입니다. 실제 호스트에 적용됐다는 뜻은 아닙니다.

### 등록과 복귀

비교 결과를 검토한 뒤 `debian_collector`를 `commits`로 바꿉니다. 자동 수집은 최신 검증 Debian 릴리스를 대상으로 합니다. 별도로 `prerelease_tag`를 `v6.1.178`처럼 지정하면 최신 Debian 릴리스보다 앞선 서명 태그까지 추가 조사합니다. stable만으로 고른 후보에는 Debian 수정 릴리스 핀이 생기지 않습니다. 출시 전 모듈을 사용하려면 에이전트도 갱신하고 VM 시험을 통과한 뒤 관리자가 `--prerelease`로 명시적으로 승인해야 합니다.

컨트롤러는 `distribution-proofs/<track>/commits/<channel>/<revision>/<diff-sha256>.json`에 커밋별 영수증을 보관합니다. 새로 적용하는 커밋 순서·해시, 기준 및 대상 트리, 파일별 부모와 필요한 활성 후보를 서명 전에 다시 확인합니다. 소스 검증 실패 시 파일 단위 수집으로 자동 전환하지 않습니다.

`files`로 복귀하면 이후 자동 수집 방식만 바뀝니다. 기존 패치나 배포 모듈은 유지됩니다. 같은 경로에 서로 다른 방식의 활성 패치를 이어 붙일 수 없습니다. 이런 경로는 기존 후보와 누적본을 검토하고 새 기준 트랙에서 전환하세요.

## 실제 대상 설치 및 Secure Boot canary

에이전트는 `/boot/vmlinuz-<ABI>`의 GNU build ID를 실행 메모리와 대조합니다. 식별 실패 시 보고는 유지하되 적용·롤백·커널 준비·재부팅은 보류합니다.

1. **에이전트 설치**: `sudo kpctl install -check -group canary node-01` → `sudo kpctl install -group canary node-01`.
   - Debian 12에서 실행 커널의 기준 핀이 없고 더 새 검증 커널이 있으면 웹에 **커널 점프 가능**이 표시되며 `kpctl host prepare-kernel node-01`로 준비 후 승인 재부팅할 수 있습니다.
2. **서명·MOK 등록**: 컨트롤러 공통 키의 `sign_command`를 고정 절대 경로(예: `/usr/bin/kmodsign`)로 지정합니다. `sudo kpctl signing list` 확인 후 `sudo kpctl signing rollout-cert -host node-01 prod-2026` → 계획된 재부팅 때 콘솔 MokManager 승인 → `sudo kpctl hosts mok-status node-01`로 `enrolled` 확인([절차](secure-boot.md#mok-enrollment)).
3. **시험 VM·승인**: `testvm` 이미지 키로 전체 `track`을 지정합니다. `kpctl patches -kernel "$TRACK"`, `kpctl jobs`, `kpctl log "$JOB"` 확인 후 `sudo kpctl approve "$JOB"`.
4. **canary 검증**: `kpctl hosts`, `kpatch list`, `/sys/kernel/livepatch/$MOD/transition`, `modinfo -F signer`와 SHA256을 대조한 뒤 다음 링으로 승급합니다.

> 검증 범위: `make test`는 오프라인 서명 아카이브·Git·CMS·MOK E2E를 검증합니다. 실제 UEFI MOK 등록, 커널 로드·전환·롤백은 canary 실기/VM에서 확인합니다.

근거: [배포판 모델](../../internal/model/distribution.go), [컨트롤러 검증](../../internal/controller/distribution.go), [네이티브 빌더](../../deploy/kpctl-native-builder.py), [입력 검증](../../deploy/native_inputs.py), [에이전트 식별](../../internal/agent/distribution.go).
