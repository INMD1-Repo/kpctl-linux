# CLI 명령 모음

<a id="commands"></a>

`kpctl`은 `KPCTL_URL`·`KPCTL_TOKEN`·`KPCTL_CA`(미설정 시 `/etc/kpctl/kpctl.env`, `KPCTL_ENV`로 변경)를 읽습니다. `kpctl update`, `kpctl signing init-key`, `kpctl testvm setup`은 토큰 없이 로컬 동작합니다.

## 상태 조회

<a id="inspect"></a>

```sh
kpctl status
kpctl jobs
kpctl hosts
kpctl log 12
kpctl patches -kernel 6.8.0-85-generic
kpctl signing list
kpctl auto
```

## 패치 제출·빌드·승인·롤백

<a id="patch-rollout"></a>

플래그는 위치 인자 앞에 씁니다(`approve`는 작업 번호 뒤 `--prerelease`도 허용).

```sh
kpctl submit -kernel 6.8.0-85-generic -cve CVE-2026-12345 -title '검토한 수정' fix.patch
kpctl patch disable p000012            # 다음 누적 빌드에서만 제외 (재빌드·승인 필요)
kpctl patch enable p000012
kpctl build -kernel 6.8.0-85-generic
kpctl approve 12
kpctl promote -kernel 6.8.0-85-generic -ring 2    # 관찰·건강 무시 시 -force
kpctl rollback -kernel 6.8.0-85-generic -version 2 # -version 0은 패치 전체 제거
```

출시 전 채널(음수 버전, `test_vm.enabled=true` 및 명시 옵션 필수):

```sh
kpctl build -kernel 6.8.0-85-generic --prerelease
kpctl approve 13 --prerelease
kpctl promote -kernel 6.8.0-85-generic -ring 2 --prerelease
kpctl rollback -kernel 6.8.0-85-generic -version -1 --prerelease
```

## 호스트·재부팅·MOK 관리

<a id="hosts"></a>

```sh
kpctl host set node-01 -ring 1 -policy drain
kpctl host prepare-kernel node-01                # 다음 공식 GA 커널 설치 요청 ([커널 점프](reboot-approval.md#web-jump))
kpctl host cordon node-01
kpctl host reboot node-01 -kernel 6.8.0-86-generic
kpctl host cancel-reboot node-01
kpctl host uncordon node-01
```

MOK 예약·조회([절차](secure-boot.md#mok-enrollment)):

```sh
kpctl signing rollout-cert -host node-01 prod-2026
kpctl hosts mok-status node-01
kpctl hosts mok-password node-01                 # 비공개 터미널에서 조회(감사 기록)
```

> `host delete`는 컨트롤러 등록만 삭제합니다. 원격 에이전트 제거는 `uninstall`을 사용하세요.

## 자동화·원격 설치·SSH·DHCP

<a id="automation-install"></a>

```sh
kpctl auto pause | resume
kpctl auto hold 6.8.0-85-generic
kpctl auto clear 6.8.0-85-generic
kpctl install -check -group canary node-01
kpctl install -group canary node-01              # 인자 생략 시 질문형
kpctl install -group server -hosts-file hosts.txt
kpctl uninstall node-01                          # 패치 제거 포함 시 -remove-patches
kpctl install-builder -check build-noble
kpctl install-builder -stop-running build-noble 6.8.0-136-generic -- --memory-mib 16384
kpctl autoenroll -dry-run
kpctl dhcp leases
kpctl ssh-key list
kpctl ssh-key add -role test -user admin testvm-admin.key   # 시험 VM 전용 키 (testvm setup 만 사용)
kpctl ssh-key show -cloud-init > kpctl-client.yaml
kpctl testvm setup -check -ssh-user admin 192.0.2.31            # 시험 VM 게스트 점검 (무변경)
kpctl testvm setup -mode sb_on -ssh-user admin 192.0.2.31       # 시험 VM 게스트 준비, test_vm.fixed 조각 출력
```

- `install-builder`는 OS에 맞춰 Ubuntu(`setup-builder.sh`) 또는 Debian 12(`setup-native-builder.sh`, 자동 핀 옵션 `-auto-pin`) 묶음을 자동 선택합니다([네이티브 빌더](distribution-kernels.md#빌더-준비와-입력-고정)).
- 계정은 `-ssh-user`·`-build-user`로 지정합니다. `bootstrap` 출력에는 등록 토큰이 포함되므로 파일 권한을 제한하세요.
- `testvm setup`은 지정한 게스트 한 대만 준비하고 컨트롤러 설정은 바꾸지 않습니다. 출력된 `test_vm` 조각은 운영자가 직접 넣습니다([시험 VM 준비](test-vm.md#ssh-setup)).

## 자동 업데이트 (`kpctl update`)

<a id="update"></a>

상세 보존 항목은 [업그레이드와 복구](upgrade.md#git-update)를 참고하세요.

| 명령 | 동작 |
| --- | --- |
| `kpctl update -check` | 버전·역할·원격 빌더·새 커밋 확인 (무변경) |
| `sudo kpctl update` / `-dev` / `now` | `origin/main` / `origin/Dev` / 현재 브랜치 기준 갱신 (원격 빌더 동시 갱신) |
| `sudo kpctl update -builders` | 등록된 원격 빌더만 SSH 재갱신 |
| `kpctl update -install-hook` / `-uninstall-hook` | `git pull` 자동 업데이트 `post-merge` 훅 설치·제거 |

자주 쓰는 옵션: `-no-builders`, `-builder-hosts <목록>`, `-role auto|controller|builder|native-builder`, `-branch <이름>`, `-repo <경로>`, `-web`, `-force`, `-no-restart`, `-no-hook`.

근거: [main.go](../../cmd/kpctl/main.go), [commands.go](../../cmd/kpctl/commands.go), [commands_host.go](../../cmd/kpctl/commands_host.go), [signing.go](../../cmd/kpctl/signing.go), [install.go](../../cmd/kpctl/install.go), [install_builder.go](../../cmd/kpctl/install_builder.go), [wizard.go](../../cmd/kpctl/wizard.go), [testvm.go](../../cmd/kpctl/testvm.go), [update.go](../../cmd/kpctl/update.go).
