# 업그레이드와 복구

<a id="upgrade"></a>

컨트롤러, CLI, 에이전트 묶음, 빌더, 외부 도우미는 같은 버전으로 맞춰 관리합니다. 업그레이드 자체는 호스트 재부팅 승인을 만들지 않습니다.

> **외부 서명기 주의**: 실제 서명자의 공개 DER(`cert`)가 설정되어 있지 않으면 업그레이드 직후 서명 승인이 차단됩니다. `sudo kpctl signing list`로 먼저 확인하세요.

## 빠른 업데이트 (`kpctl update`)

<a id="git-update"></a>

컨트롤러·빌더에서 실행하면 설치된 역할을 자동 감지해 Git pull → 빌드 → 교체 → 서비스 재시작을 한 번에 처리합니다(API 토큰 불필요).

| 명령 | 동작 |
| --- | --- |
| `kpctl update -check` | 변경 없이 현재 버전·역할·원격 빌더·새 커밋 확인 |
| `sudo kpctl update` | `origin/main` 기준 갱신 (컨트롤러는 등록된 원격 빌더도 SSH 동시 갱신) |
| `sudo kpctl update -dev` | `origin/Dev` 기준 갱신 (원격 빌더 포함) |
| `sudo kpctl update now` | 현재 체크아웃 브랜치 최신 커밋 반영 (`-now`와 동일) |
| `sudo kpctl update -builders` | 등록된 원격 빌더(Ubuntu·Debian)만 SSH 재갱신 |
| `sudo kpctl update -no-builders` | 컨트롤러만 갱신 (원격 빌더 제외) |
| `sudo kpctl update -force` / `-web` | 동일 커밋 강제 재설치 / React 웹 재빌드 포함 |
| `kpctl update -install-hook` / `-uninstall-hook` | `git pull` 시 자동 실행되는 `post-merge` 훅 설치·제거 (1회 생략: `KPCTL_SKIP_AUTO_UPDATE=1 git pull`) |

추가 옵션: `-role auto|controller|builder|native-builder`, `-branch <이름>`, `-repo <경로>`, `-builder-hosts <목록>`, `-no-restart`, `-no-hook`.

### 역할별 갱신 범위와 보존 항목

| 역할 | 갱신 파일 | 재시작 |
| --- | --- | --- |
| 컨트롤러 | `/usr/local/bin/{kpctl-controller,kpctl}`, `/usr/local/share/kpctl/{agent,builder}`, `kpctl-cve-inventory`, 컨트롤러 유닛 | `kpctl-controller` |
| Ubuntu 빌더 | `/usr/local/bin/{kpctl-builder,kpctl}`, 디버그·입력·sandbox 도우미, `kpctl-builder.service` | `kpctl-builder` (작업 중이면 `--no-block`) |
| Debian 빌더 | `/usr/local/bin/{kpctl-builder,kpctl}`, `/opt/kpctl/native-builder/*`, `kpctl-native-builder.{service,timer}` | `kpctl-native-builder.timer` (진행 중 빌드 유지, 활성화(enabled)됐는데 멈춰 있으면 다시 시작) |

- **보존**: `/etc/kpctl/*.json`, 토큰, TLS·서명·SSH 키, `/var/lib/kpctl*`, 빌더 커스텀 `User=`/`Group=` 및 `*.service.d/`.
- **안전 장치**: 저장소에 미커밋 변경이 있으면 pull을 거부합니다.

<a id="backup"></a>

## 일관된 백업

큰 업그레이드 전에는 자동 배포를 멈추고 진행 중인 승인·VM 시험·재부팅 승인을 정리한 뒤 서비스를 중지하고 백업합니다.

| 서버 | 백업 대상 |
| --- | --- |
| 컨트롤러 | `/etc/kpctl/`(설정·토큰·TLS·서명·SSH 키), `data_dir` 전체(숨김 `.unsigned-*`·`signed-<키>/` 포함) |
| 빌더 | `builder.json`·CA, `work_dir` 전체, 소스·프로파일 경로 |
| 에이전트 | `agent.json`, `/var/lib/kpctl-agent/`, `/var/lib/kpatch/`, 수정한 재부팅 훅 |

## 수동 업그레이드 (폐쇄망 `dist/` 방식)

```sh
sudo systemctl stop kpctl-controller
# dist/controller 설치 (docs/install/controller.md 절차)
sudo systemctl daemon-reload && sudo systemctl start kpctl-controller
sudo kpctl status && sudo kpctl signing list
```

- **서명 점검**: 업그레이드 전 `sudo kpctl hosts`·`sudo kpctl signing list`로 서명 설정과 호스트 보안 상태를 확인하고 canary에서 먼저 검증하세요([등록·확인](secure-boot.md#mok-enrollment)).
- **Ubuntu 빌더 `self_update`**: `self_update=true`와 `KPCTL_BUILDER_UPDATE_PATH`가 있으면 `kpctl-builder` 바이너리만 SHA256·`-h` 검증 후 자동 교체합니다(도우미·유닛까지 갱신하려면 `sudo kpctl update`). 설정 사전 검사: `sudo -u kpbuild -H /usr/local/bin/kpctl-builder -config /etc/kpctl/builder.json -check-config`.
- **에이전트**: 새 묶음으로 `kpctl install` 또는 `install-agent.sh` 재실행(등록·적용 패치·재부팅 훅 유지, `agent.json`은 재생성).

<a id="downgrade"></a>

## 이전 버전으로 복구

출시 전 음수 작업·링 overlay가 있는 상태는 이전 컨트롤러로 바로 다운그레이드할 수 없습니다.

1. 출시 전 수집을 끄고 링 목표를 정식 released 버전으로 되돌려 overlay를 해제합니다.
2. 호스트 적용·전환 완료와 재부팅·MOK 상태를 확인하고 현 시점을 백업합니다.
3. 복구 시점의 실행 파일·설정·**전체 `state`와 `artifacts`**를 한 쌍으로 복원합니다(서로 다른 시점 혼합 금지).
4. 자동 배포 중지 상태로 시작해 링 목표·키별 사본·pin·빌더 호환을 확인한 뒤 재개합니다([키 교체](secure-boot.md#key-rotation)).

근거: [state_store.go](../../internal/controller/state_store.go), [update.go](../../cmd/kpctl/update.go), [updater.go](../../internal/updater/updater.go), [selfupdate.go](../../internal/builder/selfupdate.go), [builder_update.go](../../internal/controller/builder_update.go), [install-agent.sh](../../deploy/install-agent.sh), [testvm.go](../../internal/controller/testvm.go).
