# 설치·커널 준비 문제 해결

<a id="install-troubleshooting"></a>

[운영 목차](README.md) · [에이전트 설치](../install/agent.md) · [재부팅 승인](reboot-approval.md) · [Secure Boot](secure-boot.md) · [증상별 확인](../reference/troubleshooting.md)

## 1. 실패 단계 찾기

| 단계 | 실행 주체 | 실패가 보이는 곳 | 장 |
|---|---|---|---|
| 설치 전 점검 | `kpctl install` / `kpctl autoenroll` SSH 점검 | "점검 실패"·"경고:" 줄, 설치 로그 | [2](#preflight) |
| 설치 스크립트 | `install-agent.sh` (SSH·부트스트랩·로컬 공통) | "설치 실패"와 `!!` 줄 | [3](#script) |
| 등록 | `kpctl-agent -once` | "설치 실패", 컨트롤러 감사 로그 | [4](#enroll) |
| 패치 적용 | 에이전트 주기 실행 | `kpctl hosts`, 웹 호스트 화면 | [5](#apply) |
| 다음 GA 커널 준비 | 에이전트 → `kpctl-prepare-kernel` | 웹 준비 실패 문구, `kernel_prepare.error` | [6](#prepare) |

> DHCP 부트스트랩(`/api/bootstrap/agent.tar.gz`)은 SSH 점검 없이 3장의 스크립트 검사만 실행합니다.

<a id="preflight"></a>

## 2. 설치 전 점검

Debian 사전 점검은 `apt-get update`로 목록을 갱신하며 실패 시 중단합니다. `-force`는 지원 OS의 일반 점검 문제에만 적용됩니다.

| 구분 | 증상 | 원인 | 조치 |
|---|---|---|---|
| 접속 실패 | `SSH 연결 또는 세션 실패` | 네트워크·키·계정·호스트 키 | 질문형 키 등록 또는 `kpctl ssh-key add` |
| 점검 실패 | `Debian apt-get update 실패` | 저장소 APT 오류 | 설치 로그의 실패 저장소 수정 후 재점검 |
| 문제 | `root 가 아니고 비밀번호 없는 sudo 도 안 됩니다` | 권한 부족 | root 또는 NOPASSWD sudo 설정 |
| 문제 | `아키텍처 불일치` | 묶음 아키텍처 불일치 | 대상 아키텍처로 `make dist` |
| 문제 | 컨트롤러 접속 실패 (응답 `000`) | 방화벽·DNS·포트 | SSH 주소 `/healthz`가 200이면 `/etc/hosts`에 `# kpctl` 자동 기록(C10) |
| 문제 | `컨트롤러 또는 빌드 서버입니다` / `컨테이너(lxc) 안입니다` / `systemd 로 부팅하지 않은 시스템` | 미지원 대상 | 패치 대상 VM·물리 서버 선택 |
| 문제 | `CONFIG_LIVEPATCH=y 가 없습니다` / `/lib/modules/<커널> 가 없습니다` | 커널 기능 없음·패키지 삭제 | livepatch 커널·설치된 커널로 재부팅 후 재설치 |
| 문제 | `/var 여유 …MB` (500MB 미만) | 디스크 부족 | 공간 확보 |
| 경고 | `GA generic 커널이 아니어서…` | HWE·파생·미지원 시리즈 | GA 커널 설치·재부팅 (C3) |
| 경고 | `Secure Boot 켜짐` / `커널 lockdown` | 서명 모듈만 로드 | [Secure Boot 운영](secure-boot.md) |
| 경고 | `다른 라이브패치가 올라가 있습니다` | 외부 라이브패치(Canonical 등) | 재부팅으로 제거 (C5) |
| 경고 | `/boot/grub/grubenv` 없음 / `/boot`가 ext 외·LVM·RAID | 자동 커널 준비 불가 | 수동 커널 교체 |
| 경고 | 공식 저장소 접속 불가 / 미러 전체 접속 불가 | 외부 네트워크 차단 | KAIST→카카오 자동 전환([미러 목록](#mirrors)); 전체 차단 시 사내 미러 추가·수동 교체 |
| 경고 | `/boot 여유 …MB` (300MB 미만) | 옛 커널 누적 | `sudo apt autoremove --purge` (256MB 미만 거부) |
| 경고 | `호스트 시계가 … 어긋나` (5분 초과) | NTP 꺼짐 | `sudo timedatectl set-ntp true` |
| 경고 | `curl` 없음 / `dpkg` 중단 / `python3` 없음 / 이미 설치됨 | 최소 이미지·이전 중단·재설치 | 3~4장에서 자동 처리 또는 기존 상태 유지 재설치 |

<a id="script"></a>

## 3. 설치 스크립트 (`install-agent.sh`)

재실행(멱등)이 안전합니다.

| 증상 | 원인 | 처리 |
|---|---|---|
| `!! CONFIG_LIVEPATCH` / `/lib/modules` / `systemd` / 컨테이너 / 인프라 서버 | 2장 필수 조건 미충족 | 2장 조치 |
| `등록 토큰에 영문/숫자/._- 외의 문자가 있습니다` | 토큰 복사 오류 | 토큰 파일 재생성 |
| 자동 `dpkg --configure -a` 실패 (`!! dpkg 복구 실패`) | 깨진 패키지 | 출력된 패키지 수동 복구 후 재실행 |
| 자동 미러 전환(`kaist`·`kakao`) / 모두 실패 | 저장소 차단·`Failed to fetch` | 별도 목록(`/var/cache/kpctl-apt-mirror`)으로 시도(호스트 `sources.list` 미변경) |
| `!! 경고: python3 설치 실패` | 오프라인·저장소 오류 | 설치 계속(패치 적용 정상, 커널 자동 준비만 불가) |
| `!! 저장소에 kpatch 패키지가 없고 설치 묶음에도 kpatch 가 없습니다` / `kpctl-prepare-kernel.py` 누락 | 불완전 묶음 | `make dist`로 묶음 재생성 |
| apt 5분 대기 후 실패 | 다른 apt·unattended-upgrades 잠금 | 완료 후 재실행 |

<a id="enroll"></a>

## 4. 등록 (`kpctl-agent -once`)

실패 시 바이너리·설정은 남고 서비스는 꺼져 있습니다. 원인 해결 후 재설치하면 됩니다.

| 증상 | 원인 | 조치 |
|---|---|---|
| TLS `expired or is not yet valid` | 시계 어긋남 | `timedatectl set-ntp true` 후 재설치 |
| TLS `unknown authority` | CA 불일치 | `-ca`로 컨트롤러 CA 지정 |
| HTTP 401 / 403 | 토큰 오류·교체 | 컨트롤러 `enroll-<그룹>.token` 확인 |
| 접속 거부·시간 초과 | 컨트롤러 중지·방화벽·옛 IP | 컨트롤러 상태 및 `/etc/hosts`의 `# kpctl` 확인 |

<a id="after-reboot"></a>

### 전체 재시작 후 연결 안 될 때

컨트롤러에서 `kpctl status`로 비활성 유닛과 관리망 접근을 먼저 확인합니다.

| 증상 | 원인 | 조치 |
|---|---|---|
| `connection refused` | 컨트롤러·관리망 서비스 미활성 | `systemctl status/is-enabled kpctl-controller` 확인 후 필요한 유닛만 `enable` |
| `lookup … no such host` | cloud-init이 `/etc/hosts` 덮어씀 | DNS 또는 cloud-init 템플릿에 관리 주소 유지 |
| `Name or service not known` (관리망 DNS 이름) | `resolv.conf`에서 외부 DNS가 dnsmasq보다 앞섬 | `/etc/hosts`에 `<컨트롤러 IP> <이름> # kpctl` 고정 또는 재설치(C10) |
| 빌더 IP 변경 | DHCP 고정 예약 없음 | `kpctl dhcp reserve <IP>` |
| 빌드 서버 `failed` | 컨트롤러 재시작 중 단절·인증 오류(4xx) | 빌더 로그·`last_seen` 확인(5xx·연결 거부는 자동 재시도) |
| `unknown authority` | 사설 CA 미신뢰 | `ca_file`·신뢰 저장소 확인 |

<a id="apply"></a>

## 5. 패치 적용

| 증상 | 원인 | 조치 |
|---|---|---|
| `외부 라이브패치 … 활성 또는 전환 중` | 타 공급자 패치 활성 | 재부팅으로 제거 (C5) |
| `전환이 끝나지 않아…` / `전환 완료 확인 실패` | 패치 함수 내 대기 프로세스 | 다음 주기 자동 재시도; 지속 시 `/sys/kernel/livepatch/*/transition` 확인 |
| `모듈 해시 불일치` / `ELF 검사 실패` | 전송 손상·산출물 오류 | 컨트롤러 산출물·프록시 확인 |
| `blocked_mok_missing` / `blocked_artifact` | 서명·MOK 미등록 | [Secure Boot 운영](secure-boot.md), [문제 해결](../reference/troubleshooting.md) |

<a id="prepare"></a>

## 6. 다음 GA 커널 자동 준비

실패 시 6시간 뒤 재시도합니다. 원인 해결 후 웹 **원인 해결 후 다시 준비** 또는 `kpctl host prepare-kernel <호스트>`를 실행하면 대기를 한 번 건너뛰고 즉시 재시도합니다.

| `kernel_prepare.error` | 원인 | 조치 |
|---|---|---|
| `커널 준비 도우미 … 없습니다` / `python3: No such file` | 구 묶음·python3 누락 | 새 묶음 `kpctl install` 또는 `apt-get install python3` 후 재요청 |
| `boot_target_path` 오류 / `unconfigured packages` | 설정 변경·dpkg 중단 | `boot_target_path` 기본값 복원 / `sudo dpkg --configure -a` |
| `only the matching Ubuntu GA generic` / `unsupported architecture` | HWE·파생·미지원 아키텍처 | GA 커널 전환 또는 미지원 |
| `no usable package mirror` / `invalid mirror line` | 미러 전체 차단·형식 오류 | 미러 HTTP 허용 또는 `mirrors.list` 수정 후 재배포 |
| `no published package` / `a newer GA ABI is not yet published` | 색인 미완·새 커널 미출시 | 대기(정상) |
| `insufficient /boot free space` (256MB 미만) | `/boot` 부족 | `apt autoremove --purge` 후 재요청 |
| `plain ext2/3/4` 필요 / `existing next-boot selection` / `saved fallback` | LVM·RAID·수동 `grub-reboot`·`GRUB_DEFAULT` 덮어씀 | 수동 교체 / `grub-editenv list` 확인·해제 / `99-kpctl-boot.cfg` 확인 |
| `would change a non-kernel package` / `unsafe package plan` | 보류·깨진 의존성 | `apt-get check`, `apt-mark showhold` 확인 |
| `initrd`·모듈·패키지 검증 실패 / `에이전트 재시작` / `deadline exceeded` | 디스크 부족·재설치 겹침·45분 초과 | 공간·미러 확인 후 재요청 |
| `준비 기록·파일 검토 필요 (자동 갱신 중지)` | 실패 후 잔여 기록 불일치 | `boot-target.json`과 `/boot` 검토·정리 후 재요청 |

<a id="mirrors"></a>

### 미러 목록 (`deploy/mirrors.list`)

설치·커널 준비·사전 점검이 공통으로 `/etc/kpctl/mirrors.list`를 위에서부터 시도합니다(모두 공식 Ubuntu 서명 키로 검증).

| 순서 | 이름 | amd64 | arm64 |
|---|---|---|---|
| 1 | official | `archive.ubuntu.com/ubuntu` (보안: `security.ubuntu.com`) | `ports.ubuntu.com/ubuntu-ports` |
| 2 | kaist | `ftp.kaist.ac.kr/ubuntu` | `ftp.kaist.ac.kr/ubuntu-ports` |
| 3 | kakao | `mirror.kakao.com/ubuntu` | 없음 |

형식은 `이름 아키텍처 저장소-주소 [보안-주소]`입니다. 수정 후 `make dist` 또는 `/usr/local/share/kpctl/agent/mirrors.list` 갱신 뒤 `kpctl install`로 재배포합니다.

<a id="combinations"></a>

## 7. 복합 원인 정리

| # | 조합 | 결과·해결 |
|---|---|---|
| C1·C2 | 미러 전체 차단 × (`readelf` 또는 `python3` 없음) | `readelf` 없으면 kpatch 묶음 설치 실패(사내 미러·binutils 사전 설치 필요). `python3` 없으면 패치 적용은 정상, 커널 자동 준비만 불가 |
| C3 | HWE·파생 커널 | 패치 빌드·자동 준비 모두 거부. `linux-image-generic` 설치 후 재부팅 |
| C4–C6 | 외부 라이브패치 / Secure Boot 미등록 × 커널 점프 | 재부팅 1회로 묶을 수 있으나 MOK 승인은 콘솔 담당자 필요(무인 자동 점프 금지) |
| C7·C8 | `/boot` 부족 × LVM·RAID | LVM·RAID는 공간 정리 후에도 자동 준비 불가(수동 교체). ext는 `autoremove --purge` 후 재요청 |
| C9 | 시계 어긋남 × 새 CA | 등록 단계 TLS 실패 → 시간 동기화 후 재설치 |
| C10 | 등록 시 `/etc/hosts` 고정 | 에이전트·빌더·자동등록·부트스트랩 모두 URL이 도메인이면 `/etc/hosts`에 `IP 이름 # kpctl` 고정(DNS 순서 변화 방지). 컨트롤러 IP 변경 시 재설치로 갱신 |
| C11–C13 | 구 묶음 / 준비 중 재설치 / 설치 후 dpkg 중단 | 새 묶음 재설치 또는 `dpkg --configure -a` 후 **원인 해결 후 다시 준비** |
| C14·C15 | 실행 커널 삭제 / DHCP 부트스트랩 | 디스크 커널로 재부팅. 부트스트랩은 사전 점검이 없으므로 `kpctl install -check` 또는 `kpctl hosts`로 확인 |
| C16–C20 | 미러 일부 IP 차단 / 수동 요청 잔존 / `Failed to fetch` / arm64·미러 지연 | 미러 3회 재시도 및 `Failed to fetch` 감지 자동 전환. 수동 요청 취소는 `kpctl host prepare-kernel <호스트> -cancel`. arm64는 official→kaist 2곳 지원 |

근거: [hostcheck.go](../../internal/remote/hostcheck.go), [preflight_script.go](../../internal/remote/preflight_script.go), [install-agent.sh](../../deploy/install-agent.sh), [kpctl-prepare-kernel.py](../../deploy/kpctl-prepare-kernel.py), [kernel_prepare.go](../../internal/agent/kernel_prepare.go), [kpatch.go](../../internal/agent/kpatch.go), [handlers_agent_report.go](../../internal/controller/handlers_agent_report.go).
