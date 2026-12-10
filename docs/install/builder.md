# LTS별 빌더 설치

[설치 순서](README.md)

대상 커널의 배포판·시리즈와 빌더 OS를 맞춥니다. 기본 설치는 rootless 컨테이너와 대상 커널 GCC 프로파일을 준비합니다(`--host-mode`는 호스트 직접 빌드).

## 컨트롤러에서 원격 설치 (권장)

```sh
sudo kpctl install-builder                           # 질문형
sudo kpctl ssh-key copy build-noble                  # 키 미등록 시 1회
sudo kpctl install-builder -check build-noble        # 사전 점검만
sudo kpctl install-builder build-noble               # 설치
sudo kpctl install-builder build-jammy 5.15.0-160-generic -- --memory-mib 16384 --no-cache
```

- **자동 묶음 선택**: 호스트 OS와 커널 이름(`*-generic` → `ubuntu/`, `*-amd64` → `debian/`)을 대조해 맞는 묶음 하나만 전송합니다. Debian 사전 점검은 `apt-get update` 실패 시 중단합니다.
- **대상 커널 생략**: 같은 시리즈의 등록 호스트에서 GA 커널을 자동 선택합니다(없으면 직접 지정).
- **주요 옵션**: `-ssh-user`(SSH 계정), `-build-user`(서비스 계정, 기본 `kpbuild`), `-reset-config`(`builder.json` 재생성), `-stop-running`(실행 중 빌더 재설치), `-timeout 8h`(장시간 다운로드 대응). 상세 로그는 `kpctl-install-logs/<호스트>.install-builder.log`에 남습니다.
- **스냅샷·이미지 빌드**: 서명 스냅샷에서 대상 GCC를 검증(기본 제한 20분, `snapshot-probe.log`) 후 이미지를 빌드합니다(기본 180분, `image-build.log`). 스냅샷 서버 장애 시 이번 설치만 Ubuntu 공식 저장소로 대체하려면 `-- --allow-live-fallback`을 전달합니다(일회성, 서명·해시 오류는 중단).
- **자동 준비 재시도**: 빌더 서비스가 프로파일 준비 중 일시적 APT HTTP 오류(429/5xx)를 만나면 작업을 대기열에 되돌리고 30분 뒤 재시도합니다.

## 직접 설치 (`dist/builder/ubuntu/`)

<!-- config-example: builder -->
```json
{
  "controller_url": "https://ctl.mgmt.example.test:8443",
  "token": "replace-with-builder-token-0123456789",
  "ca_file": "/etc/kpctl/tls/ca.crt",
  "series": "noble",
  "controller_kernel_inputs": true,
  "work_dir": "/var/lib/kpctl-builder",
  "git_root": "/srv",
  "discover_minutes": 60,
  "update_check_minutes": 5,
  "max_kernels": 2,
  "sandbox": {
    "profiles_dir": "/var/lib/kpctl-builder/environments/noble",
    "auto_prepare": true,
    "retry_clean": true,
    "prepare": {"memory_mib": 12288, "pids": 4096, "min_free_gib": 60, "cache_gib": 20, "cache_total_gib": 40, "snapshot": "auto", "snapshot_timeout_minutes": 20, "image_timeout_minutes": 180}
  },
  "cve_feed": {"enabled": false}
}
```

```sh
cd dist/builder/ubuntu
sudo ./setup-builder.sh --config /secure/builder.json --ca-file /secure/ca.crt --no-start 6.8.0-136-generic
sudo -u kpbuild -H /usr/local/bin/kpctl-builder -config /etc/kpctl/builder.json -check-config
sudo systemctl enable --now kpctl-builder
```

- `dist/builder/ubuntu/` 전체를 복사해야 합니다(`--plan`으로 설치 계획 사전 확인, `--user NAME`으로 서비스 계정 지정).

## 기본 동작 요약

- 주기: 작업 확인 30초, 전체 수집 60분, 정식 상한 확인 5분.
- `max_kernels`: 생략 시 무제한, 위 예시는 최근 2개 ABI.
- `sandbox` 설정 시 실패해도 호스트 빌드로 자동 우회하지 않습니다.
- 출시 전 브랜치·CNA 매핑은 [F23·F24](../features/prerelease-and-cna.md#f23)를 따릅니다.

근거: [install_builder.go](../../cmd/kpctl/install_builder.go), [builder.go](../../internal/remote/builder.go), [setup-builder.sh](../../deploy/setup-builder.sh), [config_load.go](../../internal/builder/config_load.go), [task.go](../../internal/builder/task.go), [published.go](../../internal/builder/published.go), [klp.go](../../internal/builder/klp.go), [kpctl-builder.service](../../deploy/systemd/kpctl-builder.service).
