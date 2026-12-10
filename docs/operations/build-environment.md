# 빌드 환경과 캐시

<a id="build-environment"></a>

기본 빌더 설치는 `kpbuild` 사용자와 rootless 컨테이너로 대상 커널의 GCC·소스·심볼을 고정합니다. 격리 환경 오류가 발생해도 호스트 빌드로 자동 전환하지 않습니다.

<a id="prepare-environment"></a>

## 설치와 자원 한도

```sh
sudo ./setup-builder.sh --plan --no-cache 6.8.0-85-generic
sudo ./setup-builder.sh --config /안전한/경로/builder.json --no-start 6.8.0-85-generic
sudo -u kpbuild -H /usr/local/bin/kpctl-builder -config /etc/kpctl/builder.json -check-config
sudo systemctl enable --now kpctl-builder
```

- 기본 한도: 메모리 `12288 MiB`, PID `4096`, 시작 최소 여유 `60 GiB`, 커널별 기준 캐시 `20 GiB`, 전체 봉인 캐시 `40 GiB`(`--no-cache` 또는 `--cache-gib 0`으로 비활성화).
- `setup-build-environment.sh`는 기존 호스트 패키지 업그레이드·제거가 필요한 계획을 거부합니다.

<a id="pins"></a>

## 입력 고정과 도구 선택

- 프로파일은 digest 고정 이미지, 대상 커널 헤더의 GCC, 서명 APT 스냅샷(`snapshot=auto`), 고정 kpatch 레시피를 사용합니다.
- `build_tool=auto`는 대상 config의 `CONFIG_KLP_BUILD=y` 여부에 따라 `klp-build` 또는 `kpatch-build`를 선택합니다.
- `controller_kernel_inputs=true`이면 컨트롤러 캐시에서 검증된 커널 입력 패키지를 받습니다.

<a id="cache-and-failure"></a>

## 캐시·타임아웃·실패 조사

- 기준 빌드 캐시는 입력·프로파일별로 봉인되어 읽기 전용으로 재사용됩니다.
- `build_timeout_minutes`(기본 180분)는 **첫 기준 빌드(ccache 준비)**와 **실제 패치 빌드** 각각에 따로 적용됩니다(전체 대기 `2 × build_timeout_minutes + 15분`, 중단 컨테이너 정리는 최대 10분).
- 로그 확인:
  ```sh
  sudo journalctl -u kpctl-builder --since today
  sudo -u kpbuild -H /usr/local/libexec/kpctl-build-environment kernel-inventory --profiles-dir /var/lib/kpctl-builder/environments/noble
  ```
- 로컬 증거 경로: `work_dir/job-<번호>/`, `trial-<커밋>/build.log`, `prerelease-trial-<커밋>/build.log`. 환경 오류·검증 실패로 보안 패치를 자동 제외하지 않습니다.

근거: [config.go](../../internal/builder/config.go), [setup-builder.sh](../../deploy/setup-builder.sh), [kpctl-build-environment.py](../../deploy/kpctl-build-environment.py), [failure.go](../../internal/builder/failure.go), [builder.example.json](../../configs/builder.example.json).
