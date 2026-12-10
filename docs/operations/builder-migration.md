# 빌더 이전

<a id="builder-migration"></a>

컨트롤러의 작업·패치·배포 상태는 컨트롤러에 남습니다. 빌더 이전에서는 설정·CA·`work_dir`·커널 소스·디버그 입력·격리 프로파일·로컬 실패 증거를 함께 관리합니다.

<a id="migration-plan"></a>

## 이전 절차

1. **사전 확인·중지**: `kpctl status`·`kpctl jobs` 확인, 필요 시 해당 커널 `auto hold`. 진행 중인 빌드·업로드 완료 후 정상 중지(SIGKILL 금지).
   ```sh
   sudo systemctl stop kpctl-builder
   sudo systemctl is-active kpctl-builder
   ```
2. **백업**: `/etc/kpctl/builder.json`, CA, `work_dir`, 프로파일·로그 백업(토큰 권한 제한, 전체 백업은 [일관된 백업](upgrade.md#backup)).
3. **새 서버 준비**: [빌더 설치](../install/builder.md)로 `kpbuild`·rootless 런타임·대상 커널 입력·현재 도우미를 설치합니다(호스트 OS가 다르면 프로파일 재생성).
4. **복원·검증·시작**: 경로(`git_dir`, `vmlinux`, `profiles_dir`)와 `kpbuild` 소유권을 맞춘 뒤 시작합니다(손상 캐시는 재생성).
   ```sh
   sudo -u kpbuild -H /usr/local/bin/kpctl-builder -config /etc/kpctl/builder.json -check-config
   sudo systemctl daemon-reload && sudo systemctl enable --now kpctl-builder
   sudo journalctl -u kpctl-builder -f
   ```
5. **전환 완료**: heartbeat·공식 상한 태그·실제 빌드 업로드를 확인한 뒤 구 빌더 서비스를 비활성화합니다.

<a id="new-channels"></a>

## 출시 전·CNA feed 사용 시

- `work_dir/prerelease/<커널>.json`과 `trial-failures/prerelease/`는 재검토 증거이므로 함께 보존합니다.
- `cve_feed` 활성화 시 새 서버에서 원격 갱신이 가능해야 합니다(복사한 구 캐시만으로 성공 처리 안 함).
- 구 빌더로 되돌릴 때는 [컨트롤러 복구](upgrade.md#downgrade)와 호환성을 함께 확인하세요.

근거: [worker.go](../../internal/builder/worker.go), [kpctl-builder.service](../../deploy/systemd/kpctl-builder.service), [prerelease.go](../../internal/builder/prerelease.go), [cve_feed.go](../../internal/builder/cve_feed.go).
