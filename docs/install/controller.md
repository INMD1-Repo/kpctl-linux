# 컨트롤러 설치

[설치 순서](README.md)

`dist/controller/` 전체를 서버에 복사하고 root로 실행합니다. 인자 없이 실행하면 NIC·도메인·IP·DHCP 범위를 계산해 제안하는 질문형 설치가 진행됩니다.

```sh
cd dist/controller
sudo ./setup-controller.sh                                                     # 질문형
sudo ./setup-controller.sh -N eno2 -D                                          # 관리망 자동 계산 확인(무변경)
sudo ./setup-controller.sh -n ctl.mgmt.example.test -i 192.0.2.10 -u ops -S -y # DHCP 없이 옵션 설치
```

- 재실행 시 기존 `/etc/kpctl/kpctl.env`의 이름·IP·SSH 계정과 기존 설정·키를 유지합니다(변경하려면 `-n`/`-i`/`-u` 지정).
- 주요 옵션: `-S`(서비스 시작 생략), `-y`(SSH 키 질문 생략), `-k <키>`(클라이언트 SSH 개인키), `-b <키>`(빌더 SSH 키, 반복 가능).

## 초기 설정

<a id="module-signing-key"></a>

### 모듈 서명 키 준비

서명 설정이 비어 있으면 컨트롤러 시작 시 `<data_dir>/signing/kpctl-managed/`에 공통 키를 자동 생성하고 인증서 지문을 고정합니다(Ubuntu에서는 필요 시 `kmodsign` 설치).

직접 키를 생성하려면 `kpctl` 서비스 계정으로 실행합니다(API 토큰 불필요, RSA-3072, 유효기간 5년, Ubuntu shim 모듈 EKU `1.3.6.1.4.1.2312.16.1.2`). 키 교체는 [키 교체 순서](../operations/secure-boot.md#key-rotation)를 따릅니다.

```sh
sudo mkdir -m 0700 /etc/kpctl/signing && sudo chown kpctl:kpctl /etc/kpctl/signing
sudo -u kpctl -- kpctl signing init-key prod-2026
sudo -u kpctl -- openssl x509 -inform DER -in /etc/kpctl/signing/prod-2026/module.der -noout -subject -enddate -fingerprint -sha256
```

- 강제 종료로 `.init-key-*` 임시 디렉터리가 남으면 `pgrep -af '[k]pctl signing init-key'`로 실행 중이 아님을 확인한 뒤 정확한 이름만 제거합니다.
- `sign-file` 서명을 쓰면 컨트롤러에 대상 ABI의 `linux-headers-$K`와 `openssl`이 필요합니다.
  ```sh
  K=6.8.0-85-generic
  sudo apt-get install openssl "linux-headers-$K"
  sudo -u kpctl -- openssl cms -help >/dev/null 2>&1 && test -x "/usr/src/linux-headers-$K/scripts/sign-file"
  ```

초기 설치의 `"sign_command": []`를 제거하고 `signing` 블록을 병합합니다(외부 래퍼·HSM도 실제 서명자 `cert` DER 명시 필수).

<!-- config-example: controller -->
```json
{
  "listen": ":8443",
  "tls_cert": "/etc/kpctl/tls/server.crt",
  "tls_key": "/etc/kpctl/tls/server.key",
  "data_dir": "/var/lib/kpctl",
  "admin_tokens": {"ops": "replace-with-admin-token-0123456789"},
  "builder_token": "replace-with-builder-token-0123456789",
  "enroll_tokens": [
    {"name": "canary", "token": "replace-with-canary-token-0123456789", "ring": 1, "reboot_policy": "drain"},
    {"name": "server", "token": "replace-with-fleet-token-0123456789", "ring": 2, "reboot_policy": "drain"}
  ],
  "rings": [1, 2],
  "min_soak_minutes": {"2": 1440},
  "auto_rollout": {"enabled": false},
  "signing": {
    "mode": "always",
    "keys": [{
      "id": "prod-2026",
      "active": true,
      "cert": "/etc/kpctl/signing/prod-2026/module.der",
      "sign_command": ["/usr/src/linux-headers-{kernel}/scripts/sign-file", "sha256", "/etc/kpctl/signing/prod-2026/module.priv", "/etc/kpctl/signing/prod-2026/module.der", "{module}"]
    }]
  },
  "test_vm": {"enabled": false}
}
```

- 인증서 ID와 DER 해시는 상태에 고정되므로 같은 ID에 다른 인증서를 넣으면 시작이 거부됩니다.
- VM 검사는 [고정 VM](../../configs/testvm.example.json) 또는 [일회용 QEMU](../../configs/testvm-qemu.example.json) 예제를 참고하세요([F22](../features/test-vm.md#f22)).

## 시작과 확인

```sh
sudo systemctl enable --now kpctl-controller
sudo kpctl status
sudo kpctl signing list
```

CLI는 `KPCTL_URL`·`KPCTL_TOKEN`·`KPCTL_CA`(미설정 시 `/etc/kpctl/kpctl.env`)를 읽습니다. 웹 Settings에서 변경한 값은 `settings.json`에 저장되어 설정 파일보다 우선합니다. 실제 운영에서는 TLS·CA를 구성하세요([서명 운영](../operations/secure-boot.md), [문제 해결](../reference/troubleshooting.md)).

근거: [setup-controller.sh](../../deploy/setup-controller.sh), [config.go](../../internal/controller/config.go), [kpctl-controller.service](../../deploy/systemd/kpctl-controller.service), [signing.go](../../internal/controller/signing.go), [main.go](../../cmd/kpctl/main.go).
