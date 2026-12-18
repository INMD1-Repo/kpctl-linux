// 이 파일: 원격 빌더의 역할을 조사하고 파일 교체·서비스 반영을 수행하는 셸 스크립트를 정의합니다.
package remote

const builderUpdateProbeScript = `set -eu
ROOT=$1
echo "hostname=$(hostname 2>/dev/null || uname -n)"
echo "uid=$(id -u)"
if [ "$(id -u)" -eq 0 ]; then
  echo "sudo=ok"
elif sudo -n true 2>/dev/null; then
  echo "sudo=ok"
else
  echo "sudo=no"
fi
echo "arch=$(uname -m)"
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  echo "distro=${ID:-}"
  echo "release=${VERSION_ID:-}"
  echo "codename=${VERSION_CODENAME:-}"
fi
if [ -f "$ROOT/etc/systemd/system/kpctl-builder.service" ] || [ -f "$ROOT/etc/kpctl/builder.json" ]; then
  echo "has_ubuntu=yes"
else
  echo "has_ubuntu=no"
fi
if [ -f "$ROOT/etc/systemd/system/kpctl-native-builder.service" ] || \
   [ -f "$ROOT/etc/systemd/system/kpctl-native-builder.timer" ] || \
   [ -f "$ROOT/etc/kpctl/native-builder/worker.json" ] || \
   [ -f "$ROOT/opt/kpctl/native-builder/kpctl-native-builder.py" ]; then
  echo "has_native=yes"
else
  echo "has_native=no"
fi
if [ -e "$ROOT/usr/local/libexec/kpctl-build-environment" ] || [ -d "$ROOT/usr/local/share/kpctl/build-environment" ]; then
  echo "ubuntu_sandbox=yes"
else
  echo "ubuntu_sandbox=no"
fi
read_unit_ug() {
  local unit=$1 prefix=$2 u="" g=""
  if [ -r "$unit" ]; then
    u=$(sed -n 's/^[[:space:]]*User[[:space:]]*=[[:space:]]*//p' "$unit" | tail -n1)
    g=$(sed -n 's/^[[:space:]]*Group[[:space:]]*=[[:space:]]*//p' "$unit" | tail -n1)
  fi
  echo "${prefix}_user=$u"
  echo "${prefix}_group=$g"
}
read_unit_ug "$ROOT/etc/systemd/system/kpctl-builder.service" ubuntu
read_unit_ug "$ROOT/etc/systemd/system/kpctl-native-builder.service" native
`

const builderUpdateApplyScript = `set -euo pipefail
STAGE=$1
ROOT=$2
HAS_UBUNTU=$3
UBUNTU_SANDBOX=$4
HAS_NATIVE=$5
NO_RESTART=$6
BUSY=$7

atomic_install() {
  local mode=$1 src=$2 dst=$3
  mkdir -p "$(dirname "$dst")"
  local tmp
  tmp=$(mktemp "$(dirname "$dst")/.kpctl-upd.XXXXXX")
  chmod "$mode" "$tmp"
  cp "$src" "$tmp"
  chmod "$mode" "$tmp"
  if [ "$(id -u)" -eq 0 ]; then
    chown root:root "$tmp"
  fi
  mv -f "$tmp" "$dst"
}

replace_env_dir() {
  local src=$1 dst=$2
  mkdir -p "$(dirname "$dst")"
  local tmp backup=""
  tmp=$(mktemp -d "$(dirname "$dst")/.kpctl-env.XXXXXX")
  chmod 0755 "$tmp"
  for asset in Containerfile install-packages.sh configure-apt.sh toolchain-pins.sh; do
    atomic_install 0644 "$src/build-environment/$asset" "$tmp/$asset"
  done
  for helper in kpctl-kpatch-fixes.sh kpctl-kpatch-cold-test.py; do
    atomic_install 0644 "$src/$helper" "$tmp/$helper"
  done
  cp -R "$src/kpatch-fixes" "$tmp/kpatch-fixes"
  if [ "$(id -u)" -eq 0 ]; then
    chown -R root:root "$tmp"
  fi
  if [ -e "$dst" ]; then
    backup="${dst}.bak-$$"
    rm -rf -- "$backup"
    mv "$dst" "$backup"
  fi
  if mv "$tmp" "$dst"; then
    [ -n "$backup" ] && rm -rf -- "$backup"
  else
    [ -n "$backup" ] && mv "$backup" "$dst"
    rm -rf -- "$tmp"
    exit 1
  fi
}

if [ "$HAS_UBUNTU" = "yes" ]; then
  SRC="$STAGE/ubuntu"
  atomic_install 0755 "$SRC/kpctl-builder" "$ROOT/usr/local/bin/kpctl-builder"
  echo "item=/usr/local/bin/kpctl-builder"
  if [ -f "$SRC/kpctl" ]; then
    atomic_install 0755 "$SRC/kpctl" "$ROOT/usr/local/bin/kpctl"
    echo "item=/usr/local/bin/kpctl"
  fi
  # 대기 중인 구버전 self_update 사본이 재시작 시 새 바이너리를 덮어쓰지 않도록 정리합니다.
  rm -f "$ROOT/var/lib/kpctl-builder/update/kpctl-builder"
  atomic_install 0755 "$SRC/kpctl-kernel-debug.sh" "$ROOT/usr/local/sbin/kpctl-kernel-debug"
  echo "item=/usr/local/sbin/kpctl-kernel-debug"
  atomic_install 0755 "$SRC/kpctl-kernel-inputs.py" "$ROOT/usr/local/libexec/kpctl-kernel-inputs"
  echo "item=/usr/local/libexec/kpctl-kernel-inputs"
  if [ "$UBUNTU_SANDBOX" = "yes" ]; then
    atomic_install 0755 "$SRC/kpctl-build-environment.py" "$ROOT/usr/local/libexec/kpctl-build-environment"
    echo "item=/usr/local/libexec/kpctl-build-environment"
    replace_env_dir "$SRC" "$ROOT/usr/local/share/kpctl/build-environment"
    echo "item=/usr/local/share/kpctl/build-environment"
  fi
  atomic_install 0644 "$SRC/.rendered.service" "$ROOT/etc/systemd/system/kpctl-builder.service"
  echo "item=/etc/systemd/system/kpctl-builder.service"
fi

if [ "$HAS_NATIVE" = "yes" ]; then
  SRC="$STAGE/debian"
  atomic_install 0755 "$SRC/kpctl-builder" "$ROOT/usr/local/bin/kpctl-builder"
  echo "item=/usr/local/bin/kpctl-builder"
  if [ -f "$SRC/kpctl" ]; then
    atomic_install 0755 "$SRC/kpctl" "$ROOT/usr/local/bin/kpctl"
    echo "item=/usr/local/bin/kpctl"
  fi
  for f in native_inputs.py debian_history.py debian_candidates.py debian_trials.py debian_collector.py kpctl-native-builder.py kpctl-native-work.sh; do
    atomic_install 0755 "$SRC/$f" "$ROOT/opt/kpctl/native-builder/$f"
    echo "item=/opt/kpctl/native-builder/$f"
  done
  atomic_install 0644 "$SRC/.rendered.service" "$ROOT/etc/systemd/system/kpctl-native-builder.service"
  echo "item=/etc/systemd/system/kpctl-native-builder.service"
  atomic_install 0644 "$SRC/kpctl-native-builder.timer" "$ROOT/etc/systemd/system/kpctl-native-builder.timer"
  echo "item=/etc/systemd/system/kpctl-native-builder.timer"
fi

if [ "$NO_RESTART" = "yes" ] || [ -n "$ROOT" ]; then
  echo "restart=skipped"
  exit 0
fi

systemctl daemon-reload
RESTART_NOTES=""
if [ "$HAS_UBUNTU" = "yes" ]; then
  if systemctl is-active --quiet kpctl-builder.service; then
    if [ "$BUSY" = "yes" ]; then
      systemctl restart --no-block kpctl-builder.service
      RESTART_NOTES="${RESTART_NOTES:+$RESTART_NOTES, }kpctl-builder 재시작 예약(진행 중 작업 종료 후 반영)"
    else
      systemctl restart kpctl-builder.service
      RESTART_NOTES="${RESTART_NOTES:+$RESTART_NOTES, }kpctl-builder 재시작 완료"
    fi
  else
    RESTART_NOTES="${RESTART_NOTES:+$RESTART_NOTES, }kpctl-builder 비활성(파일만 갱신)"
  fi
fi
if [ "$HAS_NATIVE" = "yes" ]; then
  if systemctl is-active --quiet kpctl-native-builder.timer; then
    systemctl restart kpctl-native-builder.timer
    # flock 으로 직렬화되므로 진행 중인 빌드는 건드리지 않고, 대기 상태면 즉시 새 스크립트로 1회 보고합니다.
    systemctl start --no-block kpctl-native-builder.service || true
    RESTART_NOTES="${RESTART_NOTES:+$RESTART_NOTES, }kpctl-native-builder.timer 재시작 완료"
  elif [ "$(systemctl is-enabled kpctl-native-builder.timer 2>/dev/null || true)" = "enabled" ]; then
    # 부팅 때 켜도록 설정된 타이머가 멈춰 있으면 빌더는 컨트롤러에 연락하지 않습니다(연결 끊김).
    # 멈춘 설치·수동 중지 뒤에도 갱신이 빌더를 되살립니다. 일부러 끄려면 disable 하세요.
    systemctl start kpctl-native-builder.timer
    systemctl start --no-block kpctl-native-builder.service || true
    RESTART_NOTES="${RESTART_NOTES:+$RESTART_NOTES, }kpctl-native-builder.timer 멈춰 있어 다시 시작"
  else
    RESTART_NOTES="${RESTART_NOTES:+$RESTART_NOTES, }kpctl-native-builder.timer 사용 안 함(파일만 갱신, 켜려면 systemctl enable --now kpctl-native-builder.timer)"
  fi
fi
echo "restart=${RESTART_NOTES:-완료}"
`
