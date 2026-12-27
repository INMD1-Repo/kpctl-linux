#!/bin/bash
# 호스트에서 에이전트 제거 (root 로 실행)
#
#   sudo ./uninstall-agent.sh                  에이전트만 제거. 적용 중인 라이브패치는 그대로 둠
#   sudo ./uninstall-agent.sh --remove-patches 우리(kpctl_) 라이브패치도 내리고 설치본 삭제
#
# 기본값이 "패치 유지"인 이유: 패치를 내리면 막아 둔 CVE 가 다시 열리고,
# 실행 중인 커널을 바꾸는 작업이기도 하기 때문입니다.
#
# 그대로 두는 것: kpatch 패키지, 커널 고정(apt-mark hold), /etc/kpctl/reboot-hook.sh
set -uo pipefail

REMOVE_PATCHES=0
[ "${1:-}" = "--remove-patches" ] && REMOVE_PATCHES=1
[ "$(id -u)" = 0 ] || { echo "root 로 실행하세요"; exit 1; }

# 에이전트를 지운 뒤에도 패키지 업데이트가 load --all을 되살리지 않게 합니다.
dropin=/etc/systemd/system/kpatch.service.d
if [ -f "$dropin/90-kpctl.conf" ]; then
  exec 9<"$dropin" || exit 1
  flock -n 9 || { echo "에이전트 설치 또는 제거가 이미 진행 중입니다." >&2; exit 1; }
fi

# 등록 비밀은 제거하고 이전 적재 표식만 남깁니다. 첫 검사는 서비스 중지 전,
# 두 번째 검사는 중지와 상태 잠금 후 실행하여 그 사이 시작된 승인도 놓치지 않습니다.
state=/var/lib/kpctl-agent
prepare_ledger() {
  [ -f "$state/state.json" ] || return 0
  python3 - "$state" "$1" <<'PYTHON'
import json
import os
from pathlib import Path
import sys

root = Path(sys.argv[1])
old = json.loads((root / "state.json").read_bytes())
if old.get("pending_reboot") or old.get("boot_choice_armed") or old.get("boot_finalizing"):
    raise SystemExit("진행 중인 부팅 승인·GRUB 선택을 정리한 후 다시 제거하세요")
if sys.argv[2] == "stage":
    with (root / ".uninstall-ledger").open("x") as f:
        json.dump({"load_attempts": old.get("load_attempts", {})}, f)
        f.flush()
        os.fsync(f.fileno())
PYTHON
}
prepare_ledger check || exit 1

echo "■ 에이전트 중지"
restart=0
if systemctl is-active --quiet kpctl-agent; then restart=1; fi
restore_agent() {
  # 잠금을 놓은 뒤 기존 데몬을 재시작합니다. 아직 enable 상태나 부팅 차단을 바꾸지 않았습니다.
  exec 8<&-
  if [ "$restart" = 1 ]; then
    systemctl start kpctl-agent || echo "에이전트 복구 실패, 서비스 상태를 확인하세요" >&2
  fi
}
trap restore_agent EXIT
if [ "$restart" = 1 ]; then systemctl stop kpctl-agent || exit 1; fi
if [ -d "$state" ]; then
  exec 8<"$state" || exit 1
  flock -n 8 || { echo "에이전트 상태가 사용 중입니다" >&2; exit 1; }
  umask 077
  rm -f "$state/.uninstall-ledger" || exit 1
  prepare_ledger stage || exit 1
fi

# 검사에 모두 성공한 시점부터 제거를 시작합니다. 중단되어도 자동 일괄 적재를 막습니다.
trap - EXIT
if [ -f "$dropin/90-kpctl.conf" ]; then
  touch "$dropin/kpctl-disabled" && sync -f "$dropin" && systemctl disable kpatch.service || exit 1
fi
if [ -f /etc/systemd/system/kpctl-agent.service ]; then
  systemctl disable --now kpctl-agent || exit 1
fi

if [ $REMOVE_PATCHES = 1 ]; then
  echo "■ kpctl_ 라이브패치 내리기"
  for d in /sys/kernel/livepatch/kpctl_* /sys/module/kpctl_*; do
    [ -e "$d" ] || continue
    n=$(basename "$d")
    [ -e "/sys/module/$n" ] || continue   # 이미 내려감
    kpatch unload "$n" >/dev/null 2>&1 || true
    if [ -e "/sys/kernel/livepatch/$n" ] || [ -e "/sys/module/$n" ]; then
      echo "  !! $n 내리기 미확인 (kpatch list 로 확인하세요)" >&2
      exit 1
    fi
    echo "  내림: $n"
  done
  rm -fv /var/lib/kpatch/*/kpctl_*.ko
else
  echo "■ 라이브패치는 유지합니다 (내리려면 --remove-patches)"
  for d in /sys/kernel/livepatch/kpctl_*; do
    [ -d "$d" ] && echo "  적용 중: ${d##*/}"
  done
fi

if [ -f "$state/.uninstall-ledger" ]; then
  mv -fT "$state/.uninstall-ledger" "$state/state.json" && sync -f "$state" || exit 1
fi

echo "■ 파일 삭제"
rm -fv /usr/local/bin/kpctl-agent \
       /etc/systemd/system/kpctl-agent.service \
       /usr/local/sbin/kpctl-prepare-kernel /etc/kpctl/mirrors.list \
       /etc/kpctl/agent.json /etc/kpctl/ca.crt
if [ -d /var/lib/kpctl-agent ]; then
  find /var/lib/kpctl-agent -mindepth 1 -maxdepth 1 ! -name state.json -exec rm -rf -- {} + || exit 1
fi
if (. /etc/os-release && [ "$ID" = ubuntu ]); then
  rm -fv /etc/apt/apt.conf.d/99kpctl-no-reboot /etc/needrestart/conf.d/99kpctl.conf
  rm -rf /var/cache/kpctl-apt-mirror
fi
systemctl daemon-reload 2>/dev/null || true
# kpctl install 이 컨트롤러 이름을 못 찾을 때 넣은 줄 ("IP 이름 # kpctl"). cloud-init 템플릿에 넣은 줄도 지웁니다
for f in /etc/hosts /etc/cloud/templates/hosts.*.tmpl; do
  if [ -f "$f" ] && grep -q '# kpctl$' "$f"; then
    grep -v '# kpctl$' "$f" > "$f.kpctl-new"; cat "$f.kpctl-new" > "$f"
    rm -f "$f.kpctl-new"
    echo "$f 에서 kpctl 컨트롤러 줄 삭제"
  fi
done

echo "완료."
if (. /etc/os-release && [ "$ID" = ubuntu ]); then
echo "그대로 둔 것: kpatch 패키지, /etc/kpctl/reboot-hook.sh, 커널 고정:"
apt-mark showhold 2>/dev/null | sed 's/^/  hold: /' || true
echo "커널 고정을 풀려면: apt-mark unhold <패키지>"
fi
