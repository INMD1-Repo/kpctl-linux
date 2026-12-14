// 이 파일: 원격 셸에서 사전 점검 결과를 수집하는 스크립트를 정의합니다.
package remote

// preflightScript 는 원격에서 읽기만 하는 점검 스크립트입니다. 결과를 key=value 줄로 출력합니다.
// 점검 항목을 추가하려면 여기에 echo 줄을 넣고, Facts 와 Preflight 의 판정을 고치세요.
const preflightScript = `
echo "hostname=$(hostname)"
echo "uid=$(id -u)"
echo "arch=$(uname -m)"
echo "kernel=$(uname -r)"
if [ "$(id -u)" = 0 ] || sudo -n true 2>/dev/null; then echo "sudo=ok"; else echo "sudo=no"; fi
# /boot/config 가 없는 이미지도 있어 /sys/kernel/livepatch(CONFIG_LIVEPATCH 일 때만 있음)도 봅니다
if [ -d /sys/kernel/livepatch ] || grep -qs '^CONFIG_LIVEPATCH=y' "/boot/config-$(uname -r)"; then echo "livepatch=yes"; else echo "livepatch=no"; fi
sb=$(mokutil --sb-state 2>/dev/null | head -1); echo "secureboot=${sb:-unknown}"
if [ -n "$1" ]; then
  if command -v curl >/dev/null 2>&1; then
    # 접속 가능 여부만 보는 것이라 인증서 검증은 생략(-k). 실제 통신은 에이전트가 CA 로 검증함.
    echo "controller=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 "$1/healthz" 2>/dev/null)"
    # $2 = 컨트롤러 이름, $3 = 포트. SSH 로 접속해 온 주소(= 컨트롤러)로도 접속해 봅니다.
    # 설치(등록) 때 이 결과로 컨트롤러 이름을 /etc/hosts 에 항상 고정합니다 (Facts.HostsEntry).
    if [ -z "$2" ]; then
      echo "nameresolves=ip"
    else
      ip=${SSH_CONNECTION%% *}
      [ "$ip" = "$SSH_CONNECTION" ] && ip=
      if addrs=$(getent ahosts "$2" 2>/dev/null); then
        echo "nameresolves=yes"
        # 고정할 때 쓸 주소: IPv4 를 먼저, 없으면 첫 주소
        nameip=$(printf '%s\n' "$addrs" | awk '$1 ~ /^[0-9.]+$/ {print $1; exit}')
        [ -n "$nameip" ] || nameip=$(printf '%s\n' "$addrs" | awk '{print $1; exit}')
        echo "nameip=$nameip"
      else
        echo "nameresolves=no"
      fi
      if [ -n "$ip" ]; then
        echo "controllerip=$ip"
        case "$ip" in *:*) rip="[$ip]" ;; *) rip=$ip ;; esac
        echo "viaip=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 --resolve "$2:$3:$rip" "$1/healthz" 2>/dev/null)"
      fi
    fi
  else
    echo "controller=nocurl"
  fi
fi
if [ -x /usr/local/bin/kpctl-agent ]; then echo "agent=installed"; else echo "agent=none"; fi
if [ -e /etc/kpctl/controller.json ] || [ -e /etc/kpctl/builder.json ]; then echo "role=infra"; else echo "role=host"; fi
# kpctl testvm setup 이 남기는 표시 (remote.TestVMGuestMarker). 시험 VM 은 에이전트·빌더를 설치하지 않습니다
if [ -e /etc/kpctl/testvm-guest ]; then echo "testvmguest=yes"; else echo "testvmguest=no"; fi
. /etc/os-release
echo "distro=${ID:-unknown}"
echo "release=${VERSION_ID:-}"
echo "codename=${VERSION_CODENAME:-}"
abi=$(uname -r)
case "$ID" in
  debian)
    read -r installed name arch ver <<<"$(dpkg-query -W -f='${db:Status-Eflag}.${db:Status-Status} ${Package} ${Architecture} ${Version}' "linux-image-$abi" 2>/dev/null)"
    if [ "$installed" = ok.installed ] && [ "$name" = "linux-image-$abi" ] && [ "$arch" = amd64 ] && grep -Fq " Debian $ver " /proc/sys/kernel/version; then
      echo "nativepackage=$ver"
    fi ;;
esac
c=$(systemd-detect-virt --container 2>/dev/null)
if [ -z "$c" ] && { [ -e /.dockerenv ] || [ -e /run/.containerenv ]; }; then c=container; fi
echo "container=${c:-none}"
if [ -d /run/systemd/system ]; then echo "systemd=yes"; else echo "systemd=no"; fi
if [ -d "/lib/modules/$(uname -r)" ]; then echo "modules=yes"; else echo "modules=no"; fi
echo "lockdown=$(sed -n 's/.*\[\(.*\)\].*/\1/p' /sys/kernel/security/lockdown 2>/dev/null)"
echo "otherpatches=$(ls /sys/kernel/livepatch 2>/dev/null | grep -v '^kpctl_' | tr '\n' ' ')"
# 커널 자동 준비(kpctl-prepare-kernel) 조건: 일반 ext /boot 의 GRUB, Ubuntu 공식 저장소 접속
read -r bfs bdev <<<"$(findmnt -n -o FSTYPE,SOURCE -T /boot/grub/grubenv 2>/dev/null)"
echo "bootfs=${bfs:-none} $(readlink -f "${bdev:-none}" 2>/dev/null)"
# $4 = 설치 묶음의 mirrors.list. 이 호스트 아키텍처의 미러를 위에서부터 시도합니다. 미러는 IP 가 여럿이고
# 일부가 막힌 망이 있어 (apt 는 다른 IP 로 넘어감) 미러마다 세 번 중 한 번만 되면 접속 가능으로 봅니다
case "$(uname -m)" in x86_64) darch=amd64 ;; aarch64) darch=arm64 ;; *) darch=$(uname -m) ;; esac
if [ "$ID" = ubuntu ] && [ -n "${4:-}" ] && command -v curl >/dev/null 2>&1; then
  code="" via=""
  while read -r name arch url _; do
    case "$name" in ""|"#"*) continue ;; esac
    [ "$arch" = "$darch" ] || continue
    via=$name
    for i in 1 2 3; do code=$(curl -s -o /dev/null -w '%{http_code}' --connect-timeout 3 --max-time 5 "$url/" 2>/dev/null); case "$code" in [23]*) break 2 ;; esac; done
  done <<<"$4"
  echo "archive=${code:-000}"
  echo "archivemirror=$via"
fi
echo "bootfree=$(df -Pk /boot 2>/dev/null | awk 'NR==2{print $4}')"
echo "varfree=$(df -Pk /var 2>/dev/null | awk 'NR==2{print $4}')"
if command -v python3 >/dev/null 2>&1; then echo "python3=yes"; else echo "python3=no"; fi
if [ "$ID" = ubuntu ] && [ -n "$(dpkg --audit 2>/dev/null)" ]; then echo "dpkg=broken"; else echo "dpkg=ok"; fi
echo "now=$(date +%s)"
if systemctl is-active --quiet kpctl-builder 2>/dev/null; then echo "builderactive=yes"; else echo "builderactive=no"; fi
if [ -e /etc/kpctl/builder.json ]; then echo "builderconfig=yes"; else echo "builderconfig=no"; fi
if systemctl is-active --quiet kpctl-native-builder.timer 2>/dev/null; then echo "nativebuilderactive=yes"; else echo "nativebuilderactive=no"; fi
if [ -e /etc/kpctl/native-builder/worker.json ]; then echo "nativebuilderconfig=yes"; else echo "nativebuilderconfig=no"; fi
echo "virt=$(systemd-detect-virt --vm 2>/dev/null || true)"
`
