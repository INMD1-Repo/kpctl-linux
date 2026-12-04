// 이 파일: 게스트에서 부팅·패치 적용·정리를 확인하는 셸 스크립트를 정의합니다.
package testvm

const bootProbeScript = `set -eu
uname -r
if [ -d /sys/firmware/efi ]; then
  echo uefi
  state=$(LC_ALL=C mokutil --sb-state 2>/dev/null || true)
  case "$state" in
    *"SecureBoot enabled"*) echo on ;;
    *"SecureBoot disabled"*) echo off ;;
    *) echo unknown ;;
  esac
else
  echo bios
  echo off
fi
lockdown=$(cat /sys/kernel/security/lockdown 2>/dev/null || true)
case "$lockdown" in
  *"[integrity]"*) echo integrity ;;
  *"[confidentiality]"*) echo confidentiality ;;
  *"[none]"*) echo none ;;
  *) echo unknown ;;
esac
sig_enforce=$(cat /sys/module/module/parameters/sig_enforce 2>/dev/null || true)
case "$sig_enforce" in
  1|Y|y) echo on ;;
  0|N|n) echo off ;;
  *) echo unknown ;;
esac`

// load/unload는 저장소 deploy/kpatch/kpatch의 usage와 load_module,
// disable_patch_strict, remove_module을 확인한 계약입니다. --all은 쓰지 않습니다.
const moduleTestScript = `set -eu
module_file=$1
module_name=$2
unsigned_file=$3
previous_file=$4
previous_name=$5
mode=$6
negative=$7
shift 7
current_step=
emit() { printf 'KPCTL_STEP\t%s\t%s\t%s\n' "$1" "$2" "$3"; }
start() { current_step=$1; emit "$1" running "$2"; }
passed() { emit "$current_step" passed "$1"; current_step=; }
skipped() { emit "$1" skipped "$2"; }
cleanup() {
  status=$?
  trap - EXIT INT TERM
  if [ "$status" -ne 0 ] && [ -n "$current_step" ]; then
    emit "$current_step" failed "command failed (exit $status)"
  fi
  for patch in "$module_name" "$previous_name"; do
    [ -n "$patch" ] || continue
    if [ -d "/sys/module/$patch" ] || [ -d "/sys/kernel/livepatch/$patch" ]; then
      if ! kpatch unload "$patch"; then status=1; fi
    fi
  done
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
wait_active() {
  remaining=120
  while [ "$remaining" -gt 0 ]; do
    if [ "$(cat "/sys/kernel/livepatch/$1/enabled" 2>/dev/null)" = 1 ] &&
       [ "$(cat "/sys/kernel/livepatch/$1/transition" 2>/dev/null)" = 0 ]; then
      return 0
    fi
    remaining=$((remaining - 1))
    sleep 1
  done
  echo 'livepatch transition timed out' >&2
  return 1
}
inactive() {
  [ ! -d "/sys/kernel/livepatch/$1" ] || {
    [ "$(cat "/sys/kernel/livepatch/$1/enabled")" = 0 ] &&
    [ "$(cat "/sys/kernel/livepatch/$1/transition")" = 0 ]
  }
}
if [ "$negative" = true ]; then
  start negative_signature 'unsigned module rejection'
  if kpatch load "$unsigned_file"; then
    kpatch unload "$module_name" || true
    echo '서명 강제 미동작 — 이 VM 시험은 무의미' >&2
    exit 1
  fi
  if [ -d "/sys/module/$module_name" ] || [ -d "/sys/kernel/livepatch/$module_name" ]; then
    echo '서명 강제 미동작 — 거부 후에도 unsigned 모듈이 남음' >&2
    exit 1
  fi
  passed 'unsigned module rejected'
else
  skipped negative_signature 'sb_on only; optional test disabled or another mode'
fi
if [ -n "$previous_file" ]; then
  start load_previous 'load previous cumulative module'
  kpatch load "$previous_file"
  wait_active "$previous_name"
  passed 'previous module enabled; transition=0'
else
  skipped load_previous 'no previous released cumulative module'
fi
start load_new 'load/transition new cumulative module'
kpatch load "$module_file"
wait_active "$module_name"
passed 'new module enabled; transition=0'
if [ -n "$previous_file" ]; then
  start replace 'verify previous module inactive or removed'
  inactive "$previous_name"
  passed 'previous module inactive or removed; transition=0'
else
  skipped replace 'no previous released cumulative module'
fi
if [ "$#" -gt 0 ]; then
  start smoke 'run configured smoke command with new module active'
  "$@"
  passed 'smoke command exited zero'
else
  skipped smoke 'no smoke_cmd configured'
fi
if [ -n "$previous_file" ]; then
  start rollback 'reload previous cumulative module'
  kpatch load "$previous_file"
  wait_active "$previous_name"
  inactive "$module_name"
  passed 'previous module enabled; new module inactive or removed'
else
  skipped rollback 'no previous released cumulative module'
fi
`

// 첫 줄은 boot ID, 나머지는 원형 버퍼 전체입니다. 기존 오류 줄은 기준으로만 씁니다.
const fixedPreScript = `set -eu
if [ -n "$(ls -A /sys/kernel/livepatch 2>/dev/null)" ]; then
  echo "livepatch already loaded: $(ls /sys/kernel/livepatch | tr '\n' ' ')" >&2
  exit 1
fi
cat /proc/sys/kernel/random/boot_id
dmesg`

// 실패/시간 초과 뒤에도 독립 SSH 호출로 시험한 이름만 정리하고 잔존 모듈을 거부합니다.
// 다른 공급자의 모듈을 제거하거나 reboot해서 상태를 숨기지 않습니다.
const fixedPostScript = `set -eu
failed=0
for patch in "$2" "$3"; do
  [ -n "$patch" ] || continue
  if [ -d "/sys/module/$patch" ] || [ -d "/sys/kernel/livepatch/$patch" ]; then
    if ! kpatch unload "$patch" >/dev/null 2>&1; then failed=1; fi
  fi
done
rm -rf -- "$1" || failed=1
cat /proc/sys/kernel/random/boot_id
dmesg
if [ -n "$(ls -A /sys/kernel/livepatch 2>/dev/null)" ]; then
  echo 'livepatch still loaded after the test' >&2
  failed=1
fi
for patch in "$2" "$3"; do
  [ -n "$patch" ] || continue
  if [ -d "/sys/module/$patch" ]; then
    echo "test module still loaded after cleanup: $patch" >&2
    failed=1
  fi
done
exit "$failed"`
