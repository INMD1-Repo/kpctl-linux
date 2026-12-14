// 이 파일: 운영자가 지정한 SSH 접속으로 고정 시험 VM 게스트를 점검하고 시험 계정·kpatch를 준비합니다 (kpctl testvm setup).
//
// 컨트롤러 설정(test_vm)은 바꾸지 않습니다. 준비를 마친 게스트를 test_vm.fixed 에 넣는 일은 운영자가 직접 합니다.
// 준비한 게스트에는 TestVMGuestMarker 를 남겨, 에이전트·빌더 설치(자동 등록 포함)가 이 VM 을 건드리지 않게 합니다.
package remote

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// TestVMGuestMarker 는 kpctl testvm setup 으로 준비한 게스트에 남기는 표시 파일입니다.
const TestVMGuestMarker = "/etc/kpctl/testvm-guest"

var testVMUserPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// TestVMGuestOptions 는 시험 VM 게스트 준비 방법입니다.
type TestVMGuestOptions struct {
	User          string // 컨트롤러가 시험에 쓸 게스트 계정 (test_vm.ssh_user)
	AuthorizedKey string // 그 계정의 authorized_keys 에 넣을 한 줄 (test_vm.ssh_key 의 공개키)
	KpatchFile    string // 저장소에 kpatch 패키지가 없을 때 쓸 로컬 kpatch 스크립트 (없으면 "")
	CheckOnly     bool   // 점검만 하고 게스트를 바꾸지 않음
}

// TestVMGuestReport 는 게스트 준비(또는 점검) 결과입니다.
type TestVMGuestReport struct {
	Hostname string
	Kernel   string
	Problems []string
	Warnings []string
}

// PrepareTestVMGuest 는 게스트를 점검하고, CheckOnly 가 아니면 시험 계정·키·sudo·kpatch 를 준비합니다.
// 점검에서 문제가 나오면 게스트를 바꾸지 않고 Problems 를 채워 돌려줍니다.
func (s *Session) PrepareTestVMGuest(o TestVMGuestOptions) (report TestVMGuestReport, err error) {
	if !testVMUserPattern.MatchString(o.User) {
		return report, fmt.Errorf("시험 계정 이름이 이상합니다: %q", o.User)
	}
	if !o.CheckOnly && (o.AuthorizedKey == "" || strings.ContainsAny(o.AuthorizedKey, "\r\n")) {
		return report, fmt.Errorf("authorized_keys 에 넣을 공개키 한 줄이 필요합니다")
	}
	s.step("접속·권한 확인")
	out, err := s.run(`id -u; if [ "$(id -u)" = 0 ] || sudo -n true 2>/dev/null; then echo sudo=ok; else echo sudo=no; fi`, "")
	if err != nil {
		return report, err
	}
	uid, rest, _ := strings.Cut(strings.TrimSpace(out), "\n")
	s.Facts.UID = strings.TrimSpace(uid)
	if strings.TrimSpace(rest) != "sudo=ok" {
		report.Problems = append(report.Problems, "root 가 아니고 비밀번호 없는 sudo 도 안 됩니다 (root 로 접속하거나 NOPASSWD sudo 설정)")
		return report, nil
	}

	action, remoteKpatch := "check", ""
	if !o.CheckOnly && o.KpatchFile != "" {
		if _, statErr := os.Stat(o.KpatchFile); statErr == nil {
			s.step("임시 디렉터리 만들기")
			dir, err := s.makeRemoteTempDir("/tmp/kpctl-testvm.")
			if err != nil {
				return report, err
			}
			defer func() { err = errors.Join(err, s.removeRemoteTempDir(dir)) }()
			s.step("kpatch 복사 (저장소에 패키지가 없을 때만 사용)")
			fmt.Fprintf(&s.Log, "$ scp %s → %s\n", o.KpatchFile, dir)
			if err := s.SSH.Copy(s.Target, []string{o.KpatchFile}, dir); err != nil {
				return report, err
			}
			remoteKpatch = dir + "/" + baseName(o.KpatchFile)
		}
	}
	if !o.CheckOnly {
		action = "setup"
		s.step("게스트 점검 후 시험 계정·sudo·kpatch 준비 (apt 설치가 있으면 몇 분 걸릴 수 있음)")
	} else {
		s.step("게스트 점검")
	}
	cmd := s.sudo() + "bash -s -- " + shq(action) + " " + shq(o.User) + " " + shq(o.AuthorizedKey) + " " + shq(remoteKpatch)
	out, runErr := s.run(cmd, testVMGuestScript)
	report = parseTestVMGuest(out)
	if runErr != nil && len(report.Problems) == 0 {
		return report, runErr
	}
	if runErr == nil && action == "setup" && !strings.Contains(out, "\ndone=yes") {
		return report, fmt.Errorf("준비 스크립트가 끝까지 실행되지 않았습니다:\n%s", lastLines(out, 10))
	}
	return report, nil
}

// parseTestVMGuest 는 준비 스크립트의 key=value 출력을 읽습니다 (problem·warning 은 여러 줄).
func parseTestVMGuest(out string) TestVMGuestReport {
	var r TestVMGuestReport
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "hostname":
			r.Hostname = v
		case "kernel":
			r.Kernel = v
		case "problem":
			r.Problems = append(r.Problems, v)
		case "warning":
			r.Warnings = append(r.Warnings, v)
		}
	}
	return r
}

// testVMGuestScript 는 root 로 실행합니다. $1=check|setup $2=시험 계정 $3=authorized_keys 줄 $4=묶음 kpatch 경로(없으면 "").
// 점검 문제가 하나라도 있으면 아무것도 바꾸지 않고 끝냅니다.
// 운영 호스트·인프라 서버는 거부하고, 이미 올라간 라이브패치가 있으면 컨트롤러 시험(fixedPreScript)이 실패하므로 거부합니다.
const testVMGuestScript = `set -u
action=$1 user=$2 pubkey=$3 kpatch_src=${4:-}
problems=0
problem() { echo "problem=$*"; problems=1; }
warn() { echo "warning=$*"; }
K=$(uname -r)
echo "hostname=$(hostname)"
echo "kernel=$K"
c=$(systemd-detect-virt --container 2>/dev/null || true)
if [ -n "$c" ] && [ "$c" != none ]; then problem "컨테이너($c) 안입니다. 시험 VM 은 커널 모듈을 올릴 수 있는 VM 이어야 합니다"; fi
if [ ! -d /sys/kernel/livepatch ]; then problem "커널 $K 에 CONFIG_LIVEPATCH=y 가 없습니다"; fi
if [ ! -d "/lib/modules/$K" ]; then problem "/lib/modules/$K 가 없습니다 (설치된 커널로 재부팅한 뒤 다시 하세요)"; fi
if [ -e /etc/kpctl/agent.json ] || systemctl is-enabled --quiet kpctl-agent 2>/dev/null; then
  problem "kpctl-agent 가 설치된 운영 호스트입니다. 시험 VM 은 에이전트 없는 깨끗한 게스트여야 합니다"
fi
if [ -e /etc/kpctl/controller.json ] || [ -e /etc/kpctl/builder.json ]; then problem "컨트롤러 또는 빌드 서버입니다. 시험 VM 은 별도 게스트여야 합니다"; fi
loaded=$(ls /sys/kernel/livepatch 2>/dev/null | tr '\n' ' ')
if [ -n "${loaded// /}" ]; then problem "라이브패치가 이미 올라가 있습니다 (${loaded% }). 재부팅 등으로 비운 뒤 다시 하세요"; fi
missing=""
command -v kpatch >/dev/null 2>&1 || missing="$missing kpatch"
if [ -d /sys/firmware/efi ] && ! command -v mokutil >/dev/null 2>&1; then missing="$missing mokutil"; fi
command -v sudo >/dev/null 2>&1 || missing="$missing sudo"
if [ -n "$missing" ]; then
  if command -v apt-get >/dev/null 2>&1; then warn "설치할 도구:$missing"
  else problem "필요한 도구가 없고 apt-get 도 없습니다:$missing (직접 설치한 뒤 다시 하세요)"; fi
fi
home=$(getent passwd "$user" 2>/dev/null | cut -d: -f6)
if [ -n "$home" ] && { [ -L "$home/.ssh" ] || [ -L "$home/.ssh/authorized_keys" ]; }; then
  problem "$user 의 ~/.ssh 또는 authorized_keys 가 심볼릭 링크입니다 (직접 확인하세요)"
fi
if [ -z "$home" ]; then warn "시험 계정 $user 가 없어 새로 만듭니다"; fi
if command -v canonical-livepatch >/dev/null 2>&1; then warn "Canonical Livepatch 를 끕니다 (시험 결과가 섞이지 않게)"; fi
if [ -e /etc/kpctl/testvm-guest ]; then warn "이미 시험 VM 으로 준비된 게스트입니다 (설정을 다시 맞춥니다)"; fi
[ "$problems" = 0 ] || exit 1
[ "$action" = setup ] || exit 0

set -e
export DEBIAN_FRONTEND=noninteractive
if [ -n "$missing" ]; then
  APT="-y -q -o DPkg::Lock::Timeout=300"
  apt-get update -q -o DPkg::Lock::Timeout=300 >/dev/null || warn "apt-get update 실패: 기존 목록으로 계속"
  for tool in $missing; do
    case "$tool" in
      kpatch)
        if apt-cache policy kpatch 2>/dev/null | grep -q 'Candidate: [^(]'; then
          apt-get install $APT kpatch
        elif [ -n "$kpatch_src" ] && [ -f "$kpatch_src" ]; then
          command -v readelf >/dev/null 2>&1 || apt-get install $APT binutils
          install -m 0755 "$kpatch_src" /usr/local/sbin/kpatch
        else
          echo "problem=저장소에 kpatch 패키지가 없고 설치 묶음에도 kpatch 가 없습니다"; exit 1
        fi ;;
      *) apt-get install $APT "$tool" ;;
    esac
  done
fi
if command -v canonical-livepatch >/dev/null 2>&1; then canonical-livepatch disable >/dev/null 2>&1 || true; fi
if [ -z "$home" ]; then
  useradd -m -s /bin/bash "$user"
  home=$(getent passwd "$user" | cut -d: -f6)
fi
group=$(id -gn "$user")
install -d -m 700 -o "$user" -g "$group" "$home/.ssh"
ak="$home/.ssh/authorized_keys"
[ -e "$ak" ] || install -m 600 -o "$user" -g "$group" /dev/null "$ak"
grep -qxF -- "$pubkey" "$ak" || printf '%s\n' "$pubkey" >> "$ak"
if [ "$user" != root ]; then
  tmp=$(mktemp)
  printf '%s ALL=(ALL) NOPASSWD: ALL\n' "$user" > "$tmp"
  visudo -cqf "$tmp"
  install -m 0440 "$tmp" "/etc/sudoers.d/kpctl-testvm-$user"
  rm -f "$tmp"
fi
# 시험 VM 은 고정한 커널 하나로 시험합니다. 커널이 바뀌면 컨트롤러가 kernel mismatch 로 시험을 거부합니다.
if command -v apt-mark >/dev/null 2>&1; then
  apt-mark hold linux-image-generic linux-headers-generic "linux-image-$K" "linux-modules-$K" >/dev/null 2>&1 || true
fi
install -d -m 755 /etc/kpctl
printf 'kernel=%s\nuser=%s\n' "$K" "$user" > /etc/kpctl/testvm-guest
echo "done=yes"
`
