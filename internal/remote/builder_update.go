// 이 파일: 원격 빌드 서버(Ubuntu 빌더·Debian 네이티브 빌더) SSH 업데이트 — Session.UpdateBuilder 구현.
//
// kpctl update 가 컨트롤러를 갱신한 뒤 등록된 원격 빌드 서버의 바이너리·도우미·스크립트·systemd 유닛을
// 원자적으로 교체하고 안전하게 재시작합니다. 설정(/etc/kpctl/*), 토큰, 작업 데이터(/var/lib/kpctl*),
// 기존 서비스 계정(User=/Group=)과 drop-in 설정은 그대로 보존합니다.
package remote

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

var (
	builderUpdateTempDir = regexp.MustCompile(`^/tmp/kpctl-builder-update\.[A-Za-z0-9]+$`)
	unitAccountName      = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// BuilderUpdateOptions 는 원격 빌드 서버 업데이트 옵션입니다.
type BuilderUpdateOptions struct {
	NoRestart bool   // 파일만 갱신하고 서비스·타이머 재시작 생략
	Busy      bool   // 컨트롤러 기준 작업 진행 중이면 Ubuntu 빌더를 --no-block 으로 재시작
	SysRoot   string // 테스트용 원격 루트 경로 (운영에서는 "")
}

// BuilderUpdateResult 는 원격 빌드 서버 한 대의 업데이트 결과입니다.
type BuilderUpdateResult struct {
	Hostname string
	Flavor   string   // ubuntu | debian | ubuntu+debian
	Roles    []string // 갱신한 역할 ("builder", "native-builder")
	Items    []string // 갱신한 원격 경로 목록
	Restart  string   // 재시작 결과 설명
}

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
    u=$(sed -n 's/^[[:space:]]*User=//p' "$unit" | head -n1 | tr -d '[:space:]')
    g=$(sed -n 's/^[[:space:]]*Group=//p' "$unit" | head -n1 | tr -d '[:space:]')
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
  for f in kpctl-native-builder.py native_inputs.py kpctl-native-work.sh; do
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
  else
    RESTART_NOTES="${RESTART_NOTES:+$RESTART_NOTES, }kpctl-native-builder.timer 비활성(파일만 갱신)"
  fi
fi
echo "restart=${RESTART_NOTES:-완료}"
`

// UpdateBuilder 는 원격 빌드 서버에 설치된 빌더 종류를 감지하고 해당 묶음의 바이너리·도우미·유닛만 갱신합니다.
func (s *Session) UpdateBuilder(bundles *BuilderBundles, opts BuilderUpdateOptions) (res *BuilderUpdateResult, err error) {
	if bundles == nil {
		return nil, fmt.Errorf("빌더 설치 묶음이 비어 있습니다")
	}

	s.step("원격 빌드 서버 역할·환경 확인")
	probeOut, err := s.run("bash -s -- "+shq(opts.SysRoot), builderUpdateProbeScript)
	if err != nil {
		return nil, fmt.Errorf("원격 빌드 서버 점검 실패: %w", err)
	}
	kv := parseKV(probeOut)
	s.Facts.Hostname = kv["hostname"]
	s.Facts.UID = kv["uid"]
	s.Facts.Sudo = kv["sudo"]
	s.Facts.Arch = kv["arch"]
	s.Facts.Distro = kv["distro"]
	s.Facts.Release = kv["release"]
	s.Facts.Codename = kv["codename"]

	if s.Facts.UID != "0" && s.Facts.Sudo != "ok" {
		return nil, fmt.Errorf("원격 호스트(%s)에 비밀번호 없는 sudo 권한이 필요합니다", s.Target)
	}
	if bundles.Arch != "" && s.Facts.Arch != "" && s.Facts.Arch != bundles.Arch {
		return nil, fmt.Errorf("아키텍처 불일치: 원격 호스트 %s, 빌더 묶음 %s", s.Facts.Arch, bundles.Arch)
	}

	hasUbuntu := kv["has_ubuntu"] == "yes"
	hasNative := kv["has_native"] == "yes"
	if !hasUbuntu && !hasNative {
		return nil, fmt.Errorf("원격 호스트(%s)에 설치된 빌드 서버(kpctl-builder / kpctl-native-builder)를 찾지 못했습니다", s.Target)
	}

	var ubBundle, natBundle *Bundle
	var ubUnit, natUnit []byte
	var roles, flavors []string

	if hasUbuntu {
		ubBundle, err = bundles.Flavor(FlavorUbuntu)
		if err != nil {
			return nil, err
		}
		u, g, err := validateUnitAccount(kv["ubuntu_user"], kv["ubuntu_group"])
		if err != nil {
			return nil, fmt.Errorf("기존 kpctl-builder.service 계정 확인 실패: %w", err)
		}
		tmpl, err := os.ReadFile(ubBundle.Path("kpctl-builder.service"))
		if err != nil {
			return nil, err
		}
		ubUnit, err = renderRemoteUbuntuBuilderUnit(tmpl, u, g)
		if err != nil {
			return nil, err
		}
		roles = append(roles, "builder")
		flavors = append(flavors, FlavorUbuntu)
	}

	if hasNative {
		natBundle, err = bundles.Flavor(FlavorDebian)
		if err != nil {
			return nil, err
		}
		u, g, err := validateUnitAccount(kv["native_user"], kv["native_group"])
		if err != nil {
			return nil, fmt.Errorf("기존 kpctl-native-builder.service 계정 확인 실패: %w", err)
		}
		tmpl, err := os.ReadFile(natBundle.Path("kpctl-native-builder.service"))
		if err != nil {
			return nil, err
		}
		natUnit, err = renderRemoteNativeBuilderUnit(tmpl, u, g)
		if err != nil {
			return nil, err
		}
		roles = append(roles, "native-builder")
		flavors = append(flavors, FlavorDebian)
	}

	s.step("임시 디렉터리 준비")
	out, err := s.run("mktemp -d /tmp/kpctl-builder-update.XXXXXX", "")
	if err != nil {
		return nil, err
	}
	dir := strings.TrimSpace(out)
	if !builderUpdateTempDir.MatchString(dir) {
		return nil, fmt.Errorf("임시 디렉터리 이름이 이상합니다: %q", dir)
	}
	defer func() {
		if _, cerr := s.run(s.sudo()+"rm -rf -- "+shq(dir), ""); cerr != nil {
			err = errors.Join(err, fmt.Errorf("임시 디렉터리 %s 삭제 실패: %w", dir, cerr))
		}
	}()

	copyFlavor := func(flavor string, b *Bundle, renderedUnit []byte) error {
		sub := dir + "/" + flavor
		if _, err := s.run("mkdir -m 0700 -p "+shq(sub), ""); err != nil {
			return err
		}
		entries, err := os.ReadDir(b.Dir)
		if err != nil {
			return err
		}
		var paths []string
		for _, e := range entries {
			paths = append(paths, b.Path(e.Name()))
		}
		s.step("%s 빌더 묶음 전송", flavor)
		fmt.Fprintf(&s.Log, "$ scp -r %s/* → %s\n", b.Dir, sub)
		if err := s.SSH.CopyTree(s.Target, paths, sub); err != nil {
			return err
		}
		if _, err := s.run("umask 022; cat > "+shq(sub+"/.rendered.service"), string(renderedUnit)); err != nil {
			return err
		}
		return nil
	}

	if hasUbuntu {
		if err := copyFlavor(FlavorUbuntu, ubBundle, ubUnit); err != nil {
			return nil, err
		}
	}
	if hasNative {
		if err := copyFlavor(FlavorDebian, natBundle, natUnit); err != nil {
			return nil, err
		}
	}

	s.step("빌더 파일 원자적 교체 및 서비스 반영")
	yesNo := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	cmd := s.sudo() + "bash -s -- " +
		shq(dir) + " " +
		shq(opts.SysRoot) + " " +
		shq(yesNo(hasUbuntu)) + " " +
		shq(yesNo(kv["ubuntu_sandbox"] == "yes")) + " " +
		shq(yesNo(hasNative)) + " " +
		shq(yesNo(opts.NoRestart)) + " " +
		shq(yesNo(opts.Busy))
	applyOut, err := s.run(cmd, builderUpdateApplyScript)
	if err != nil {
		return nil, fmt.Errorf("원격 빌드 서버 파일 적용 실패: %w", err)
	}

	var items []string
	restartSummary := ""
	for _, line := range strings.Split(applyOut, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "item="):
			items = append(items, strings.TrimPrefix(line, "item="))
		case strings.HasPrefix(line, "restart="):
			restartSummary = strings.TrimPrefix(line, "restart=")
		}
	}
	return &BuilderUpdateResult{
		Hostname: s.Facts.Hostname,
		Flavor:   strings.Join(flavors, "+"),
		Roles:    roles,
		Items:    items,
		Restart:  restartSummary,
	}, nil
}

func parseKV(out string) map[string]string {
	kv := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			kv[k] = v
		}
	}
	return kv
}

func validateUnitAccount(user, group string) (string, string, error) {
	if user == "" {
		user = "kpbuild"
	}
	if group == "" {
		group = user
	}
	if !unitAccountName.MatchString(user) || user == "root" {
		return "", "", fmt.Errorf("잘못된 서비스 사용자 %q", user)
	}
	if !unitAccountName.MatchString(group) || group == "root" {
		return "", "", fmt.Errorf("잘못된 서비스 그룹 %q", group)
	}
	return user, group, nil
}

func renderRemoteUbuntuBuilderUnit(tmpl []byte, user, group string) ([]byte, error) {
	lines := strings.Split(string(tmpl), "\n")
	userOK, ownerOK := false, false
	for i, line := range lines {
		switch {
		case line == "User=kpbuild":
			line = "User=" + user
			userOK = true
		case line == "Group=kpbuild":
			line = "Group=" + group
		default:
			if strings.Contains(line, "= kpbuild:1 ]") {
				line = strings.ReplaceAll(line, "= kpbuild:1 ]", "= "+user+":1 ]")
				ownerOK = true
			}
			line = strings.ReplaceAll(line, "~kpbuild", "~"+user)
			line = strings.ReplaceAll(line, "# kpbuild 소유", "# "+user+" 소유")
		}
		lines[i] = line
	}
	if !userOK || !ownerOK {
		return nil, fmt.Errorf("kpctl-builder.service 계정 치환 실패 (User=%v, ownerCheck=%v)", userOK, ownerOK)
	}
	return []byte(strings.Join(lines, "\n")), nil
}

func renderRemoteNativeBuilderUnit(tmpl []byte, user, group string) ([]byte, error) {
	lines := strings.Split(string(tmpl), "\n")
	userOK := false
	for i, line := range lines {
		switch {
		case strings.HasPrefix(line, "User="):
			lines[i] = "User=" + user
			userOK = true
		case strings.HasPrefix(line, "Group="):
			lines[i] = "Group=" + group
		}
	}
	if !userOK {
		return nil, fmt.Errorf("kpctl-native-builder.service 계정 치환 실패")
	}
	return []byte(strings.Join(lines, "\n")), nil
}
