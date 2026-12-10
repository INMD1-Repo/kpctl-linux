// 이 파일: 자동 업데이트용 post-merge 훅의 설치 여부를 확인하고 훅을 설치·제거합니다.
package updater

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"kpctl/internal/fsutil"
)

const hookMarker = "# kpctl-auto-update-hook"

const postMergeHookScript = `#!/bin/sh
# kpctl-auto-update-hook
# git pull(merge) 후 설치된 kpctl 컨트롤러·빌더를 자동 업데이트합니다.
# 건너뛰려면: KPCTL_SKIP_AUTO_UPDATE=1 git pull
set -eu

[ "${KPCTL_UPDATE_RUNNING:-0}" = "1" ] && exit 0
[ "${KPCTL_SKIP_AUTO_UPDATE:-0}" = "1" ] && exit 0

REPO_ROOT=$(git rev-parse --show-toplevel 2>/dev/null || pwd)
KPCTL_BIN="${KPCTL_BIN:-}"
if [ -n "$KPCTL_BIN" ] && [ -x "$KPCTL_BIN" ]; then
  :
elif [ -x /usr/local/bin/kpctl ]; then
  KPCTL_BIN=/usr/local/bin/kpctl
elif [ -x "$REPO_ROOT/bin/kpctl" ]; then
  KPCTL_BIN="$REPO_ROOT/bin/kpctl"
elif command -v kpctl >/dev/null 2>&1; then
  KPCTL_BIN=$(command -v kpctl)
else
  echo "[kpctl-update] kpctl 실행 파일을 찾지 못해 자동 업데이트를 건너뜁니다." >&2
  exit 0
fi

if [ "$(id -u)" = "0" ] || [ "${KPCTL_HOOK_NO_SUDO:-0}" = "1" ]; then
  exec "$KPCTL_BIN" update -from-hook -repo "$REPO_ROOT"
elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
  exec sudo -n "$KPCTL_BIN" update -from-hook -repo "$REPO_ROOT"
elif [ -t 0 ] && [ -t 1 ] && command -v sudo >/dev/null 2>&1; then
  exec sudo "$KPCTL_BIN" update -from-hook -repo "$REPO_ROOT"
else
  echo "[kpctl-update] git pull 완료. root 권한이 없어 자동 적용을 건너뜁니다." >&2
  echo "[kpctl-update] 수동 적용: sudo $KPCTL_BIN update -from-hook -repo \"$REPO_ROOT\"" >&2
  exit 0
fi
`

func hookPathFor(repoDir string) (string, error) {
	out, err := gitOutput(context.Background(), repoDir, "rev-parse", "--git-path", "hooks/post-merge")
	if err != nil {
		return "", err
	}
	if filepath.IsAbs(out) {
		return out, nil
	}
	return filepath.Join(repoDir, out), nil
}

// HookInstalled 는 저장소에 kpctl post-merge 훅이 설치되어 있는지 확인합니다.
func HookInstalled(repoDir string) (bool, string, error) {
	p, err := hookPathFor(repoDir)
	if err != nil {
		return false, "", err
	}
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return false, p, nil
	}
	if err != nil {
		return false, p, err
	}
	return strings.Contains(string(data), hookMarker), p, nil
}

// InstallHook 은 git pull 시 자동 업데이트를 실행하는 post-merge 훅을 설치합니다.
func InstallHook(repoDir string) (string, error) {
	p, err := hookPathFor(repoDir)
	if err != nil {
		return "", err
	}
	if existing, err := os.ReadFile(p); err == nil {
		if !strings.Contains(string(existing), hookMarker) {
			return p, fmt.Errorf("이미 다른 post-merge 훅이 존재합니다 (%s). 덮어쓰지 않았습니다", p)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return p, err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return p, err
	}
	if err := fsutil.WriteFileAtomic(p, []byte(postMergeHookScript), 0o755); err != nil {
		return p, err
	}
	// 저장소가 일반 사용자 소유이면 훅 파일 소유권도 맞춤
	if fi, err := os.Stat(repoDir); err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 && st.Uid != 0 {
			_ = os.Chown(p, int(st.Uid), int(st.Gid))
		}
	}
	return p, nil
}

// UninstallHook 은 kpctl 이 설치한 post-merge 훅을 제거합니다.
func UninstallHook(repoDir string) (string, bool, error) {
	p, err := hookPathFor(repoDir)
	if err != nil {
		return "", false, err
	}
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return p, false, nil
	}
	if err != nil {
		return p, false, err
	}
	if !strings.Contains(string(data), hookMarker) {
		return p, false, fmt.Errorf("kpctl 이 설치한 훅이 아닙니다 (%s). 제거하지 않았습니다", p)
	}
	if err := os.Remove(p); err != nil {
		return p, false, err
	}
	return p, true, nil
}
