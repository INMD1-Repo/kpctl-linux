// 이 파일: 설치에 사용할 소스 저장소를 찾고 필요한 경우 복제합니다.
package updater

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// IsKpctlRepo 는 주어진 경로가 kpctl-linux Git 저장소인지 확인합니다.
func IsKpctlRepo(dir string) bool {
	if dir == "" {
		return false
	}
	if !pathExists(filepath.Join(dir, ".git")) {
		return false
	}
	modBytes, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return false
	}
	firstLine := strings.TrimSpace(strings.SplitN(string(modBytes), "\n", 2)[0])
	return firstLine == "module kpctl" && pathExists(filepath.Join(dir, "cmd", "kpctl", "main.go"))
}

// FindRepo 는 옵션 → 환경변수 → 이전 저장 상태 → 현재 작업 디렉터리 → 기본 경로 순으로 kpctl 저장소를 찾습니다.
func FindRepo(sysRoot, explicit, cwd string, state *State) string {
	candidates := []string{
		explicit,
		os.Getenv("KPCTL_REPO_DIR"),
	}
	if state != nil && state.RepoDir != "" {
		candidates = append(candidates, state.RepoDir)
	}
	for _, c := range candidates {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if abs, err := filepath.Abs(c); err == nil {
			c = abs
		}
		if IsKpctlRepo(c) {
			return c
		}
	}
	if cwd != "" {
		if top := walkGitTopLevel(cwd); top != "" && IsKpctlRepo(top) {
			return top
		}
	}
	defRepo := sysPath(sysRoot, strings.TrimPrefix(DefaultRepoPath, "/"))
	if IsKpctlRepo(defRepo) {
		return defRepo
	}
	return ""
}

func walkGitTopLevel(start string) string {
	cur, err := filepath.Abs(start)
	if err != nil {
		return ""
	}
	for {
		if pathExists(filepath.Join(cur, ".git")) {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		cur = parent
	}
}

// resolveOrCloneRepo는 사용 가능한 소스 저장소를 재사용하고 없으면 지정한 위치에 복제합니다.
func resolveOrCloneRepo(ctx context.Context, opts Options, state *State) (string, bool, error) {
	if opts.RepoDir != "" {
		abs, err := filepath.Abs(opts.RepoDir)
		if err != nil {
			return "", false, err
		}
		if !IsKpctlRepo(abs) {
			return "", false, fmt.Errorf("지정한 경로가 kpctl-linux Git 저장소가 아닙니다: %s", abs)
		}
		return abs, false, nil
	}
	if found := FindRepo(opts.SysRoot, "", opts.WorkDir, state); found != "" {
		return found, false, nil
	}
	defRepo := sysPath(opts.SysRoot, strings.TrimPrefix(DefaultRepoPath, "/"))
	if opts.Check {
		return "", false, fmt.Errorf("kpctl-linux Git 저장소를 찾지 못했습니다 (저장소 디렉터리에서 실행하거나 -repo 로 지정, 또는 sudo kpctl update 로 %s 에 자동 복제)", defRepo)
	}
	if opts.FromHook {
		return "", false, fmt.Errorf("post-merge 훅에서 kpctl-linux 저장소를 찾지 못했습니다")
	}
	if err := os.MkdirAll(filepath.Dir(defRepo), 0o755); err != nil {
		return "", false, fmt.Errorf("저장소 상위 디렉터리 생성 실패: %w", err)
	}
	fmt.Fprintf(opts.Stdout, "■ 0. 저장소 복제 (%s → %s)\n", opts.RemoteURL, defRepo)
	cmd := exec.CommandContext(ctx, "git", "clone", opts.RemoteURL, defRepo)
	cmd.Env = append(os.Environ(), "KPCTL_UPDATE_RUNNING=1")
	var stderr bytes.Buffer
	cmd.Stdout = opts.Stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", false, fmt.Errorf("git clone 실패: %w\n%s", err, strings.TrimSpace(stderr.String()))
	}
	return defRepo, true, nil
}
