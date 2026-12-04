// 이 파일: 저장소 소유자 권한으로 Git 명령을 실행하고 로컬 브랜치를 fast-forward합니다.
package updater

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"

	"kpctl/internal/version"
)

// repoOwnerUser 는 root 로 실행 중이고 저장소 소유자가 일반 사용자일 때 그 사용자 이름을 돌려줍니다.
// 소유자 계정으로 git 을 실행하면 safe.directory 경고와 .git 파일 소유권 오염, SSH 키 불일치를 막을 수 있습니다.
func repoOwnerUser(repoDir string) (string, string) {
	if os.Geteuid() != 0 {
		return "", ""
	}
	fi, err := os.Stat(repoDir)
	if err != nil {
		return "", ""
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return "", ""
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(st.Uid), 10))
	if err != nil || u.Username == "" {
		return "", ""
	}
	return u.Username, u.HomeDir
}

func gitCommand(ctx context.Context, repoDir string, args ...string) *exec.Cmd {
	fullArgs := append([]string{"-c", "safe.directory=" + repoDir, "-C", repoDir}, args...)
	env := append(os.Environ(), "KPCTL_UPDATE_RUNNING=1", "GIT_TERMINAL_PROMPT=0")

	if owner, home := repoOwnerUser(repoDir); owner != "" {
		if runuserPath, err := exec.LookPath("runuser"); err == nil {
			ruArgs := append([]string{"-u", owner, "--", "git"}, fullArgs...)
			cmd := exec.CommandContext(ctx, runuserPath, ruArgs...)
			if home != "" {
				env = setEnvVar(env, "HOME", home)
			}
			cmd.Env = env
			return cmd
		}
	}
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Env = env
	return cmd
}

func setEnvVar(env []string, key, val string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	for _, e := range env {
		if strings.HasPrefix(e, prefix) {
			continue
		}
		out = append(out, e)
	}
	return append(out, prefix+val)
}

func gitOutput(ctx context.Context, repoDir string, args ...string) (string, error) {
	cmd := gitCommand(ctx, repoDir, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		return "", fmt.Errorf("git %s 실패: %w (%s)", strings.Join(args, " "), err, msg)
	}
	return strings.TrimSpace(stdout.String()), nil
}

func gitRefExists(ctx context.Context, repoDir, ref string) bool {
	_, err := gitOutput(ctx, repoDir, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	return err == nil
}

func gitIsAncestor(ctx context.Context, repoDir, ancestor, descendant string) bool {
	cmd := gitCommand(ctx, repoDir, "merge-base", "--is-ancestor", ancestor, descendant)
	return cmd.Run() == nil
}

func describeCommit(ctx context.Context, repoDir, commit string) string {
	if tag, err := gitOutput(ctx, repoDir, "describe", "--tags", "--exact-match", commit); err == nil && tag != "" {
		return tag
	}
	if desc, err := gitOutput(ctx, repoDir, "describe", "--tags", "--always", commit); err == nil && desc != "" {
		return desc
	}
	return version.Short(commit)
}

func resolveRemoteBranch(ctx context.Context, repoDir, remote string, candidates ...string) (string, error) {
	for _, b := range candidates {
		if b == "" {
			continue
		}
		if gitRefExists(ctx, repoDir, "refs/remotes/"+remote+"/"+b) {
			return b, nil
		}
	}
	return "", fmt.Errorf("원격(%s)에서 브랜치(%s)를 찾지 못했습니다", remote, strings.Join(candidates, ", "))
}

// applyGitPull은 작업 트리가 깨끗한지 확인한 뒤 대상 브랜치를 체크아웃하고 fast-forward로만 갱신합니다.
func applyGitPull(ctx context.Context, plan *Plan, opts Options) error {
	status, err := gitOutput(ctx, plan.RepoDir, "status", "--porcelain")
	if err != nil {
		return err
	}
	if status != "" {
		lines := strings.Split(status, "\n")
		if len(lines) > 5 {
			lines = append(lines[:5], fmt.Sprintf("... 외 %d건", len(lines)-5))
		}
		return fmt.Errorf("저장소에 커밋되지 않은 변경이 있어 pull 할 수 없습니다. 정리한 뒤 다시 실행하세요:\n  %s", strings.Join(lines, "\n  "))
	}

	if plan.LocalBranch != plan.TargetBranch {
		if gitRefExists(ctx, plan.RepoDir, "refs/heads/"+plan.TargetBranch) {
			if _, err := gitOutput(ctx, plan.RepoDir, "checkout", plan.TargetBranch); err != nil {
				return err
			}
		} else {
			if _, err := gitOutput(ctx, plan.RepoDir, "checkout", "-b", plan.TargetBranch, "--track", plan.TargetRef); err != nil {
				return err
			}
		}
	}

	// 이미 체크아웃 과정에서 대상 커밋과 같아졌는지 확인
	headNow, err := gitOutput(ctx, plan.RepoDir, "rev-parse", "HEAD")
	if err != nil {
		return err
	}
	if headNow != plan.TargetCommit {
		if _, err := gitOutput(ctx, plan.RepoDir, "merge", "--ff-only", plan.TargetRef); err != nil {
			return fmt.Errorf("fast-forward pull 실패 (%s 브랜치가 원격 %s 와 갈라졌을 수 있습니다): %w", plan.TargetBranch, plan.TargetRef, err)
		}
	}
	plan.LocalBranch = plan.TargetBranch
	plan.LocalCommit = plan.TargetCommit
	plan.LocalVersion = plan.TargetVersion
	return nil
}
