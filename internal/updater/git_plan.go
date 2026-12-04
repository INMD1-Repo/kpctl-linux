// 이 파일: 설치된 버전과 채널별 대상 커밋을 비교해 pull·재설치 계획을 결정합니다.
package updater

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"kpctl/internal/version"
)

// planUpdate는 로컬 설치 상태와 채널의 목표 버전을 비교해 갱신 작업을 결정합니다.
func planUpdate(ctx context.Context, repoDir string, opts Options, state *State, roles []Role) (*Plan, error) {
	plan, err := localUpdatePlan(ctx, repoDir, opts, state, roles)
	if err != nil {
		return nil, err
	}

	// post-merge 훅에서 호출된 경우: 이미 git pull 이 끝난 현재 HEAD 를 그대로 설치합니다.
	if opts.FromHook {
		plan.Channel = ChannelNow
		plan.TargetBranch = plan.LocalBranch
		plan.TargetRef = "HEAD"
		plan.TargetCommit = plan.LocalCommit
		plan.TargetVersion = plan.LocalVersion
		plan.NeedsPull = false
		plan.NeedsInstall = opts.Force || !commitMatches(plan.InstalledCommit, plan.LocalCommit) || !sameRoleSet(state.Roles, roles)
		return plan, nil
	}

	if err := selectUpdateTarget(ctx, plan, opts); err != nil {
		return nil, err
	}
	if plan.TargetCommit == "" {
		targetCommit, err := gitOutput(ctx, repoDir, "rev-parse", plan.TargetRef+"^{commit}")
		if err != nil {
			return nil, err
		}
		plan.TargetCommit = targetCommit
	}
	plan.TargetVersion = describeCommit(ctx, repoDir, plan.TargetCommit)

	if !plan.LocalOnly && !plan.LocalAhead {
		plan.NeedsPull = plan.LocalBranch != plan.TargetBranch || plan.LocalCommit != plan.TargetCommit
	}
	plan.NeedsInstall = opts.Force || !commitMatches(plan.InstalledCommit, plan.TargetCommit) || !sameRoleSet(state.Roles, roles)

	collectCommitChanges(ctx, plan)
	return plan, nil
}

// localUpdatePlan은 현재 체크아웃과 마지막 설치 정보를 읽어 비교의 출발점을 정합니다.
func localUpdatePlan(ctx context.Context, repoDir string, opts Options, state *State, roles []Role) (*Plan, error) {
	localBranch, err := gitOutput(ctx, repoDir, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		return nil, err
	}
	localCommit, err := gitOutput(ctx, repoDir, "rev-parse", "HEAD")
	if err != nil {
		return nil, err
	}
	localVersion := describeCommit(ctx, repoDir, localCommit)

	installedCommit := strings.TrimSpace(state.Commit)
	installedVersion := strings.TrimSpace(state.Version)
	installedChannel := strings.TrimSpace(state.Channel)
	if installedCommit == "" {
		cur := version.Current()
		if len(cur.Commit) >= 7 {
			installedCommit = cur.Commit
			installedVersion = cur.Version
		}
	}

	hookInstalled, _, _ := HookInstalled(repoDir)

	plan := &Plan{
		RepoDir:          repoDir,
		Channel:          opts.Channel,
		Remote:           opts.Remote,
		LocalBranch:      localBranch,
		LocalCommit:      localCommit,
		LocalVersion:     localVersion,
		InstalledCommit:  installedCommit,
		InstalledVersion: installedVersion,
		InstalledChannel: installedChannel,
		Roles:            roles,
		HookInstalled:    hookInstalled,
	}
	return plan, nil
}

// selectUpdateTarget은 원격을 갱신하고 채널에 대응하는 브랜치와 참조를 정합니다.
func selectUpdateTarget(ctx context.Context, plan *Plan, opts Options) error {
	repoDir := plan.RepoDir
	// 원격 fetch (now 모드에서 원격이 아예 없는 로컬 전용 저장소는 허용)
	hasRemote := false
	if _, err := gitOutput(ctx, repoDir, "remote", "get-url", opts.Remote); err == nil {
		hasRemote = true
	}
	if hasRemote {
		if _, err := gitOutput(ctx, repoDir, "fetch", "--tags", "--prune", opts.Remote); err != nil {
			return err
		}
	} else if opts.Channel != ChannelNow {
		return fmt.Errorf("Git 원격 %q 가 설정되어 있지 않습니다", opts.Remote)
	}

	switch opts.Channel {
	case ChannelRelease:
		// 릴리즈 채널: origin/main (fallback: master, origin/HEAD)
		headDefault := ""
		if sym, err := gitOutput(ctx, repoDir, "symbolic-ref", "--short", "refs/remotes/"+opts.Remote+"/HEAD"); err == nil {
			headDefault = strings.TrimPrefix(sym, opts.Remote+"/")
		}
		branch, err := resolveRemoteBranch(ctx, repoDir, opts.Remote, "main", "master", headDefault)
		if err != nil {
			return fmt.Errorf("릴리즈 브랜치를 찾지 못했습니다: %w", err)
		}
		plan.TargetBranch = branch
		plan.TargetRef = opts.Remote + "/" + branch

	case ChannelDev:
		// 개발 채널: origin/Dev (fallback: origin/dev)
		branch, err := resolveRemoteBranch(ctx, repoDir, opts.Remote, "Dev", "dev")
		if err != nil {
			return fmt.Errorf("개발 브랜치(Dev)를 찾지 못했습니다: %w", err)
		}
		plan.TargetBranch = branch
		plan.TargetRef = opts.Remote + "/" + branch

	case ChannelCustom:
		branch, err := resolveRemoteBranch(ctx, repoDir, opts.Remote, opts.Branch)
		if err != nil {
			return err
		}
		plan.TargetBranch = branch
		plan.TargetRef = opts.Remote + "/" + branch

	case ChannelNow:
		return selectCurrentBranch(ctx, plan, opts.Remote, hasRemote)
	default:
		return fmt.Errorf("지원하지 않는 채널: %s", opts.Channel)
	}
	return nil
}

// selectCurrentBranch는 현재 브랜치와 원격의 관계를 확인해 fast-forward 가능한 커밋을 선택합니다.
func selectCurrentBranch(ctx context.Context, plan *Plan, remote string, hasRemote bool) error {
	repoDir, localBranch, localCommit := plan.RepoDir, plan.LocalBranch, plan.LocalCommit
	// 현재 체크아웃된 자기 브랜치의 최신 커밋
	if localBranch == "" || localBranch == "HEAD" {
		return fmt.Errorf("현재 분리된 HEAD 상태입니다. 브랜치를 체크아웃하거나 -branch/-dev 를 지정하세요")
	}
	plan.TargetBranch = localBranch
	// 1) 설정된 upstream (@{u})  2) origin/<localBranch>  3) 없으면 로컬 전용 브랜치
	var remoteRef string
	if upstream, err := gitOutput(ctx, repoDir, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"); err == nil && upstream != "" && gitRefExists(ctx, repoDir, upstream) {
		remoteRef = upstream
	}
	if remoteRef == "" && hasRemote && gitRefExists(ctx, repoDir, "refs/remotes/"+remote+"/"+localBranch) {
		remoteRef = remote + "/" + localBranch
	}
	if remoteRef == "" {
		plan.LocalOnly = true
		plan.TargetRef = "HEAD"
		plan.TargetCommit = localCommit
		plan.TargetVersion = plan.LocalVersion
		return nil
	}
	remoteCommit, err := gitOutput(ctx, repoDir, "rev-parse", remoteRef+"^{commit}")
	if err != nil {
		return err
	}
	if remoteCommit == localCommit {
		plan.TargetRef = remoteRef
		plan.TargetCommit = localCommit
	} else if gitIsAncestor(ctx, repoDir, localCommit, remoteCommit) {
		// 원격이 더 최신 → fast-forward pull 대상
		plan.TargetRef = remoteRef
		plan.TargetCommit = remoteCommit
	} else if gitIsAncestor(ctx, repoDir, remoteCommit, localCommit) {
		// 로컬 브랜치가 원격보다 앞서 있음(방금 로컬 커밋함) → 로컬 최신 커밋으로 업데이트
		plan.LocalAhead = true
		plan.TargetRef = "HEAD"
		plan.TargetCommit = localCommit
	} else {
		return fmt.Errorf("현재 브랜치(%s)와 원격(%s)이 갈라졌습니다. git pull --rebase 등으로 정리한 뒤 다시 실행하세요", localBranch, remoteRef)
	}
	return nil
}

// collectCommitChanges는 설치 기준과 대상 사이에서 확인 가능한 커밋 개수와 최근 목록을 채웁니다.
func collectCommitChanges(ctx context.Context, plan *Plan) {
	repoDir, installedCommit := plan.RepoDir, plan.InstalledCommit
	// 변경 커밋 목록 (로컬 → 대상)
	baseCommit := plan.LocalCommit
	if installedCommit != "" && gitRefExists(ctx, repoDir, installedCommit) && baseCommit == plan.TargetCommit {
		baseCommit = installedCommit
	}
	if baseCommit != "" && baseCommit != plan.TargetCommit && gitIsAncestor(ctx, repoDir, baseCommit, plan.TargetCommit) {
		if cntStr, err := gitOutput(ctx, repoDir, "rev-list", "--count", baseCommit+".."+plan.TargetCommit); err == nil {
			plan.CommitCount, _ = strconv.Atoi(cntStr)
		}
		if logOut, err := gitOutput(ctx, repoDir, "log", "--oneline", "-n", "5", baseCommit+".."+plan.TargetCommit); err == nil && logOut != "" {
			plan.Commits = strings.Split(logOut, "\n")
		}
	}
}

func commitMatches(installed, target string) bool {
	if installed == "" || target == "" {
		return false
	}
	if installed == target {
		return true
	}
	// 짧은 커밋 해시(7자 이상)로 기록된 경우도 비교 허용
	if len(installed) >= 7 && strings.HasPrefix(target, installed) {
		return true
	}
	return false
}
