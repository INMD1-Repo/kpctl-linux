// 이 파일: 업데이트 계획을 세우고 Git 갱신·빌드·설치·재시작을 순서대로 실행합니다.
package updater

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"kpctl/internal/version"
)

// Run 은 버전 확인, Git pull, 빌드, 설치 및 서비스 재시작 전체 흐름을 실행합니다.
func Run(ctx context.Context, opts Options) (*Plan, error) {
	opts.applyDefaults()
	roles := opts.Roles
	if len(roles) == 0 {
		roles = DetectRoles(opts.SysRoot)
	}
	if len(roles) == 0 {
		if opts.FromHook {
			fmt.Fprintln(opts.Stdout, "[kpctl-update] 설치된 컨트롤러·빌더가 없어 자동 업데이트를 건너뜁니다.")
			return &Plan{}, nil
		}
		if !opts.Check {
			return nil, fmt.Errorf("이 서버에 설치된 컨트롤러·빌더를 찾지 못했습니다 (직접 지정하려면 -role controller|builder|native-builder)")
		}
	}

	if !opts.Check && !opts.SkipRootCheck && os.Geteuid() != 0 {
		return nil, fmt.Errorf("시스템 파일 갱신과 서비스 재시작에는 root 권한이 필요합니다 (sudo kpctl update)")
	}

	state, err := LoadState(opts.SysRoot)
	if err != nil {
		fmt.Fprintf(opts.Stderr, "경고: %v (새 상태로 진행)\n", err)
		state = &State{}
	}

	repoDir, cloned, err := resolveOrCloneRepo(ctx, opts, state)
	if err != nil {
		return nil, err
	}

	plan, err := planUpdate(ctx, repoDir, opts, state, roles)
	if err != nil {
		return nil, err
	}
	plan.Cloned = cloned

	printPlanSummary(opts.Stdout, plan, opts)

	if opts.Check {
		return plan, nil
	}

	if !plan.NeedsUpdate() {
		if !opts.NoHook && !opts.FromHook && !plan.HookInstalled {
			if hookPath, herr := InstallHook(plan.RepoDir); herr == nil {
				plan.HookInstalled = true
				fmt.Fprintf(opts.Stdout, "git pull 자동 업데이트 훅 설치: %s\n", hookPath)
			}
		}
		fmt.Fprintf(opts.Stdout, "이미 최신 상태입니다 (%s). 강제로 다시 설치하려면 -force 를 붙이세요.\n",
			version.Label(plan.TargetVersion, plan.TargetCommit, plan.TargetBranch))
		return plan, nil
	}

	if err := updateCheckout(ctx, plan, opts); err != nil {
		return plan, err
	}
	return installUpdate(ctx, plan, roles, opts)
}

// applyDefaults는 호출자가 생략한 채널·저장소·입출력 설정을 채웁니다.
func (opts *Options) applyDefaults() {
	if opts.SysRoot == "" {
		opts.SysRoot = "/"
	}
	if opts.Remote == "" {
		opts.Remote = DefaultRemote
	}
	if opts.RemoteURL == "" {
		opts.RemoteURL = DefaultRemoteURL
	}
	if opts.Channel == "" {
		opts.Channel = ChannelRelease
	}
	if opts.Branch != "" && opts.Channel == ChannelRelease {
		opts.Channel = ChannelCustom
	}
	if opts.Stdout == nil {
		opts.Stdout = os.Stdout
	}
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}
	if opts.WorkDir == "" {
		opts.WorkDir, _ = os.Getwd()
	}
}

// updateCheckout은 업데이트 계획에 따라 체크아웃을 갱신하거나 현재 커밋을 사용합니다.
func updateCheckout(ctx context.Context, plan *Plan, opts Options) error {
	if plan.NeedsPull {
		fmt.Fprintf(opts.Stdout, "■ 1. Git 업데이트 (%s → %s)\n",
			version.Label(plan.LocalVersion, plan.LocalCommit, plan.LocalBranch),
			version.Label(plan.TargetVersion, plan.TargetCommit, plan.TargetBranch))
		if err := applyGitPull(ctx, plan, opts); err != nil {
			return err
		}
	} else if opts.FromHook {
		fmt.Fprintf(opts.Stdout, "■ 1. git pull 감지 (%s)\n",
			version.Label(plan.TargetVersion, plan.TargetCommit, plan.TargetBranch))
	} else if plan.LocalOnly || plan.LocalAhead {
		fmt.Fprintf(opts.Stdout, "■ 1. 현재 브랜치 최신 커밋 사용 (%s)\n",
			version.Label(plan.TargetVersion, plan.TargetCommit, plan.TargetBranch))
	}
	return nil
}

// installUpdate는 설치가 끝날 때까지 빌드 디렉터리를 유지하고 서비스와 상태에 결과를 반영합니다.
func installUpdate(ctx context.Context, plan *Plan, roles []Role, opts Options) (*Plan, error) {
	// 빌드 임시 디렉터리
	buildOut, err := os.MkdirTemp("", "kpctl-update-build-*")
	if err != nil {
		return plan, fmt.Errorf("빌드 임시 디렉터리 생성 실패: %w", err)
	}
	defer os.RemoveAll(buildOut)

	fmt.Fprintf(opts.Stdout, "■ 2. 바이너리 빌드 (대상: %s)\n", formatRoles(roles))
	buildFn := opts.BuildFunc
	if buildFn == nil {
		buildFn = func(ctx context.Context, repo, out string, p *Plan, rs []Role, web bool) error {
			return buildArtifacts(ctx, repo, out, p, rs, web, opts.Stdout, opts.Stderr)
		}
	}
	if err := buildFn(ctx, plan.RepoDir, buildOut, plan, roles, opts.BuildWeb); err != nil {
		return plan, err
	}

	fmt.Fprintf(opts.Stdout, "■ 3. 파일 설치 (%s)\n", formatRoles(roles))
	installedItems, err := installRoles(opts.SysRoot, plan.RepoDir, buildOut, roles, opts)
	if err != nil {
		return plan, err
	}
	for _, item := range installedItems {
		fmt.Fprintf(opts.Stdout, "  갱신: %s\n", item)
	}

	if !opts.NoRestart {
		fmt.Fprintln(opts.Stdout, "■ 4. 서비스 반영 및 재시작")
		if err := restartServices(opts.SysRoot, roles, opts); err != nil {
			return plan, err
		}
	} else {
		fmt.Fprintln(opts.Stdout, "■ 4. 서비스 재시작 생략 (-no-restart)")
	}

	recordInstallation(ctx, plan, roles, opts)

	if !opts.NoHook && !opts.FromHook && !plan.HookInstalled {
		if hookPath, herr := InstallHook(plan.RepoDir); herr == nil {
			plan.HookInstalled = true
			fmt.Fprintf(opts.Stdout, "■ 5. git pull 자동 업데이트 훅 설치: %s\n", hookPath)
		} else {
			fmt.Fprintf(opts.Stderr, "경고: post-merge 훅 설치 건너뜀: %v\n", herr)
		}
	}

	fmt.Fprintf(opts.Stdout, "완료: %s 업데이트를 마쳤습니다 (%s).\n",
		formatRoles(roles), version.Label(plan.TargetVersion, plan.TargetCommit, plan.TargetBranch))
	return plan, nil
}

// recordInstallation은 실제 설치가 끝난 커밋과 역할을 기록합니다.
func recordInstallation(ctx context.Context, plan *Plan, roles []Role, opts Options) {
	roleNames := make([]string, len(roles))
	for i, r := range roles {
		roleNames[i] = string(r)
	}
	remoteURL, _ := gitOutput(ctx, plan.RepoDir, "remote", "get-url", plan.Remote)
	newState := &State{
		RepoDir:   plan.RepoDir,
		RemoteURL: strings.TrimSpace(remoteURL),
		Channel:   string(plan.Channel),
		Branch:    plan.TargetBranch,
		Commit:    plan.TargetCommit,
		Version:   plan.TargetVersion,
		Roles:     roleNames,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if err := SaveState(opts.SysRoot, newState); err != nil {
		fmt.Fprintf(opts.Stderr, "경고: 업데이트 상태 저장 실패: %v\n", err)
	}
}
