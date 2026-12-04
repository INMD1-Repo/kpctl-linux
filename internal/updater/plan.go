// 이 파일: 업데이트 채널과 계획 자료형을 정의하고 사용자에게 버전 비교 결과를 표시합니다.
package updater

import (
	"context"
	"fmt"
	"io"

	"kpctl/internal/version"
)

// Channel 은 업데이트 대상 채널입니다.
type Channel string

const (
	ChannelRelease Channel = "release" // 기본: 릴리즈 채널 (main)
	ChannelDev     Channel = "dev"     // -dev: 개발 채널 (Dev)
	ChannelNow     Channel = "now"     // now / -now: 현재 체크아웃된 브랜치의 최신 커밋
	ChannelCustom  Channel = "custom"  // -branch: 지정한 브랜치
)

// Role 은 이 서버에 설치된 kpctl 구성 요소 역할입니다.
type Role string

const (
	RoleController    Role = "controller"
	RoleBuilder       Role = "builder"
	RoleNativeBuilder Role = "native-builder"
)

const (
	DefaultRemote    = "origin"
	DefaultRemoteURL = "https://github.com/INMD1-Repo/kpctl-linux.git"
	DefaultRepoPath  = "/opt/kpctl/src"
	StateRelPath     = "etc/kpctl/update.json"
)

// State 는 마지막으로 설치한 버전·저장소·역할 기록(/etc/kpctl/update.json)입니다.
type State struct {
	RepoDir   string   `json:"repo_dir,omitempty"`
	RemoteURL string   `json:"remote_url,omitempty"`
	Channel   string   `json:"channel,omitempty"`
	Branch    string   `json:"branch,omitempty"`
	Commit    string   `json:"commit,omitempty"`
	Version   string   `json:"version,omitempty"`
	Roles     []string `json:"roles,omitempty"`
	UpdatedAt string   `json:"updated_at,omitempty"`
}

// Options 는 업데이트 실행 옵션입니다.
type Options struct {
	Channel       Channel
	Branch        string
	RepoDir       string
	Remote        string
	RemoteURL     string
	Roles         []Role
	Check         bool
	Force         bool
	NoRestart     bool
	BuildWeb      bool
	FromHook      bool
	NoHook        bool
	SysRoot       string
	WorkDir       string
	Stdout        io.Writer
	Stderr        io.Writer
	SkipRootCheck bool
	BuildFunc     func(ctx context.Context, repoDir, outDir string, plan *Plan, roles []Role, buildWeb bool) error
	SystemctlFunc func(args ...string) (string, error)
}

// Plan 은 원격·로컬 버전 비교와 업데이트 계획입니다.
type Plan struct {
	RepoDir          string
	Cloned           bool
	Channel          Channel
	Remote           string
	LocalBranch      string
	LocalCommit      string
	LocalVersion     string
	InstalledCommit  string
	InstalledVersion string
	InstalledChannel string
	TargetBranch     string
	TargetRef        string
	TargetCommit     string
	TargetVersion    string
	LocalOnly        bool
	LocalAhead       bool
	NeedsPull        bool
	NeedsInstall     bool
	CommitCount      int
	Commits          []string
	Roles            []Role
	HookInstalled    bool
}

// NeedsUpdate 는 Git pull 또는 바이너리 재설치가 필요한지 돌려줍니다.
func (p *Plan) NeedsUpdate() bool {
	return p.NeedsPull || p.NeedsInstall
}

// ChannelLabel 은 채널의 한글 표시 이름입니다.
func ChannelLabel(c Channel) string {
	switch c {
	case ChannelRelease:
		return "릴리즈"
	case ChannelDev:
		return "개발 (-dev)"
	case ChannelNow:
		return "현재 브랜치 (now)"
	case ChannelCustom:
		return "지정 브랜치"
	default:
		return string(c)
	}
}

// printPlanSummary는 설치 상태와 목표 버전, pull 여부를 업데이트 실행 전에 표시합니다.
func printPlanSummary(w io.Writer, p *Plan, opts Options) {
	fmt.Fprintf(w, "저장소:     %s\n", p.RepoDir)
	if len(p.Roles) > 0 {
		fmt.Fprintf(w, "감지 역할:  %s\n", formatRoles(p.Roles))
	} else {
		fmt.Fprintln(w, "감지 역할:  없음 (설치된 컨트롤러·빌더 없음)")
	}
	curInstalled := p.InstalledVersion
	if curInstalled == "" {
		curInstalled = "미기록"
	}
	if p.InstalledCommit != "" {
		curInstalled = version.Label(p.InstalledVersion, p.InstalledCommit, "")
	}
	fmt.Fprintf(w, "설치 버전:  %s\n", curInstalled)
	fmt.Fprintf(w, "로컬 Git:   %s\n", version.Label(p.LocalVersion, p.LocalCommit, p.LocalBranch))
	targetDesc := version.Label(p.TargetVersion, p.TargetCommit, p.TargetBranch)
	if p.LocalOnly {
		targetDesc += " (원격 브랜치 없음, 로컬 최신 커밋)"
	} else if p.LocalAhead {
		targetDesc += " (로컬이 원격보다 앞섬)"
	}
	fmt.Fprintf(w, "업데이트:   %s → %s\n", ChannelLabel(p.Channel), targetDesc)
	if p.CommitCount > 0 {
		fmt.Fprintf(w, "새 커밋:    %d개\n", p.CommitCount)
		for _, line := range p.Commits {
			fmt.Fprintf(w, "  - %s\n", line)
		}
	}
	if opts.Check {
		if p.NeedsUpdate() {
			fmt.Fprintln(w, "상태:       업데이트 가능")
		} else {
			fmt.Fprintln(w, "상태:       최신 상태")
		}
	}
}
