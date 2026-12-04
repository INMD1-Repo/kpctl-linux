// 이 파일: 빌더 설정과 커널별 경로 및 수집 모드를 정의합니다.

// Package builder 는 빌드 서버입니다.
//
// 하는 일 두 가지:
//  1. 컨트롤러 대기열에서 빌드 작업을 가져와 kpatch-build 로 누적 패치 모듈(.ko)을 만들어 올림
//  2. Ubuntu 커널 git 에서 새 릴리스 태그의 CVE 수정 커밋을 찾아 컨트롤러에 등록 (자동 수집)
//
// 파일 안내:
//
//	config.go   ← 지금 파일. 설정 구조
//	filter.go   어떤 CVE 커밋을 라이브패치 대상으로 볼지 (경로 필터) — 가장 자주 고치게 될 곳
//	worker.go   메인 루프, 빌드 작업 처리
//	discover.go Ubuntu git 에서 CVE 커밋 찾기
//	kernels.go  자동 모드: 호스트들이 쓰는 커널 중 이 시리즈의 LTS GA 커널 고르기
//	kpatch.go   kpatch-build 실행
//	klp.go      빌드 도구 선택, klp-build 실행 (CONFIG_KLP_BUILD 커널)
//	git.go      git 명령 도우미
package builder

import (
	"os"
	"path/filepath"
	"strings"

	"kpctl/internal/model"
)

// KernelConfig 는 자동 수집할 커널 하나의 설정입니다.
type KernelConfig struct {
	// Kernel: 대상 호스트의 uname -r 그대로. 예: "6.8.0-85-generic"
	Kernel string `json:"kernel"`
	// GitDir: Ubuntu 커널 git 을 clone 한 디렉터리
	//   예: git clone https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble /srv/ubuntu-noble
	GitDir string `json:"git_dir"`
	// BaseTag: 지금 호스트가 쓰는 커널의 태그. 예: "Ubuntu-6.8.0-85.85"
	BaseTag string `json:"base_tag"`
	// TagGlob: 같은 계열의 새 태그를 찾을 패턴. 예: "Ubuntu-6.8.0-*"
	TagGlob string `json:"tag_glob"`
	// Vmlinux: 디버그 심볼 vmlinux 경로. 비우면 <debug_dir>/vmlinux-<kernel>
	Vmlinux string `json:"vmlinux"`
	// Paths: 라이브패치 대상으로 볼 소스 경로. 비우면 설정의 paths, 그것도 없으면 filter.go 의 DefaultPaths
	Paths      []string          `json:"paths"`
	Prerelease *PrereleaseConfig `json:"prerelease,omitempty"` // 명시적으로 켠 커널만 정식 상한 이후를 별도 수집
}

// PrereleaseConfig는 Ubuntu 개발 브랜치의 수정본을 별도 수동 승인 채널로 수집합니다.
type PrereleaseConfig struct {
	Enabled     bool   `json:"enabled"`
	Branch      string `json:"branch"`
	PollMinutes int    `json:"poll_minutes"`
}

// Config 는 빌드 서버 설정 파일 구조입니다. 예시: configs/builder.example.json
type Config struct {
	manualKernels bool   // 네이티브 커널을 전부 제외해도 직접 지정 모드를 유지합니다.
	ControllerURL string `json:"controller_url"`
	Token         string `json:"token"`
	CAFile        string `json:"ca_file"`
	Name          string `json:"name"` // 비우면 hostname

	WorkDir     string `json:"work_dir"`     // 작업 디렉터리
	KpatchBuild string `json:"kpatch_build"` // kpatch-build 실행 파일
	// BuildTool: auto(기본) = CONFIG_KLP_BUILD 커널은 klp-build, 나머지는 kpatch-build. kpatch 또는 klp 로 고정 가능.
	BuildTool string `json:"build_tool"`
	// BootDir: 커널 설정(config-<kernel>)이 있는 디렉터리
	BootDir string `json:"boot_dir"`
	Jobs    int    `json:"jobs"` // make -j 값 (0 = kpatch-build 기본값)

	PollSeconds int `json:"poll_seconds"` // 작업 확인 주기
	// DiscoverMinutes: 자동 수집(전체 fetch + CVE 커밋 확인) 주기. 비우면 60, 0 이면 자동 수집 끔.
	DiscoverMinutes *int `json:"discover_minutes"`
	// UpdateCheckMinutes: 정식 APT 배포 버전과 대응 Git 태그를 확인하는 주기. 비우면 5, 0 이면 끔.
	// 상한이 바뀌면 discover_minutes 를 기다리지 않고 바로 수집·빌드합니다.
	UpdateCheckMinutes *int `json:"update_check_minutes"`
	// SelfUpdate: 컨트롤러에 새 kpctl-builder 가 있으면 10분 안에 받아서 스스로 바꿈. 비우면 true.
	SelfUpdate *bool `json:"self_update"`
	// AutoDebugSymbols: 호스트 커널의 디버그 심볼이 없으면 debug_helper 로 자동 설치. 비우면 true.
	AutoDebugSymbols *bool `json:"auto_debug_symbols"`
	// ControllerKernelInputs: 디버그 심볼·이미지·헤더·모듈 패키지를 컨트롤러 캐시에서 받습니다.
	// 새 컨트롤러와 kpctl-kernel-inputs 도우미가 필요합니다. 기본 false (기존 직접 취득).
	ControllerKernelInputs bool `json:"controller_kernel_inputs"`
	// DebugHelper: 디버그 심볼 설치 도우미 (sudo 로 실행). 비우면 /usr/local/sbin/kpctl-kernel-debug
	DebugHelper string `json:"debug_helper"`

	// SkipTrialBuild: true 면 CVE 커밋마다 하는 단독 시험 빌드를 생략 (빠르지만 불가 판정을 못 함)
	SkipTrialBuild bool `json:"skip_trial_build"`
	// MaxTrialsPerRun: 한 번에 시험 빌드할 최대 커밋 수 (나머지는 다음 주기에)
	MaxTrialsPerRun int `json:"max_trials_per_run"`
	// MaxPrereqs: CVE 커밋 하나에 딸려 들어갈 수 있는 선행 커밋 수 한도 (0 = 12).
	// 넘으면 자동으로 묶지 않고 관리자 검토를 기다립니다 (prereq.go)
	MaxPrereqs int `json:"max_prereqs"`
	// BuildTimeoutMinutes: kpatch-build 한 번의 최대 시간. 격리 빌드는 커널마다 처음 한 번 하는
	// 패치 없는 기준 빌드(ccache 준비)에도 같은 시간을 따로 줍니다.
	BuildTimeoutMinutes int `json:"build_timeout_minutes"`

	// Series: 이 빌드 서버가 맡는 Ubuntu LTS 시리즈 (jammy, noble, resolute).
	// 비우면 이 서버의 /etc/os-release 를 따릅니다. 컨트롤러는 이 시리즈의 커널 작업만 줍니다.
	Series string `json:"series"`
	// GitRoot: Ubuntu 커널 git 을 둘 곳. 자동 모드에서는 <git_root>/ubuntu-<series> 를 씁니다.
	GitRoot string `json:"git_root"`
	// DebugDir: 디버그 심볼 vmlinux 가 있는 디렉터리
	DebugDir string `json:"debug_dir"`
	// Paths: 라이브패치 대상으로 볼 소스 경로. 비우면 filter.go 의 DefaultPaths. 자동 모드에도 적용됩니다.
	Paths []string `json:"paths"`

	// MaxKernels: 자동 모드에서 수집할 커널 범위. 정식 배포 최신 ABI 를 포함한 최근 N개 ABI(Git 태그 기준)만
	// 수집하고, 그보다 오래된 호스트 커널은 "지원 범위 밖"으로 보고합니다. 비우면 -1(제한 없음, 누적).
	MaxKernels int `json:"max_kernels"`
	// KernelCleanupFreeGiB: 이 값 미만이면 미사용 커널 자료·재생성 가능한 캐시를 정리합니다.
	// 비우면 활성 프로파일의 빌드 최소 여유 + 20. 빌드는 최소 여유 미만일 때만 보류합니다.
	// -1 이면 자동 정리·보류 검사를 끕니다(격리 도우미 자체 검사는 유지).
	KernelCleanupFreeGiB int `json:"kernel_cleanup_free_gib"`

	// Kernels: 자동 수집할 커널을 직접 정할 때만 적습니다.
	// 비우면 자동 모드: 컨트롤러에 등록된 호스트들이 쓰는 커널 중 이 시리즈의 GA 커널을 모두 대상으로 합니다.
	Kernels []KernelConfig `json:"kernels"`
	Sandbox *SandboxConfig `json:"sandbox,omitempty"`
	CVEFeed *CVEFeedConfig `json:"cve_feed,omitempty"` // 기본 꺼짐; 커널 CNA의 upstream 수정 커밋 대조
}

// SandboxConfig는 일회용 비특권 빌드에 사용할 프로파일과 도우미를 지정합니다.
type SandboxConfig struct {
	Profile       string              `json:"profile"`
	ProfilesDir   string              `json:"profiles_dir,omitempty"`
	Helper        string              `json:"helper,omitempty"`
	RetryClean    bool                `json:"retry_clean"`
	WorkerBinary  string              `json:"worker_binary,omitempty"`
	AutoPrepare   *bool               `json:"auto_prepare,omitempty"`
	Prepare       *SandboxPreparation `json:"prepare,omitempty"`
	RetentionDays int                 `json:"retention_days,omitempty"`
}

// SandboxPreparation은 컴파일러 프로파일을 만들 때 사용할 이미지와 자원 및 스냅샷을 지정합니다.
type SandboxPreparation struct {
	BaseImage              string   `json:"base_image,omitempty"`
	MemoryMiB              int      `json:"memory_mib"`
	PIDs                   int      `json:"pids"`
	MinFreeGiB             int      `json:"min_free_gib"`
	CacheGiB               *int     `json:"cache_gib,omitempty"`
	CacheTotalGiB          int      `json:"cache_total_gib"`
	Snapshot               string   `json:"snapshot,omitempty"`
	SnapshotTimeoutMinutes *int     `json:"snapshot_timeout_minutes,omitempty"`
	ImageTimeoutMinutes    *int     `json:"image_timeout_minutes,omitempty"`
	Sources                string   `json:"sources,omitempty"`
	Packages               []string `json:"packages,omitempty"`
}

func intp(n int) *int { return &n }

// autoKernels 는 대상 커널을 컨트롤러에서 받아오는 자동 모드인지 봅니다.
func (c *Config) autoKernels() bool { return !c.manualKernels && len(c.Kernels) == 0 }

func (c *Config) autoControllerInputs() bool {
	return c.ControllerKernelInputs && c.AutoDebugSymbols != nil && *c.AutoDebugSymbols
}

// osCodename 은 os-release 파일의 VERSION_CODENAME 값입니다. 못 읽으면 "".
func osCodename(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(l, "VERSION_CODENAME="); ok {
			return strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	return ""
}

func ltsNames() string {
	var names []string
	for _, s := range model.SupportedLTS {
		names = append(names, s.Codename)
	}
	return strings.Join(names, ", ")
}

func (c *Config) vmlinuxFor(kernel string) string {
	return filepath.Join(c.DebugDir, "vmlinux-"+kernel)
}

// kernelConfig 는 커널 이름으로 설정을 찾습니다. 없으면 기본값만 채운 설정을 돌려줍니다.
// (자동 수집 대상이 아닌 커널도 수동 제출 패치는 빌드할 수 있어야 하므로)
func (c *Config) kernelConfig(kernel string) KernelConfig {
	for _, k := range c.Kernels {
		if k.Kernel == kernel {
			return k
		}
	}
	return KernelConfig{Kernel: kernel, Vmlinux: c.vmlinuxFor(kernel)}
}

func (k KernelConfig) paths() []string {
	if len(k.Paths) > 0 {
		return k.Paths
	}
	return DefaultPaths
}
