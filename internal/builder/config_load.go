// 이 파일: 설정 파일을 해석하고 빌드 기본값과 대상 커널을 검증합니다.
package builder

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"

	"kpctl/internal/model"
)

// LoadConfig는 설정이 유효하면 빌더의 작업 디렉터리를 준비합니다.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg, err := ParseConfig(data)
	if err != nil {
		return nil, fmt.Errorf("설정 파일 %s: %w", path, err)
	}
	return cfg, os.MkdirAll(cfg.WorkDir, 0o750)
}

// ParseConfig는 실제 로더의 JSON·기본값·검증을 공유하며 디렉터리는 만들지 않습니다.
func ParseConfig(data []byte) (*Config, error) {
	cfg := &Config{}
	if err := decodeConfig(data, cfg); err != nil {
		return nil, err
	}
	if err := cfg.configureBuild(); err != nil {
		return nil, err
	}
	if err := cfg.configureController(); err != nil {
		return nil, err
	}
	if err := cfg.configureSandbox(); err != nil {
		return nil, err
	}
	if err := cfg.configureKernels(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// 이전 설정의 폐기된 키만 허용하고 나머지 입력은 엄격하게 검사합니다.
func decodeConfig(data []byte, cfg *Config) error {
	var legacy map[string]json.RawMessage
	if json.Unmarshal(data, &legacy) == nil {
		if _, ok := legacy["min_kernels"]; ok {
			delete(legacy, "min_kernels")
			var err error
			data, err = json.Marshal(legacy)
			if err != nil {
				return err
			}
		}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(cfg); err != nil {
		return fmt.Errorf("설정 JSON 해석 실패: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("설정 JSON 뒤에는 추가 값이나 문자를 쓸 수 없습니다")
	}
	return nil
}

// 도구 선택과 수집 주기, 빌드 자원 한도를 적용합니다.
func (cfg *Config) configureBuild() error {
	if cfg.Name == "" {
		cfg.Name, _ = os.Hostname()
	}
	if cfg.WorkDir == "" {
		cfg.WorkDir = "/var/lib/kpctl-builder"
	}
	if cfg.KpatchBuild == "" {
		cfg.KpatchBuild = "kpatch-build"
	}
	if cfg.BuildTool == "" {
		cfg.BuildTool = BuildToolAuto
	}
	if cfg.BuildTool != BuildToolAuto && cfg.BuildTool != BuildToolKpatch && cfg.BuildTool != BuildToolKLP {
		return fmt.Errorf("build_tool %q 이 잘못됐습니다 (auto, kpatch, klp)", cfg.BuildTool)
	}
	if cfg.BootDir == "" {
		cfg.BootDir = "/boot"
	}
	if cfg.DiscoverMinutes == nil {
		cfg.DiscoverMinutes = intp(60)
	}
	if cfg.UpdateCheckMinutes == nil {
		cfg.UpdateCheckMinutes = intp(5)
	}
	if cfg.SelfUpdate == nil {
		t := true
		cfg.SelfUpdate = &t
	}
	if cfg.AutoDebugSymbols == nil {
		t := true
		cfg.AutoDebugSymbols = &t
	}
	if cfg.DebugHelper == "" {
		cfg.DebugHelper = "/usr/local/sbin/kpctl-kernel-debug"
	}
	if *cfg.DiscoverMinutes < 0 || *cfg.UpdateCheckMinutes < 0 {
		return fmt.Errorf("discover_minutes, update_check_minutes 는 0 이상이어야 합니다 (0 = 끔)")
	}
	if cfg.PollSeconds == 0 {
		cfg.PollSeconds = 30
	}
	if cfg.MaxTrialsPerRun == 0 {
		cfg.MaxTrialsPerRun = 10
	}
	if cfg.BuildTimeoutMinutes == 0 {
		cfg.BuildTimeoutMinutes = 180
	}
	if cfg.MaxKernels == 0 {
		cfg.MaxKernels = -1
	}
	if cfg.MaxKernels < -1 || cfg.MaxKernels > 100 {
		return fmt.Errorf("max_kernels 는 1~100 또는 -1(제한 없음)이어야 합니다")
	}
	if cfg.KernelCleanupFreeGiB < -1 || cfg.KernelCleanupFreeGiB > 65536 {
		return fmt.Errorf("kernel_cleanup_free_gib 는 1~65536 또는 -1(끔)이어야 합니다")
	}
	if cfg.GitRoot == "" {
		cfg.GitRoot = "/srv"
	}
	if cfg.DebugDir == "" {
		cfg.DebugDir = "/usr/lib/debug/boot"
	}
	return nil
}

// 컨트롤러 접속 정보와 선택한 CNA 피드의 주소를 확인합니다.
func (cfg *Config) configureController() error {
	if cfg.ControllerURL == "" || cfg.Token == "" {
		return fmt.Errorf("controller_url 과 token 은 꼭 넣어야 합니다")
	}
	feed := cfg.CVEFeed
	if feed == nil {
		return nil
	}
	if feed.URL == "" {
		feed.URL = defaultCVEFeedURL
	}
	if feed.Enabled {
		return validateCVEFeedSource(feed.URL)
	}
	return nil
}

// 배포판 전용 커널을 제외한 뒤 직접 지정된 커널과 자동 모드의 시리즈를 확인합니다.
func (cfg *Config) configureKernels() error {
	cfg.manualKernels = len(cfg.Kernels) > 0
	configured := cfg.Kernels[:0]
	var excluded []string
	for _, k := range cfg.Kernels {
		if model.IsDistributionKernelKey(k.Kernel) {
			excluded = append(excluded, k.Kernel)
			continue
		}
		configured = append(configured, k)
	}
	cfg.Kernels = configured
	if len(excluded) > 0 {
		log.Printf("경고: 네이티브 빌더에서 관리하는 커널을 kernels 설정에서 제외합니다: %q", excluded)
	}
	for i, k := range cfg.Kernels {
		if k.Kernel == "" || k.GitDir == "" || k.BaseTag == "" || k.TagGlob == "" {
			return fmt.Errorf("kernels[%d]: kernel, git_dir, base_tag, tag_glob 는 꼭 넣어야 합니다", i)
		}
		if k.Vmlinux == "" {
			cfg.Kernels[i].Vmlinux = cfg.vmlinuxFor(k.Kernel)
		}
		if len(k.Paths) == 0 {
			cfg.Kernels[i].Paths = cfg.Paths
		}
		if err := configurePrerelease(k.Prerelease, i); err != nil {
			return err
		}
	}

	if cfg.autoKernels() {
		if cfg.Series == "" {
			cfg.Series = osCodename("/etc/os-release")
		}
		if model.LTSByCodename(cfg.Series) == nil {
			return fmt.Errorf("자동 모드는 지원 LTS(%s)에서만 됩니다. 이 서버 시리즈: %q — series 를 정하거나 kernels 를 직접 적으세요",
				ltsNames(), cfg.Series)
		}
	}
	return nil
}

// 출시 전 수집이 명시된 커널에만 개발 브랜치와 확인 주기를 설정합니다.
func configurePrerelease(pre *PrereleaseConfig, index int) error {
	if pre == nil {
		return nil
	}
	if pre.Branch == "" {
		pre.Branch = "master-next"
	}
	if pre.PollMinutes == 0 {
		pre.PollMinutes = 30
	}
	// git check-ref-format --help의 완전한 refname 검사 계약을 사용합니다.
	// --branch shorthand는 해석하지 않고 refs/heads/ 아래 이름만 허용합니다.
	if len(pre.Branch) > 255 || exec.Command("git", "check-ref-format", "refs/heads/"+pre.Branch).Run() != nil {
		return fmt.Errorf("kernels[%d].prerelease.branch가 올바른 Git 브랜치 이름이 아닙니다", index)
	}
	if pre.PollMinutes < 1 || pre.PollMinutes > 525600 {
		return fmt.Errorf("kernels[%d].prerelease.poll_minutes는 1~525600이어야 합니다", index)
	}
	return nil
}
