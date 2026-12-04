// 이 파일: 빌더 설치를 준비하고 호스트별 점검과 설치 결과를 모읍니다.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"kpctl/internal/client"
	"kpctl/internal/model"
	"kpctl/internal/remote"
)

// 빌더 설치를 명령줄 또는 질문형 입력으로 시작합니다.
func cmdInstallBuilder(c *client.Client, args []string) error {
	if wantsWizard(args) { // 터미널에서 인자 없이 실행 → 질문형 (wizard.go)
		return builderWizard(c)
	}
	_, err := runBuilderInstall(c, args)
	return err
}

// builderInstallPlan은 모든 호스트가 공유하는 옵션과 설치 전에 한 번 조회한 커널 목록입니다.
type builderInstallPlan struct {
	remote                    *remoteFlags
	hosts, kernels, setupArgs []string

	tokenFile, ctrlURL, caFile string
	checkOnly, force           bool
	stopRunning, resetConfig   bool
	manualPins                 bool
	timeout                    time.Duration

	bundles           *remote.BuilderBundles
	token             string
	config            []byte
	hostMode, noStart bool
	registered        []string
	registeredNative  []model.DistributionKernel
	installStarted    time.Time
	series            []string

	assignedMu sync.Mutex
	assigned   map[string]bool
}

// 공통 준비를 마친 뒤 호스트별 설치를 병렬로 실행하고 미배정 커널을 알립니다.
func runBuilderInstall(c *client.Client, args []string) ([]hostResult, error) {
	plan, err := parseBuilderInstall(args)
	if err != nil {
		return nil, err
	}
	if err := plan.prepareBundle(); err != nil {
		return nil, err
	}
	if err := plan.loadKernelInventory(c); err != nil {
		return nil, err
	}
	plan.printSummary()
	plan.assigned = make(map[string]bool)
	results := runAll(plan.hosts, plan.remote.parallel, func(target string) hostResult {
		return plan.installOnHost(c, target)
	})
	// 지정했지만 어느 호스트의 대상도 되지 못한 커널 (예: Debian 커널을 Ubuntu 빌드 서버에만 지정)
	for _, kernel := range plan.kernels {
		if !plan.assigned[kernel] {
			fmt.Printf("경고: 대상 커널 %s (%s 빌더용) 을 맡은 빌드 서버가 없습니다. 같은 배포판·릴리스의 빌드 서버를 지정하세요\n", kernel, model.DistroLabel(kernelFlavor(kernel)))
		}
	}
	return results, printResults(results, plan.remote.logDir)
}

// 원격 접속 설정과 묶음을 점검하고 설치 모드에서만 인증 정보를 읽습니다.
func (plan *builderInstallPlan) prepareBundle() error {
	options := plan.remote
	if options.parallel < 1 {
		options.parallel = 1
	}
	if err := options.prepareSSH(); err != nil {
		return err
	}
	options.ssh.Timeout = plan.timeout
	bundles, err := remote.OpenBuilderBundle(options.bundleDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(options.logDir, 0o700); err != nil {
		return err
	}
	if plan.ctrlURL == "" {
		return fmt.Errorf("-controller-url 이 필요합니다 (기본값 KPCTL_URL 이 비어 있음)")
	}
	plan.bundles = bundles
	if plan.checkOnly {
		return nil
	}
	token, err := readInstallToken(plan.tokenFile, "빌더 토큰")
	if err != nil {
		return err
	}
	plan.token = token
	// Ubuntu 묶음이 없으면 Ubuntu 호스트의 점검 단계에서 실패를 표시합니다.
	ubuntu, err := bundles.Flavor(remote.FlavorUbuntu)
	if err != nil {
		return nil
	}
	plan.config, err = builderConfig(ubuntu, plan.ctrlURL, token, plan.caFile)
	return err
}

// 명시한 커널과 호스트 모드에 따라 등록 호스트의 커널과 기준 시각을 조회합니다.
func (plan *builderInstallPlan) loadKernelInventory(c *client.Client) error {
	plan.hostMode = hasArg(plan.setupArgs, "--host-mode")
	plan.noStart = hasArg(plan.setupArgs, "--no-start")
	anyNative := false
	for _, kernel := range plan.kernels {
		anyNative = anyNative || model.IsDistributionKernelKey(kernel)
	}
	if len(plan.kernels) == 0 && !plan.hostMode || anyNative {
		// 커널을 생략했으면 등록 호스트에서 고르고, Debian 커널을 지정했으면 등록 호스트의 track(빌드 ID)과 대조합니다
		status, err := getStatus(c)
		if err != nil {
			if !anyNative {
				return fmt.Errorf("대상 커널을 고르려고 컨트롤러 상태를 읽지 못했습니다 (커널을 직접 지정하세요): %w", err)
			}
			return fmt.Errorf("등록 호스트의 track 을 대조하려고 컨트롤러 상태를 읽지 못했습니다: %w", err)
		}
		plan.registered = registeredKernels(status)
		plan.registeredNative = registeredNativeKernels(status)
		plan.installStarted = status.Now
	}
	plan.series = make([]string, 0, len(model.SupportedLTS))
	for _, release := range model.SupportedLTS {
		plan.series = append(plan.series, release.Codename)
	}
	return nil
}

// 설치 전에 호스트 수와 선택한 배포판을 표시합니다.
func (plan *builderInstallPlan) printSummary() {
	mode := "설치"
	if plan.checkOnly {
		mode = "점검"
	}
	fmt.Printf("빌드 서버 %d대 %s 시작 (동시 %d대, 빌더 %s, 묶음 %s, 컨트롤러 %s)\n", len(plan.hosts), mode, plan.remote.parallel, plan.bundles.Arch, strings.Join(plan.bundles.Flavors(), "·"), plan.ctrlURL)
	if len(plan.kernels) > 0 {
		fmt.Printf("대상 커널 이름으로 고른 빌더: %s\n", flavorSummary(plan.kernels))
	}
	fmt.Println()
}

// 여러 호스트에서 점검을 통과한 대상 커널을 기록합니다.
func (plan *builderInstallPlan) assign(kernels ...string) {
	plan.assignedMu.Lock()
	defer plan.assignedMu.Unlock()
	for _, kernel := range kernels {
		plan.assigned[kernel] = true
	}
}

// defaultBuilderBundleDir: KPCTL_BUILDER_BUNDLE → kpctl 실행 파일 옆 builder/ → /usr/local/share/kpctl/builder
// 묶음 디렉터리 아래에 배포판별 전용 묶음 ubuntu/, debian/ 가 있습니다.
func defaultBuilderBundleDir() string {
	if d := os.Getenv("KPCTL_BUILDER_BUNDLE"); d != "" {
		return d
	}
	if exe, err := os.Executable(); err == nil {
		d := filepath.Join(filepath.Dir(exe), "builder")
		for _, f := range remote.BuilderFlavors {
			if _, err := os.Stat(filepath.Join(d, f, "builder-flavor")); err == nil {
				return d
			}
		}
	}
	return "/usr/local/share/kpctl/builder"
}

// builderConfig 는 묶음의 builder.example.json 을 바탕으로 이 컨트롤러에 접속하는 설정을 만듭니다.
// series·git_root·jobs·sandbox 는 setup-builder.sh 가 호스트에 맞춰 채웁니다.
func builderConfig(bundle *remote.Bundle, ctrlURL, token, caFile string) ([]byte, error) {
	data, err := os.ReadFile(bundle.Path("builder.example.json"))
	if err != nil {
		return nil, err
	}
	cfg := map[string]any{}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("builder.example.json: %w", err)
	}
	cfg["controller_url"] = ctrlURL
	cfg["token"] = token
	if caFile != "" {
		cfg["ca_file"] = "/etc/kpctl/tls/ca.crt"
	} else {
		delete(cfg, "ca_file")
	}
	cfg["series"] = "" // setup-builder.sh 가 호스트 시리즈로 채움
	return json.MarshalIndent(cfg, "", "  ")
}

// waitBuilder 는 빌드 서버가 컨트롤러에 최근 작업 확인(보고)을 했는지 기다립니다.
// 빌더 이름은 builder.json 의 name, 비우면 hostname 입니다.
func waitBuilder(c *client.Client, name, service string, after time.Time, timeout time.Duration) (*model.BuilderInfo, error) {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		status, err := getStatus(c)
		if err != nil {
			lastErr = err
		} else if builder := status.Builders[name]; builder != nil && status.Now.Sub(builder.LastSeen) < recentReportWindow &&
			(service != "kpctl-native-builder" || builder.Environment == "distribution" && builder.HeartbeatAt.After(after) && status.Now.Sub(builder.HeartbeatAt) < recentReportWindow) {
			return builder, nil
		} else {
			lastErr = fmt.Errorf("컨트롤러에 빌더 %s 의 최근 보고가 없습니다 (빌드 서버에서 journalctl -u %s 확인. 빌더 이름을 따로 줬다면 웹의 빌드 서버 목록 확인)", name, service)
		}
		if time.Now().After(deadline) {
			return nil, lastErr
		}
		time.Sleep(3 * time.Second)
	}
}
