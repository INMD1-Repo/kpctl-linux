// 이 파일: 원격 빌더 갱신에 필요한 컨트롤러 상태와 묶음을 준비하고 결과를 집계합니다.
package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"kpctl/internal/client"
	"kpctl/internal/model"
	"kpctl/internal/remote"
	"kpctl/internal/updater"
)

type remoteBuilderUpdateOpts struct {
	Explicit   bool // -builders 또는 -builder-hosts 를 사용자가 직접 지정함
	HostSpec   string
	BundleDir  string
	NoRestart  bool
	Parallel   int
	SysRoot    string
	LocalRoles []updater.Role
	SSH        remoteFlags
	Stdout     io.Writer
	Stderr     io.Writer

	// 테스트용 주입 지점 (운영에서는 nil)
	FetchStatusFn func() (*model.StatusResponse, error)
	UpdateHostFn  func(target remoteBuilderTarget, bundles *remote.BuilderBundles, noRestart bool) (*remote.BuilderUpdateResult, error)
}

// 컨트롤러 재시작 직후에는 등록 빌더 목록을 잠시 재조회합니다.
func fetchControllerStatusForUpdate(waitForRestart bool) (*model.StatusResponse, bool, error) {
	url, token := os.Getenv("KPCTL_URL"), os.Getenv("KPCTL_TOKEN")
	if url == "" || token == "" {
		return nil, false, nil
	}
	c, err := client.New(url, token, os.Getenv("KPCTL_CA"))
	if err != nil {
		return nil, true, err
	}
	const restartAttempts = 20
	const retryInterval = 500 * time.Millisecond
	attempts := 1
	if waitForRestart {
		attempts = restartAttempts // 컨트롤러 재시작 직후 최대 약 10초 대기
	}
	var lastErr error
	for i := 0; i < attempts; i++ {
		st, err := getStatus(c)
		if err == nil {
			return st, true, nil
		} else {
			lastErr = err
		}
		if i+1 < attempts {
			time.Sleep(retryInterval)
		}
	}
	return nil, true, lastErr
}

func updateBuilderBundleDir(explicit, sysRoot string) string {
	if explicit != "" {
		return explicit
	}
	if sysRoot != "" {
		return filepath.Join(sysRoot, "usr/local/share/kpctl/builder")
	}
	if d := os.Getenv("KPCTL_BUILDER_BUNDLE"); d != "" {
		return d
	}
	// kpctl update 가 방금 설치한 /usr/local/share/kpctl/builder 를 우선 사용합니다.
	const installed = "/usr/local/share/kpctl/builder"
	if _, err := os.Stat(installed); err == nil {
		return installed
	}
	return defaultBuilderBundleDir()
}

// 점검 모드에서는 조회한 원격 빌더 목록만 표시합니다.
func printRemoteBuilderCheck(opts remoteBuilderUpdateOpts) {
	if opts.SysRoot != "" && opts.FetchStatusFn == nil && opts.HostSpec == "" {
		return
	}
	var st *model.StatusResponse
	if opts.FetchStatusFn != nil {
		st, _ = opts.FetchStatusFn()
	} else {
		st, _, _ = fetchControllerStatusForUpdate(false)
	}
	targets, _ := resolveRemoteBuilderTargets(st, opts.HostSpec, opts.LocalRoles)
	if len(targets) == 0 {
		return
	}
	parts := make([]string, len(targets))
	for i, t := range targets {
		if t.Name != t.Target {
			parts[i] = fmt.Sprintf("%s (%s, %s)", t.Name, t.Target, t.Kind)
		} else {
			parts[i] = fmt.Sprintf("%s (%s)", t.Name, t.Kind)
		}
	}
	fmt.Fprintf(opts.Stdout, "원격 빌더:  %d대 — %s\n", len(targets), strings.Join(parts, ", "))
}

// 등록된 빌더를 조회한 뒤 실제 대상이 있을 때에만 묶음과 SSH 접속을 준비합니다.
func runRemoteBuilderUpdates(opts remoteBuilderUpdateOpts, waitForController bool) error {
	if opts.Stdout == nil {
		opts.Stdout = os.Stdout
	}
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}
	// 테스트용 SysRoot 환경에서는 테스트가 명시적으로 주입하지 않으면 실제 네트워크/SSH 를 타지 않습니다.
	if opts.SysRoot != "" && opts.FetchStatusFn == nil && opts.UpdateHostFn == nil {
		return nil
	}
	targets, err := opts.updateTargets(waitForController)
	if err != nil || len(targets) == 0 {
		return err
	}
	bundleDir := updateBuilderBundleDir(opts.BundleDir, opts.SysRoot)
	var bundles *remote.BuilderBundles
	if opts.UpdateHostFn == nil {
		var err error
		bundles, err = remote.OpenBuilderBundle(bundleDir)
		if err != nil {
			return fmt.Errorf("원격 빌더 업데이트용 묶음 열기 실패: %w", err)
		}
		if err := opts.SSH.prepareSSH(); err != nil {
			return err
		}
		opts.SSH.ssh.Timeout = 5 * time.Minute
	}

	parallel := opts.Parallel
	if parallel < 1 {
		parallel = defaultParallelHosts
	}
	if parallel > len(targets) {
		parallel = len(targets)
	}

	fmt.Fprintf(opts.Stdout, "■ 원격 빌더 업데이트 (%d대, 묶음 %s)\n", len(targets), bundleDir)
	outcomes := updateBuilderHosts(opts, targets, bundles, parallel)
	return printBuilderOutcomes(opts, outcomes)
}

// 직접 지정한 호스트가 없을 때는 컨트롤러 조회 결과로 진행 여부를 결정합니다.
func (opts *remoteBuilderUpdateOpts) updateTargets(waitForController bool) ([]remoteBuilderTarget, error) {
	var st *model.StatusResponse
	var configured bool
	var statusErr error
	if opts.FetchStatusFn != nil {
		configured = true
		st, statusErr = opts.FetchStatusFn()
	} else {
		st, configured, statusErr = fetchControllerStatusForUpdate(waitForController)
	}
	if opts.HostSpec == "" && !configured {
		if opts.Explicit {
			return nil, fmt.Errorf("컨트롤러 API 설정(KPCTL_URL/KPCTL_TOKEN 또는 /etc/kpctl/kpctl.env)이 없어 원격 빌더 목록을 조회하지 못했습니다 (-builder-hosts 로 직접 지정 가능)")
		}
		fmt.Fprintln(opts.Stderr, "경고: 컨트롤러 API 설정(KPCTL_URL/KPCTL_TOKEN)이 없어 원격 빌더 동시 업데이트를 건너뜁니다 (-builder-hosts 로 직접 지정 가능)")
		return nil, nil
	}
	if opts.HostSpec == "" && statusErr != nil {
		if opts.Explicit {
			return nil, fmt.Errorf("컨트롤러에서 등록된 빌더 목록 조회 실패: %w", statusErr)
		}
		fmt.Fprintf(opts.Stderr, "경고: 컨트롤러에서 원격 빌더 목록을 조회하지 못해 빌더 업데이트를 건너뜁니다: %v\n", statusErr)
		return nil, nil
	}
	targets, skippedLocal := resolveRemoteBuilderTargets(st, opts.HostSpec, opts.LocalRoles)
	for _, name := range skippedLocal {
		fmt.Fprintf(opts.Stdout, "  원격 빌더 건너뜀(%s): 이 서버에서 이미 로컬 갱신됨\n", name)
	}
	if len(targets) == 0 {
		if opts.Explicit {
			fmt.Fprintln(opts.Stdout, "■ 원격 빌더 업데이트: 컨트롤러에 등록된 원격 빌더가 없습니다.")
		} else {
			fmt.Fprintln(opts.Stdout, "■ 원격 빌더 업데이트: 등록된 원격 빌더가 없어 건너뜁니다.")
		}
		return nil, nil
	}
	return targets, nil
}
