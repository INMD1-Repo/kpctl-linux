// 이 파일: kpctl update 에서 컨트롤러에 등록된 원격 빌더(Ubuntu·Debian 네이티브)를 SSH 로 함께 업데이트.
package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"kpctl/internal/client"
	"kpctl/internal/model"
	"kpctl/internal/remote"
	"kpctl/internal/updater"
)

type remoteBuilderTarget struct {
	Name   string // 컨트롤러 등록 이름 (직접 지정한 호스트면 대상과 같음)
	Target string // SSH 접속 대상 (IP, 호스트명, 또는 user@host)
	Kind   string // 표시용 종류 ("Ubuntu", "Debian 네이티브", "자동 감지")
	Busy   bool   // 컨트롤러 기준 현재 작업 진행 중 여부
}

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

func isBuilderBusy(b *model.BuilderInfo) bool {
	if b == nil || b.Activity == nil {
		return false
	}
	switch b.Activity.Phase {
	case "building", "trial", "discovering":
		return true
	default:
		return false
	}
}

func builderKindLabel(b *model.BuilderInfo) string {
	if b == nil {
		return "자동 감지"
	}
	if b.Environment == "distribution" {
		return "Debian 네이티브"
	}
	for _, k := range b.Kernels {
		if strings.HasPrefix(k, "native__") {
			return "Debian 네이티브"
		}
	}
	if b.Environment == "isolated" || b.Environment == "host" || b.Series != "" {
		return "Ubuntu"
	}
	return "자동 감지"
}

func isLoopbackAddr(addr string) bool {
	host := addr
	if _, h, ok := strings.Cut(host, "@"); ok {
		host = h
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return ip.IsLoopback()
	}
	return strings.EqualFold(host, "localhost")
}

func hasUpdaterRole(roles []updater.Role, target updater.Role) bool {
	for _, r := range roles {
		if r == target {
			return true
		}
	}
	return false
}

// parseBuilderHostSpec 는 쉼표로 구분된 -builder-hosts 목록을 정리합니다.
func parseBuilderHostSpec(spec string) []string {
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" || seen[part] {
			continue
		}
		seen[part] = true
		out = append(out, part)
	}
	return out
}

// resolveRemoteBuilderTargets 는 컨트롤러 상태와 -builder-hosts 지정값으로 원격 빌더 대상을 고릅니다.
func resolveRemoteBuilderTargets(st *model.StatusResponse, hostSpec string, localRoles []updater.Role) (targets []remoteBuilderTarget, skippedLocal []string) {
	localHasBuilder := hasUpdaterRole(localRoles, updater.RoleBuilder) || hasUpdaterRole(localRoles, updater.RoleNativeBuilder)
	byName := map[string]*model.BuilderInfo{}
	byAddr := map[string]*model.BuilderInfo{}
	if st != nil {
		for name, b := range st.Builders {
			if b == nil {
				continue
			}
			n := b.Name
			if n == "" {
				n = name
			}
			byName[n] = b
			if b.Addr != "" {
				byAddr[b.Addr] = b
			}
		}
	}

	explicit := parseBuilderHostSpec(hostSpec)
	if len(explicit) > 0 {
		for _, entry := range explicit {
			if b := byName[entry]; b != nil {
				addr := b.Addr
				if addr == "" {
					addr = entry
				}
				targets = append(targets, remoteBuilderTarget{
					Name:   entry,
					Target: addr,
					Kind:   builderKindLabel(b),
					Busy:   isBuilderBusy(b),
				})
				continue
			}
			if b := byAddr[entry]; b != nil {
				name := b.Name
				if name == "" {
					name = entry
				}
				targets = append(targets, remoteBuilderTarget{
					Name:   name,
					Target: entry,
					Kind:   builderKindLabel(b),
					Busy:   isBuilderBusy(b),
				})
				continue
			}
			targets = append(targets, remoteBuilderTarget{
				Name:   entry,
				Target: entry,
				Kind:   "자동 감지",
			})
		}
		return targets, nil
	}

	if st == nil || len(st.Builders) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(st.Builders))
	for name := range st.Builders {
		names = append(names, name)
	}
	sort.Strings(names)
	seenTarget := map[string]bool{}
	for _, name := range names {
		b := st.Builders[name]
		if b == nil {
			continue
		}
		display := b.Name
		if display == "" {
			display = name
		}
		addr := strings.TrimSpace(b.Addr)
		if addr == "" {
			addr = display
		}
		if localHasBuilder && isLoopbackAddr(addr) {
			skippedLocal = append(skippedLocal, display)
			continue
		}
		if seenTarget[addr] {
			continue
		}
		seenTarget[addr] = true
		targets = append(targets, remoteBuilderTarget{
			Name:   display,
			Target: addr,
			Kind:   builderKindLabel(b),
			Busy:   isBuilderBusy(b),
		})
	}
	return targets, skippedLocal
}

func fetchControllerStatusForUpdate(waitForRestart bool) (*model.StatusResponse, bool, error) {
	url, token := os.Getenv("KPCTL_URL"), os.Getenv("KPCTL_TOKEN")
	if url == "" || token == "" {
		return nil, false, nil
	}
	c, err := client.New(url, token, os.Getenv("KPCTL_CA"))
	if err != nil {
		return nil, true, err
	}
	attempts := 1
	if waitForRestart {
		attempts = 20 // 컨트롤러 재시작 직후 최대 약 10초 대기
	}
	var lastErr error
	for i := 0; i < attempts; i++ {
		var st model.StatusResponse
		if err := c.Do("GET", "/api/status", nil, &st); err == nil {
			return &st, true, nil
		} else {
			lastErr = err
		}
		if i+1 < attempts {
			time.Sleep(500 * time.Millisecond)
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

	var st *model.StatusResponse
	var configured bool
	var statusErr error
	if opts.FetchStatusFn != nil {
		configured = true
		st, statusErr = opts.FetchStatusFn()
	} else {
		st, configured, statusErr = fetchControllerStatusForUpdate(waitForController)
	}

	if opts.HostSpec == "" {
		if !configured {
			if opts.Explicit {
				return fmt.Errorf("컨트롤러 API 설정(KPCTL_URL/KPCTL_TOKEN 또는 /etc/kpctl/kpctl.env)이 없어 원격 빌더 목록을 조회하지 못했습니다 (-builder-hosts 로 직접 지정 가능)")
			}
			fmt.Fprintln(opts.Stderr, "경고: 컨트롤러 API 설정(KPCTL_URL/KPCTL_TOKEN)이 없어 원격 빌더 동시 업데이트를 건너뜁니다 (-builder-hosts 로 직접 지정 가능)")
			return nil
		}
		if statusErr != nil {
			if opts.Explicit {
				return fmt.Errorf("컨트롤러에서 등록된 빌더 목록 조회 실패: %w", statusErr)
			}
			fmt.Fprintf(opts.Stderr, "경고: 컨트롤러에서 원격 빌더 목록을 조회하지 못해 빌더 업데이트를 건너뜁니다: %v\n", statusErr)
			return nil
		}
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
		return nil
	}

	bundleDir := updateBuilderBundleDir(opts.BundleDir, opts.SysRoot)
	var bundles *remote.BuilderBundles
	if opts.UpdateHostFn == nil {
		var err error
		bundles, err = remote.OpenBuilderBundle(bundleDir)
		if err != nil {
			return fmt.Errorf("원격 빌더 업데이트용 묶음 열기 실패: %w", err)
		}
		if err := opts.SSH.build(); err != nil {
			return err
		}
		if err := checkReadable(opts.SSH.ssh.KeyFile, "SSH 키"); err != nil {
			return err
		}
		opts.SSH.ssh.Timeout = 5 * time.Minute
	}

	parallel := opts.Parallel
	if parallel < 1 {
		parallel = 5
	}
	if parallel > len(targets) {
		parallel = len(targets)
	}

	fmt.Fprintf(opts.Stdout, "■ 원격 빌더 업데이트 (%d대, 묶음 %s)\n", len(targets), bundleDir)

	type outcome struct {
		target remoteBuilderTarget
		res    *remote.BuilderUpdateResult
		err    error
	}
	outcomes := make([]outcome, len(targets))
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	var outMu sync.Mutex

	for i, t := range targets {
		wg.Add(1)
		go func(idx int, tgt remoteBuilderTarget) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			var res *remote.BuilderUpdateResult
			var err error
			if opts.UpdateHostFn != nil {
				res, err = opts.UpdateHostFn(tgt, bundles, opts.NoRestart)
			} else {
				sshCfg := opts.SSH.loginFor(tgt.Target)
				sess := &remote.Session{
					SSH:    sshCfg,
					Target: tgt.Target,
					OnStep: func(_, msg string) {
						outMu.Lock()
						fmt.Fprintf(opts.Stdout, "  [%s] %s\n", tgt.Name, msg)
						outMu.Unlock()
					},
				}
				res, err = sess.UpdateBuilder(bundles, remote.BuilderUpdateOptions{
					NoRestart: opts.NoRestart,
					Busy:      tgt.Busy,
				})
			}
			outcomes[idx] = outcome{target: tgt, res: res, err: err}
		}(i, t)
	}
	wg.Wait()

	var failed []string
	for _, o := range outcomes {
		if o.err != nil {
			failed = append(failed, o.target.Name)
			fmt.Fprintf(opts.Stdout, "  실패: %s (%s) — %v\n", o.target.Name, o.target.Target, o.err)
			continue
		}
		detail := ""
		if o.res != nil {
			parts := []string{}
			if o.res.Flavor != "" {
				parts = append(parts, o.res.Flavor)
			}
			if len(o.res.Items) > 0 {
				parts = append(parts, fmt.Sprintf("파일 %d개", len(o.res.Items)))
			}
			if o.res.Restart != "" && o.res.Restart != "skipped" {
				parts = append(parts, o.res.Restart)
			} else if opts.NoRestart {
				parts = append(parts, "재시작 생략")
			}
			detail = strings.Join(parts, ", ")
		}
		if detail != "" {
			fmt.Fprintf(opts.Stdout, "  완료: %s (%s) — %s\n", o.target.Name, o.target.Target, detail)
		} else {
			fmt.Fprintf(opts.Stdout, "  완료: %s (%s)\n", o.target.Name, o.target.Target)
		}
	}

	if len(failed) > 0 {
		return fmt.Errorf("원격 빌더 %d대 업데이트 실패: %s", len(failed), strings.Join(failed, ", "))
	}
	return nil
}
