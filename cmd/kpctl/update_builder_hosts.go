// 이 파일: 원격 빌더를 병렬로 갱신하고 대상 순서대로 성공과 실패를 표시합니다.
package main

import (
	"fmt"
	"strings"
	"sync"

	"kpctl/internal/remote"
)

type builderOutcome struct {
	target remoteBuilderTarget
	res    *remote.BuilderUpdateResult
	err    error
}

// 동시 실행 수를 제한하면서 입력 순서에 맞춰 결과를 모읍니다.
func updateBuilderHosts(opts remoteBuilderUpdateOpts, targets []remoteBuilderTarget, bundles *remote.BuilderBundles, parallel int) []builderOutcome {
	outcomes := make([]builderOutcome, len(targets))
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	var outMu sync.Mutex

	for i, target := range targets {
		wg.Add(1)
		go func(index int, target remoteBuilderTarget) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			result, err := updateBuilderHost(opts, target, bundles, &outMu)
			outcomes[index] = builderOutcome{target: target, res: result, err: err}
		}(i, target)
	}
	wg.Wait()
	return outcomes
}

// 한 빌더의 접속 계정을 고르고 작업 중인 서비스의 재시작 여부를 전달합니다.
func updateBuilderHost(opts remoteBuilderUpdateOpts, target remoteBuilderTarget, bundles *remote.BuilderBundles, outMu *sync.Mutex) (*remote.BuilderUpdateResult, error) {
	if opts.UpdateHostFn != nil {
		return opts.UpdateHostFn(target, bundles, opts.NoRestart)
	}
	sshCfg := opts.SSH.loginFor(target.Target)
	session := &remote.Session{
		SSH:    sshCfg,
		Target: target.Target,
		OnStep: func(_, msg string) {
			outMu.Lock()
			fmt.Fprintf(opts.Stdout, "  [%s] %s\n", target.Name, msg)
			outMu.Unlock()
		},
	}
	return session.UpdateBuilder(bundles, remote.BuilderUpdateOptions{
		NoRestart: opts.NoRestart,
		Busy:      target.Busy,
	})
}

// 대상별 완료 메시지를 출력하고 실패한 빌더 이름을 모읍니다.
func printBuilderOutcomes(opts remoteBuilderUpdateOpts, outcomes []builderOutcome) error {
	var failed []string
	for _, outcome := range outcomes {
		if outcome.err != nil {
			failed = append(failed, outcome.target.Name)
			fmt.Fprintf(opts.Stdout, "  실패: %s (%s) — %v\n", outcome.target.Name, outcome.target.Target, outcome.err)
			continue
		}
		detail := builderUpdateDetails(outcome.res, opts.NoRestart)
		if detail != "" {
			fmt.Fprintf(opts.Stdout, "  완료: %s (%s) — %s\n", outcome.target.Name, outcome.target.Target, detail)
		} else {
			fmt.Fprintf(opts.Stdout, "  완료: %s (%s)\n", outcome.target.Name, outcome.target.Target)
		}
	}

	if len(failed) > 0 {
		return fmt.Errorf("원격 빌더 %d대 업데이트 실패: %s", len(failed), strings.Join(failed, ", "))
	}
	return nil
}

// 빌더가 보고한 묶음 종류와 파일 수 및 재시작 여부를 표시합니다.
func builderUpdateDetails(result *remote.BuilderUpdateResult, noRestart bool) string {
	if result == nil {
		return ""
	}
	parts := []string{}
	if result.Flavor != "" {
		parts = append(parts, result.Flavor)
	}
	if len(result.Items) > 0 {
		parts = append(parts, fmt.Sprintf("파일 %d개", len(result.Items)))
	}
	if result.Restart != "" && result.Restart != "skipped" {
		parts = append(parts, result.Restart)
	} else if noRestart {
		parts = append(parts, "재시작 생략")
	}
	return strings.Join(parts, ", ")
}
