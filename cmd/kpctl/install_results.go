// 이 파일: 호스트별 작업을 병렬 실행하고 진행 상황과 결과 표, 로그를 기록합니다.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"kpctl/internal/remote"
)

type hostResult struct {
	target   string
	hostname string
	ok       bool
	result   string // 표의 "결과" 칸
	note     string // 표의 "비고" 칸 (실패 시 이유)
	logFile  string
	duration time.Duration
}

const sshFailureResult = "접속 실패"

func (r hostResult) preflightFailure(err error) hostResult {
	r.result = "점검 실패"
	if errors.Is(err, remote.ErrSSHSession) {
		r.result = sshFailureResult
	}
	r.note = err.Error()
	return r
}

// 같은 호스트의 점검 항목을 표의 비고 칸에 발견 순서대로 남깁니다.
func (r hostResult) preflightProblems(problems []string) hostResult {
	r.result, r.note = "점검 실패", strings.Join(problems, "\n")
	return r
}

func (r hostResult) installFailure(err error) hostResult {
	r.result, r.note = "설치 실패", err.Error()
	return r
}

var printMu sync.Mutex

// progress 는 "[호스트] 메시지" 한 줄을 출력합니다 (여러 호스트가 동시에 출력해도 줄이 섞이지 않게).
func progress(target, msg string) {
	printMu.Lock()
	defer printMu.Unlock()
	fmt.Printf("[%s] %s\n", target, msg)
}

// 대상 호스트의 점검 경고를 발견 순서대로 표시합니다.
func printHostWarnings(target string, warnings []string) {
	for _, warning := range warnings {
		progress(target, "경고: "+warning)
	}
}

// runAll 은 최대 parallel 대씩 동시에 fn 을 실행하고, 결과를 입력 순서대로 돌려줍니다.
func runAll(targets []string, parallel int, fn func(target string) hostResult) []hostResult {
	results := make([]hostResult, len(targets))
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			start := time.Now()
			r := fn(t)
			r.target = t
			r.duration = time.Since(start).Round(time.Second)
			results[i] = r
		}(i, t)
	}
	wg.Wait()
	return results
}

var unsafeChars = regexp.MustCompile(`[^A-Za-z0-9._@-]`)

func saveLog(dir, target, kind string, s *remote.Session) string {
	path := filepath.Join(dir, unsafeChars.ReplaceAllString(target, "_")+"."+kind+".log")
	_ = os.WriteFile(path, []byte(s.Log.String()), 0o600)
	return path
}

// printResults 는 결과 표를 출력하고, 실패한 호스트의 이유를 자세히 보여줍니다. 실패가 있으면 오류를 돌려줍니다.
func printResults(results []hostResult, logDir string) error {
	fmt.Println()
	tw := newTable()
	fmt.Fprintln(tw, "대상\t호스트 이름\t결과\t소요\t비고")
	failed := 0
	for _, r := range results {
		if !r.ok {
			failed++
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.target, r.hostname, r.result, r.duration, cut(r.note, 70))
	}
	tw.Flush()

	if failed > 0 {
		fmt.Println("\n■ 실패 상세")
		for _, r := range results {
			if !r.ok {
				fmt.Printf("[%s] %s\n  %s\n  로그: %s\n", r.target, r.result, strings.ReplaceAll(r.note, "\n", "\n  "), r.logFile)
			}
		}
		return fmt.Errorf("%d대 중 %d대 실패", len(results), failed)
	}
	fmt.Printf("\n%d대 모두 성공. 상세 로그: %s/\n", len(results), logDir)
	return nil
}

func firstLine(err error) string {
	s := err.Error()
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
