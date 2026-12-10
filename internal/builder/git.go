// 이 파일: 소스 Git 실행과 태그 조회.
package builder

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// git 은 dir 저장소에서 git 명령을 실행하고 출력(stdout)을 돌려줍니다.
func git(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	// git 오류 문구("patch does not apply" 등)를 읽어 판단하는 곳이 있어 로캘을 고정합니다.
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANGUAGE=C")
	out, err := cmd.Output()
	if err != nil {
		msg := ""
		if ee, ok := err.(*exec.ExitError); ok {
			msg = strings.TrimSpace(string(ee.Stderr))
		}
		return "", fmt.Errorf("git %s 실패: %v %s", strings.Join(args, " "), err, msg)
	}
	return string(out), nil
}

// lines 는 출력을 줄 단위로 나누고 빈 줄을 버립니다.
func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// remoteLatestTag 는 원격(origin)에서 glob 에 맞는 태그 중 버전이 가장 높은 것을 돌려줍니다.
// 태그 이름만 받아 오므로 fetch 보다 훨씬 가볍습니다.
func remoteLatestTag(dir, glob string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), lsRemoteTimeout)
	defer cancel()
	out, err := lsRemoteTags(ctx, dir, "--sort=-v:refname", "refs/tags/"+glob)
	if err != nil {
		return "", err
	}
	for _, l := range lines(out) {
		if f := strings.Fields(l); len(f) == 2 {
			return strings.TrimPrefix(f[1], "refs/tags/"), nil
		}
	}
	return "", nil
}

// lsRemoteTimeout 은 재시도·git:// 대체까지 합친 원격 태그 조회 전체 제한입니다.
const lsRemoteTimeout = 3 * time.Minute

// lsRemoteRetryDelays 는 일시 오류 뒤 다시 시도하기 전 기다리는 시간입니다 (시험에서 줄임).
var lsRemoteRetryDelays = []time.Duration{5 * time.Second, 20 * time.Second}

// lsRemoteTags 는 origin 의 태그를 조회합니다 (git ls-remote --tags --refs origin <args>).
// Launchpad HTTPS 앞단은 큰 저장소에서 "Path translation timed out" / 504 를 자주 내므로
// 일시 오류는 잠시 뒤 다시 시도하고, 그래도 안 되면 HTTP 앞단을 거치지 않는 git:// 주소로 한 번 더 확인합니다.
// 실패하면 git 의 stderr 를 오류에 담아 "exit status 128" 만 남는 일을 막습니다.
func lsRemoteTags(ctx context.Context, dir string, args ...string) (string, error) {
	var lastErr error
	for attempt := 0; ; attempt++ {
		out, err := runLsRemote(ctx, dir, "origin", args...)
		if err == nil {
			return out, nil
		}
		lastErr = err
		if !isTransientGitError(err) || attempt >= len(lsRemoteRetryDelays) {
			break
		}
		select {
		case <-ctx.Done():
			return "", lastErr
		case <-time.After(lsRemoteRetryDelays[attempt]):
		}
	}
	if !isTransientGitError(lastErr) || ctx.Err() != nil {
		return "", lastErr
	}
	url, err := git(dir, "remote", "get-url", "origin")
	if err != nil {
		return "", lastErr
	}
	alt := launchpadGitProtocolURL(strings.TrimSpace(url))
	if alt == "" {
		return "", lastErr
	}
	out, err := runLsRemote(ctx, dir, alt, args...)
	if err != nil {
		return "", fmt.Errorf("%v (git:// 대체 조회도 실패: %v)", lastErr, err)
	}
	return out, nil
}

func runLsRemote(ctx context.Context, dir, remote string, args ...string) (string, error) {
	full := append([]string{"-C", dir, "ls-remote", "--tags", "--refs", remote}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANGUAGE=C", "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.Output()
	if err != nil {
		msg := ""
		if ee, ok := err.(*exec.ExitError); ok {
			msg = strings.Join(strings.Fields(string(ee.Stderr)), " ")
		}
		if ctx.Err() != nil {
			msg = strings.TrimSpace(msg + " (제한 시간 초과)")
		}
		return "", &gitRemoteError{remote: remote, err: err, stderr: msg}
	}
	return string(out), nil
}

// gitRemoteError 는 원격 조회 실패와 git 이 남긴 진단 문구를 함께 담습니다.
type gitRemoteError struct {
	remote string
	err    error
	stderr string
}

func (e *gitRemoteError) Error() string {
	if e.stderr == "" {
		return fmt.Sprintf("git ls-remote %s 실패: %v", e.remote, e.err)
	}
	return fmt.Sprintf("git ls-remote %s 실패: %v: %s", e.remote, e.err, e.stderr)
}

func (e *gitRemoteError) Unwrap() error { return e.err }

// isTransientGitError 는 다시 시도하면 나아질 수 있는 네트워크·서버 측 오류인지 판단합니다.
func isTransientGitError(err error) bool {
	var ge *gitRemoteError
	if err == nil || !errors.As(err, &ge) {
		return false
	}
	s := strings.ToLower(ge.stderr)
	for _, m := range []string{
		"path translation timed out",
		"returned error: 500", "returned error: 502", "returned error: 503", "returned error: 504",
		"timed out", "connection reset", "could not resolve host", "failed to connect",
		"early eof", "rpc failed", "unexpected disconnect", "the remote end hung up",
	} {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

// launchpadGitProtocolURL 은 Launchpad HTTPS 주소를 같은 저장소의 git:// 주소로 바꿉니다. 그 밖의 주소는 "".
func launchpadGitProtocolURL(url string) string {
	const prefix = "https://git.launchpad.net/"
	if !strings.HasPrefix(url, prefix) {
		return ""
	}
	return "git://git.launchpad.net/" + strings.TrimPrefix(url, prefix)
}

// latestTag 는 glob 에 맞는 태그 중 버전이 가장 높은 것을 돌려줍니다.
// 예: "Ubuntu-6.8.0-*" → "Ubuntu-6.8.0-86.86"
func latestTag(dir, glob string) (string, error) {
	out, err := git(dir, "tag", "-l", glob, "--sort=-v:refname")
	if err != nil {
		return "", err
	}
	tags := lines(out)
	if len(tags) == 0 {
		return "", nil
	}
	return tags[0], nil
}

// 임시 인덱스에서는 저장소 잠금을 최소화하고 Git 진단의 언어를 고정합니다.
func gitIndexEnvironment(indexPath string) []string {
	return append(os.Environ(), "GIT_INDEX_FILE="+indexPath, "GIT_OPTIONAL_LOCKS=0", "LC_ALL=C", "LANGUAGE=C")
}

const shortCommitLength = 12

func shortSHA(sha string) string {
	if len(sha) > shortCommitLength {
		return sha[:shortCommitLength]
	}
	return sha
}
