// 이 파일: 원격 태그 조회(lsRemoteTags)의 stderr 보존, Launchpad 일시 오류 재시도 회귀 시험.
package builder

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 원격 조회가 실패하면 "exit status 128" 만이 아니라 git 의 진단 문구가 오류에 남아야 합니다.
func TestLsRemoteTagsKeepsGitStderr(t *testing.T) {
	repo := t.TempDir()
	run(t, repo, "init", "-q")
	run(t, repo, "remote", "add", "origin", filepath.Join(t.TempDir(), "missing"))
	_, err := lsRemoteTags(context.Background(), repo, "refs/tags/Ubuntu-7.0.0-48.48")
	if err == nil {
		t.Fatal("없는 origin 은 실패해야 함")
	}
	if !strings.Contains(err.Error(), "exit status 128") || !strings.Contains(err.Error(), "fatal:") {
		t.Fatalf("git stderr 가 오류에 있어야 함: %v", err)
	}
	if isTransientGitError(err) {
		t.Fatalf("저장소 없음은 일시 오류가 아님: %v", err)
	}
}

// Launchpad 504(Path translation timed out)는 잠시 뒤 다시 시도해 성공하면 실패로 세지 않습니다.
func TestLsRemoteTagsRetriesLaunchpadTimeout(t *testing.T) {
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git 필요")
	}
	repo := t.TempDir()
	run(t, repo, "init", "-q")
	run(t, repo, "commit", "-q", "--allow-empty", "-m", "base")
	run(t, repo, "tag", "Ubuntu-7.0.0-48.48")
	run(t, repo, "remote", "add", "origin", repo)

	bin := t.TempDir()
	marker := filepath.Join(bin, "failed-once")
	script := "#!/bin/sh\n" +
		"for a in \"$@\"; do if [ \"$a\" = ls-remote ] && [ ! -e '" + marker + "' ]; then\n" +
		"  : > '" + marker + "'\n" +
		"  echo 'remote: Path translation timed out.' >&2\n" +
		"  echo \"fatal: unable to access 'https://git.launchpad.net/x/': The requested URL returned error: 504\" >&2\n" +
		"  exit 128\n" +
		"fi; done\n" +
		"exec '" + realGit + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	old := lsRemoteRetryDelays
	lsRemoteRetryDelays = []time.Duration{time.Millisecond}
	t.Cleanup(func() { lsRemoteRetryDelays = old })

	out, err := lsRemoteTags(context.Background(), repo, "refs/tags/Ubuntu-7.0.0-48.48")
	if err != nil || !strings.Contains(out, "refs/tags/Ubuntu-7.0.0-48.48") {
		t.Fatalf("504 뒤 재시도로 태그를 찾아야 함: %q %v", out, err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("첫 시도는 504 로 실패했어야 함")
	}
}

func TestTransientGitErrorAndLaunchpadURL(t *testing.T) {
	transient := &gitRemoteError{remote: "origin", err: errors.New("exit status 128"),
		stderr: "remote: Path translation timed out. fatal: unable to access '...': The requested URL returned error: 504"}
	if !isTransientGitError(transient) {
		t.Fatal("Launchpad 504 는 일시 오류")
	}
	if isTransientGitError(errors.New("returned error: 504")) {
		t.Fatal("원격 조회 오류가 아니면 일시 오류로 보지 않음")
	}
	const https = "https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/resolute"
	if got := launchpadGitProtocolURL(https); got != "git://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/resolute" {
		t.Fatalf("git:// 주소 변환: %q", got)
	}
	if got := launchpadGitProtocolURL("https://example.com/linux.git"); got != "" {
		t.Fatalf("Launchpad 가 아니면 대체 주소 없음: %q", got)
	}
}
