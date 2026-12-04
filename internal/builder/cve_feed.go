// 이 파일: 원격 CNA 피드를 잠긴 로컬 저장소에 받아 고정 커밋의 색인을 읽습니다.
package builder

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const cveFeedGitOutputLimit = 16 << 20
const defaultCVEFeedURL = "https://git.kernel.org/pub/scm/linux/security/vulns.git"
const cveFeedFileLimit = 1 << 20
const cveFeedArchiveLimit = 128 << 20

// CVEFeedConfig는 커널 CNA 수정 기록의 수집 여부와 원본 저장소를 지정합니다.
type CVEFeedConfig struct {
	Enabled bool   `json:"enabled"`
	URL     string `json:"url,omitempty"`
}
type cveFeedIndex map[string][]string

type cveFeedSnapshot struct {
	source, commit string
	index          cveFeedIndex
}

func validateCVEFeedSource(source string) error {
	if strings.ContainsAny(source, "\x00\r\n") || source == "" {
		return fmt.Errorf("cve_feed.url이 비었거나 잘못됐습니다")
	}
	if filepath.IsAbs(source) {
		return nil
	}
	parsed, err := url.Parse(source)
	if err == nil && ((parsed.Scheme == "https" && parsed.Host != "") || (parsed.Scheme == "file" && (parsed.Host == "" || parsed.Host == "localhost") && filepath.IsAbs(parsed.Path))) {
		return nil
	}
	return fmt.Errorf("cve_feed.url은 HTTPS 주소 또는 로컬 Git 저장소의 절대 경로/file URL이어야 합니다")
}

// 비활성 상태에서는 경로 확인·디렉터리 생성·Git 실행을 전혀 하지 않습니다.
func (b *Builder) loadCVEFeed() (cveFeedIndex, error) {
	if b.cfg.CVEFeed == nil || !b.cfg.CVEFeed.Enabled {
		return nil, nil
	}
	source := b.cfg.CVEFeed.URL
	if source == "" {
		source = defaultCVEFeedURL
	}
	if err := validateCVEFeedSource(source); err != nil {
		return nil, err
	}
	ctx := b.runContext
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	root := filepath.Join(b.cfg.WorkDir, "cve-feed")
	if err := os.MkdirAll(root, 0o750); err != nil {
		return nil, fmt.Errorf("CVE feed 캐시 생성 실패: %w", err)
	}
	digest := sha256.Sum256([]byte(source))
	key := hex.EncodeToString(digest[:])
	lock, err := os.OpenFile(filepath.Join(root, key+".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("CVE feed 캐시 잠금 파일 생성 실패: %w", err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, fmt.Errorf("%w: CVE feed 캐시 사용 중", errBuildBusy)
		}
		return nil, fmt.Errorf("CVE feed 캐시 잠금 실패: %w", err)
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	return b.updateCVEFeedCache(ctx, root, key, source)
}

// 캐시를 처음 만들거나 갱신한 뒤 같은 커밋의 색인은 재사용합니다.
func (b *Builder) updateCVEFeedCache(ctx context.Context, root, key, source string) (cveFeedIndex, error) {
	cache := filepath.Join(root, key)
	info, err := os.Lstat(cache)
	created := false
	if os.IsNotExist(err) {
		temp, err := os.MkdirTemp(root, ".clone-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(temp)
		// git clone -h의 --bare/--depth/--single-branch/-- 계약을 확인했습니다.
		// checkout하지 않아 feed의 symlink·필터·untracked 파일을 실행/추종하지 않습니다.
		if _, err := cveFeedGit(ctx, "", "clone", "--quiet", "--bare", "--depth=1", "--single-branch", "--", source, filepath.Join(temp, "repo")); err != nil {
			return nil, err
		}
		if err := os.Rename(filepath.Join(temp, "repo"), cache); err != nil {
			return nil, err
		}
		created = true
	} else if err != nil {
		return nil, err
	} else if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("CVE feed 캐시가 일반 Git 디렉터리가 아닙니다")
	}
	bare, err := cveFeedGit(ctx, cache, "rev-parse", "--is-bare-repository")
	if err != nil || strings.TrimSpace(bare) != "true" {
		return nil, fmt.Errorf("CVE feed 캐시가 bare 저장소가 아닙니다")
	}
	origin, err := cveFeedGit(ctx, cache, "config", "--get", "remote.origin.url")
	if err != nil || strings.TrimSpace(origin) != source {
		return nil, fmt.Errorf("CVE feed 캐시의 원본 URL이 설정과 다릅니다")
	}
	ref := "HEAD"
	if !created {
		// git fetch -h의 repository/refspec 계약: 원격 HEAD만 FETCH_HEAD로 받고
		// 운영 소스의 branch/tag/working tree를 변경하지 않습니다.
		if _, err := cveFeedGit(ctx, cache, "fetch", "--quiet", "--depth=1", "--no-tags", "origin", "HEAD"); err != nil {
			return nil, err
		}
		ref = "FETCH_HEAD"
	}
	commit, err := cveFeedGit(ctx, cache, "rev-parse", "--verify", ref+"^{commit}")
	if err != nil {
		return nil, err
	}
	commit = strings.TrimSpace(commit)
	if !fullCommit.MatchString(commit) {
		return nil, fmt.Errorf("CVE feed의 정확한 Git commit ID를 확인하지 못했습니다")
	}
	if saved := b.cveFeedSnapshot; saved != nil && saved.source == source && saved.commit == commit {
		return saved.index, nil
	}
	index, err := readCVEFeedIndex(ctx, cache, commit)
	if err != nil {
		return nil, err
	}
	b.cveFeedSnapshot = &cveFeedSnapshot{source: source, commit: commit, index: index}
	return index, nil
}

// Git 명령은 hook/ext helper를 끄고 고정된 명령만 실행합니다. feed의 임의 응답은 로그에 넣지 않습니다.
func cveFeedCommand(ctx context.Context, dir string, args ...string) *exec.Cmd {
	argv := []string{"-c", "core.hooksPath=/dev/null", "-c", "protocol.ext.allow=never"}
	if dir != "" {
		argv = append(argv, "-C", dir)
	}
	cmd := exec.CommandContext(ctx, "git", append(argv, args...)...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANGUAGE=C", "GIT_TERMINAL_PROMPT=0")
	cmd.Stderr = io.Discard
	killProcessGroup(cmd)
	return cmd
}

type cveFeedOutput struct{ buffer bytes.Buffer }

// Write는 Git 명령의 출력이 메모리 한도를 초과하면 읽기를 중단합니다.
func (b *cveFeedOutput) Write(p []byte) (int, error) {
	if b.buffer.Len()+len(p) > cveFeedGitOutputLimit {
		return 0, fmt.Errorf("CVE feed Git 출력 한도 초과")
	}
	return b.buffer.Write(p)
}
func cveFeedGit(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := cveFeedCommand(ctx, dir, args...)
	var out cveFeedOutput
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("CVE feed git %s 중단: %w", args[0], ctx.Err())
		}
		return "", fmt.Errorf("CVE feed git %s 실패: %w", args[0], err)
	}
	return out.buffer.String(), nil
}

func readCVEFeedIndex(ctx context.Context, repo, commit string) (cveFeedIndex, error) {
	// git ls-tree/archive -h와 실제 vulns clone에서 두 glob의 동작을 확인했습니다.
	tree, err := cveFeedGit(ctx, repo, "ls-tree", "-r", "-z", "--name-only", commit, "--", "cve/published")
	if err != nil {
		return nil, err
	}
	sha1, dyad := false, false
	for _, name := range strings.Split(tree, "\x00") {
		sha1 = sha1 || strings.HasSuffix(name, ".sha1")
		dyad = dyad || strings.HasSuffix(name, ".dyad")
	}
	if !sha1 {
		return nil, fmt.Errorf("CVE feed에 공개 .sha1 수정 기록이 없습니다")
	}
	args := []string{"archive", "--format=tar", commit, "cve/published/*/*.sha1"}
	if dyad {
		args = append(args, "cve/published/*/*.dyad")
	}
	cmd := cveFeedCommand(ctx, repo, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("CVE feed git archive 시작 실패: %w", err)
	}
	index, parseErr := parseCVEFeedArchive(stdout)
	if parseErr != nil {
		_ = cmd.Cancel()
	}
	runErr := cmd.Wait()
	if parseErr != nil {
		return nil, parseErr
	}
	if runErr != nil {
		return nil, fmt.Errorf("CVE feed git archive 실패: %w", runErr)
	}
	return index, nil
}
