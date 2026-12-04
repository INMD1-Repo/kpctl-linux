// 이 파일: 임시 Git 인덱스에서 선택한 도구와 수정을 기준 커널 트리에 결합합니다.
package builder

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// 기준 커널 소스를 유지하면서 선택한 도구 경로만 교체한 트리를 만듭니다.
func (tools *klpTools) overlay(gitDir, base, tagCommit string, paths []string) (*klpTools, error) {
	indexDir, err := os.MkdirTemp("", "kpctl-tools-index-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(indexDir)
	run := func(input []byte, args ...string) ([]byte, error) {
		cmd := exec.Command("git", append([]string{"-C", gitDir}, args...)...)
		cmd.Env = gitIndexEnvironment(filepath.Join(indexDir, "index"))
		cmd.Stdin = bytes.NewReader(input)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("빌드 도구 트리 git %s 실패: %v: %s", args[0], err, lastLines(stderr.String(), 5))
		}
		return out, nil
	}
	if _, err := run(nil, "read-tree", base); err != nil {
		return nil, err
	}
	old, err := run(nil, append([]string{"ls-files", "-z", "--"}, paths...)...)
	if err != nil {
		return nil, err
	}
	if _, err := run(old, "update-index", "-z", "--force-remove", "--stdin"); err != nil {
		return nil, err
	}
	entries, err := run(nil, append([]string{"ls-tree", "-r", "-z", tagCommit, "--"}, paths...)...)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("빌드 도구 태그 %s 에 도구 경로가 없습니다", tools.Tag)
	}
	if _, err := run(entries, "update-index", "-z", "--index-info"); err != nil {
		return nil, err
	}
	for _, sha := range tools.Picks {
		diff, err := run(nil, append([]string{"diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--no-color", "--binary", sha + "^", sha, "--"}, paths...)...)
		if err != nil {
			return nil, err
		}
		if _, err := run(diff, "apply", "--cached", "--whitespace=nowarn", "-"); err != nil {
			return nil, fmt.Errorf("빌드 도구 수정 %s 를 %s 도구에 적용하지 못했습니다: %w", shortSHA(sha), tools.Tag, err)
		}
	}
	tree, err := run(nil, "write-tree")
	if err != nil {
		return nil, err
	}
	tools.Tree = strings.TrimSpace(string(tree))
	return tools, nil
}
