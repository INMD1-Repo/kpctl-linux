// 이 파일: 임시 Git 인덱스에서 커밋 묶음을 순서대로 시험 적용합니다.
package builder

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

var applyFileRe = regexp.MustCompile(`(?m)^error: (?:patch failed: )?([^:\s]+):`)

// applyCheck 는 임시 인덱스에 base 를 올리고 commits 를 순서대로 적용해 봅니다 (작업 트리는 건드리지 않음).
// 적용에 실패한 첫 커밋과 문제가 된 파일들을 돌려줍니다. 모두 적용되면 failed 는 "".
func applyCheck(dir, base string, commits []string) (failed string, files []string, applyErr string, err error) {
	tmp, err := os.CreateTemp("", "kpctl-index-*")
	if err != nil {
		return "", nil, "", err
	}
	tmp.Close()
	os.Remove(tmp.Name()) // git 이 새로 만들게 함
	defer os.Remove(tmp.Name())
	defer os.Remove(tmp.Name() + ".lock")
	env := gitIndexEnvironment(tmp.Name())

	run := func(stdin string, args ...string) (string, error) {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = env
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			return stderr.String(), err
		}
		return string(out), nil
	}

	if msg, err := run("", "read-tree", base); err != nil {
		return "", nil, "", fmt.Errorf("git read-tree %s 실패: %v %s", base, err, strings.TrimSpace(msg))
	}
	for _, c := range commits {
		patch, err := git(dir, "format-patch", "-1", "--stdout", c)
		if err != nil {
			return "", nil, "", err
		}
		msg, err := run(patch, "apply", "--cached", "-")
		if err == nil {
			continue
		}
		seen := map[string]bool{}
		for _, m := range applyFileRe.FindAllStringSubmatch(msg, -1) {
			if !seen[m[1]] {
				seen[m[1]] = true
				files = append(files, m[1])
			}
		}
		if len(files) == 0 { // 메시지를 못 읽으면 커밋이 건드린 파일 전부
			out, err := git(dir, "diff-tree", "--no-commit-id", "--name-only", "-r", c)
			if err != nil {
				return "", nil, "", err
			}
			files = lines(out)
		}
		return c, files, strings.TrimSpace(msg), nil
	}
	return "", nil, "", nil
}
