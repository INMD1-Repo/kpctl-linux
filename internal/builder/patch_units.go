// 이 파일: 패치 묶음을 커밋 단위로 풀어 중복을 제거하고 적용 순서대로 저장합니다.
package builder

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// patchUnit 은 실제로 적용할 패치 하나입니다 (커밋 하나, 또는 수동 제출 패치 하나).
type patchUnit struct {
	Label   string // 파일 이름에 쓸 표시 (패치 ID)
	Commit  string // format-patch 머리에서 읽은 커밋 해시. 수동 패치는 ""
	Content string
}

var mboxFromRe = regexp.MustCompile(`(?m)^From ([0-9a-f]{40}) Mon Sep 17 00:00:00 2001$`)

// splitPatchSet 은 format-patch 를 이어 붙인 본문을 커밋 단위로 나눕니다.
// format-patch 형식이 아니면(수동 제출 패치) 통째로 하나로 둡니다.
func splitPatchSet(label, content string) []patchUnit {
	idx := mboxFromRe.FindAllStringSubmatchIndex(content, -1)
	if len(idx) == 0 || idx[0][0] != 0 {
		return []patchUnit{{Label: label, Content: content}}
	}
	var units []patchUnit
	for i, m := range idx {
		end := len(content)
		if i+1 < len(idx) {
			end = idx[i+1][0]
		}
		units = append(units, patchUnit{Label: label, Commit: content[m[2]:m[3]], Content: content[m[0]:end]})
	}
	return units
}

// flattenPatches 는 누적 빌드에 들어갈 패치들을 커밋 단위로 풀고, 여러 패치가 같은 선행 커밋을
// 들고 있으면 한 번만 남기고, 커밋들을 git 이력 순서로 맞춥니다.
//
// 순서를 맞추는 이유: 패치 B 의 선행 커밋 P 가 먼저 등록된 패치 A 보다 이력상 앞일 수 있습니다.
// 등록 순서(A, P, B)대로 적용하면 같은 파일을 고칠 때 깨질 수 있어, 원래 이력 순서(P, A, B)로 적용합니다.
// 수동 제출 패치는 원래 자리에 그대로 둡니다. gitDir 이 비었거나 커밋을 모르면 순서는 바꾸지 않습니다.
func flattenPatches(gitDir string, labels, contents []string) []patchUnit {
	var units []patchUnit
	seen := map[string]bool{}
	for i, c := range contents {
		for _, u := range splitPatchSet(labels[i], c) {
			if u.Commit != "" {
				if seen[u.Commit] {
					continue
				}
				seen[u.Commit] = true
			}
			units = append(units, u)
		}
	}
	if gitDir == "" {
		return units
	}

	var slots []int
	var commits []patchUnit
	for i, u := range units {
		if u.Commit != "" {
			slots = append(slots, i)
			commits = append(commits, u)
		}
	}
	if len(commits) < 2 {
		return units
	}
	depth := map[string]int{}
	for _, u := range commits {
		// 조상 커밋 수: 한 줄기 이력에서는 뒤에 온 커밋일수록 큼
		out, err := git(gitDir, "rev-list", "--count", u.Commit)
		if err != nil {
			return units // 이 git 에 없는 커밋이 섞임 → 등록 순서 유지
		}
		var n int
		fmt.Sscanf(strings.TrimSpace(out), "%d", &n)
		depth[u.Commit] = n
	}
	sort.SliceStable(commits, func(i, j int) bool { return depth[commits[i].Commit] < depth[commits[j].Commit] })
	for i, s := range slots {
		units[s] = commits[i]
	}
	return units
}

// writePatchUnits 는 패치를 적용 순서가 보이게 저장합니다: 001-p0003-<커밋>.patch, 002-p0007.patch ...
func writePatchUnits(dir string, units []patchUnit) ([]string, error) {
	var files []string
	for i, u := range units {
		name := fmt.Sprintf("%03d-%s", i+1, u.Label)
		if u.Commit != "" {
			name += "-" + shortSHA(u.Commit)
		}
		f := filepath.Join(dir, name+".patch")
		if err := os.WriteFile(f, []byte(u.Content), 0o640); err != nil {
			return nil, err
		}
		files = append(files, f)
	}
	return files, nil
}
