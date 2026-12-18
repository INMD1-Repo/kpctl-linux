// 이 파일: 기준 커널에 적용할 수 있도록 CVE 커밋의 선행 및 보완 커밋을 찾습니다.
package builder

import (
	"fmt"
	"sort"
	"strings"

	"kpctl/internal/model"
)

// 선행 커밋 해결 (prerequisite resolution)
//
// CVE 수정 커밋은 기준 태그(base)와 최신 태그 사이 어딘가에 있고, 그 사이의 다른 커밋에 기대는 일이 많습니다.
// 커밋 하나만 떼어 기준 커널 소스에 올리면 이런 식으로 깨집니다.
//
//	net/rxrpc/conn_event.c:257: error: 'rxrpc_skb_put_response_copy' undeclared
//	  → 이 enum 값은 CVE 커밋보다 먼저 들어간 다른 커밋이 include/trace/events/rxrpc.h 에 추가한 것
//
// 빌드 환경(샌드박스, 컴파일러, 설정)을 아무리 맞춰도 고쳐지지 않습니다. 소스에 선언이 없기 때문입니다.
// 그래서 빌드를 시작하기 전에 git 만으로(몇 초) 다음을 확인하고, 필요한 커밋을 묶음에 넣습니다.
//
//  1. 기호 검사: 커밋이 새로 쓰는 식별자 중 "기준 태그에는 없고 커밋 직전(sha^)에는 있는 것"
//     → 그 사이의 어느 커밋이 추가한 것이므로, 추가한 커밋을 찾아 선행 커밋으로 넣음
//  2. 적용 검사: 임시 인덱스에 기준 태그를 올리고 묶음을 순서대로 git apply
//     → 실패한 파일을 base..sha^ 에서 건드린 커밋을 선행 커밋으로 넣음
//
// 새로 넣은 선행 커밋에도 같은 검사를 반복합니다. 묶음이 한도를 넘으면 라이브패치 대상이 아니라고
// 판단합니다(그 CVE 는 재부팅/커널 점프로 해결).

// maxPrereqDefault 는 CVE 커밋 하나에 딸려 들어갈 수 있는 선행 커밋 수 한도입니다.
const maxPrereqDefault = 12

// patchSet 은 CVE 커밋 하나를 기준 커널에 올리는 데 필요한 커밋 묶음입니다.
type patchSet struct {
	Commits             []string // 오래된 것부터. 마지막이 CVE 커밋
	Content             string   // format-patch 를 순서대로 이어 붙인 것 (mbox)
	Notes               []string // 선행 커밋을 넣은 이유 (로그용)
	ActivePrerequisites bool     // 독립 활성 CVE 본문을 시험에 함께 전달해야 함
}

// resolvePatchSet 은 sha 를 base 위에 올리는 데 필요한 커밋을 찾아 묶음을 만듭니다.
// latest 는 수집 상한 태그입니다. sha 뒤에 온 보완 커밋은 sha..latest 에서만 찾습니다 ("" 이면 찾지 않음).
func resolvePatchSet(dir, base, latest, sha string, maxPrereqs int) (*patchSet, error) {
	return resolvePatchSetSkipping(dir, base, latest, sha, maxPrereqs, nil)
}

// resolvePatchSetSkipping 은 resolvePatchSet 과 같지만, present 가 true 인 커밋(기준 소스에 이미 반영됨)은
// 선행 커밋으로 넣지 않습니다. 이력이 갈라진 기준(discover_diverged.go)에서 같은 변경을 두 번 적용하지 않게 합니다.
func resolvePatchSetSkipping(dir, base, latest, sha string, maxPrereqs int, present func(string) bool) (*patchSet, error) {
	if maxPrereqs <= 0 {
		maxPrereqs = maxPrereqDefault
	}
	tip := latest
	if tip == "" {
		tip = sha
	}
	out, err := git(dir, "rev-list", "--reverse", base+".."+tip)
	if err != nil {
		return nil, err
	}
	positions := map[string]int{}
	for i, c := range lines(out) {
		positions[c] = i
	}
	if _, ok := positions[sha]; !ok {
		return nil, fmt.Errorf("%s 는 %s..%s 사이 커밋이 아닙니다", shortSHA(sha), base, tip)
	}

	search := prerequisiteSearch{positions: positions, included: map[string]bool{sha: true}, checked: map[string]bool{}, present: present}
	for {
		changed, err := search.addSymbolDependencies(dir, base, latest)
		if err != nil {
			return nil, err
		}
		if !changed {
			changed, err = search.addContextDependencies(dir, base)
			if err != nil {
				return nil, err
			}
		}
		if n := len(search.included) - 1; n > maxPrereqs {
			return nil, &unresolvedError{fmt.Sprintf("선행 커밋이 %d개 필요해 한도(%d)를 넘습니다 — 기준 커널에서 너무 멀어 라이브패치로 만들지 않습니다\n%s",
				n, maxPrereqs, strings.Join(search.notes, "\n"))}
		}
		if !changed {
			break
		}
	}
	commits := search.ordered()
	content, err := formatPatchCommits(dir, commits)
	if err != nil {
		return nil, err
	}
	return &patchSet{Commits: commits, Content: content, Notes: search.notes}, nil
}

// 한 후보의 탐색 상태입니다. 같은 커밋은 한 번만 넣고 기호도 한 번만 검사합니다.
type prerequisiteSearch struct {
	symbols   map[string]bool // Keep symbol dependencies during context minimization.
	positions map[string]int
	included  map[string]bool
	checked   map[string]bool
	notes     []string
	present   func(string) bool // 기준 소스에 이미 반영된 커밋 (nil 이면 확인 안 함)
}

// 기준 태그와 수집 상한 사이에서 새로 필요한 커밋과 이유를 기록합니다.
func (s *prerequisiteSearch) add(commit, reason string) bool {
	if s.included[commit] {
		return false
	}
	if _, ok := s.positions[commit]; !ok {
		return false // base 이전 커밋은 이미 기준 소스에 들어 있음
	}
	if s.present != nil && s.present(commit) {
		return false // 갈라진 기준 갈래에 같은 내용이 이미 반영됨
	}
	s.included[commit] = true
	s.notes = append(s.notes, fmt.Sprintf("%s ← %s", shortSHA(commit), reason))
	return true
}

// Git 이력 순서로 커밋을 정렬해 적용 순서를 고정합니다.
func (s *prerequisiteSearch) ordered() []string {
	var commits []string
	for c := range s.included {
		commits = append(commits, c)
	}
	sort.Slice(commits, func(i, j int) bool { return s.positions[commits[i]] < s.positions[commits[j]] })
	return commits
}

// 아직 확인하지 않은 커밋에 필요한 선언을 찾아 묶음에 추가합니다.
func (s *prerequisiteSearch) addSymbolDependencies(dir, base, latest string) (bool, error) {
	changed := false
	for _, commit := range s.ordered() {
		if s.checked[commit] {
			continue
		}
		s.checked[commit] = true
		dependencies, err := missingSymbolDeps(dir, base, latest, commit)
		if err != nil {
			return false, err
		}
		for _, dependency := range dependencies {
			reason := fmt.Sprintf("%s 가 쓰는 '%s' 를 추가한 커밋", shortSHA(commit), dependency.Symbol)
			if dependency.Later {
				reason = fmt.Sprintf("%s 가 쓰는 '%s' 의 정의를 나중에 추가한 보완 커밋", shortSHA(commit), dependency.Symbol)
			}
			if s.symbols != nil {
				s.symbols[dependency.Commit] = true
			}
			if s.add(dependency.Commit, reason) {
				changed = true
			}
		}
	}
	return changed, nil
}

// 적용에 실패한 파일의 이력에서 누락된 선행 수정을 찾습니다.
func (s *prerequisiteSearch) addContextDependencies(dir, base string) (bool, error) {
	failed, files, applyErr, err := applyCheck(dir, base, s.ordered())
	if err != nil {
		return false, err
	}
	if failed == "" {
		return false, nil
	}
	changed := false
	args := []string{"log", "--format=%H", base + ".." + failed + "^", "--"}
	args = append(args, files...)
	out, err := git(dir, args...)
	if err != nil {
		return false, err
	}
	for _, c := range lines(out) {
		if s.add(c, fmt.Sprintf("%s 보다 먼저 %s 를 고친 커밋", shortSHA(failed), strings.Join(files, ", "))) {
			changed = true
		}
	}
	if !changed {
		return false, &unresolvedError{fmt.Sprintf("%s 를 %s 소스에 적용할 수 없습니다 (선행 커밋을 찾지 못함): %s", shortSHA(failed), base, applyErr)}
	}
	return true, nil
}

// 커밋별 패치의 마지막 개행을 보장하면서 하나의 mbox로 결합합니다.
func formatPatchCommits(dir string, commits []string) (string, error) {
	var content strings.Builder
	for _, sha := range commits {
		patch, err := git(dir, "format-patch", "-1", "--stdout", sha)
		if err != nil {
			return "", err
		}
		content.WriteString(patch)
		if !strings.HasSuffix(patch, "\n") {
			content.WriteByte('\n')
		}
	}
	return content.String(), nil
}

// unresolvedError 는 "git 은 정상인데 이 커밋은 기준 커널에 올릴 수 없다"는 판정입니다.
// (git 실행 오류와 구분: 판정은 라이브패치 불가로 기록하고, 실행 오류는 다음 주기에 다시 시도)
type unresolvedError struct{ msg string }

// Error는 자동 해결에 실패하여 관리자 검토가 필요한 이유를 전달합니다.
func (e *unresolvedError) Error() string { return e.msg }

// 자동으로 끌어온 선행·보완 커밋에도 수집 후보와 같은 검토 규칙을 적용합니다.
// 이미 비활성·불가·관리자 제외로 처리한 커밋을 의존성이라는 이유로 되살리지 않습니다.
func validatePatchSet(dir string, ps *patchSet, inactive map[string]bool) error {
	for _, sha := range ps.Commits {
		if inactive[sha] {
			return &unresolvedError{fmt.Sprintf("선행·보완 커밋 %s 은 비활성 또는 제외된 커밋이라 자동으로 포함하지 않습니다", shortSHA(sha))}
		}
		message, err := git(dir, "log", "-1", "--format=%B", sha)
		if err != nil {
			return err
		}
		if isRevertCommit(message) {
			return &unresolvedError{fmt.Sprintf("선행·보완 커밋 %s 은 되돌리기 커밋이라 관리자 검토가 필요합니다", shortSHA(sha))}
		}
	}
	return nil
}

// CVE 수정은 독립적인 승인·비활성화 단위로 남깁니다. 아직 활성화되지 않은 CVE를
// 다른 수정의 본문에 숨겨 넣지 않고, 활성 CVE도 원래 Git 본문을 복사하지 않습니다.
// 활성 수정은 trialBuildPatches가 컨트롤러에서 받은 실제 본문으로 따로 전달합니다.
func independentPatchSet(dir string, ps *patchSet, main, raw string, active []model.DiscoveredPatch) (*patchSet, error) {
	available := map[string]bool{}
	for _, patch := range active {
		available[patch.Commit] = true
	}
	filtered := &patchSet{Notes: append([]string(nil), ps.Notes...)}
	for _, sha := range ps.Commits {
		if sha == main {
			filtered.Commits = append(filtered.Commits, sha)
			continue
		}
		message, err := git(dir, "log", "-1", "--format=%B", sha)
		if err != nil {
			return nil, err
		}
		if len(extractCVEs(message)) > 0 {
			if !available[sha] {
				return nil, &unresolvedError{fmt.Sprintf("선행·보완 커밋 %s 은 아직 활성 패치가 아닌 CVE 수정이라 관리자 검토가 필요합니다", shortSHA(sha))}
			}
			filtered.ActivePrerequisites = true
			continue
		}
		filtered.Commits = append(filtered.Commits, sha)
	}
	if len(filtered.Commits) == 1 && filtered.Commits[0] == main {
		filtered.Content = raw
		return filtered, nil
	}
	if len(filtered.Commits) == len(ps.Commits) {
		filtered.Content = ps.Content
		return filtered, nil
	}
	content, err := formatPatchCommits(dir, filtered.Commits)
	if err != nil {
		return nil, err
	}
	filtered.Content = content
	return filtered, nil
}
