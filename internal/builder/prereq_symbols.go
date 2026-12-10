// 이 파일: 소스 변경에서 새로 사용한 기호와 이를 정의한 커밋을 찾습니다.
package builder

import (
	"os/exec"
	"regexp"
	"sort"
	"strings"
)

type symbolDep struct {
	Symbol, Commit string
	Later          bool // 커밋보다 뒤에 온 보완 커밋 (정의가 나중에 들어옴)
}

var (
	identRe   = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]{3,}`)
	stringRe  = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
	commentRe = regexp.MustCompile(`/\*.*?\*/|//.*$`)
)

// missingSymbolDeps 는 커밋 commit 가 새로 쓰는 식별자 중 기준 소스에 없는 것을 찾아, 그 식별자를 넣은 커밋을 돌려줍니다.
//
//   - base 에는 없고 commit^ 에는 있음 → base..commit^ 사이의 커밋이 추가함 (선행 커밋)
//   - commit 가 처음 쓰는데 commit 시점 어느 헤더에도 없고, 뒤의 커밋(commit..latest)이 헤더에 추가함 → 보완 커밋.
//     Ubuntu 가 수정과 그 선언을 두 커밋으로 나눠 넣은 경우로, commit 시점 트리는 그 파일이 컴파일되지 않습니다.
//     (실제 사례: 14c36133bd24 가 쓰는 rxrpc_skb_put_response_copy 를 뒤의 7b6136bb17fc 가 정의)
func missingSymbolDeps(dir, base, latest, commit string) ([]symbolDep, error) {
	diff, err := git(dir, "show", "--format=", "--unified=0", commit, "--", "*.c", "*.h", "*.S")
	if err != nil {
		return nil, err
	}
	added, old, addedCode := changedIdentifiers(diff)
	// 고치는 파일의 기준 버전에 이미 있는 식별자는 볼 필요 없음 (git grep 횟수를 줄임)
	files, err := git(dir, "diff-tree", "--no-commit-id", "--name-only", "-r", commit)
	if err != nil {
		return nil, err
	}
	var baseText strings.Builder
	for _, path := range lines(files) {
		if text, err := git(dir, "show", base+":"+path); err == nil {
			baseText.WriteString(text)
		}
	}
	inBaseFiles := map[string]bool{}
	for _, symbol := range identRe.FindAllString(baseText.String(), -1) {
		inBaseFiles[symbol] = true
	}

	var candidates []string
	for symbol := range added {
		if !old[symbol] && !inBaseFiles[symbol] && !cKeywords[symbol] {
			candidates = append(candidates, symbol)
		}
	}
	sort.Strings(candidates)

	var dependencies []symbolDep
	for _, symbol := range candidates {
		if treeHasWord(dir, base, symbol) {
			continue // 기준 소스에 있음
		}
		if !treeHasWord(dir, commit+"^", symbol) {
			// 이 커밋이 처음 쓰는 이름. 스스로 선언한 것(지역 변수, 새 함수 등)이면 끝.
			// 선언 없이 쓰기만 하고 헤더 정의가 뒤의 커밋에 있으면 그 커밋이 필요합니다.
			if latest == "" || declaredInCode(addedCode, symbol) || treeHasWord(dir, commit, symbol, "*.h") || !treeHasWord(dir, latest, symbol, "*.h") {
				continue
			}
			out, err := git(dir, "log", "--reverse", "--format=%H", "--pickaxe-regex", `-S\b`+symbol+`\b`, commit+".."+latest, "--", "*.h")
			if err != nil {
				return nil, err
			}
			if ls := lines(out); len(ls) > 0 {
				dependencies = append(dependencies, symbolDep{Symbol: symbol, Commit: ls[0], Later: true})
			}
			continue
		}
		// base..commit^ 사이에서 이 식별자를 처음 넣은 커밋
		out, err := git(dir, "log", "--reverse", "--format=%H", "--pickaxe-regex", `-S\b`+symbol+`\b`, base+".."+commit+"^")
		if err != nil {
			return nil, err
		}
		if ls := lines(out); len(ls) > 0 {
			dependencies = append(dependencies, symbolDep{Symbol: symbol, Commit: ls[0]})
		}
	}
	return dependencies, nil
}

// treeHasWord 는 tree 의 소스(paths 를 주면 그 경로만)에 word 가 단어 단위로 있는지 봅니다.
func treeHasWord(dir, tree, word string, paths ...string) bool {
	args := append([]string{"-C", dir, "grep", "-q", "-w", "-F", "-e", word, tree, "--"}, paths...)
	return exec.Command("git", args...).Run() == nil
}

// cKeywords 는 기호가 아닌 C 예약어·기본 자료형입니다 (식별자 정규식이 4글자 이상만 보므로 그 범위만).
var cKeywords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`auto break case char const continue default double else enum extern float goto
		inline long register restrict return short signed sizeof static struct switch typedef typeof union unsigned
		void volatile while bool true false NULL define ifdef ifndef endif elif include undef defined pragma
		__always_inline noinline __init __exit __user __must_check __maybe_unused likely unlikely`) {
		m[w] = true
	}
	return m
}()

var notTypeWords = map[string]bool{"return": true, "goto": true, "case": true, "else": true, "sizeof": true, "typeof": true, "do": true}

// declaredInCode 는 추가된 코드 줄에서 word 가 선언·정의되는 모양으로 나오는지 봅니다.
// (자료형 뒤의 이름, #define, 레이블, enum 항목). 정확한 구문 분석이 아니라 보수적인 추정입니다:
// 선언으로 보이면 "스스로 만든 이름"으로 치고 보완 커밋을 찾지 않습니다.
func declaredInCode(code []string, word string) bool {
	// 아래 세 정규식은 모두 word 를 글자 그대로 포함해야 맞습니다. 그래서 word 가 없는 줄은
	// 건너뛰고, 정규식은 word 가 처음 나온 줄에서야 만듭니다(컴파일). 대부분의 식별자는
	// 어느 줄에도 없어서 정규식을 한 번도 만들지 않고 끝납니다.
	var decl, ptr, own *regexp.Regexp
	for _, l := range code {
		if !strings.Contains(l, word) {
			continue
		}
		if own == nil {
			q := regexp.QuoteMeta(word)
			decl = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)\s*\**\s+\**\s*` + q + `\s*(?:=[^=]|;|,|\)|\(|\[|$)`)
			ptr = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)\s*\*+\s*` + q + `\s*(?:=[^=]|;|,|\)|\(|\[|$)`)
			own = regexp.MustCompile(`^(?:#\s*define\s+` + q + `\b|` + q + `\s*(?::[^:]?|,|=[^=])|` + q + `\s*$)`)
		}
		if own.MatchString(l) {
			return true
		}
		for _, re := range []*regexp.Regexp{decl, ptr} {
			for _, m := range re.FindAllStringSubmatch(l, -1) {
				if !notTypeWords[m[1]] {
					return true
				}
			}
		}
	}
	return false
}

// 추가된 코드에서 주석과 문자열을 제거하고 삭제된 줄의 식별자와 구분합니다.
func changedIdentifiers(diff string) (map[string]bool, map[string]bool, []string) {
	added, old := map[string]bool{}, map[string]bool{}
	var addedCode []string
	for _, line := range strings.Split(diff, "\n") {
		switch {
		case strings.HasPrefix(line, "+++"), strings.HasPrefix(line, "---"):
		case strings.HasPrefix(line, "+"):
			code := strings.TrimSpace(line[1:])
			if strings.HasPrefix(code, "*") || strings.HasPrefix(code, "/*") {
				continue // 주석 줄
			}
			code = commentRe.ReplaceAllString(stringRe.ReplaceAllString(code, `""`), "")
			addedCode = append(addedCode, code)
			for _, symbol := range identRe.FindAllString(code, -1) {
				added[symbol] = true
			}
		case strings.HasPrefix(line, "-"):
			for _, symbol := range identRe.FindAllString(line[1:], -1) {
				old[symbol] = true
			}
		}
	}
	return added, old, addedCode
}
