// 이 파일: 기준 태그와 정식 배포 태그의 이력이 갈라진 경우(Ubuntu 보안 전용 주기 등)의 수집 범위를 정합니다.
//
// Ubuntu 는 보안 전용 업데이트를 본선과 다른 브랜치(master-next--s<날짜>)에서 만들기도 합니다.
// 그 태그(예: Ubuntu-7.0.0-51.51)로 부팅한 호스트의 기준 태그는 다음 정식 배포(57.57)의 조상이 아니므로
// 순방향 수집(base..latest)의 전제가 깨집니다. 이 경우에만 아래 경로를 씁니다. 순방향 이력이면 기존 경로 그대로입니다.
//
//  1. 차단: 커널 계열이 다르거나, 기준이 배포보다 같거나 새 버전이거나(역방향), 배포 태그가 기준의 조상이거나,
//     공통 조상이 없으면 수집하지 않습니다.
//  2. 표시: git log --cherry-mark --right-only 기준...배포 (경로·메시지 필터 없이 전체로 비교)
//     '=' 는 호스트 갈래에 같은 내용의 커밋이 있다는 뜻일 뿐, 지금 호스트 소스에 남아 있다는 보장은 아닙니다
//     (적용 뒤 되돌렸을 수 있음).
//  3. 후보: 순방향과 같은 기준..배포 목록 (배포 쪽 커밋 = 공통 조상 뒤의 본선 커밋).
//  4. '=' 인 CVE 커밋은 호스트 소스(기준 태그)에 실제로 반영됐는지 확인합니다.
//     역적용 가능 → 반영됨, 제외 / 정적용 가능 → 빠져 있음(되돌림 등), 후보로 시험 / 둘 다 아님 → 판단 불가, 검토 대기.
//     '+' 는 그대로 후보입니다 (다른 변경과 묶여 이미 들어간 경우는 기존 적용 검사·시험 빌드가 걸러 냄).
//  5. 선행 커밋 탐색도 반영이 확인된 커밋은 다시 넣지 않습니다.
package builder

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// patchPresence 는 '=' 커밋이 기준 소스에 실제로 반영됐는지의 판정입니다.
type patchPresence int

const (
	presenceUnknown patchPresence = iota // 역적용·정적용 모두 안 됨 → 관리자 검토
	presencePresent                      // 기준 소스에 이미 있음 → 제외
	presenceMissing                      // 기준 소스에 없음 (되돌림 등) → 후보
)

// divergedPlan 은 갈라진 이력의 수집 판단 근거입니다. 한 번의 수집 주기에만 씁니다.
type divergedPlan struct {
	dir, base, latest, mergeBase string
	equivalent                   map[string]bool // 배포 쪽 커밋 중 --cherry-mark '='
	presence                     map[string]patchPresence
}

var ubuntuTagRE = regexp.MustCompile(`^Ubuntu-(.+)-([0-9]+)\.([0-9]+)(.*)$`)

// tagVersion 은 Ubuntu-<계열>-<ABI>.<업로드><접미사> 를 나눕니다.
func tagVersion(tag string) (family string, abi, upload int, suffix string, ok bool) {
	m := ubuntuTagRE.FindStringSubmatch(tag)
	if m == nil {
		return "", 0, 0, "", false
	}
	abi, err1 := strconv.Atoi(m[2])
	upload, err2 := strconv.Atoi(m[3])
	if err1 != nil || err2 != nil {
		return "", 0, 0, "", false
	}
	return m[1], abi, upload, m[4], true
}

// planDivergedRange 는 base 가 latest 의 조상이 아닐 때 수집해도 되는지 확인하고 '=' 표시를 모읍니다.
func planDivergedRange(k KernelConfig, base, latest string) (*divergedPlan, error) {
	if err := checkDivergedTags(k, base, latest); err != nil {
		return nil, err
	}
	return compareBranches(k.GitDir, base, latest)
}

// compareBranches handles Git topology after distro-specific version checks.
func compareBranches(dir, base, latest string) (*divergedPlan, error) {
	if _, err := git(dir, "merge-base", "--is-ancestor", latest, base); err == nil {
		return nil, fmt.Errorf("정식 배포 %s 가 기준 %s 의 조상입니다 (호스트가 배포보다 앞섬, 역방향 수집 차단)", latest, base)
	}
	mb, err := git(dir, "merge-base", base, latest)
	mb = strings.TrimSpace(mb)
	if err != nil || mb == "" {
		return nil, fmt.Errorf("기준 %s 와 정식 배포 %s 의 공통 조상이 없습니다", base, latest)
	}
	// 경로·메시지 필터를 주면 그 범위만 비교해 '=' 를 잘못 붙일 수 있어 전체로 표시합니다.
	out, err := git(dir, "log", "--cherry-mark", "--right-only", "--no-merges", "--format=%m %H", base+"..."+latest)
	if err != nil {
		return nil, err
	}
	plan := &divergedPlan{dir: dir, base: base, latest: latest, mergeBase: mb,
		equivalent: map[string]bool{}, presence: map[string]patchPresence{}}
	for _, line := range lines(out) {
		if mark, sha, ok := strings.Cut(line, " "); ok && mark == "=" {
			plan.equivalent[sha] = true
		}
	}
	return plan, nil
}

// checkDivergedTags 는 같은 커널 계열 안에서 기준보다 새 정식 배포로만 수집하는지 봅니다.
func checkDivergedTags(k KernelConfig, base, latest string) error {
	if k.TagGlob != "" {
		for _, tag := range []string{base, latest} {
			if ok, _ := path.Match(k.TagGlob, tag); !ok {
				return fmt.Errorf("태그 %s 가 커널 계열 %s 가 아닙니다 (다른 계열로는 수집하지 않음)", tag, k.TagGlob)
			}
		}
	}
	bf, babi, bup, _, ok1 := tagVersion(base)
	lf, labi, lup, _, ok2 := tagVersion(latest)
	if !ok1 || !ok2 || bf != lf {
		return fmt.Errorf("기준 %s 와 정식 배포 %s 의 커널 계열을 확인하지 못했습니다", base, latest)
	}
	if babi > labi || (babi == labi && bup >= lup) {
		return fmt.Errorf("기준 %s 가 정식 배포 %s 보다 같거나 새 버전입니다 (역방향 수집 차단)", base, latest)
	}
	return nil
}

// check 는 '=' 커밋의 실제 반영 여부를 한 번만 확인해 기억합니다. '+' 커밋은 확인하지 않고 missing 입니다.
func (p *divergedPlan) check(sha string) (patchPresence, error) {
	if !p.equivalent[sha] {
		return presenceMissing, nil
	}
	if got, ok := p.presence[sha]; ok {
		return got, nil
	}
	got, err := presenceInTree(p.dir, p.base, sha)
	if err != nil {
		return presenceUnknown, err
	}
	p.presence[sha] = got
	return got, nil
}

// alreadyPresent 는 선행 커밋 탐색이 이미 반영된 커밋을 다시 넣지 않게 합니다. 판단할 수 없으면 false.
func (p *divergedPlan) alreadyPresent(sha string) bool {
	got, err := p.check(sha)
	return err == nil && got == presencePresent
}

// presenceInTree 는 임시 인덱스에 tree 를 올리고 sha 의 패치를 역적용·정적용해 봅니다 (작업 트리·저장소 인덱스 무변경).
func presenceInTree(dir, tree, sha string) (patchPresence, error) {
	patch, err := git(dir, "format-patch", "-1", "--stdout", "--binary", sha)
	if err != nil {
		return presenceUnknown, err
	}
	tmp, err := os.CreateTemp("", "kpctl-presence-*")
	if err != nil {
		return presenceUnknown, err
	}
	tmp.Close()
	os.Remove(tmp.Name()) // git 이 새로 만들게 함
	defer os.Remove(tmp.Name())
	defer os.Remove(tmp.Name() + ".lock")
	env := gitIndexEnvironment(tmp.Name())
	run := func(stdin string, args ...string) error {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = env
		cmd.Stdin = strings.NewReader(stdin)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%v %s", err, strings.TrimSpace(stderr.String()))
		}
		return nil
	}
	if err := run("", "read-tree", tree); err != nil {
		return presenceUnknown, fmt.Errorf("git read-tree %s 실패: %w", tree, err)
	}
	if run(patch, "apply", "--cached", "--check", "-R", "-") == nil {
		return presencePresent, nil
	}
	if run(patch, "apply", "--cached", "--check", "-") == nil {
		return presenceMissing, nil
	}
	return presenceUnknown, nil
}

// PlanRange 는 모의 수집입니다. 컨트롤러 접속·시험 빌드 없이, 기준 → 정식 배포 구간의 수집 방식과
// CVE 후보(메시지에 CVE 가 있고 대상 경로를 건드린 커밋)의 판정만 보여 줍니다. 저장소를 바꾸지 않습니다.
func PlanRange(gitDir, base, latest string, paths []string) (string, error) {
	family, _, _, _, ok := tagVersion(base)
	if !ok {
		return "", fmt.Errorf("기준 태그 %s 를 읽지 못했습니다", base)
	}
	k := KernelConfig{GitDir: gitDir, TagGlob: "Ubuntu-" + family + "-*", BaseTag: base, Paths: paths}
	var w strings.Builder
	fmt.Fprintf(&w, "구간 %s → %s\n", base, latest)
	var plan *divergedPlan
	if _, err := git(gitDir, "merge-base", "--is-ancestor", base, latest); err == nil {
		fmt.Fprintln(&w, "방식: 순방향 (기존 수집과 같음)")
	} else {
		plan, err = planDivergedRange(k, base, latest)
		if err != nil {
			fmt.Fprintf(&w, "방식: 차단 — %v\n", err)
			return w.String(), nil
		}
		fmt.Fprintf(&w, "방식: 갈라진 이력 (공통 조상 %s, 배포 쪽 커밋 중 호스트 쪽과 같은 내용 %d건)\n", shortSHA(plan.mergeBase), len(plan.equivalent))
	}
	b := &Builder{cfg: &Config{}}
	commits, err := b.candidateCommits(k, base, latest)
	if err != nil {
		return "", err
	}
	counts := map[string]int{}
	var notes []string
	for _, sha := range commits {
		msg, err := git(gitDir, "log", "-1", "--format=%B", sha)
		if err != nil {
			return "", err
		}
		if len(extractCVEs(msg)) == 0 {
			continue
		}
		title := firstLineOf(strings.TrimSpace(msg))
		verdict := "후보"
		switch {
		case isRevertCommit(msg):
			verdict = "검토(되돌리기 커밋)"
		case plan != nil && plan.equivalent[sha]:
			presence, err := plan.check(sha)
			if err != nil {
				return "", err
			}
			verdict = map[patchPresence]string{presencePresent: "제외(호스트에 반영됨)", presenceMissing: "후보(동등 커밋이 호스트에서 빠짐)", presenceUnknown: "검토(반영 여부 판단 불가)"}[presence]
		}
		counts[verdict]++
		if verdict != "후보" {
			notes = append(notes, fmt.Sprintf("  %s %s  %s", shortSHA(sha), verdict, title))
		}
	}
	fmt.Fprintf(&w, "CVE 커밋 %d건:", len(commits))
	for _, v := range []string{"후보", "후보(동등 커밋이 호스트에서 빠짐)", "제외(호스트에 반영됨)", "검토(반영 여부 판단 불가)", "검토(되돌리기 커밋)"} {
		if counts[v] > 0 {
			fmt.Fprintf(&w, " %s %d", v, counts[v])
		}
	}
	fmt.Fprintln(&w)
	for _, n := range notes {
		fmt.Fprintln(&w, n)
	}
	return w.String(), nil
}
