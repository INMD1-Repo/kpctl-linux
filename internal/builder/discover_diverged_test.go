// 이 파일: 갈라진 이력(보안 전용 브랜치 태그) 수집 범위 판단의 회귀 시험.
package builder

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"kpctl/internal/model"
)

// divergedRepo 는 Ubuntu 보안 전용 주기를 흉내 낸 저장소입니다.
//
//	root(Ubuntu-7.0.0-1.1) ─ M1 ─ M2 ─ M3 ─ M4 ─ Ubuntu-7.0.0-3.3 (정식 배포, 본선)
//	   └─ S1 ─ S2 ─ S2r ─ S3 ─ S4 ─ S5 ─ Ubuntu-7.0.0-2.2 (호스트, 보안 전용 갈래)
//
//	M1 = S1 (같은 내용, 다른 해시)                 → '=' 반영됨 → 제외
//	M2 = S2, 호스트 갈래에서 S2r 로 되돌림          → '=' 빠짐 → 후보
//	M3 의 변경이 S3 에 다른 변경과 묶여 들어감        → '+' 후보 (중복은 시험이 거름)
//	M4 = S4, 호스트 갈래에서 S5 가 같은 줄을 또 고침  → '=' 판단 불가 → 검토
type divergedRepo struct {
	dir                string
	m1, m2, m3, m4, s1 string
}

func newDivergedRepo(t *testing.T) divergedRepo {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git 없음")
	}
	dir := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
			"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	file := func(word string) string {
		return "int a;\nint b;\nint " + word + ";\nint c;\nint d;\n"
	}
	commit := func(msg string, files map[string]string) string {
		t.Helper()
		for name, body := range files {
			write(name, body)
		}
		run("add", "-A")
		run("commit", "-q", "-m", msg)
		return run("rev-parse", "HEAD")
	}
	run("init", "-q", "-b", "master")
	commit("root", map[string]string{"net/a.c": file("old"), "net/b.c": file("old"), "net/c.c": file("old"),
		"net/d.c": file("v1"), "net/x.c": file("old")})
	run("tag", "Ubuntu-7.0.0-1.1")

	r := divergedRepo{dir: dir}
	r.m1 = commit("net: fix a\n\nCVE-2026-0001", map[string]string{"net/a.c": file("fixed")})
	r.m2 = commit("net: fix b\n\nCVE-2026-0002", map[string]string{"net/b.c": file("fixed")})
	r.m3 = commit("net: fix c\n\nCVE-2026-0003", map[string]string{"net/c.c": file("fixed")})
	r.m4 = commit("net: fix d\n\nCVE-2026-0004", map[string]string{"net/d.c": file("v2")})
	run("tag", "Ubuntu-7.0.0-3.3")

	run("checkout", "-q", "-b", "security", "Ubuntu-7.0.0-1.1")
	r.s1 = commit("net: fix a (security)\n\nCVE-2026-0001", map[string]string{"net/a.c": file("fixed")})
	commit("net: fix b (security)\n\nCVE-2026-0002", map[string]string{"net/b.c": file("fixed")})
	commit("Revert \"net: fix b\"", map[string]string{"net/b.c": file("old")})
	commit("net: fix c with x\n\nCVE-2026-0003", map[string]string{"net/c.c": file("fixed"), "net/x.c": file("other")})
	commit("net: fix d (security)\n\nCVE-2026-0004", map[string]string{"net/d.c": file("v2")})
	commit("net: d follow-up", map[string]string{"net/d.c": file("v3")})
	run("tag", "Ubuntu-7.0.0-2.2")
	return r
}

func TestPlanDivergedRangeClassifiesEquivalentCommits(t *testing.T) {
	r := newDivergedRepo(t)
	k := KernelConfig{Kernel: "7.0.0-2-generic", GitDir: r.dir, TagGlob: "Ubuntu-7.0.0-*", BaseTag: "Ubuntu-7.0.0-2.2"}
	plan, err := planDivergedRange(k, "Ubuntu-7.0.0-2.2", "Ubuntu-7.0.0-3.3")
	if err != nil {
		t.Fatal(err)
	}
	if !plan.equivalent[r.m1] || !plan.equivalent[r.m2] || !plan.equivalent[r.m4] || plan.equivalent[r.m3] || plan.equivalent[r.s1] {
		t.Fatalf("'=' 표시 = %v (m1 %s m2 %s m3 %s m4 %s)", plan.equivalent, r.m1, r.m2, r.m3, r.m4)
	}
	want := map[string]patchPresence{r.m1: presencePresent, r.m2: presenceMissing, r.m3: presenceMissing, r.m4: presenceUnknown}
	names := map[string]string{r.m1: "같은 패치·다른 해시", r.m2: "적용 후 되돌림", r.m3: "다른 변경과 묶임", r.m4: "같은 줄을 다시 고침"}
	for sha, w := range want {
		got, err := plan.check(sha)
		if err != nil || got != w {
			t.Errorf("%s: %v %v, 기대 %v", names[sha], got, err, w)
		}
	}
	// 선행 커밋 탐색은 반영이 확인된 커밋만 건너뜀 (판단 불가·빠짐은 건너뛰지 않음)
	if !plan.alreadyPresent(r.m1) || plan.alreadyPresent(r.m2) || plan.alreadyPresent(r.m4) {
		t.Error("alreadyPresent")
	}
	// 후보 목록은 순방향과 같은 기준..배포 범위 (배포 쪽 커밋만)
	b := &Builder{cfg: &Config{}}
	commits, err := b.candidateCommits(k, "Ubuntu-7.0.0-2.2", "Ubuntu-7.0.0-3.3")
	if err != nil || strings.Join(commits, " ") != strings.Join([]string{r.m1, r.m2, r.m3, r.m4}, " ") {
		t.Fatalf("후보 = %v %v", commits, err)
	}
}

func TestPlanDivergedRangeBlocks(t *testing.T) {
	r := newDivergedRepo(t)
	k := KernelConfig{GitDir: r.dir, TagGlob: "Ubuntu-7.0.0-*"}
	for _, c := range []struct{ base, latest, phrase string }{
		{"Ubuntu-7.0.0-3.3", "Ubuntu-7.0.0-2.2", "역방향"},  // 57 → 51 같은 역방향
		{"Ubuntu-7.0.0-2.2", "Ubuntu-7.0.0-2.2", "역방향"},  // 같은 버전
		{"Ubuntu-7.0.0-2.2", "Ubuntu-hwe-7.3-9.9", "계열"}, // 다른 계열
		{"Ubuntu-7.0.0-2.2", "not-a-tag", "계열"},
	} {
		if _, err := planDivergedRange(k, c.base, c.latest); err == nil || !strings.Contains(err.Error(), c.phrase) {
			t.Errorf("%s → %s: %v", c.base, c.latest, err)
		}
	}
	// 계열 glob 없이도 태그 계열이 다르면 차단
	if err := checkDivergedTags(KernelConfig{}, "Ubuntu-7.0.0-2.2", "Ubuntu-lowlatency-7.0.0-9.9"); err == nil {
		t.Error("계열이 다른 태그를 받아들였습니다")
	}
	if err := checkDivergedTags(KernelConfig{}, "Ubuntu-7.0.0-51.51", "Ubuntu-7.0.0-57.57"); err != nil {
		t.Errorf("51 → 57: %v", err)
	}
	if err := checkDivergedTags(KernelConfig{}, "Ubuntu-7.0.0-57.57", "Ubuntu-7.0.0-51.51"); err == nil {
		t.Error("57 → 51 을 받아들였습니다")
	}
}

// 수집 단계: 반영됨은 제외, 빠짐은 표시를 붙여 후보, 판단 불가는 검토로 멈춤. '+' 는 손대지 않음.
func TestCheckDivergedDecisions(t *testing.T) {
	r := newDivergedRepo(t)
	k := KernelConfig{Kernel: "7.0.0-2-generic", GitDir: r.dir, TagGlob: "Ubuntu-7.0.0-*", BaseTag: "Ubuntu-7.0.0-2.2"}
	plan, err := planDivergedRange(k, k.BaseTag, "Ubuntu-7.0.0-3.3")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		sha, title string
		skip, held bool
	}{
		{r.m1, "fix a", true, false},
		{r.m2, "fix b [호스트 갈래에서 빠진 동등 커밋]", false, false},
		{r.m3, "fix c", false, false},
		{r.m4, "fix d", true, true},
	}
	for _, c := range cases {
		run := &discoveryRun{kernel: k, diverged: plan}
		title, _, _ := strings.Cut(c.title, " [")
		patch := model.DiscoveredPatch{Commit: c.sha, CVEs: []string{"CVE-2026-0000"}, Title: title}
		skip, err := run.checkDiverged(&patch)
		if err != nil || skip != c.skip || (run.reviewErr != nil) != c.held || patch.Title != c.title {
			t.Errorf("%s: skip=%v review=%v title=%q err=%v", c.title, skip, run.reviewErr, patch.Title, err)
		}
	}
}

func TestPrerequisiteSearchSkipsPresentCommits(t *testing.T) {
	s := prerequisiteSearch{positions: map[string]int{"aaa": 0, "bbb": 1}, included: map[string]bool{}, present: func(c string) bool { return c == "aaa" }}
	if s.add("aaa", "x") || !s.add("bbb", "y") || len(s.included) != 1 {
		t.Fatalf("included = %v", s.included)
	}
}

func TestPlanRangeReportsModeAndVerdicts(t *testing.T) {
	r := newDivergedRepo(t)
	out, err := PlanRange(r.dir, "Ubuntu-7.0.0-2.2", "Ubuntu-7.0.0-3.3", []string{"net/"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"갈라진 이력", "CVE 커밋 4건", "후보 1", "후보(동등 커밋이 호스트에서 빠짐) 1", "제외(호스트에 반영됨) 1", "검토(반영 여부 판단 불가) 1"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q 없음:\n%s", want, out)
		}
	}
	if out, _ := PlanRange(r.dir, "Ubuntu-7.0.0-1.1", "Ubuntu-7.0.0-3.3", []string{"net/"}); !strings.Contains(out, "순방향") || !strings.Contains(out, "후보 4") {
		t.Errorf("순방향:\n%s", out)
	}
	if out, _ := PlanRange(r.dir, "Ubuntu-7.0.0-3.3", "Ubuntu-7.0.0-2.2", []string{"net/"}); !strings.Contains(out, "차단") || !strings.Contains(out, "역방향") {
		t.Errorf("역방향:\n%s", out)
	}
}
