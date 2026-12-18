package builder

import (
	"slices"
	"testing"
)

func TestDebianRangePresenceAndDirectDyad(t *testing.T) {
	r := newDivergedRepo(t)
	plan := debianRange{Repo: r.dir, Base: "Ubuntu-7.0.0-2.2", Latest: "Ubuntu-7.0.0-3.3"}
	got, err := plan.selectFixes(cveFeedIndex{r.m2: {"CVE-2026-4321"}})
	if err != nil {
		t.Fatal(err)
	}
	if got.Present != 2 || len(got.Candidates) != 2 || got.Candidates[0].Fix != r.m2 ||
		!slices.Equal(got.Candidates[0].CVEs, []string{"CVE-2026-0002", "CVE-2026-4321"}) ||
		got.Candidates[1].Review == "" {
		t.Fatalf("%+v", got)
	}
}

func TestDebianHunkDependencies(t *testing.T) {
	r := newPrereqRepo(t)
	plan := debianRange{Repo: r.dir, Base: r.base, Latest: r.D}
	got, err := plan.selectFixes(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range got.Candidates {
		if c.Fix == r.C && !slices.Equal(c.Commits, []string{r.P, r.C}) {
			t.Fatalf("symbol dependency %+v", c)
		}
		if c.Fix == r.D {
			if !slices.Equal(c.Commits, []string{r.Q, r.D}) {
				t.Fatalf("unrelated same-file edit included %+v", c)
			}
			return
		}
	}
	t.Fatal("missing tail fix")
}
