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
