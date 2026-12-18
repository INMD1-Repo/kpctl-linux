package controller

import (
	"kpctl/internal/model"
	"strings"
	"testing"
)

func TestDebianPolicy(t *testing.T) {
	feed, err := importDebianInventory(strings.NewReader(debianFixture))
	if err != nil {
		t.Fatal(err)
	}
	feed.Series["bookworm"] = append(feed.Series["bookworm"], debianRecord{"CVE-2026-1008", debianRelease{Status: "open"}})
	ids := []string{"CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003", "CVE-2026-1004", "CVE-2026-1005", "CVE-2026-1006", "CVE-2026-1007", "CVE-2026-1008", "CVE-2026-1009"}
	got, err := feed.policy(bookwormKernel.Version, "6.1.192-3", ids)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{model.DebianSkip, model.DebianSkip, model.DebianRelease, model.DebianTrial, model.DebianReview, model.DebianTrial, model.DebianReview, model.DebianPreview, model.DebianReview}
	for i, id := range ids {
		if got.Decisions[id].Channel != want[i] {
			t.Errorf("%s: %+v", id, got.Decisions[id])
		}
	}
}
