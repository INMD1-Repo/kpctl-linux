package controller

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kpctl/internal/model"
)

func TestDebianCommitReceipt(t *testing.T) {
	s := newAutoServer(t, AutoRollout{})
	callAPI(t, s, "POST", "/api/settings", `{"native_auto_pin":true}`, 200)
	feed, err := importDebianInventory(strings.NewReader(debianFixture))
	if err != nil {
		t.Fatal(err)
	}
	s.debianCoverage.feed = feed
	s.debianCoverage.nextAttempt = time.Now().Add(time.Hour)
	track := bookwormKernel.Track()
	a := strings.Repeat("a", 40)
	b := strings.Repeat("b", 40)
	sum := strings.Repeat("1", 64)
	base := model.DistributionProof{Track: track, Revision: a, Signer: "05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0", SourceSHA256: sum, PackageSHA256: sum}
	if err := writeProofAtomic(filepath.Join(s.cfg.DataDir, "distribution-proofs", track+".json"), base); err != nil {
		t.Fatal(err)
	}
	fixed := &model.FixedRelease{Version: "6.1.192-3", ABI: bookwormKernel.ABI, Revision: b, SourceSHA256: sum, PackageSHA256: sum, Signer: base.Signer}
	c := &model.DebianCommit{Fix: a, StableSHA: b, StableTag: "v6.1.192", StableSigner: base.Signer, BaseTree: a, TargetTree: b, Feed: a, Tracker: feed.SHA256, Channel: model.DebianRelease, Units: []model.DebianUnit{{SHA: a, SHA256: sum}}}
	p := model.DiscoveredPatch{Commit: b, FixedRelease: fixed, Debian: c, CVEs: []string{"CVE-2026-1003"}, Content: "diff --git a/x.c b/x.c\n--- a/x.c\n+++ b/x.c\n@@ -1 +1 @@\n-x\n+y\n"}
	req := model.DiscoveredRequest{ReviewedBase: &base, AutoPin: true, ExpectedActive: []string{}, Patches: []model.DiscoveredPatch{p}}
	post := func(status int) {
		data, _ := json.Marshal(req)
		callBuilderAPI(t, s, "POST", "/api/builder/kernels/"+track+"/discovered", string(data), status)
	}
	c.Parents = map[string]string{"x.c": a + "/" + sum}
	post(409)
	c.Parents = nil
	req.Patches[0].CVEs = []string{"CVE-2026-1004"}
	post(409)
	req.Patches[0].CVEs = p.CVEs
	post(200)
	var parent string
	s.store.View(func(st *State) {
		parent = st.Patches[0].CandidateID
		j := *st.job(1)
		j.DistributionProof = &base
		j.ModuleName = model.NativeModuleName(track, j.Version)
		if err := s.checkDistributionProof(st, &j); err != nil {
			t.Fatal(err)
		}
		old := st.Patches[0].Debian.TargetTree
		st.Patches[0].Debian.TargetTree = a
		if s.checkDistributionProof(st, &j) == nil {
			t.Fatal("tampered tree accepted")
		}
		st.Patches[0].Debian.TargetTree = old
	})
	req.ExpectedActive = []string{parent}
	req.Patches[0].Debian = nil
	req.Patches[0].ParentCandidate = parent
	req.Patches[0].Content = strings.Replace(p.Content, "+y", "+z", 1)
	post(409)
}

func TestDebianMultiParent(t *testing.T) {
	a := strings.Repeat("a", 40) + "/" + strings.Repeat("b", 64)
	b := strings.Repeat("b", 40) + "/" + strings.Repeat("a", 64)
	latest := map[string]string{"x.c": a, "y.c": b}
	c := &model.DebianCommit{Parents: latest, Required: []string{b}}
	paths := []string{"x.c", "y.c", "z.c"}
	if checkNativeParents(latest, []string{a, b}, paths, "", c) != nil || checkNativeParents(latest, []string{a}, paths, "", c) == nil {
		t.Fatal("incorrect dependency check")
	}
}

func TestDebianPreviewIdentity(t *testing.T) {
	track := bookwormKernel.Track()
	name := model.NativeModuleName(track, -1)
	if !model.ValidModuleName(name) || name == model.NativeModuleName(track, 1) {
		t.Fatal(name)
	}
	revision := strings.Repeat("c", 40)
	mk := func(sha string, pre bool) *model.Patch {
		return &model.Patch{State: model.PatchActive, Kernel: track, Commit: revision, Prerelease: pre, Debian: &model.DebianCommit{Fix: sha, Units: []model.DebianUnit{{SHA: sha, SHA256: sha + "hash"}}}}
	}
	state := State{Patches: []*model.Patch{mk("a", false), mk("a", true), mk("b", true)}}
	active := state.activePrereleasePatches(track)
	if len(active) != 2 || active[1].Debian.Fix != "b" {
		t.Fatalf("lost unrelated preview from same upload: %v", active)
	}
}
