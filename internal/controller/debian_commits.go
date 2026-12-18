// Commit receipts are in a separate directory from legacy per-file pins.
// They bind every parent, the ordered units and both source trees to the
// exact submitted delta. A stable-only preview never gets a Debian fixed pin.
package controller

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"kpctl/internal/model"
)

func validNativeSource(k model.DistributionKernel, fixed *model.FixedRelease, revision string, c *model.DebianCommit, preview bool) bool {
	if c == nil {
		return !preview && fixed.ValidFor(k, revision)
	}
	if !c.Valid(preview) || k.Release != "12" {
		return false
	}
	if fixed == nil {
		_, baseTag, _ := model.DebianSourceTags(k.Release, k.Version)
		order, err := debCompare(baseTag[1:], c.StableTag[1:])
		return preview && revision == c.StableSHA && err == nil && order < 0
	}
	_, tag, ok := model.DebianSourceTags(k.Release, fixed.Version)
	order, err := debCompare(k.Version, fixed.Version)
	return ok && tag == c.StableTag && fixed.ValidFor(k, revision) && err == nil && order < 0
}

func checkNativeParents(latest map[string]string, active, paths []string, parent string, c *model.DebianCommit) error {
	if c == nil {
		return checkParent(latest, paths, parent)
	}
	if parent != "" {
		return fmt.Errorf("unexpected single parent for commit")
	}
	for path, id := range c.Parents {
		if !slices.Contains(paths, path) || !reviewedID.MatchString(id) {
			return fmt.Errorf("invalid path parent")
		}
	}
	for _, path := range paths {
		if latest[path] != c.Parents[path] {
			return fmt.Errorf("stale parent for %s", path)
		}
	}
	seen := map[string]bool{}
	for _, id := range c.Required {
		if seen[id] || !slices.Contains(active, id) {
			return fmt.Errorf("missing or duplicate active dependency %s", id)
		}
		seen[id] = true
	}
	return nil
}

func (s *Server) commitPin(base model.DistributionProof, p *model.Patch, install bool) error {
	revision, sum, _ := strings.Cut(p.CandidateID, "/")
	if !reviewedID.MatchString(p.CandidateID) || revision != p.Commit || !p.Debian.Valid(p.Prerelease) {
		return fmt.Errorf("invalid commit identity")
	}
	root := filepath.Join(s.cfg.DataDir, "distribution-proofs", base.Track)
	pin := model.DistributionCandidateProof{Title: p.Title, Base: base, Paths: p.Paths, CVEs: p.CVEs, SHA256: sum, CandidateID: p.CandidateID, Debian: p.Debian}
	if p.FixedRelease != nil {
		pin.Fixed = *p.FixedRelease
		path := filepath.Join(root, revision+".json")
		var fixed model.FixedRelease
		err := readProofFile(path, &fixed)
		if errors.Is(err, os.ErrNotExist) && install {
			if err = writeProofAtomic(path, p.FixedRelease); err != nil {
				return err
			}
		} else if err != nil || fixed != pin.Fixed {
			return fmt.Errorf("fixed release pin mismatch")
		}
	}
	path := filepath.Join(root, "commits", p.Debian.Channel, revision, sum+".json")
	var saved model.DistributionCandidateProof
	err := readProofFile(path, &saved)
	if errors.Is(err, os.ErrNotExist) && install {
		return writeProofAtomic(path, pin)
	}
	if err != nil || !reflect.DeepEqual(saved, pin) {
		return fmt.Errorf("commit receipt missing or changed: %s", path)
	}
	return nil
}

func (s *Server) verifyDebianCommit(st *State, batch discoveryBatch, candidate model.DiscoveredPatch, id string, paths, cves []string) error {
	req := batch.report
	base, ok := s.hasValidBaseProof(batch.kernel)
	if !ok || req.ReviewedBase == nil || *req.ReviewedBase != base || base.Revision == candidate.Commit || len(cves) == 0 {
		return fail(http.StatusConflict, "invalid reviewed Debian base or CVEs")
	}
	if req.AutoPin && !s.settings().NativeAutoPin {
		return fail(http.StatusForbidden, "native auto pin disabled")
	}
	for _, p := range st.Patches {
		if p.Kernel != batch.kernel || p.Debian == nil || p.Prerelease && !req.Prerelease {
			continue
		}
		for _, old := range p.Debian.Units {
			for _, unit := range candidate.Debian.Units {
				if unit.SHA == old.SHA || unit.SHA256 == old.SHA256 {
					return fail(http.StatusConflict, "already recorded Debian commit %s", old.SHA)
				}
			}
		}
	}
	p := &model.Patch{CandidateID: id, Commit: candidate.Commit, FixedRelease: candidate.FixedRelease, Title: candidate.Title,
		Paths: paths, CVEs: cves, Debian: candidate.Debian, Prerelease: req.Prerelease}
	if err := s.commitPin(base, p, req.AutoPin); err != nil {
		return fail(http.StatusConflict, "%v", err)
	}
	return nil
}
