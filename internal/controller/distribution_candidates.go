// 이 파일: 승인된 수정 후보의 본문, 파일별 부모와 독립 검토 기록을 대조합니다.
package controller

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"kpctl/internal/model"
)

var candidatePath = regexp.MustCompile(`^[a-zA-Z0-9_./-]+\.[chS]$`)
var reviewedID = regexp.MustCompile(`^[0-9a-f]{40}/[0-9a-f]{64}$`)

// 관리자가 설치한 기준 영수증에 연결된 후보만 빌더에 전달합니다.
func (s *Server) reviewedCandidates(st *State, kernel model.DistributionKernel) ([]model.ReviewedCandidate, error) {
	track := kernel.Track()
	dir := filepath.Join(s.cfg.DataDir, "distribution-proofs", track)
	var base model.DistributionProof
	if err := readProofFile(dir+".json", &base); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if !base.Valid(track) {
		return nil, fmt.Errorf("invalid independent base receipt for %s", track)
	}
	known := map[string]bool{}
	for _, id := range st.knownCommits(track) {
		known[id] = true
	}
	latest, err := s.latestCandidateByPath(st, track)
	if err != nil {
		return nil, err
	}
	files, err := filepath.Glob(filepath.Join(dir, "*", "*.json"))
	if err != nil {
		return nil, err
	}
	var pending []model.ReviewedCandidate
	for _, path := range files {
		rev := filepath.Base(filepath.Dir(path))
		sum := strings.TrimSuffix(filepath.Base(path), ".json")
		id := rev + "/" + sum
		if !reviewedID.MatchString(id) || known[id] || known[rev] {
			continue
		}
		var item model.ReviewedCandidate
		pin := &item.Pin
		if err := readProofFile(path, pin); err != nil {
			return nil, err
		}
		if pin.CandidateID != id || pin.SHA256 != sum || pin.Base != base || !pin.Fixed.ValidFor(kernel, rev) || len(pin.Paths) == 0 {
			return nil, fmt.Errorf("invalid independent candidate receipt: %s", path)
		}
		if pin.CVEs == nil {
			pin.CVEs = []string{}
		}
		var fixed model.FixedRelease
		if err := readProofFile(filepath.Join(dir, rev+".json"), &fixed); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		if fixed != pin.Fixed {
			return nil, fmt.Errorf("independent fixed receipt differs: %s", rev)
		}
		if checkParent(latest, pin.Paths, pin.Parent) != nil {
			continue
		}
		if pin.Parent != "" {
			if !reviewedID.MatchString(pin.Parent) {
				return nil, fmt.Errorf("invalid parent candidate: %s", path)
			}
			var previous model.DistributionCandidateProof
			if err := readProofFile(filepath.Join(dir, pin.Parent+".json"), &previous); err != nil {
				return nil, err
			}
			if previous.CandidateID != pin.Parent || previous.Base != base || !slices.Equal(previous.Paths, pin.Paths) {
				return nil, fmt.Errorf("independent parent receipt differs: %s", path)
			}
			item.Previous = &previous
		}
		pending = append(pending, item)
	}
	return pending, nil
}

// 활성 후보마다 바뀐 파일의 마지막 후보를 찾아 부모 검증에 사용합니다.
func (s *Server) latestCandidateByPath(st *State, track string) (map[string]string, error) {
	latest := map[string]string{}
	for _, p := range st.activePatches(track) {
		paths := p.Paths
		if len(paths) == 0 && p.CandidateID != "" {
			body, err := os.ReadFile(s.patchFile(p.ID))
			if err != nil {
				return nil, err
			}
			paths, err = verifiedCandidatePaths(p, body)
			if err != nil {
				return nil, err
			}
		}
		for _, path := range paths {
			latest[path] = p.CandidateID
		}
	}
	return latest, nil
}

func candidatePaths(body []byte) ([]string, error) {
	var paths []string
	for _, line := range strings.Split(string(body), "\n") {
		if !strings.HasPrefix(line, "diff --git ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 4 {
			return nil, fmt.Errorf("invalid candidate paths")
		}
		path, ok := strings.CutPrefix(fields[2], "a/")
		if !ok || fields[3] != "b/"+path || !candidatePath.MatchString(path) || filepath.Clean(path) != path || !filepath.IsLocal(path) {
			return nil, fmt.Errorf("invalid candidate source path")
		}
		paths = append(paths, path)
	}
	if len(paths) == 0 || !slices.IsSorted(paths) || len(slices.Compact(slices.Clone(paths))) != len(paths) {
		return nil, fmt.Errorf("expected distinct sorted candidate paths")
	}
	return paths, nil
}

func verifiedCandidatePaths(p *model.Patch, body []byte) ([]string, error) {
	if p == nil || p.CandidateID == "" {
		return nil, fmt.Errorf("legacy native patch lacks a submitted candidate ID")
	}
	if p.CandidateID != fmt.Sprintf("%s/%x", p.Commit, sha256.Sum256(body)) {
		return nil, fmt.Errorf("stored candidate %s SHA256 differs from submitted ID", p.ID)
	}
	paths, err := candidatePaths(body)
	if err != nil {
		return nil, err
	}
	if len(p.Paths) > 0 && !slices.Equal(p.Paths, paths) {
		return nil, fmt.Errorf("stored candidate %s paths differ", p.ID)
	}
	return paths, nil
}

// Each changed file continues exactly the most recent delta in its own chain.
func checkParent(latest map[string]string, paths []string, parent string) error {
	for _, p := range paths {
		if latest[p] != parent {
			return fmt.Errorf("%s: expected predecessor %q, received %q", p, latest[p], parent)
		}
	}
	return nil
}
