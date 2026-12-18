// 이 파일: 배포판 커널 작업의 기준 패키지와 후보별 수정 증거를 검증합니다.
package controller

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"kpctl/internal/model"
)

func readProofFile(path string, dest any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, dest); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// With native_auto_pin off, the builder API cannot publish approval pins: an operator
// installs the receipt from an independently verified package preparation before the
// first release. With native_auto_pin on, a builder-token holder may add fixed/candidate
// pins on top of an installed base pin (installAutoCandidatePins), so the trust boundary
// extends to the builder host and its token.
func (s *Server) checkDistributionProof(st *State, j *model.Job) error {
	if k, _ := model.DistributionTrack(j.Kernel); k.BuildBlock() != "" {
		return fmt.Errorf("%s", k.BuildBlock())
	}
	if !j.DistributionProof.Valid(j.Kernel) || j.ModuleName != model.NativeModuleName(j.Kernel, j.Version) {
		return fmt.Errorf("빌드의 서명 출처·모듈 대상이 일치하지 않습니다")
	}
	dir := filepath.Join(s.cfg.DataDir, "distribution-proofs")
	base, _ := model.DistributionTrack(j.Kernel)
	if len(j.PatchIDs) == 0 {
		return fmt.Errorf("empty native candidate set")
	}
	latest := map[string]string{}
	var active []string
	for _, id := range j.PatchIDs {
		p := st.patch(id)
		if p == nil || p.Kernel != j.Kernel || p.Source != base.Distro || p.Prerelease && !j.Prerelease || !validNativeSource(base, p.FixedRelease, p.Commit, p.Debian, p.Prerelease) || p.Commit == j.DistributionProof.Revision {
			return fmt.Errorf("패치 %s의 공식 수정 릴리스 증거가 없습니다", id)
		}
		body, err := os.ReadFile(s.patchFile(id))
		if err != nil {
			return fmt.Errorf("read candidate %s: %w", id, err)
		}
		paths, err := verifiedCandidatePaths(p, body)
		if err != nil {
			return err
		}
		_, sum, _ := strings.Cut(p.CandidateID, "/")
		if err := checkNativeParents(latest, active, paths, p.ParentCandidate, p.Debian); err != nil {
			return err
		}
		for _, path := range paths {
			latest[path] = p.CandidateID
		}
		active = append(active, p.CandidateID)
		if p.Debian != nil {
			if err := s.commitPin(*j.DistributionProof, p, false); err != nil {
				return err
			}
			continue
		}
		pinPath := filepath.Join(dir, j.Kernel, p.Commit, sum+".json")
		var pin model.DistributionCandidateProof
		data, err := os.ReadFile(pinPath)
		if err != nil {
			return fmt.Errorf("independent candidate-proof required for %s: %w", id, err)
		}
		if json.Unmarshal(data, &pin) != nil || pin.Base != *j.DistributionProof || pin.Fixed != *p.FixedRelease || pin.SHA256 != sum || pin.CandidateID != p.CandidateID || pin.Parent != p.ParentCandidate || !slices.Equal(pin.Paths, paths) || !slices.Equal(pin.CVEs, p.CVEs) {
			return fmt.Errorf("independent candidate-proof mismatch: %s", pinPath)
		}
		path := filepath.Join(dir, j.Kernel, p.Commit+".json")
		var approved model.FixedRelease
		data, err = os.ReadFile(path)
		if err != nil || json.Unmarshal(data, &approved) != nil || approved != *p.FixedRelease {
			return fmt.Errorf("패치 %s의 독립 검증 fixed-proof가 일치하지 않습니다: %s", id, path)
		}
	}
	path := filepath.Join(dir, j.Kernel+".json")
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("독립 검증한 prepare 결과가 필요합니다: %w", err)
	}
	var approved model.DistributionProof
	if err := json.Unmarshal(b, &approved); err != nil || approved != *j.DistributionProof {
		return fmt.Errorf("배포 승인 증거와 빌드 입력이 다릅니다: %s", path)
	}
	return nil
}

func (s *Server) hasValidBaseProof(track string) (model.DistributionProof, bool) {
	if filepath.Base(track) != track {
		return model.DistributionProof{}, false
	}
	var base model.DistributionProof
	path := filepath.Join(s.cfg.DataDir, "distribution-proofs", track+".json")
	if err := readProofFile(path, &base); err != nil {
		return model.DistributionProof{}, false
	}
	if !base.Valid(track) {
		return model.DistributionProof{}, false
	}
	return base, true
}

// Read the same receipts for API-installed, manually pinned and existing builders.
func (s *Server) preparedNativeKernels() []model.DistributionKernel {
	files, _ := filepath.Glob(filepath.Join(s.cfg.DataDir, "distribution-proofs", model.NativeTrackPrefix+"*.json"))
	var out []model.DistributionKernel
	for _, path := range files {
		track := strings.TrimSuffix(filepath.Base(path), ".json")
		if k, ok := model.DistributionTrack(track); ok && k.BuildBlock() == "" {
			if _, ok := s.hasValidBaseProof(track); ok {
				out = append(out, k)
			}
		}
	}
	return out
}

func nativeJumpTrack(status model.HostStatus, prepared []model.DistributionKernel) string {
	if status.Distribution == nil || status.ManagementBlock() != "" {
		return ""
	}
	var latest model.DistributionKernel
	ambiguous := false
	for _, k := range prepared {
		if !model.NewerNativeABI(status.Kernel, k.ABI) {
			continue
		}
		if latest.ABI == "" || model.NewerNativeABI(latest.ABI, k.ABI) {
			latest, ambiguous = k, false
		} else if latest.ABI == k.ABI && latest != k {
			ambiguous = true
		}
	}
	if ambiguous {
		return ""
	}
	return latest.Track()
}
