// 이 파일: 기준 영수증 등록 요청과 자동 검토 후보의 승인 핀 저장을 처리합니다.
package controller

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"

	"kpctl/internal/model"
)

func writeProofAtomic(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".proof-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o640); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// POST /api/distribution-proofs/base — 관리자가 배포판 기준 승인 핀(base-proof.json)을 등록합니다.
func (s *Server) handleInstallBaseProof(w http.ResponseWriter, r *http.Request, who string) {
	var proof model.DistributionProof
	if err := readJSON(r, &proof); err != nil {
		writeErr(w, err)
		return
	}
	if reason := model.KernelBuildBlock(proof.Track); reason != "" {
		writeErr(w, fail(http.StatusConflict, "%s", reason))
		return
	}
	if filepath.Base(proof.Track) != proof.Track || !proof.Valid(proof.Track) {
		writeErr(w, fail(http.StatusBadRequest, "유효한 배포판 기준 영수증(base-proof)이 아닙니다: %q", proof.Track))
		return
	}
	path := filepath.Join(s.cfg.DataDir, "distribution-proofs", proof.Track+".json")
	if err := writeProofAtomic(path, proof); err != nil {
		writeErr(w, fmt.Errorf("기준 승인 핀 저장 실패: %w", err))
		return
	}
	s.audit(who, "배포판 기준 승인 핀 등록 track=%s rev=%s", proof.Track, proof.Revision)
	writeJSON(w, http.StatusOK, map[string]any{"track": proof.Track, "installed": true})
}

// installAutoCandidatePins 는 native_auto_pin 이 켜져 있을 때 기준 영수증과 공식 서명 릴리스 검증을 통과한
// 수정 후보의 fixed-proof 와 candidate-proof 를 컨트롤러 distribution-proofs 디렉터리에 자동 기록합니다.
func (s *Server) installAutoCandidatePins(base model.DistributionProof, fixed model.FixedRelease, paths, cves []string, parent, title, sum string) error {
	installed, ok := s.hasValidBaseProof(base.Track)
	if !ok || installed != base {
		return fail(http.StatusConflict, "컨트롤러에 등록된 기준 승인 핀과 일치하지 않습니다")
	}
	dir := filepath.Join(s.cfg.DataDir, "distribution-proofs", base.Track)
	fixedPath := filepath.Join(dir, fixed.Revision+".json")
	var existingFixed model.FixedRelease
	if err := readProofFile(fixedPath, &existingFixed); err == nil {
		if existingFixed != fixed {
			return fail(http.StatusConflict, "이미 등록된 fixed-proof 와 다릅니다: %s", fixed.Revision)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else if err := writeProofAtomic(fixedPath, fixed); err != nil {
		return fmt.Errorf("fixed-proof 자동 저장 실패: %w", err)
	}
	if cves == nil {
		cves = []string{}
	}
	pin := model.DistributionCandidateProof{
		Base:        base,
		Fixed:       fixed,
		Paths:       paths,
		CVEs:        cves,
		Parent:      parent,
		SHA256:      sum,
		CandidateID: fixed.Revision + "/" + sum,
		Title:       title,
	}
	pinPath := filepath.Join(dir, fixed.Revision, sum+".json")
	// fixed-proof 와 같이, 이미 있는 candidate-proof 는 같은 내용일 때만 그대로 두고
	// 다르면 운영자가 검토한 핀을 덮어쓰지 않고 거부합니다.
	var existingPin model.DistributionCandidateProof
	if err := readProofFile(pinPath, &existingPin); err == nil {
		if !sameCandidateProof(existingPin, pin) {
			return fail(http.StatusConflict, "이미 등록된 candidate-proof 와 다릅니다: %s", pin.CandidateID)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := writeProofAtomic(pinPath, pin); err != nil {
		return fmt.Errorf("candidate-proof 자동 저장 실패: %w", err)
	}
	return nil
}

// sameCandidateProof 는 디스크에서 읽은 핀과 새 핀을 비교합니다. JSON 의 빈 배열과
// nil 은 같은 값으로 봅니다.
func sameCandidateProof(a, b model.DistributionCandidateProof) bool {
	return a.Title == b.Title && a.Base == b.Base && a.Fixed == b.Fixed && a.SHA256 == b.SHA256 &&
		a.CandidateID == b.CandidateID && a.Parent == b.Parent &&
		slices.Equal(a.CVEs, b.CVEs) && slices.Equal(a.Paths, b.Paths)
}
