// 이 파일: 호스트에 필요한 키별 서명 후보를 만들고 VM 시험 결과를 검증된 사본에 연결합니다.
package controller

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"

	"kpctl/internal/fsutil"
	"kpctl/internal/model"
	"kpctl/internal/testvm"
)

// prepareSigningArtifacts는 기존 시험 호출을 유지합니다. 이전 버전 variant의 메타데이터
// 게시까지 필요한 운영 승인은 WithRotations 반환을 최종 상태 갱신에서 함께 커밋합니다.
func (s *Server) prepareSigningArtifacts(id int, kernel, module string) (artifacts map[string]model.SigningArtifact, activeKey string, err error) {
	artifacts, activeKey, _, err = s.prepareSigningArtifactsWithRotations(id, kernel, module)
	return
}

// 한 승인 작업에서 모든 키의 VM 시험이 공유하는 입력입니다.
type signingTrial struct {
	jobID                           int
	kernel, directory, unsignedPath string
	modes                           []string
}

// prepareSigningArtifactsWithRotations는 현재 원본에서 서명 사본을 만듭니다.
// 새 키가 이전 누적본에 없으면 pin된 그 원본으로만 private 이전 사본을 준비하고,
// 모든 키·모드의 시험이 끝난 뒤 최종 승인 경로에 검증된 바이트만 돌려줍니다.
func (s *Server) prepareSigningArtifactsWithRotations(id int, kernel, module string) (artifacts map[string]model.SigningArtifact, activeKey string, rotations []signingRotation, err error) {
	cfg := s.signingConfig()
	certs, certErr := s.signingCerts()
	if certErr != nil && (s.cfg.Signing != nil || len(s.signingCertSHA256) > 0) {
		return nil, "", nil, certErr
	}
	certDER := make(map[string][]byte, len(certs))
	for _, cert := range certs {
		certDER[cert.ID] = cert.DER
	}
	modes, required := s.testVMRequirements(kernel)
	shouldSign := cfg.Mode != "never" && (cfg.Mode == "always" || required)
	if s.cfg.TestVM.Enabled && required && (cfg.Mode == "never" || len(cfg.Keys) == 0) {
		return nil, "", nil, fail(http.StatusConflict, "서명이 필요한 호스트/VM 모드가 있습니다. sign_command 또는 signing 과 MOK 인증서를 설정하세요")
	}
	path := s.artifactFile(kernel, module)
	original := s.unsignedArtifactFile(kernel, module)
	data, readErr := s.pinnedUnsignedArtifact(id, kernel, module)
	if readErr != nil {
		return nil, "", nil, readErr
	}
	candidateDir, err := os.MkdirTemp(filepath.Dir(path), ".sign-approve-")
	if err != nil {
		return nil, "", nil, err
	}
	defer os.RemoveAll(candidateDir)
	keys, activeKey, needed := s.requiredSigningKeys(cfg, kernel)
	artifacts = map[string]model.SigningArtifact{}
	unsignedSum := signingBytesSHA256(data)
	trial := signingTrial{jobID: id, kernel: kernel, directory: candidateDir, unsignedPath: original, modes: modes}
	for _, key := range keys {
		if !needed[key.ID] {
			continue
		}
		candidate := filepath.Join(candidateDir, key.ID, module+".ko")
		if err := os.MkdirAll(filepath.Dir(candidate), 0o750); err != nil {
			return nil, "", nil, err
		}
		if err := os.WriteFile(candidate, data, 0o640); err != nil {
			return nil, "", nil, err
		}
		signed := shouldSign && len(key.SignCommand) > 0
		sum := unsignedSum
		if signed {
			sum, err = signModule(key, kernel, candidate, unsignedSum, certDER[key.ID])
			if err != nil {
				return nil, "", nil, err
			}
		}
		var evidence *model.VMTestResult
		if s.cfg.TestVM.Enabled {
			var rotation *signingRotation
			evidence, rotation, err = s.testSigningCandidate(trial, key, signed, certDER[key.ID], candidate, sum)
			if err != nil {
				return nil, "", nil, err
			}
			if rotation != nil {
				rotations = append(rotations, *rotation)
			}
		}
		final := s.signingArtifactFile(kernel, module, key.ID)
		if err := os.MkdirAll(filepath.Dir(final), 0o750); err != nil {
			return nil, "", nil, err
		}
		if err := os.Rename(candidate, final); err != nil {
			return nil, "", nil, err
		}
		artifacts[key.ID] = model.SigningArtifact{KeyID: key.ID, File: filepath.Base(final), SHA256: sum, Signed: signed, VMTest: evidence}
	}
	return artifacts, activeKey, rotations, nil
}

// 활성 키와 해당 커널의 서명 필수 호스트가 등록한 키만 시험 대상으로 삼습니다.
func (s *Server) requiredSigningKeys(cfg SigningConfig, kernel string) (keys []SigningKey, activeKey string, needed map[string]bool) {
	keys = cfg.Keys
	if len(keys) == 0 {
		keys = []SigningKey{{Active: true}}
	}
	needed = map[string]bool{}
	for _, key := range keys {
		if key.Active {
			activeKey = key.ID
			needed[key.ID] = true
		}
	}
	s.store.View(func(st *State) {
		for _, h := range st.Hosts {
			if h.Status.TrackKey() != kernel || !hostSignatureRequired(h.Status) {
				continue
			}
			for _, key := range keys {
				if h.Status.EnrolledCerts[key.ID] == "enrolled" {
					needed[key.ID] = true
				}
			}
		}
	})
	return keys, activeKey, needed
}

// 같은 키로 서명한 이전 누적본의 교체·롤백까지 시험하고, 시험 전후 원본과 결과 해시를 확인합니다.
func (s *Server) testSigningCandidate(trial signingTrial, key SigningKey, signed bool, certDER []byte, candidate, sum string) (*model.VMTestResult, *signingRotation, error) {
	previous, rotation, prevErr := s.previousSigningCandidate(trial.kernel, key, trial.directory, signed, certDER)
	if prevErr != nil {
		return nil, nil, prevErr
	}
	if rotation != nil {
		// 원본도 전후 검사합니다. 현재 원본과 이전 원본의 경로는 서로 다릅니다.
		if actual, err := fsutil.SHA256File(s.unsignedArtifactFile(trial.kernel, rotation.Module)); err != nil || actual != rotation.UnsignedSHA256 {
			return nil, nil, fmt.Errorf("이전 누적본의 원본이 VM 시험 전에 바뀌었습니다")
		}
	}
	inputs := testvm.ArtifactSet{ModulePath: candidate, UnsignedPath: trial.unsignedPath, KeyID: key.ID, PreviousPath: previous}
	if err := s.testModule(trial.jobID, trial.kernel, candidate, sum, trial.modes, inputs); err != nil {
		return nil, nil, err
	}
	var evidence *model.VMTestResult
	s.store.View(func(st *State) {
		if j := st.job(trial.jobID); j != nil && j.VMTest != nil {
			cp := *j.VMTest
			evidence = &cp
		}
	})
	if rotation != nil {
		if actual, err := fsutil.SHA256File(s.unsignedArtifactFile(trial.kernel, rotation.Module)); err != nil || actual != rotation.UnsignedSHA256 {
			return nil, nil, fmt.Errorf("이전 누적본의 원본이 VM 시험 중 바뀌었습니다")
		}
		previousBytes, err := os.ReadFile(previous)
		if err != nil || signingBytesSHA256(previousBytes) != rotation.SHA256 {
			return nil, nil, fmt.Errorf("새 키로 시험한 이전 누적본 SHA256이 바뀌었습니다")
		}
		rotation.Data, rotation.VMTest = previousBytes, rotationVMEvidence(evidence, rotation.SHA256)
	}
	return evidence, rotation, nil
}
