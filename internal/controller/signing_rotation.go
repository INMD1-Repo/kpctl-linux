// 이 파일: 키 교체에 사용할 이전 누적본을 찾고 시험 결과가 일치하는 사본만 게시합니다.
package controller

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"

	"kpctl/internal/fsutil"
	"kpctl/internal/model"
)

type signingRotation struct {
	PreviousID                        int
	Kernel, Module, KeyID             string
	UnsignedSHA256, SHA256            string
	PreviousActiveKey, PreviousSHA256 string
	Data                              []byte
	VMTest                            *model.VMTestResult
	PrivateOnly                       bool // 이전 unsigned variant는 시험용 재서명만 하고 운영 바이트를 바꾸지 않음
	PreviousVariantSHA256             string
}

// deployedSigningJob은 정식/출시 전 링에서 실제 목표로 쓰는 최신 누적본을 고릅니다.
func (s *Server) deployedSigningJob(kernel string) *model.Job {
	var previous *model.Job
	s.store.View(func(st *State) {
		if t := st.Tracks[kernel]; t != nil {
			rings := map[int]bool{}
			for ring := range t.RingVersions {
				rings[ring] = true
			}
			for ring := range t.PrereleaseRingVersions {
				rings[ring] = true
			}
			for ring := range rings {
				version := t.TargetVersion(ring)
				if j := st.releasedJob(kernel, version); version != 0 && j != nil && (previous == nil || j.ID > previous.ID) {
					cp := *j
					previous = &cp
				}
			}
		}
	})
	return previous
}

func (s *Server) existingPreviousSigningArtifact(previous *model.Job, key string) (string, error) {
	kernel := previous.Kernel
	path, sum := "", ""
	if a, ok := previous.SigningArtifacts[key]; ok {
		path, sum = s.signingArtifactFile(kernel, previous.ModuleName, key), a.SHA256
	} else if len(previous.SigningArtifacts) == 0 && s.cfg.Signing == nil && (key == "default" || key == "") {
		path, sum = s.artifactFile(kernel, previous.ModuleName), previous.SHA256
	} else {
		return "", fmt.Errorf("이전 누적 v%d에 키 %s 사본이 없어 교체·롤백 시험을 할 수 없습니다. 기존 키를 유지한 채 새 키 등록 후 누적본을 먼저 준비하세요", previous.Version, key)
	}
	actual, err := fsutil.SHA256File(path)
	if err != nil || actual != sum {
		return "", fmt.Errorf("이전 누적본 SHA256 검증 실패: %v", err)
	}
	return path, nil
}

// previousSigningArtifact는 기존 조회 호출과 같은 fail-closed 의미를 유지합니다.
func (s *Server) previousSigningArtifact(kernel, key string) (string, error) {
	previous := s.deployedSigningJob(kernel)
	if previous == nil {
		return "", nil
	}
	return s.existingPreviousSigningArtifact(previous, key)
}

func (s *Server) previousSigningCandidate(kernel string, key SigningKey, candidateDir string, requireSigned bool, certDER []byte) (string, *signingRotation, error) {
	previous := s.deployedSigningJob(kernel)
	if previous == nil {
		return "", nil, nil
	}
	existing, found := previous.SigningArtifacts[key.ID]
	privateOnly := found && !existing.Signed && requireSigned
	if found && !privateOnly || len(previous.SigningArtifacts) == 0 && s.cfg.Signing == nil && (key.ID == "default" || key.ID == "") {
		path, err := s.existingPreviousSigningArtifact(previous, key.ID)
		if err == nil && requireSigned {
			// Older Signed metadata only recorded signer exit status. Recheck
			// the released bytes against the selected certificate before reuse.
			_, err = verifyModuleSignature(path, previous.UnsignedSHA256, certDER)
		}
		return path, nil, err
	}
	if _, native := model.DistributionTrack(kernel); native {
		var proofErr error
		s.store.View(func(st *State) { proofErr = s.checkDistributionProof(st, previous) })
		if proofErr != nil {
			return "", nil, proofErr
		}
	}
	if previous.UnsignedSHA256 == "" {
		return "", nil, fmt.Errorf("이전 누적 v%d에 키 %s 사본과 서명 전 원본 pin이 없어 안전한 키 교체·롤백 시험을 할 수 없습니다", previous.Version, key.ID)
	}
	data, err := os.ReadFile(s.unsignedArtifactFile(kernel, previous.ModuleName))
	if err != nil || signingBytesSHA256(data) != previous.UnsignedSHA256 {
		return "", nil, fmt.Errorf("이전 누적 v%d의 보존된 서명 전 원본이 없거나 SHA256이 다릅니다", previous.Version)
	}
	if len(key.SignCommand) == 0 || s.signingConfig().Mode == "never" {
		return "", nil, fmt.Errorf("이전 누적본의 새 키 %s 사본을 만들 서명 명령이 필요합니다", key.ID)
	}
	path := filepath.Join(candidateDir, "previous", key.ID, previous.ModuleName+".ko")
	if err := writeSigningBytes(path, data); err != nil {
		return "", nil, err
	}
	checksum, err := signModule(key, kernel, path, previous.UnsignedSHA256, certDER)
	if err != nil {
		return "", nil, err
	}
	return path, &signingRotation{PreviousID: previous.ID, Kernel: kernel, Module: previous.ModuleName, KeyID: key.ID,
		UnsignedSHA256: previous.UnsignedSHA256, SHA256: checksum, PreviousActiveKey: previous.ActiveSigningKey, PreviousSHA256: previous.SHA256,
		PrivateOnly: privateOnly, PreviousVariantSHA256: existing.SHA256}, nil
}

func rotationVMEvidence(evidence *model.VMTestResult, checksum string) *model.VMTestResult {
	if evidence == nil {
		return nil
	}
	copy := *evidence
	copy.SHA256, copy.Steps = checksum, nil
	for _, step := range evidence.Steps {
		switch step.Name {
		case "boot", "load_previous", "replace", "rollback", "cleanup", "kernel_log":
			copy.Steps = append(copy.Steps, step)
		}
	}
	return &copy
}

// publishSigningRotationsLocked는 모든 검사를 먼저 끝내고 실제 파일만 게시합니다.
// 반환한 메타데이터 커밋은 현재 active 파일의 rename까지 성공한 뒤 호출해야 합니다.
// 중간 파일 게시 실패의 미참조 파일은 artifact API의 released metadata gate로 숨깁니다.
func (s *Server) publishSigningRotationsLocked(st *State, id int, rotations []signingRotation) (func(), error) {
	current := st.job(id)
	if current == nil || current.Status != model.JobBuilt {
		return nil, fail(http.StatusConflict, "키 교체를 게시할 현재 작업 상태가 바뀌었습니다")
	}
	currentOriginal, err := fsutil.SHA256File(s.unsignedArtifactFile(current.Kernel, current.ModuleName))
	if current.UnsignedSHA256 == "" || err != nil || currentOriginal != current.UnsignedSHA256 {
		return nil, fmt.Errorf("현재 서명 전 원본 SHA256이 최종 승인 전에 바뀌었습니다")
	}
	type change struct {
		job       *model.Job
		artifacts map[string]model.SigningArtifact
	}
	changes := map[int]*change{}
	for _, rotation := range rotations {
		previous, err := s.validateSigningRotation(st, current, rotation)
		if err != nil {
			return nil, err
		}
		if rotation.PrivateOnly {
			continue
		}
		item := changes[previous.ID]
		if item == nil {
			item = &change{job: previous, artifacts: map[string]model.SigningArtifact{}}
			for key, artifact := range previous.SigningArtifacts {
				item.artifacts[key] = artifact
			}
			changes[previous.ID] = item
		}
		if _, duplicate := item.artifacts[rotation.KeyID]; duplicate {
			return nil, fmt.Errorf("키 교체 variant가 중복됐습니다")
		}
		item.artifacts[rotation.KeyID] = model.SigningArtifact{KeyID: rotation.KeyID, File: rotation.Module + ".ko", SHA256: rotation.SHA256, Signed: true, VMTest: rotation.VMTest}
	}
	// 검사 중 실패해도 State의 기존 map을 수정하지 않습니다.
	for _, rotation := range rotations {
		if rotation.PrivateOnly {
			continue
		}
		if err := writeSigningBytes(s.signingArtifactFile(rotation.Kernel, rotation.Module, rotation.KeyID), rotation.Data); err != nil {
			return nil, err
		}
	}
	return func() {
		for _, item := range changes {
			item.job.SigningArtifacts = item.artifacts
		}
	}, nil
}

// 이전 작업, 원본 해시와 모드별 VM 시험 근거가 여전히 일치하는지 게시 직전에 확인합니다.
func (s *Server) validateSigningRotation(st *State, current *model.Job, rotation signingRotation) (*model.Job, error) {
	previous := st.job(rotation.PreviousID)
	if previous == nil || previous.Status != model.JobReleased || previous.Kernel != rotation.Kernel || previous.Kernel != current.Kernel || previous.ModuleName != rotation.Module ||
		previous.UnsignedSHA256 == "" || previous.UnsignedSHA256 != rotation.UnsignedSHA256 || previous.ActiveSigningKey != rotation.PreviousActiveKey || previous.SHA256 != rotation.PreviousSHA256 {
		return nil, fmt.Errorf("키 교체 시험 뒤 이전 누적본 상태가 바뀌었습니다")
	}
	if _, native := model.DistributionTrack(previous.Kernel); native {
		if err := s.checkDistributionProof(st, previous); err != nil {
			return nil, err
		}
	}
	stored, exists := previous.SigningArtifacts[rotation.KeyID]
	if rotation.PrivateOnly {
		if !exists || stored.Signed || stored.SHA256 != rotation.PreviousVariantSHA256 {
			return nil, fmt.Errorf("시험용 재서명 중 이전 unsigned variant가 바뀌었습니다")
		}
	} else if exists {
		return nil, fmt.Errorf("키 교체 이전 사본이 이미 게시되어 있습니다")
	}
	if rotation.VMTest == nil || rotation.VMTest.Status != "passed" || rotation.VMTest.SHA256 != rotation.SHA256 || signingBytesSHA256(rotation.Data) != rotation.SHA256 {
		return nil, fmt.Errorf("키 교체 이전 사본의 검증 증거 또는 SHA256이 잘못됐습니다")
	}
	if len(rotation.VMTest.Modes) == 0 {
		return nil, fmt.Errorf("키 교체 이전 사본의 VM 모드 검증이 없습니다")
	}
	for _, mode := range rotation.VMTest.Modes {
		for _, name := range []string{"load_previous", "replace", "rollback"} {
			passed := false
			for _, step := range rotation.VMTest.Steps {
				passed = passed || step.Mode == mode && step.KeyID == rotation.KeyID && step.Name == name && step.Status == "passed"
			}
			if !passed {
				return nil, fmt.Errorf("키 교체 이전 사본의 %s/%s 시험 통과 증거가 없습니다", mode, name)
			}
		}
	}
	actual, err := fsutil.SHA256File(s.unsignedArtifactFile(rotation.Kernel, rotation.Module))
	if err != nil || actual != rotation.UnsignedSHA256 {
		return nil, fmt.Errorf("키 교체 게시 전에 이전 원본 SHA256이 바뀌었습니다")
	}
	return previous, nil
}
