// 이 파일: 작업 승인 전후로 배포 조건을 확인하고 시험한 서명 사본을 첫 링에 게시합니다.
package controller

import (
	"net/http"
	"os"
	"path/filepath"
	"time"

	"kpctl/internal/fsutil"
	"kpctl/internal/model"
)

// POST /api/jobs/{id}/approve — 빌드된 작업을 승인: 서명 후 첫 번째 링에 배포
func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request, who string) {
	id, err := requestJobID(r)
	if err != nil {
		writeErr(w, err)
		return
	}

	var req model.ApproveRequest
	if err := readOptionalJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	kernel, version, ring, err := s.approveJobWithPrerelease(id, who, req.Prerelease, false)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": "released", "kernel": kernel, "version": version, "ring": ring, "prerelease": version < 0, "prerelease_version": max(0, -version)})
}

// approveJob 은 정식 작업을 수동 승인합니다.
func (s *Server) approveJob(id int, who string) (kernel string, version, firstRing int, err error) {
	return s.approveJobWithPrerelease(id, who, false, false)
}

// 서명 시험과 최종 게시를 직렬화하고 게시 직전에 작업과 호스트 조건을 다시 확인합니다.
func (s *Server) approveJobWithPrerelease(id int, who string, allowPrerelease, automated bool) (kernel string, version, firstRing int, err error) {
	s.approveMu.Lock() // 같은 모듈을 두 번 서명하지 않도록
	defer s.approveMu.Unlock()
	if s.cfg.TestVM.Enabled && s.testVMCtx.Err() != nil {
		return "", 0, 0, fail(http.StatusServiceUnavailable, "컨트롤러 종료 중에는 VM 시험을 시작할 수 없습니다")
	}

	kernel, module, checkErr := s.approvalTarget(id, allowPrerelease, automated)
	if checkErr != nil {
		return "", 0, 0, checkErr
	}

	// 원본을 보존하고 키별 서명 바이트를 모두 시험합니다.
	artifacts, activeKey, rotations, err := s.prepareSigningArtifactsWithRotations(id, kernel, module)
	if err != nil {
		return "", 0, 0, err
	}
	active := artifacts[activeKey]
	sum := active.SHA256

	// 시험 중 변경된 조건을 재확인하고 첫 번째 링에 배포합니다.
	firstRing = s.cfg.Rings[0]
	err = s.updateRollout(automated, func(st *State) error {
		j := st.job(id)
		if j == nil || j.Status != model.JobBuilt || j.Kernel != kernel || j.ModuleName != module {
			return fail(http.StatusConflict, "작업 %d 의 상태가 그 사이에 바뀌었습니다", id)
		}
		if _, native := model.DistributionTrack(j.Kernel); native {
			if err := s.checkDistributionProof(st, j); err != nil {
				return fail(http.StatusConflict, "공식 서명 패키지 증거 검증 실패: %v", err)
			}
		}
		if err := s.prereleaseApprovalProblem(st, j, allowPrerelease, automated); err != nil {
			return err
		}
		if automated {
			if err := s.autoApprovalProblem(st, j); err != nil {
				return err
			}
		}
		if err := s.checkApprovalFleet(st, kernel, active); err != nil {
			return err
		}
		if err := s.publishApprovedJob(st, j, who, firstRing, artifacts, activeKey, rotations); err != nil {
			return err
		}
		version = j.Version
		return nil
	})
	if err != nil {
		return "", 0, 0, err
	}
	s.audit(who, "승인 job %d kernel=%s v%d → 링 %d 배포 (sha256 %s)", id, kernel, version, firstRing, sum[:12])
	return kernel, version, firstRing, nil
}

// 시험을 시작할 수 있는 작업의 커널과 모듈 이름만 잠금 밖으로 전달합니다.
func (s *Server) approvalTarget(id int, allowPrerelease, automated bool) (kernel, module string, checkErr error) {
	s.store.View(func(st *State) {
		j := st.job(id)
		switch {
		case j == nil:
			checkErr = fail(http.StatusNotFound, "작업 %d 이 없습니다", id)

		case model.KernelBuildBlock(j.Kernel) != "":
			checkErr = fail(http.StatusConflict, "%s", model.KernelBuildBlock(j.Kernel))
		case j.Status != model.JobBuilt:
			checkErr = fail(http.StatusConflict, "작업 %d 은 %s 상태라 승인할 수 없습니다 (built 만 가능)", id, j.Status)
		default:
			if model.IsNativeTrack(j.Kernel) {
				if err := s.checkDistributionProof(st, j); err != nil {
					checkErr = fail(http.StatusConflict, "공식 서명 패키지 증거 검증 실패: %v", err)
					return
				}
			}
			checkErr = s.prereleaseApprovalProblem(st, j, allowPrerelease, automated)
			if checkErr == nil && automated {
				checkErr = s.autoApprovalProblem(st, j)
			}
			if checkErr == nil {
				kernel, module = j.Kernel, j.ModuleName
			}
		}
	})
	return kernel, module, checkErr
}

// 시험 도중 새 펌웨어 모드나 서명 요구가 생겼는지 현재 호스트 상태로 확인합니다.
func (s *Server) checkApprovalFleet(st *State, kernel string, active model.SigningArtifact) error {
	if !s.cfg.TestVM.Enabled {
		return nil
	}
	requiredModes, signatureRequired := s.testVMRequirementsLocked(st, kernel)
	for _, mode := range requiredModes {
		covered := false
		if active.VMTest != nil {
			for _, tested := range active.VMTest.Modes {
				covered = covered || tested == mode
			}
		}
		if !covered {
			return fail(http.StatusConflict, "시험 중 fleet 펌웨어가 바뀌었습니다. %s 모드 시험을 다시 실행하세요", mode)
		}
	}
	if signatureRequired && !active.Signed {
		return fail(http.StatusConflict, "시험 중 호스트 서명 정책이 바뀌었습니다. sign_command 또는 signing 을 설정하세요")
	}
	return nil
}

// 기본 파일과 키 교체 사본을 게시한 뒤 작업과 첫 번째 링의 상태를 확정합니다.
func (s *Server) publishApprovedJob(st *State, job *model.Job, who string, firstRing int, artifacts map[string]model.SigningArtifact, activeKey string, rotations []signingRotation) error {
	kernel, module := job.Kernel, job.ModuleName
	active := artifacts[activeKey]
	for key, artifact := range artifacts {
		actual, err := fsutil.SHA256File(s.signingArtifactFile(kernel, module, key))
		if err != nil || actual != artifact.SHA256 {
			return fail(http.StatusConflict, "시험한 키 %s 사본의 SHA256이 게시 전에 바뀌었습니다", key)
		}
	}
	// 예전 에이전트의 URL도 active 서명 사본과 같은 바이트를 제공합니다.
	data, readErr := os.ReadFile(s.signingArtifactFile(kernel, module, activeKey))
	if readErr != nil {
		return readErr
	}
	if signingBytesSHA256(data) != active.SHA256 {
		return fail(http.StatusConflict, "시험한 active 서명 사본의 SHA256이 게시 전에 바뀌었습니다")
	}
	tmp, writeErr := os.CreateTemp(filepath.Dir(s.artifactFile(kernel, module)), ".active-")
	if writeErr != nil {
		return writeErr
	}
	defer os.Remove(tmp.Name())
	if _, writeErr = tmp.Write(data); writeErr != nil {
		tmp.Close()
		return writeErr
	}
	if writeErr = tmp.Close(); writeErr != nil {
		return writeErr
	}
	commitRotations, rotationErr := s.publishSigningRotationsLocked(st, job.ID, rotations)
	if rotationErr != nil {
		return rotationErr
	}
	if writeErr = os.Rename(tmp.Name(), s.artifactFile(kernel, module)); writeErr != nil {
		return writeErr
	}
	commitRotations()
	job.SigningArtifacts, job.ActiveSigningKey, job.VMTest = artifacts, activeKey, combinedVMResult(active, artifacts)

	now := time.Now()
	_, job.CandidateProofVerified = model.DistributionTrack(job.Kernel)
	job.Status = model.JobReleased
	job.SHA256 = active.SHA256
	job.ApprovedBy = who
	job.ReleasedAt = now
	track := st.track(job.Kernel)
	setRingTarget(track, firstRing, job.Version, now)
	return nil
}

// GET /api/jobs/{id}/log — 빌드 로그
func (s *Server) handleJobLog(w http.ResponseWriter, r *http.Request, who string) {
	id, err := requestJobID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	var data []byte
	var readErr error
	s.store.View(func(st *State) {
		j := st.job(id)
		if j == nil {
			readErr = fail(http.StatusNotFound, "작업 %d 이 없습니다", id)
			return
		}
		path := s.logFile(id)
		if j.Status == model.JobRunning {
			path = s.liveLogFile(id)
		}
		data, readErr = os.ReadFile(path)
		if os.IsNotExist(readErr) && j.Status == model.JobRunning {
			data, readErr = []byte("실행 중인 빌더의 첫 로그 보고를 기다리고 있습니다.\n"), nil
		}
	})
	if readErr != nil {
		writeErr(w, fail(http.StatusNotFound, "작업 %d 의 로그가 없습니다: %v", id, readErr))
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}
