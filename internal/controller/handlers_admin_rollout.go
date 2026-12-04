// 이 파일: 관리자의 링 승급과 롤백 요청을 검사하고 배포 목표를 기록합니다.
package controller

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"kpctl/internal/model"
)

// POST /api/kernels/{kernel}/promote — 이전 링의 버전을 다음 링으로
func (s *Server) handlePromote(w http.ResponseWriter, r *http.Request, who string) {
	kernel := r.PathValue("kernel")
	var req model.PromoteRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}

	version, err := s.promoteKernel(kernel, who, req, false)
	if err != nil {
		writeErr(w, err)
		return
	}
	excluded := s.excludedHosts(kernel)
	writeJSON(w, http.StatusOK, map[string]any{"result": "ok", "ring": req.Ring, "version": version, "excluded_count": len(excluded), "excluded_hosts": excluded})
}

// promoteKernel 은 이전 링의 버전을 다음 링에 배포합니다.
func (s *Server) promoteKernel(kernel, who string, req model.PromoteRequest, automated bool) (version int, err error) {
	ring := req.Ring
	idx := -1
	for i, r := range s.cfg.Rings {
		if r == ring {
			idx = i
		}
	}
	if idx < 0 {
		return 0, fail(http.StatusBadRequest, "링 %d 은 설정에 없습니다 (rings: %v)", ring, s.cfg.Rings)
	}
	if idx == 0 {
		return 0, fail(http.StatusBadRequest, "첫 번째 링(%d)은 approve 로 배포됩니다", ring)
	}
	prevRing := s.cfg.Rings[idx-1]

	err = s.updateRollout(automated, func(st *State) error {
		t := st.Tracks[kernel]
		if t == nil {
			return fail(http.StatusNotFound, "%s 커널의 배포 기록이 없습니다", kernel)
		}
		if automated {
			if err := s.autoRolloutProblem(st, kernel); err != nil {
				return err
			}
		}
		version = t.TargetVersion(prevRing)
		if req.ExpectedVersion != nil && *req.ExpectedVersion != version {
			return fail(http.StatusPreconditionFailed, "링 %d 의 목표 버전이 %s 로 바뀌었습니다. 현재 버전을 확인하고 다시 승급하세요", prevRing, model.VersionLabel(version))
		}
		if version == 0 {
			return fail(http.StatusConflict, "링 %d 에 배포된 버전이 없습니다", prevRing)
		}
		if version < 0 {
			job := st.releasedJob(kernel, version)
			if job == nil || !job.Prerelease {
				return fail(http.StatusConflict, "출시 전 배포 작업을 확인하지 못했습니다")
			}
			if err := s.prereleaseApprovalProblem(st, job, req.Prerelease, automated); err != nil {
				return err
			}
		}
		target := t.TargetVersion(ring)
		if automated && target > version {
			return fail(http.StatusConflict, "링 %d 의 현재 목표 버전이 이전 링보다 높아 자동 승급을 보류합니다", ring)
		}
		if target == version {
			return fail(http.StatusConflict, "링 %d 은 이미 v%d 입니다", ring, version)
		}
		if !req.Force {
			setAt := t.TargetSetAt(prevRing)
			var problems []string
			if automated {
				problems = s.autoPromoteProblems(st, kernel, prevRing, version, setAt, ring)
			} else {
				problems = s.promoteProblems(st, kernel, prevRing, version, setAt, ring)
			}
			if len(problems) > 0 {
				return fail(http.StatusConflict, "promote 를 막았습니다:\n  - %s\n(확인 후에도 진행하려면 --force)", strings.Join(problems, "\n  - "))
			}
		}
		setRingTarget(t, ring, version, time.Now())
		return nil
	})
	if err != nil {
		return 0, err
	}
	s.audit(who, "promote kernel=%s v%d 링 %d → 링 %d force=%v", kernel, version, prevRing, ring, req.Force)
	return version, nil
}

// POST /api/kernels/{kernel}/rollback — 모든 링을 지정한 버전으로 되돌림 (0 = 패치 전부 내림)
func (s *Server) handleRollback(w http.ResponseWriter, r *http.Request, who string) {
	kernel := r.PathValue("kernel")
	var req model.RollbackRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	err := s.store.UpdateAtomic(func(st *State) error {
		t := st.Tracks[kernel]
		if t == nil {
			return fail(http.StatusNotFound, "%s 커널의 배포 기록이 없습니다", kernel)
		}
		if req.Version != 0 && st.releasedJob(kernel, req.Version) == nil {
			return fail(http.StatusBadRequest, "v%d 은 배포된 적이 없는 버전입니다", req.Version)
		}
		if req.Version < 0 && !req.Prerelease {
			return fail(http.StatusConflict, "출시 전 롤백은 --prerelease를 명시해야 합니다")
		}
		now := time.Now()
		for _, ring := range s.cfg.Rings {
			setRingTarget(t, ring, req.Version, now)
		}
		// 롤백하면 호스트별 "즉시 업데이트"도 풀어서 모든 호스트가 롤백한 버전을 따르게 합니다.
		for _, h := range st.Hosts {
			if h.UpdateNowKernel == kernel {
				h.UpdateNowKernel, h.UpdateNowVersion = "", 0
			}
		}
		// 롤백한 패치도 활성 상태라 다음 누적 빌드에 다시 들어갑니다. 사람이 풀 때까지 자동 배포를 멈춥니다.
		setAutoHold(t, fmt.Sprintf("%s 가 v%d 로 롤백", who, req.Version), holdManual, "")
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(who, "롤백 kernel=%s → 모든 링 v%d", kernel, req.Version)
	writeJSON(w, http.StatusOK, map[string]any{"result": "ok", "version": req.Version})
}
