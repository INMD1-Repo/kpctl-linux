// 이 파일: 관리자의 커널별 패치 수집과 범위 밖 빌드 자료 삭제 요청을 처리합니다.
package controller

import (
	"fmt"
	"net/http"
	"time"

	"kpctl/internal/model"
)

// POST /api/kernels/{kernel}/refresh — Ubuntu 최신 CVE 수정을 바로 수집해서 빌드하도록 빌드 서버에 요청
// 빌드 서버가 다음 작업 확인(기본 30초) 때 가져가서 수집하고, 새 패치가 있으면 컨트롤러가 빌드 작업을 만듭니다.
// 아직 빌드하지 않은 활성 패치가 있으면 수집을 기다리지 않고 바로 빌드 작업도 만듭니다.
func (s *Server) handleKernelRefresh(w http.ResponseWriter, r *http.Request, who string) {
	kernel := r.PathValue("kernel")
	if k, native := model.DistributionTrack(kernel); native {
		if reason := k.BuildBlock(); reason != "" {
			writeErr(w, fail(http.StatusConflict, "%s", reason))
			return
		}
		if !s.settings().NativeAutoPin {
			writeErr(w, fail(http.StatusBadRequest, "배포판 빌더의 history·changes·collect에서 서명된 수정 릴리스를 선택하세요"))
			return
		}
	}
	if !validKernel(kernel) {
		writeErr(w, fail(http.StatusBadRequest, "커널 이름이 잘못됐습니다: %q", kernel))
		return
	}
	var jobID, version int
	err := s.store.Update(func(st *State) error {
		u := st.upstream(kernel)
		u.RefreshRequestedAt, u.RefreshRequestedBy = time.Now(), who
		if unbuiltPatches(st, kernel) {
			j, err := s.createJob(st, kernel, who, false)
			if err == nil {
				jobID, version = j.ID, j.Version
			}
		}
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	msg := kernel + ": 빌드 서버에 바로 수집·빌드를 요청했습니다. 새 수정이 있으면 빌드 작업이 생깁니다."
	if jobID != 0 {
		msg = fmt.Sprintf("%s: 아직 빌드하지 않은 패치로 빌드 작업 %d (v%d) 을 만들고, 최신 수정 수집도 요청했습니다.", kernel, jobID, version)
		s.audit(who, "빌드 요청 kernel=%s → job %d (v%d) + 수집 요청", kernel, jobID, version)
	} else {
		s.audit(who, "수집·빌드 요청 kernel=%s", kernel)
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": "ok", "message": msg, "job_id": jobID})
}

// POST /api/kernels/{kernel}/purge — 최근 커널 범위 밖 커널의 빌드 서버 자료(캐시·디버그 심볼·시험 기록) 삭제 요청
// 컨트롤러 기록과 호스트의 라이브패치는 그대로 둡니다. 빌드 서버가 다음 작업 확인 때 가져가서 다시 범위를 확인한 뒤 지웁니다.
// body {"cancel": true} 면 아직 가져가지 않은 요청을 취소합니다.
func (s *Server) handleKernelPurge(w http.ResponseWriter, r *http.Request, who string) {
	kernel := r.PathValue("kernel")
	if _, native := model.DistributionTrack(kernel); native {
		writeErr(w, fail(http.StatusBadRequest, "배포판 아카이브 캐시는 해당 빌더에서 관리합니다"))
		return
	}
	if !validKernel(kernel) {
		writeErr(w, fail(http.StatusBadRequest, "커널 이름이 잘못됐습니다: %q", kernel))
		return
	}
	var req struct {
		Cancel bool `json:"cancel"`
	}
	if err := readOptionalJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	err := s.store.Update(func(st *State) error {
		u := st.Upstream[kernel]
		if req.Cancel {
			if u != nil {
				u.PurgeRequestedAt, u.PurgeRequestedBy = time.Time{}, ""
			}
			return nil
		}
		if u == nil || u.Outside == "" {
			return fail(http.StatusConflict, "%s 은 빌드 서버의 최근 커널 범위 안이라 자료를 지울 수 없습니다", kernel)
		}
		u.PurgeRequestedAt, u.PurgeRequestedBy = time.Now(), who
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	if req.Cancel {
		s.audit(who, "빌드 서버 자료 삭제 요청 취소 kernel=%s", kernel)
		writeJSON(w, http.StatusOK, map[string]string{"result": "ok", "message": kernel + ": 빌드 서버 자료 삭제 요청을 취소했습니다."})
		return
	}
	s.audit(who, "빌드 서버 자료 삭제 요청 kernel=%s", kernel)
	writeJSON(w, http.StatusOK, map[string]string{"result": "ok",
		"message": kernel + ": 빌드 서버 자료 삭제를 요청했습니다. 빌드 서버가 다음 작업 확인 때 처리합니다."})
}

// unbuiltPatches 는 마지막 작업(대기·빌드중·승인대기·배포됨) 이후 추가된 활성 패치가 있는지 봅니다.
func unbuiltPatches(st *State, kernel string) bool {
	inJob := map[string]bool{}
	var last *model.Job
	for _, j := range st.Jobs {
		if j.Kernel == kernel && j.Status != model.JobFailed && j.Status != model.JobSuperseded && (last == nil || j.ID > last.ID) {
			last = j
		}
	}
	if last != nil {
		for _, p := range last.PatchIDs {
			inJob[p] = true
		}
	}
	for _, p := range st.activePatches(kernel) {
		if !inJob[p.ID] {
			return true
		}
	}
	return false
}
