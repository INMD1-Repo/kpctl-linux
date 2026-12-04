// 이 파일: 관리자가 패치를 등록하고 상태와 원문을 확인하거나 빌드를 요청합니다.
package controller

import (
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"kpctl/internal/model"
)

// GET /api/kernels/{kernel}/patches — 커널의 패치 목록
func (s *Server) handleListPatches(w http.ResponseWriter, r *http.Request, who string) {
	kernel := r.PathValue("kernel")
	var body []byte
	s.store.View(func(st *State) {
		out := []*model.Patch{}
		for _, p := range st.Patches {
			if p.Kernel == kernel {
				out = append(out, p)
			}
		}
		body = mustJSON(out)
	})
	writeRaw(w, http.StatusOK, body)
}

// POST /api/kernels/{kernel}/patches — 수동 패치 제출 (kpctl submit)
// 패치를 활성 목록에 넣고 곧바로 새 누적 빌드 작업을 만듭니다.
func (s *Server) handleSubmitPatch(w http.ResponseWriter, r *http.Request, who string) {
	kernel := r.PathValue("kernel")
	if !validKernel(kernel) {
		writeErr(w, fail(http.StatusBadRequest, "커널 이름이 잘못됐습니다: %q", kernel))
		return
	}
	if _, native := model.DistributionTrack(kernel); native {
		writeErr(w, fail(http.StatusBadRequest, "공식 소스의 검토한 변경을 native builder의 collect로 제출하세요"))
		return
	}
	var req model.SubmitPatchRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	if !looksLikePatch(req.Content) {
		writeErr(w, fail(http.StatusBadRequest, "패치 내용이 diff 형식이 아닙니다"))
		return
	}

	var resp model.SubmitPatchResponse
	// 패치 추가 뒤 createJob 이 거부(차단 커널 등)하거나 저장이 실패해도 메모리에
	// 고스트 패치·ID 가 남지 않도록 복제본에서 바꾸고 저장 성공 후에만 교체합니다.
	// 내용 파일은 createJob 이 받아들인 뒤에만 쓰고, 상태 저장이 실패하면 store
	// 잠금 안에서 지웁니다. 잠금 밖에서 지우면 같은 ID 를 받은 동시 요청이 커밋한
	// 파일을 지울 수 있습니다.
	var written string
	err := s.store.UpdateAtomicWithRollback(func(st *State) error {
		id := "p" + leftPad(st.NextPatchID+1)
		st.NextPatchID++
		title := strings.TrimSpace(req.Title)
		if title == "" {
			title = "(제목 없음)"
		}
		st.Patches = append(st.Patches, &model.Patch{
			ID: id, Kernel: kernel, Source: "manual", CVEs: normalizeCVEs(req.CVEs),
			Title: title, State: model.PatchActive, AddedBy: who, AddedAt: time.Now(),
		})
		job, err := s.createJob(st, kernel, who, req.Urgent)
		if err != nil {
			return err
		}
		path := s.patchFile(id)
		if err := os.WriteFile(path, []byte(req.Content), 0o640); err != nil {
			_ = os.Remove(path) // 일부만 쓴 파일
			return err
		}
		written = path
		resp = model.SubmitPatchResponse{PatchID: id, JobID: job.ID, Version: job.Version}
		return nil
	}, func() {
		if written != "" {
			_ = os.Remove(written) // 커밋되지 않은 패치 ID 의 내용 파일 (store 잠금 안)
		}
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(who, "패치 제출 %s kernel=%s urgent=%v → job %d (v%d)", resp.PatchID, kernel, req.Urgent, resp.JobID, resp.Version)
	writeJSON(w, http.StatusOK, resp)
}

// POST /api/kernels/{kernel}/build — 현재 활성 패치로 다시 빌드 (패치 enable/disable 후 사용)
func (s *Server) handleBuild(w http.ResponseWriter, r *http.Request, who string) {
	kernel := r.PathValue("kernel")
	var req model.BuildRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	var job *model.Job
	err := s.store.Update(func(st *State) error {
		var err error
		job, err = s.createJobChannel(st, kernel, who, req.Urgent, req.Prerelease)
		return err
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(who, "빌드 요청 kernel=%s → job %d (v%d)", kernel, job.ID, job.Version)
	writeJSON(w, http.StatusOK, job)
}

// POST /api/patches/{id}/state — 패치를 다시 켜거나(active) 끔(disabled)
// 바꾼 뒤에는 kpctl build 로 새 버전을 만들어야 반영됩니다.
func (s *Server) handlePatchState(w http.ResponseWriter, r *http.Request, who string) {
	id := r.PathValue("id")
	var req model.PatchStateRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	if req.State != model.PatchActive && req.State != model.PatchDisabled {
		writeErr(w, fail(http.StatusBadRequest, "state 는 active 또는 disabled 만 됩니다"))
		return
	}
	err := s.store.Update(func(st *State) error {
		p := st.patch(id)
		if p == nil {
			return fail(http.StatusNotFound, "패치 %s 가 없습니다", id)
		}
		p.State = req.State
		p.Reason = ""
		if req.State == model.PatchDisabled {
			p.Reason = who + " 가 비활성화"
		}
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(who, "패치 %s 상태 → %s", id, req.State)
	writeOK(w)
}

// GET /api/patches/{id}/diff — 패치 본문 (승인 전 검토용)
func (s *Server) handlePatchDiff(w http.ResponseWriter, r *http.Request, who string) {
	id := r.PathValue("id")
	found := false
	s.store.View(func(st *State) { found = st.patch(id) != nil }) // 목록에 있는 ID 만 파일 경로로 씁니다
	if !found {
		writeErr(w, fail(http.StatusNotFound, "패치 %s 가 없습니다", id))
		return
	}
	data, err := os.ReadFile(s.patchFile(id))
	if err != nil {
		writeErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write(data)
}

func leftPad(n int) string {
	s := strconv.Itoa(n)
	for len(s) < 4 {
		s = "0" + s
	}
	return s
}
