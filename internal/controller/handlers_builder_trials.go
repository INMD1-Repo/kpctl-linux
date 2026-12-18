// 이 파일: 빌드 서버의 시험 빌드 결과 보고와 관리 화면의 커널별 빌드 기록 조회를 처리합니다.
package controller

import (
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"kpctl/internal/model"
)

// trialHistoryLimit 은 커널마다 보관하는 시험 빌드 결과 수입니다. 넘치면 오래된 것부터 지웁니다.
const trialHistoryLimit = 100

// trialReport 는 POST /api/builder/kernels/{kernel}/trials 본문입니다. 받은 시각은 컨트롤러가 정합니다.
type trialReport struct {
	model.CommitTrial
	Builder     string   `json:"builder"`
	Title       string   `json:"title"`
	Release     string   `json:"release"`
	Paths       []string `json:"paths"`
	CandidateID string   `json:"candidate_id"`
	Result      string   `json:"result"`
	Error       string   `json:"error"`
	Seconds     float64  `json:"seconds"`
	JobID       int      `json:"job_id"`
}

// clip 은 문자열을 UTF-8 경계에서 최대 n 바이트로 자릅니다.
func clip(s string, n int) string {
	s = strings.ToValidUTF8(strings.TrimSpace(s), "�")
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s + "…"
}

func (req trialReport) record(now time.Time) (model.TrialRecord, error) {
	switch req.Result {
	case model.TrialPassed, model.TrialFailed, model.TrialSkipped, model.TrialReview, model.TrialSummary:
	default:
		return model.TrialRecord{}, fail(http.StatusBadRequest, "잘못된 시험 결과")
	}
	if len(req.Commits) > 13 || len(req.CVEs) > 100 || len(req.Conflicts) > 64 || len(req.Counts) > 32 ||
		len(req.Channel) > 32 || len(req.Stage) > 32 || req.Fix != "" && !commitSHA.MatchString(req.Fix) {
		return model.TrialRecord{}, fail(http.StatusBadRequest, "invalid trial evidence")
	}
	for _, id := range req.Commits {
		if !commitSHA.MatchString(id) {
			return model.TrialRecord{}, fail(http.StatusBadRequest, "invalid trial commit")
		}
	}
	for _, id := range req.Conflicts {
		if !reviewedID.MatchString(id) {
			return model.TrialRecord{}, fail(http.StatusBadRequest, "invalid trial conflict")
		}
	}
	for name, value := range req.Counts {
		if len(name) > 48 || value < 0 {
			return model.TrialRecord{}, fail(http.StatusBadRequest, "invalid trial counts")
		}
	}
	req.Reason = clip(req.Reason, 1000)
	req.CVEs = normalizeCVEs(req.CVEs)
	if strings.TrimSpace(req.Title) == "" {
		return model.TrialRecord{}, fail(http.StatusBadRequest, "title 이 필요합니다")
	}
	if len(req.Paths) > 64 || req.Seconds < 0 || req.JobID < 0 {
		return model.TrialRecord{}, fail(http.StatusBadRequest, "시험 빌드 보고 값이 잘못됐습니다")
	}
	rec := model.TrialRecord{CommitTrial: req.CommitTrial, At: now, Builder: clip(req.Builder, 128), Title: clip(req.Title, 512), Release: clip(req.Release, 128),
		CandidateID: clip(req.CandidateID, 200), Result: req.Result, Seconds: req.Seconds, JobID: req.JobID}
	for _, p := range req.Paths {
		rec.Paths = append(rec.Paths, clip(p, 256))
	}
	if req.Result == model.TrialFailed {
		rec.Error = clip(req.Error, 2000)
	}
	return rec, nil
}

// POST /api/builder/kernels/{kernel}/trials — 빌드 서버가 후보 하나를 시험 빌드한 결과
func (s *Server) handleTrialReport(w http.ResponseWriter, r *http.Request) {
	kernel := r.PathValue("kernel")
	if !validKernel(kernel) {
		writeErr(w, fail(http.StatusBadRequest, "커널 이름이 잘못됐습니다: %q", kernel))
		return
	}
	var req trialReport
	if !decodeRequest(w, r, &req) {
		return
	}
	rec, err := req.record(time.Now())
	if err != nil {
		writeErr(w, err)
		return
	}
	err = s.store.Update(func(st *State) error {
		st.addTrial(kernel, rec)
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w)
}

// addTrial 은 커널의 시험 빌드 기록 끝에 rec 를 붙이고 trialHistoryLimit 개만 남깁니다.
func (st *State) addTrial(kernel string, rec model.TrialRecord) {
	if st.Trials == nil {
		st.Trials = map[string][]model.TrialRecord{}
	}
	list := append(st.Trials[kernel], rec)
	if extra := len(list) - trialHistoryLimit; extra > 0 {
		list = append([]model.TrialRecord(nil), list[extra:]...)
	}
	st.Trials[kernel] = list
}

// GET /api/kernels/{kernel}/trials — 커널의 최근 시험 빌드 기록 (최신 것부터)
func (s *Server) handleListTrials(w http.ResponseWriter, r *http.Request, who string) {
	kernel := r.PathValue("kernel")
	var body []byte
	s.store.View(func(st *State) {
		list := st.Trials[kernel]
		out := make([]model.TrialRecord, 0, len(list))
		for i := len(list) - 1; i >= 0; i-- {
			out = append(out, list[i])
		}
		body = mustJSON(out)
	})
	writeRaw(w, http.StatusOK, body)
}
