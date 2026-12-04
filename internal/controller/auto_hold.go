// 이 파일: 자동 배포 일시 정지와 커널별 보류 해제 조건을 관리합니다.
package controller

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"

	"kpctl/internal/model"
)

// ── API ──

// POST /api/auto — 자동 배포 전체 일시 중지/재개
func (s *Server) handleAutoPause(w http.ResponseWriter, r *http.Request, who string) {
	var req model.AutoPauseRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	err := s.store.UpdateAtomic(func(st *State) error {
		st.AutoPaused = req.Paused
		st.AutoPausedBy = ""
		if req.Paused {
			st.AutoPausedBy = who
		}
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(who, "자동 배포 일시 중지=%v", req.Paused)
	writeOK(w)
}

// POST /api/kernels/{kernel}/auto — 커널 하나의 자동 배포 멈춤/재개
func (s *Server) handleAutoHold(w http.ResponseWriter, r *http.Request, who string) {
	kernel := r.PathValue("kernel")
	var req model.AutoHoldRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	err := s.store.UpdateAtomic(func(st *State) error {
		t := st.Tracks[kernel]
		if t == nil {
			return fail(http.StatusNotFound, "%s 커널의 배포 기록이 없습니다", kernel)
		}
		t.AutoHold, t.AutoHoldKind, t.AutoHoldRef, t.AutoHoldResolved = "", "", "", ""
		t.AutoHoldAt = time.Time{}
		if req.Hold {
			setAutoHold(t, who+" 가 멈춤", holdManual, "")
		}
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(who, "자동 배포 kernel=%s 멈춤=%v", kernel, req.Hold)
	writeOK(w)
}

// holdResolved 는 시스템이 자동으로 건 멈춤의 원인이 사라졌는지 봅니다.
// 관리자가 건 멈춤·롤백·자동 승인 실패처럼 사람이 판단할 멈춤은 false 입니다.
func (s *Server) holdResolved(st *State, kernel string, t *model.Track) (bool, string) {
	u := st.Upstream[kernel]
	if u != nil && (u.Problem != "" || u.Outside != "") {
		return false, ""
	}
	switch t.AutoHoldKind {
	case holdUpstream:
		if u != nil && u.Problem == "" && u.Outside == "" && t.AutoHoldRef != "" && u.ProblemResolvedRef == t.AutoHoldRef {
			if u.ProblemResolution == "admin_exclusion" {
				return true, "관리자 제외로 수집 계속 · CVE 미해결"
			}
			return true, "수집 문제 해결"
		}
	case holdHost:
		h := st.Hosts[t.AutoHoldRef]
		if h != nil && h.Status.TrackKey() == kernel && !model.HWEWithGAName(h.Status) && h.Status.Error == "" &&
			!t.AutoHoldAt.IsZero() && h.LastSeen.After(t.AutoHoldAt) &&
			time.Since(h.LastSeen) < time.Duration(s.settings().HostStaleMinutes)*time.Minute && s.hostFailure(st, kernel, t).reason == "" {
			return true, "호스트 오류 해결"
		}
	case holdBuild:
		id, _ := strconv.Atoi(t.AutoHoldRef)
		if failed := st.job(id); failed != nil && failed.Kernel == kernel && failed.Status == model.JobFailed {
			var latest *model.Job
			for _, j := range st.Jobs {
				if j.Kernel == kernel && j.Prerelease == failed.Prerelease && j.ID > id && (latest == nil || j.ID > latest.ID) {
					latest = j
				}
			}
			if latest != nil && (latest.Status == model.JobBuilt || latest.Status == model.JobReleased) && includesPatches(latest.PatchIDs, failed.PatchIDs) {
				return true, fmt.Sprintf("이후 job %d 빌드 성공", latest.ID)
			}
		}
	}
	return false, ""
}

func includesPatches(have, need []string) bool {
	if len(need) == 0 {
		return false // 원래 빌드 입력을 확인할 수 없음
	}
	for _, id := range need {
		found := false
		for _, got := range have {
			found = found || got == id
		}
		if !found {
			return false
		}
	}
	return true
}

// markResolvedHolds 는 자동으로 건 멈춤의 원인이 사라졌는지 표시만 합니다 (웹에서 오류 대신 "원인 해결됨"으로 보임).
// 멈춤 자체는 풀지 않습니다. 원인이 사라져도 그 사이 만든 모듈이 안전한지는 사람이 확인해야 합니다.
// (예: 적용 실패 호스트가 재부팅으로 오류가 사라져도, 실패한 버전이 다음 링으로 자동 승급되면 안 됨)
func (s *Server) markResolvedHolds() {
	type change struct{ kernel, why string }
	var changed []change
	unchanged := errors.New("자동 멈춤 표시 변경 없음")
	err := s.store.Update(func(st *State) error {
		dirty := false
		for k, t := range st.Tracks {
			why := ""
			if t.AutoHold != "" {
				_, why = s.holdResolved(st, k, t)
			}
			if why != t.AutoHoldResolved {
				dirty = true
				t.AutoHoldResolved = why
				if why != "" {
					changed = append(changed, change{k, why})
				}
			}
		}
		if !dirty {
			return unchanged
		} // Store.Update 는 오류이면 저장하지 않습니다.
		return nil
	})
	if errors.Is(err, unchanged) {
		return
	}
	if err != nil {
		log.Printf("자동 배포 멈춤 원인 확인 저장 실패: %v", err)
		return
	}
	for _, c := range changed {
		s.audit(autoWho, "자동 배포 멈춤 원인 해결 kernel=%s (%s) — 검토 후 자동 재개 필요", c.kernel, c.why)
	}
}
