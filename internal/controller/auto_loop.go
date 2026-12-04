// 이 파일: 주기적으로 자동 배포 계획을 실행하고 상태 변경 직전에 조건을 재확인합니다.
package controller

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"kpctl/internal/model"
)

// ── 실행 ──

// 자동 배포는 웹 설정에서 켜고 끌 수 있으므로 루프는 항상 돌고, 꺼져 있으면 autoTick 이 바로 돌아갑니다.
func (s *Server) autoLoop(ctx context.Context) {
	set := s.settings()
	log.Printf("자동 배포 확인 루프 (%d초마다, 지금 켜짐=%v, 관찰 %d분, approve_only=%v)",
		s.cfg.AutoRollout.CheckSeconds, set.AutoEnabled, set.AutoSoakMinutes, set.AutoApproveOnly)
	ticker := time.NewTicker(time.Duration(s.cfg.AutoRollout.CheckSeconds) * time.Second)
	defer ticker.Stop()
	for {
		s.auditSigningWarnings(s.signingStatus())
		s.autoTick()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// autoTick 은 한 번 확인하고 할 일을 실행합니다.
func (s *Server) autoTick() {
	s.markResolvedHolds()
	if !s.settings().AutoEnabled {
		return
	}
	var plan autoPlan
	paused := false
	s.store.View(func(st *State) {
		if paused = st.AutoPaused; !paused {
			plan = s.planAuto(st)
		}
	})
	if paused {
		return
	}
	for k, cause := range plan.holds {
		s.autoHold(k, cause)
	}
	for _, a := range plan.actions {
		if !s.autoAllowed(a.kernel) { // 계획을 세운 뒤 관리자가 멈췄을 수 있음
			continue
		}
		if a.jobID != 0 {
			if _, _, _, err := s.approveJobWithPrerelease(a.jobID, autoWho, false, true); err != nil {
				s.autoFailed(a, fmt.Sprintf("작업 %d 자동 승인 실패: %s", a.jobID, firstLine(err.Error())), err)
			}
			continue
		}
		if _, err := s.promoteKernel(a.kernel, autoWho, model.PromoteRequest{Ring: a.ring}, true); err != nil {
			s.autoFailed(a, fmt.Sprintf("링 %d 자동 승급 실패: %s", a.ring, firstLine(err.Error())), err)
		}
	}
}

func (s *Server) autoAllowed(kernel string) bool {
	ok := false
	s.store.View(func(st *State) {
		ok = s.autoRolloutProblem(st, kernel) == nil
	})
	return ok
}

// autoRolloutProblem은 상태 잠금 안에서 자동 배포의 공통 조건을 다시 확인합니다.
func (s *Server) autoRolloutProblem(st *State, kernel string) error {
	t := st.Tracks[kernel]
	switch {
	case !s.settings().AutoEnabled || st.AutoPaused:
		return fail(http.StatusConflict, "자동 배포가 꺼져 있거나 일시 중지됐습니다")
	case t == nil || t.AutoHold != "" || t.HasPrerelease():
		return fail(http.StatusConflict, "%s 커널의 자동 배포가 보류됐습니다", kernel)
	}
	if u := st.Upstream[kernel]; u != nil && u.Problem != "" {
		return fail(http.StatusConflict, "수집·빌드 검토 필요: %s", u.Problem)
	}
	if cause := s.hostFailure(st, kernel, t); cause.reason != "" {
		return fail(http.StatusConflict, "%s", cause.reason)
	}
	return nil
}

func (s *Server) autoApprovalProblem(st *State, j *model.Job) error {
	if err := s.autoRolloutProblem(st, j.Kernel); err != nil {
		return err
	}
	plan := autoPlan{notes: map[string][]string{}}
	if !s.planApprove(st, j.Kernel, st.Tracks[j.Kernel], &plan) || plan.actions[0].jobID != j.ID {
		return fail(http.StatusConflict, "%s 커널의 자동 승인 대상 또는 카나리 상태가 바뀌었습니다", j.Kernel)
	}
	return nil
}

// 웹 설정과 상태가 자동 승인·승급의 확인부터 디스크 커밋까지 유지되도록 합니다.
func (s *Server) updateRollout(automated bool, update func(*State) error) error {
	if automated {
		s.rolloutSettingsMu.Lock()
		defer s.rolloutSettingsMu.Unlock()
	}
	return s.store.UpdateAtomic(update)
}

// autoFailed 는 실패를 처리합니다. 상태가 그 사이 바뀐 충돌(409)은 다음 확인에 맡기고, 나머지는 멈춥니다.
func (s *Server) autoFailed(a autoAction, reason string, err error) {
	var he *httpError
	if errors.As(err, &he) && he.code == http.StatusConflict {
		log.Printf("자동 배포 %s: %s", a.kernel, reason)
		return
	}
	s.autoHold(a.kernel, autoHoldCause{reason, holdManual, ""})
}

func (s *Server) autoHold(kernel string, cause autoHoldCause) {
	err := s.store.Update(func(st *State) error {
		if t := st.Tracks[kernel]; t != nil {
			if t.AutoHold == "" {
				setAutoHold(t, cause.reason, cause.kind, cause.ref)
			}
		}
		return nil
	})
	if err != nil {
		log.Printf("자동 배포 멈춤 저장 실패: %v", err)
	}
	s.audit(autoWho, "자동 배포 멈춤 kernel=%s: %s", kernel, cause.reason)
}
