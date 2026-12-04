// 이 파일: 자동 승인과 링 승급 계획을 세우고 호스트 상태에 따른 보류 사유를 계산합니다.
package controller

import (
	"fmt"
	"sort"
	"time"

	"kpctl/internal/model"
)

// 자동 배포 (설정 auto_rollout.enabled 를 켜야 동작)
//
// 빌드된 작업을 사람 대신 승인하고, 관찰 시간이 지나면 다음 링으로 넘깁니다.
// 실제 배포는 관리자 명령과 같은 approveJob, promoteKernel 을 거칩니다.
//
// 자동으로 승인하지 않는 것:
//   - 수동 제출 패치가 새로 들어간 작업, 새 패치가 없는 재빌드 (사람이 요청한 변경)
//   - 첫 번째 링에 그 커널 호스트가 없을 때 (카나리 없이 배포하지 않음)
//   - 첫 번째 링이 건강하지 않을 때 (promoteProblems 와 같은 검사)
//
// 자동으로 멈추는 경우 (kpctl auto clear 또는 웹에서 풀 때까지):
//   - 패치가 배포된 호스트가 오류를 보고했을 때
//   - 롤백했을 때 (롤백한 패치가 다음 누적 빌드에 다시 들어가므로)
//   - 자동 승인 중 서명에 실패했을 때
//   - 누적 빌드 실패 또는 수집·시험 빌드의 검토가 필요할 때
//
// 자동으로 롤백하지는 않습니다. 멈춘 뒤의 판단은 사람이 합니다.

const autoWho = "auto" // 감사 로그와 승인자에 남는 이름

// autoAction 은 지금 실행할 일 하나입니다. jobID 가 있으면 승인, 없으면 ring 으로 승급입니다.
type autoAction struct {
	kernel string
	jobID  int
	ring   int
}

type autoPlan struct {
	actions []autoAction
	holds   map[string]autoHoldCause // 이번에 새로 멈출 커널 → 원인
	notes   map[string][]string      // 커널 → 진행하지 않는 이유
}

type autoHoldCause struct{ reason, kind, ref string }

const (
	holdUpstream = "upstream_problem"
	holdHost     = "host_error"
	holdBuild    = "build_failed"
	holdManual   = "manual"
)

func setAutoHold(t *model.Track, reason, kind, ref string) {
	t.AutoHold, t.AutoHoldKind, t.AutoHoldRef = reason, kind, ref
	t.AutoHoldAt, t.AutoHoldResolved = time.Now(), ""
}

func upstreamHold(t *model.Track, u *model.Upstream) {
	if u.ProblemKind == model.FailureBusy {
		return
	}
	ref := u.ProblemAt.UTC().Format(time.RFC3339Nano)
	if t.AutoHold == "" || t.AutoHoldKind == holdUpstream && t.AutoHoldRef != ref {
		setAutoHold(t, "수집·빌드 검토 필요: "+u.Problem, holdUpstream, ref)
	}
}

// planAuto 는 상태를 보고 할 일을 정합니다. 상태를 바꾸지 않습니다.
// 반드시 store.View/Update 안에서 불러야 합니다.
func (s *Server) planAuto(st *State) autoPlan {
	plan := autoPlan{holds: map[string]autoHoldCause{}, notes: map[string][]string{}}

	kernels := make([]string, 0, len(st.Tracks))
	for k := range st.Tracks {
		kernels = append(kernels, k)
	}
	sort.Strings(kernels)

	for _, k := range kernels {
		t := st.Tracks[k]
		if t.HasPrerelease() {
			plan.notes[k] = append(plan.notes[k], "출시 전 누적본 배포 중: 자동 승인·승급 보류, 관리자의 명시적 조작 필요")
			continue
		}
		if t.AutoHold != "" {
			plan.notes[k] = append(plan.notes[k], "자동 배포 멈춤: "+t.AutoHold)
			continue
		}
		if u := st.Upstream[k]; u != nil && u.Problem != "" {
			plan.notes[k] = append(plan.notes[k], "수집·빌드 검토 필요: "+u.Problem)
			continue
		}
		if cause := s.hostFailure(st, k, t); cause.reason != "" {
			plan.holds[k] = cause
			plan.notes[k] = append(plan.notes[k], "자동 배포 멈춤: "+cause.reason)
			continue
		}
		if s.planApprove(st, k, t, &plan) {
			continue
		}
		s.planPromote(st, k, t, &plan)
	}
	return plan
}

// hostFailure 는 패치가 배포된 호스트 중 오류를 보고한 호스트가 있으면 그 내용을 돌려줍니다.
func (s *Server) hostFailure(st *State, kernel string, t *model.Track) autoHoldCause {
	var ids []string
	for id, h := range st.Hosts {
		if h.Status.TrackKey() == kernel && !model.HWEWithGAName(h.Status) && h.Status.Error != "" && t.RingVersions[h.Ring] > 0 && s.rolloutEligibility(h, st.releasedJob(kernel, t.RingVersions[h.Ring])).Status == "eligible" {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return autoHoldCause{}
	}
	sort.Strings(ids)
	h := st.Hosts[ids[0]]
	return autoHoldCause{"호스트 오류 — " + h.Hostname + ": " + firstLine(h.Status.Error), holdHost, ids[0]}
}

// planApprove 는 승인할 작업이 있으면 계획에 넣고 true 를 돌려줍니다.
func (s *Server) planApprove(st *State, kernel string, t *model.Track, plan *autoPlan) bool {
	var job *model.Job
	for _, j := range st.Jobs {
		if j.Kernel == kernel && !j.Prerelease && j.Status == model.JobBuilt {
			job = j
		}
	}
	if job == nil {
		return false
	}
	if reason := autoIneligible(st, job); reason != "" {
		plan.notes[kernel] = append(plan.notes[kernel], fmt.Sprintf("작업 %d 은 직접 승인해야 합니다: %s", job.ID, reason))
		return false
	}
	first := s.cfg.Rings[0]
	problems := s.promoteProblems(st, kernel, first, t.RingVersions[first], t.RingSetAt[first], first)
	if len(problems) > 0 {
		for _, p := range problems {
			plan.notes[kernel] = append(plan.notes[kernel], fmt.Sprintf("작업 %d 승인 대기: %s", job.ID, p))
		}
		return false
	}
	plan.actions = append(plan.actions, autoAction{kernel: kernel, jobID: job.ID})
	return true
}

// autoIneligible 은 사람이 승인해야 하는 작업이면 이유를 돌려줍니다.
func autoIneligible(st *State, j *model.Job) string {
	if j.Prerelease {
		return "출시 전 작업은 명시적 승인과 VM 시험 필요"
	}
	if len(j.NewPatchIDs) == 0 {
		return "새 패치가 없는 재빌드"
	}
	for _, id := range j.NewPatchIDs {
		p := st.patch(id)
		if p != nil && p.Source == "debian" {
			return "배포판 Git 릴리스 간 변경 범위와 서명 출처 확인 필요"
		}
		if p == nil || p.Source != "ubuntu" {
			return "수동 제출 패치 포함 (" + id + ")"
		}
	}
	return ""
}

// planPromote 는 다음 링으로 넘길 수 있으면 계획에 넣습니다. 한 번에 한 링만 넘깁니다.
func (s *Server) planPromote(st *State, kernel string, t *model.Track, plan *autoPlan) {
	for i := 1; i < len(s.cfg.Rings); i++ {
		prev, ring := s.cfg.Rings[i-1], s.cfg.Rings[i]
		version := t.RingVersions[prev]
		if version == 0 {
			return
		}
		if t.RingVersions[ring] >= version {
			continue
		}
		problems := s.autoPromoteProblems(st, kernel, prev, version, t.RingSetAt[prev], ring)
		if len(problems) > 0 {
			for _, p := range problems {
				plan.notes[kernel] = append(plan.notes[kernel], fmt.Sprintf("링 %d 승급 대기: %s", ring, p))
			}
			return
		}
		plan.actions = append(plan.actions, autoAction{kernel: kernel, ring: ring})
		return
	}
}

func (s *Server) autoPromoteProblems(st *State, kernel string, prevRing, version int, prevSetAt time.Time, ring int) []string {
	set := s.settings()
	if set.AutoApproveOnly {
		return []string{"승급은 직접 해야 합니다 (approve_only)"}
	}
	problems := s.promoteProblems(st, kernel, prevRing, version, prevSetAt, ring)
	// 링별 최소 관찰 시간보다 자동 배포의 관찰 시간이 길면 그만큼 더 기다립니다.
	need := time.Duration(set.AutoSoakMinutes) * time.Minute
	if since := time.Since(prevSetAt); since < need && set.MinSoakMinutes[ring] < set.AutoSoakMinutes {
		problems = append(problems, fmt.Sprintf("링 %d 관찰 시간 부족: %s 지남 / 최소 %s", prevRing, since.Round(time.Minute), need))
	}
	return problems
}

// autoStatus 는 /api/status 에 넣을 자동 배포 현황입니다. store.View 안에서 부릅니다.
func (s *Server) autoStatus(st *State) *model.AutoStatus {
	a := s.settings()
	out := &model.AutoStatus{
		Enabled: a.AutoEnabled, ApproveOnly: a.AutoApproveOnly, SoakMinutes: a.AutoSoakMinutes,
		Paused: st.AutoPaused, PausedBy: st.AutoPausedBy,
	}
	if a.AutoEnabled {
		out.Notes = s.planAuto(st).notes
	}
	return out
}
