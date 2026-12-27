// 이 파일: 호스트가 받을 패치 목표와 다음 링에 승급할 수 있는지 판단합니다.
package controller

import (
	"fmt"
	"time"

	"kpctl/internal/model"
)

// desired 는 "이 호스트에는 지금 어떤 패치 버전이 올라가 있어야 하나"를 계산합니다.
//
//	호스트의 커널 → 그 커널의 Track → 호스트가 속한 링의 버전 → 해당 버전의 배포 작업
//
// 버전이 0 이면 에이전트는 우리 패치를 모두 내립니다.
// 반드시 store.View/Update 안에서 불러야 합니다.
func (s *Server) desired(st *State, h *model.Host) model.DesiredPatch {
	// 트랙의 모듈은 GA 커널용이므로 이름만 같은 HWE 커널 호스트에는 주지 않습니다.
	if reason := h.Status.ManagementBlock(); reason != "" {
		return model.DesiredPatch{Blocked: true, Warning: reason, Track: h.Status.TrackKey()}
	}
	if model.HWEWithGAName(h.Status) {
		return model.DesiredPatch{}
	}
	t := st.Tracks[h.Status.TrackKey()]
	if pending := s.nativePending(h, t); pending != nil {
		return model.DesiredPatch{Blocked: true, Warning: pending.Reason, Track: h.Status.TrackKey()}
	}
	if t == nil {
		return model.DesiredPatch{}
	}
	v := t.TargetVersion(h.Ring)
	// 관리자가 이 호스트만 "즉시 업데이트" 했으면 링보다 앞선 버전을 줍니다 (같은 커널일 때만)
	if v >= 0 && h.UpdateNowKernel == h.Status.TrackKey() && h.UpdateNowVersion > v {
		v = h.UpdateNowVersion
	}
	if v == 0 {
		return model.DesiredPatch{Track: h.Status.TrackKey()}
	}
	j := st.releasedJob(h.Status.TrackKey(), v)
	if j == nil {
		return model.DesiredPatch{}
	}
	eligibility := s.rolloutEligibility(h, j)
	if eligibility.Status != "eligible" {
		blocked := model.DesiredPatch{Blocked: true, Warning: eligibility.Reason}
		// blocked를 모르는 이전 에이전트도 현재 보호를 v0로 내리지 않게 합니다.
		if current := st.releasedJob(h.Status.TrackKey(), h.Status.Version); h.Status.Version != 0 && current != nil {
			blocked.Version, blocked.ModuleName = current.Version, current.ModuleName
			if !reportedSigningStatus(h.Status) {
				blocked.SHA256 = current.SHA256
				blocked.URL = fmt.Sprintf("/artifacts/%s/%s.ko", current.Kernel, current.ModuleName)
			}
		}
		return blocked
	}
	url := fmt.Sprintf("/artifacts/%s/%s.ko", j.Kernel, j.ModuleName)
	sum := j.SHA256
	if artifact, ok := j.SigningArtifacts[eligibility.KeyID]; ok {
		sum = artifact.SHA256
		if eligibility.KeyID != j.ActiveSigningKey {
			url += "?key=" + eligibility.KeyID
		}
	}
	return model.DesiredPatch{
		Track:      j.Kernel,
		Warning:    eligibility.Warning,
		Version:    j.Version,
		ModuleName: j.ModuleName,
		URL:        url,
		SHA256:     sum,
	}
}

func hostTransitioning(h *model.Host) bool {
	for _, lp := range h.Status.Loaded {
		if lp.Transition {
			return true
		}
	}
	return false
}

func hostPatchApplied(h *model.Host, name string) bool {
	for _, lp := range h.Status.Loaded {
		if lp.Name == name && lp.Enabled && !lp.Transition {
			return true
		}
	}
	return false
}

func (s *Server) hostStale(h *model.Host) bool {
	return time.Since(h.LastSeen) > time.Duration(s.settings().HostStaleMinutes)*time.Minute
}

// promoteProblems 는 다음 링으로 넘기기 전에 이전 링이 건강한지 검사합니다.
// 문제가 하나라도 있으면 promote 를 막습니다 (kpctl promote --force 로 무시 가능).
//
// 검사 항목을 추가하고 싶으면 이 함수에 넣으세요.
func (s *Server) promoteProblems(st *State, kernel string, prevRing, version int, prevSetAt time.Time, ring int) []string {
	var problems []string

	// 1) 최소 관찰 시간
	if soak := s.settings().MinSoakMinutes[ring]; soak > 0 {
		need := time.Duration(soak) * time.Minute
		if since := time.Since(prevSetAt); since < need {
			problems = append(problems, fmt.Sprintf("링 %d 관찰 시간 부족: %s 지남 / 최소 %s",
				prevRing, since.Round(time.Minute), need))
		}
	}

	// 2) 이전 링 호스트 상태
	job := st.releasedJob(kernel, version)
	count, excluded := 0, 0
	for _, h := range st.Hosts {
		if h.Ring != prevRing || h.Status.TrackKey() != kernel || model.HWEWithGAName(h.Status) {
			continue
		}
		if eligibility := s.rolloutEligibility(h, job); eligibility.Status != "eligible" {
			excluded++
			continue
		}
		count++
		switch {
		case s.hostStale(h):
			problems = append(problems, fmt.Sprintf("%s: 연락 끊김 (마지막 보고 %s)", h.Hostname, h.LastSeen.Format(time.RFC3339)))
		case h.Status.Error != "":
			problems = append(problems, fmt.Sprintf("%s: 오류 보고 — %s", h.Hostname, h.Status.Error))
		case h.Status.Version != version:
			problems = append(problems, fmt.Sprintf("%s: 아직 v%d (목표 v%d)", h.Hostname, h.Status.Version, version))
		case hostTransitioning(h):
			problems = append(problems, fmt.Sprintf("%s: 패치 전환(transition)이 끝나지 않음", h.Hostname))
		case version != 0 && (job == nil || !hostPatchApplied(h, job.ModuleName)):
			problems = append(problems, fmt.Sprintf("%s: v%d 모듈의 실제 활성 상태를 확인할 수 없습니다", h.Hostname, version))
		}
	}
	// 같은 링의 신규 승인(예: 서명 사본 복구)은 유지하고, 검증 0대로 다음 링에 넘기지 않습니다.
	if count == 0 && excluded > 0 && prevRing != ring {
		problems = append(problems, fmt.Sprintf("링 %d의 %s 호스트 %d대가 모두 제외되어 적용을 검증하지 못했습니다", prevRing, kernel, excluded))
	}
	if count == 0 && excluded == 0 {
		problems = append(problems, fmt.Sprintf("링 %d 에 %s 커널 호스트가 없어 검증할 수 없습니다", prevRing, kernel))
	}
	return problems
}

// nativePending reports the stage before a ring has a target. A verified base
// can exist before the first build creates a Track. Waiting must preserve any
// installed module, while an explicitly assigned zero still requests rollback.
func (s *Server) nativePending(h *model.Host, t *model.Track) *model.RolloutEligibility {
	k := h.Status.Distribution
	if k == nil {
		return nil
	}
	track := h.Status.TrackKey()
	if t != nil {
		_, assigned := t.RingVersions[h.Ring]
		if assigned || t.TargetVersion(h.Ring) != 0 || h.UpdateNowKernel == track && h.UpdateNowVersion > 0 {
			return nil
		}
	}
	if _, ok := s.hasValidBaseProof(track); !ok {
		return &model.RolloutEligibility{Status: "blocked_unverified", Reason: fmt.Sprintf(
			"%s %s 실행 커널 %s (패키지 %s, GNU build ID %s)에 맞는 기준 영수증이 필요합니다. 같은 릴리스의 전용 빌더에서 이 커널을 준비하려면 컨트롤러에서 kpctl install-builder <빌더 주소> %s 를 실행하세요.",
			model.DistroLabel(k.Distro), k.Release, k.ABI, k.Version, k.BuildID, k.ABI)}
	}
	e := s.rolloutEligibility(h, nil)
	if e.Status == "eligible" {
		e.Status, e.Reason = "pending_release", "실행 커널과 기준 영수증이 일치합니다. 이 링에 배포할 승인 패치를 기다립니다."
	}
	return &e
}

func (s *Server) excludedHosts(kernel string) []model.ExcludedHost {
	var out []model.ExcludedHost
	s.store.View(func(st *State) {
		for _, h := range st.Hosts {
			if h.Status.TrackKey() != kernel {
				continue
			}
			var job *model.Job
			if t := st.Tracks[kernel]; t != nil {
				job = st.releasedJob(kernel, t.TargetVersion(h.Ring))
			}
			e := s.rolloutEligibility(h, job)
			if e.Status != "eligible" {
				out = append(out, model.ExcludedHost{ID: h.ID, Hostname: h.Hostname, Reason: e.Reason})
			}
		}
	})
	return out
}
