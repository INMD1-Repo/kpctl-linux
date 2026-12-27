// 이 파일: 관리자에게 전체 운영 현황과 감사 기록을 제공합니다.
package controller

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"kpctl/internal/model"
)

const (
	recentStatusJobLimit = 30
	auditTailLineLimit   = 500
)

// GET /api/status — 전체 현황
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request, who string) {
	var body []byte
	validation := s.validationStatus()
	prepared := s.preparedNativeKernels()
	freshness := s.nativeFreshness()
	s.store.View(func(st *State) {
		resp := model.StatusResponse{
			Now: time.Now(), Who: who, Rings: s.cfg.Rings, HostStaleMinutes: s.settings().HostStaleMinutes,
			Auto: s.autoStatus(st), Unpatchable: st.Unpatchable,
			Validation: validation, NativeAutoPin: s.settings().NativeAutoPin,
		}
		for _, t := range st.Tracks {
			resp.Tracks = append(resp.Tracks, t)
		}
		resp.Upstream = st.Upstream
		resp.Builders = st.Builders
		resp.LatestReleased = map[string]int{}
		resp.ReleasedTags = map[string]map[int]string{}
		for _, j := range st.Jobs {
			if j.Status != model.JobReleased || j.Prerelease {
				continue
			}
			if j.Version > resp.LatestReleased[j.Kernel] {
				resp.LatestReleased[j.Kernel] = j.Version
			}
			if j.UpToTag != "" {
				if resp.ReleasedTags[j.Kernel] == nil {
					resp.ReleasedTags[j.Kernel] = map[int]string{}
				}
				resp.ReleasedTags[j.Kernel][j.Version] = j.UpToTag
			}
		}
		sort.Slice(resp.Tracks, func(i, j int) bool { return resp.Tracks[i].Kernel < resp.Tracks[j].Kernel })

		// 최근 작업 30개 (최신이 위)
		for i := len(st.Jobs) - 1; i >= 0 && len(resp.Jobs) < recentStatusJobLimit; i-- {
			resp.Jobs = append(resp.Jobs, st.Jobs[i])
		}

		for _, h := range st.Hosts {
			resp.Hosts = append(resp.Hosts, s.hostSummary(st, h, prepared, freshness))
		}
		sort.Slice(resp.Hosts, func(i, j int) bool { return resp.Hosts[i].Hostname < resp.Hosts[j].Hostname })

		body = mustJSON(resp) // 잠금 안에서 직렬화해야 안전함
	})
	writeRaw(w, http.StatusOK, body)
}

type nativeUpstreamSnapshot struct {
	release   string
	version   string
	abi       string
	checkedAt time.Time
}

type nativeVersionKey struct {
	release string
	version string
}

type nativeHostFreshness struct {
	latest    string
	latestABI string
	state     string
}

// 잠금 밖에서 dpkg 비교를 수행해 상태 직렬화 락 경합과 데이터 레이스를 막습니다.
func (s *Server) nativeFreshness() map[nativeVersionKey]nativeHostFreshness {
	var snaps []nativeUpstreamSnapshot
	hostVersions := map[nativeVersionKey]struct{}{}
	s.store.View(func(st *State) {
		for track, u := range st.Upstream {
			if u == nil {
				continue
			}
			k, ok := model.DistributionTrack(track)
			if !ok || k.BuildBlock() != "" {
				continue
			}
			version, ok := model.NativeTagVersion(k.Distro, k.Release, u.LatestTag)
			if !ok {
				continue
			}
			abi := u.LatestABI
			if !model.NativeReleaseABI(k.Distro, k.Release, abi, version) {
				abi = ""
			}
			snaps = append(snaps, nativeUpstreamSnapshot{release: k.Distro + k.Release, version: version, abi: abi, checkedAt: u.CheckedAt})
		}
		if len(snaps) == 0 {
			return
		}
		for _, h := range st.Hosts {
			if k := h.Status.Distribution; k != nil && h.Status.ManagementBlock() == "" {
				hostVersions[nativeVersionKey{release: k.Distro + k.Release, version: k.Version}] = struct{}{}
			}
		}
	})
	if len(snaps) == 0 || len(hostVersions) == 0 {
		return nil
	}
	sort.Slice(snaps, func(i, j int) bool {
		if snaps[i].release != snaps[j].release {
			return snaps[i].release < snaps[j].release
		}
		if !snaps[i].checkedAt.Equal(snaps[j].checkedAt) {
			return snaps[i].checkedAt.Before(snaps[j].checkedAt)
		}
		return snaps[i].version < snaps[j].version
	})
	latestByRelease := map[string]nativeUpstreamSnapshot{}
	for _, snap := range snaps {
		cur, exists := latestByRelease[snap.release]
		if !exists || snap.checkedAt.After(cur.checkedAt) {
			latestByRelease[snap.release] = snap
			continue
		}
		if snap.checkedAt.Equal(cur.checkedAt) && snap.version != cur.version {
			if order, err := debCompare(snap.version, cur.version); err == nil && order > 0 {
				latestByRelease[snap.release] = snap
			}
		}
	}
	resolved := make(map[nativeVersionKey]nativeHostFreshness, len(hostVersions))
	for vk := range hostVersions {
		latest, ok := latestByRelease[vk.release]
		if !ok {
			continue
		}
		order, err := debCompare(vk.version, latest.version)
		if err != nil {
			continue
		}
		state := "behind"
		if order >= 0 {
			state = "latest"
		}
		resolved[vk] = nativeHostFreshness{latest: latest.version, latestABI: latest.abi, state: state}
	}
	return resolved
}

// 호스트 원본의 토큰 해시를 숨기고 현재 트랙에서 가능한 다음 작업을 계산합니다.
func (s *Server) hostSummary(st *State, host *model.Host, prepared []model.DistributionKernel, freshness map[nativeVersionKey]nativeHostFreshness) *model.Host {
	summary := *host
	summary.TrackKey = host.Status.TrackKey()
	summary.DrainProfile = host.DeviceProfile()
	summary.NativeJumpTrack = nativeJumpTrack(host.Status, prepared)
	summary.TokenHash = "" // 토큰 해시는 내보내지 않음
	if enrollment := st.MOKRequests[host.ID]; enrollment != nil {
		summary.MOKRequest = &model.MOKImportResult{ID: enrollment.Request.ID, KeyID: enrollment.Request.KeyID, Status: "awaiting_agent"}
		if enrollment.Result != nil {
			summary.MOKRequest.Status = enrollment.Result.Status
		}
	}
	summary.Status.SignatureRequired, summary.Status.SecurityWarning = hostSecurityPolicy(summary.Status)
	summary.Status.SecurityWarning = joinSecurityWarnings(summary.Status.SecurityWarning, host.Status.SecurityWarning)
	track := st.Tracks[summary.TrackKey]
	if host.Status.ManagementBlock() != "" {
		eligibility := s.rolloutEligibility(host, nil)
		summary.RolloutEligibility = &eligibility
	} else if pending := s.nativePending(host, track); pending != nil {
		if pending.Status == "blocked_unverified" && summary.NativeJumpTrack != "" {
			target, _ := model.DistributionTrack(summary.NativeJumpTrack)
			pending.Status, pending.Reason = "pending_kernel_jump", fmt.Sprintf("현재 커널의 기준 영수증이 없습니다. 검증된 %s 커널로 점프할 수 있습니다.", target.ABI)
			if host.Status.BootTarget != nil && s.validRebootTarget(host) {
				pending.Status, pending.Reason = "pending_reboot", fmt.Sprintf("%s 커널 준비 완료. 재부팅 승인을 기다립니다.", host.Status.BootTarget.Kernel)
			}
		}
		summary.RolloutEligibility = pending
	} else if track != nil {
		job := st.releasedJob(host.Status.TrackKey(), track.TargetVersion(host.Ring))
		eligibility := s.rolloutEligibility(host, job)
		summary.RolloutEligibility = &eligibility
	}
	if k := host.Status.Distribution; k != nil && host.Status.ManagementBlock() == "" {
		if f, ok := freshness[nativeVersionKey{release: k.Distro + k.Release, version: k.Version}]; ok {
			summary.NativeLatestVersion = f.latest
			summary.NativeLatestABI = f.latestABI
			summary.NativeKernelState = f.state
			if f.state == "latest" && summary.RolloutEligibility != nil && summary.RolloutEligibility.Status == "pending_release" {
				eligibility := *summary.RolloutEligibility
				eligibility.Status = "eligible"
				eligibility.Reason = "실행 커널이 확인된 최신 공식 Debian 릴리스입니다."
				summary.RolloutEligibility = &eligibility
			}
		}
	}

	return &summary
}

// GET /api/audit — 감사 로그 최근 줄 (최신이 아래)
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request, who string) {
	data, err := os.ReadFile(filepath.Join(s.cfg.DataDir, "audit.log"))
	if err != nil && !os.IsNotExist(err) {
		writeErr(w, err)
		return
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) > auditTailLineLimit {
		lines = lines[len(lines)-auditTailLineLimit:]
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(strings.Join(lines, "\n")))
}
