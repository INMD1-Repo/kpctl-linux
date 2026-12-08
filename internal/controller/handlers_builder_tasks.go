// 이 파일: 빌더의 능력과 커널에 맞는 작업을 배정하고 만료된 작업을 대기열로 돌려놓습니다.
package controller

import (
	"fmt"
	"net/http"
	"os"
	"sort"
	"time"

	"kpctl/internal/model"
)

// POST /api/builder/next — 빌드할 작업 하나를 가져감 (없으면 204)
func (s *Server) handleBuilderNext(w http.ResponseWriter, r *http.Request) {
	var req model.NextJobRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}

	if reason := model.KernelBuildBlock(req.NativeTrack); reason != "" {
		writeErr(w, fail(http.StatusConflict, "%s", reason))
		return
	}

	var task *model.BuildTask
	err := s.store.Update(func(st *State) error {
		if req.Builder != "" {
			s.recordBuilder(st, req, r.RemoteAddr).LastPolledAt = time.Now()
		}
		s.requeueExpiredBuilds(st)
		var err error
		if job := nextQueuedJob(st, req); job != nil {
			task, err = s.startBuildTask(st, job, req.Builder)
		} else {
			task, err = s.nextCollectionTask(st, req)
		}
		return err
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	if task == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, http.StatusOK, task)
}

// 하트비트와 시작 시각 중 최근 시각부터 응답이 끊긴 작업만 재배정합니다.
func (s *Server) requeueExpiredBuilds(st *State) {
	timeout := time.Duration(s.settings().JobTimeoutMinutes) * time.Minute
	for _, job := range st.Jobs {
		lastSeen := job.StartedAt
		if job.HeartbeatAt.After(lastSeen) {
			lastSeen = job.HeartbeatAt
		}
		if job.Status == model.JobRunning && time.Since(lastSeen) > timeout {
			job.Status = model.JobQueued
			job.Error = fmt.Sprintf("%s 에서 %s 넘게 응답이 없어 다시 대기열로", job.Builder, timeout)
		}
	}
}

// 검토된 후보, 자동 수집, 관리자가 요청한 수집·삭제 순으로 빈 빌더를 사용합니다.
func (s *Server) nextCollectionTask(st *State, req model.NextJobRequest) (*model.BuildTask, error) {
	if req.CanCollectReviewed {
		if k, ok := model.DistributionTrack(req.NativeTrack); ok {
			candidates, err := s.reviewedCandidates(st, k)
			if err != nil {
				return nil, err
			}
			if len(candidates) > 0 {
				return &model.BuildTask{ReviewedCandidates: candidates}, nil
			}
		}
	}
	if s.claimAutoDiscovery(st, req) {
		return &model.BuildTask{AutoDiscover: true}, nil
	}
	if s.claimNativeUpstreamCheck(st, req) {
		return &model.BuildTask{CheckUpstream: true}, nil
	}
	// 빌드할 작업이 없으면, 관리자가 바로 수집을 요청한 커널을 넘김
	var refresh []string
	for kernel, u := range st.Upstream {
		if req.CanRefresh && !u.RefreshRequestedAt.IsZero() && builderCanBuild(req, kernel) {
			refresh = append(refresh, kernel)
			u.RefreshRequestedAt, u.RefreshTakenBy, u.RefreshTakenAt = time.Time{}, req.Builder, time.Now()
		}
	}
	// 범위 밖 커널의 빌드 서버 자료 삭제 요청
	var purge []string
	for kernel, u := range st.Upstream {
		if req.CanPurge && !u.PurgeRequestedAt.IsZero() && builderCanBuild(req, kernel) {
			purge = append(purge, kernel)
			u.PurgeRequestedAt, u.PurgeTakenBy = time.Time{}, req.Builder
		}
	}
	if len(refresh) > 0 || len(purge) > 0 {
		sort.Strings(refresh)
		sort.Strings(purge)
		return &model.BuildTask{Refresh: refresh, Purge: purge}, nil
	}
	return nil, nil
}

const nativeDiscoveryInterval = 30 * time.Minute

// 자동 수집 주기가 지났거나 관리자가 갱신을 요청했을 때에만 수집 시각을 기록합니다.
func (s *Server) claimAutoDiscovery(st *State, req model.NextJobRequest) bool {
	if !req.CanAutoDiscover || !s.settings().NativeAutoPin {
		return false
	}
	kernel, ok := model.DistributionTrack(req.NativeTrack)
	if !ok || kernel.BuildBlock() != "" {
		return false
	}
	if _, ok := s.hasValidBaseProof(req.NativeTrack); !ok {
		return false
	}
	upstream := st.upstream(req.NativeTrack)
	if !upstream.AutoDiscoverAt.IsZero() && time.Since(upstream.AutoDiscoverAt) < nativeDiscoveryInterval && upstream.RefreshRequestedAt.IsZero() {
		return false
	}
	now := time.Now()
	upstream.AutoDiscoverAt = now
	if !upstream.RefreshRequestedAt.IsZero() {
		upstream.RefreshRequestedAt, upstream.RefreshTakenBy, upstream.RefreshTakenAt = time.Time{}, req.Builder, now
	}
	return true
}

// 자동 핀이 꺼졌거나 기준 영수증이 없는 네이티브 트랙의 최신 공식 태그 확인 주기를 관리합니다.
func (s *Server) claimNativeUpstreamCheck(st *State, req model.NextJobRequest) bool {
	if !req.CanCheckUpstream {
		return false
	}
	kernel, ok := model.DistributionTrack(req.NativeTrack)
	if !ok || kernel.BuildBlock() != "" {
		return false
	}
	if s.settings().NativeAutoPin {
		if _, hasBase := s.hasValidBaseProof(req.NativeTrack); hasBase {
			return false
		}
	}
	upstream := st.upstream(req.NativeTrack)
	last := upstream.UpstreamCheckAt
	if upstream.CheckedAt.After(last) {
		last = upstream.CheckedAt
	}
	if !last.IsZero() && time.Since(last) < nativeDiscoveryInterval {
		return false
	}
	upstream.UpstreamCheckAt = time.Now()
	return true
}

// 패치 본문과 해시를 확인한 뒤에만 작업을 실행 중으로 바꿉니다.
func (s *Server) startBuildTask(st *State, job *model.Job, builder string) (*model.BuildTask, error) {
	task := &model.BuildTask{KernelInfo: buildKernelInfo(st, job.Kernel)}
	for _, patchID := range job.PatchIDs {
		content, err := os.ReadFile(s.patchFile(patchID))
		if err != nil {
			return nil, fmt.Errorf("패치 파일 %s 읽기 실패: %w", patchID, err)
		}
		if _, native := model.DistributionTrack(job.Kernel); native {
			if _, err := verifiedCandidatePaths(st.patch(patchID), content); err != nil {
				return nil, fail(http.StatusConflict, "%v", err)
			}
		}
		patch := model.NewTaskPatch(patchID, content)
		if err := patch.Validate(); err != nil {
			return nil, err
		}
		task.Patches = append(task.Patches, patch)
	}

	if err := os.Remove(s.liveLogFile(job.ID)); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	job.Status = model.JobRunning
	job.Builder = builder
	job.StartedAt = time.Now()
	job.HeartbeatAt = job.StartedAt
	job.Error = ""
	task.Job = *job
	return task, nil
}

// 같은 ABI를 보고한 GA 호스트 중 가장 최근의 유효한 보고를 작업에 고정합니다.
// 서명이 없는 예전 에이전트·HWE 호스트는 기존 빌더의 입력 선택을 유지합니다.
func buildKernelInfo(st *State, kernel string) *model.BuildKernelInfo {
	var selected *model.Host
	var info *model.BuildKernelInfo
	for _, h := range st.Hosts {
		if h.Status.Kernel != kernel {
			continue
		}
		version := model.SignatureVersion(h.Status.KernelSignature)
		candidate := &model.BuildKernelInfo{
			Kernel: kernel, Signature: h.Status.KernelSignature,
			PackageVersion: version, BaseTag: "Ubuntu-" + version,
		}
		if candidate.Validate(kernel) != nil {
			continue
		}
		if selected == nil || h.LastSeen.After(selected.LastSeen) || h.LastSeen.Equal(selected.LastSeen) && h.ID < selected.ID {
			selected, info = h, candidate
		}
	}
	return info
}
