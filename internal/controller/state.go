// 이 파일: 컨트롤러 상태의 구조와 커널·패치·호스트 조회 방법을 정의합니다.
package controller

import (
	"sort"
	"time"

	"kpctl/internal/model"
	"kpctl/internal/testvm"
)

// State 는 컨트롤러가 기억하는 모든 것입니다. data_dir/state.json 에 통째로 저장됩니다.
// (호스트 수십~수백 대 규모에서는 JSON 파일 하나로 충분합니다. DB 가 필요 없습니다.)
type State struct {
	SigningCertSHA256 map[string]string              `json:"signing_cert_sha256,omitempty"`
	MOKRequests       map[string]*MOKEnrollment      `json:"mok_requests,omitempty"`
	NextJobID         int                            `json:"next_job_id"`
	NextPatchID       int                            `json:"next_patch_id"`
	NextRebootID      int                            `json:"next_reboot_id"`
	Tracks            map[string]*model.Track        `json:"tracks"`
	Patches           []*model.Patch                 `json:"patches"`
	Jobs              []*model.Job                   `json:"jobs"`
	Hosts             map[string]*model.Host         `json:"hosts"`
	Unpatchable       []*model.Unpatchable           `json:"unpatchable"`
	Upstream          map[string]*model.Upstream     `json:"upstream,omitempty"` // 커널 → Ubuntu 최신 상황
	Builders          map[string]*model.BuilderInfo  `json:"builders,omitempty"` // 빌드 서버 이름 → 마지막 확인
	Trials            map[string][]model.TrialRecord `json:"trials,omitempty"`   // 커널 → 최근 시험 빌드 결과 (오래된 것부터, trialHistoryLimit 개까지)
	TestVMs           map[string]testvm.Instance     `json:"test_vms,omitempty"`

	// 자동 배포 전체 일시 중지 (재시작해도 유지)
	AutoPaused   bool   `json:"auto_paused,omitempty"`
	AutoPausedBy string `json:"auto_paused_by,omitempty"`
}

// ── 조회 도우미 ──

// upstream 은 커널의 Ubuntu 최신 상황을 돌려줍니다. 없으면 새로 만듭니다.
func (st *State) upstream(kernel string) *model.Upstream {
	if st.Upstream == nil {
		st.Upstream = map[string]*model.Upstream{}
	}
	u := st.Upstream[kernel]
	if u == nil {
		u = &model.Upstream{}
		st.Upstream[kernel] = u
	}
	return u
}

// track 은 커널의 Track 을 돌려줍니다. 없으면 새로 만듭니다.
func (st *State) track(kernel string) *model.Track {
	t := st.Tracks[kernel]
	if t == nil {
		t = &model.Track{Kernel: kernel}
		st.Tracks[kernel] = t
	}
	if t.RingVersions == nil {
		t.RingVersions = map[int]int{}
	}
	if t.RingSetAt == nil {
		t.RingSetAt = map[int]time.Time{}
	}
	if t.PrereleaseRingVersions == nil {
		t.PrereleaseRingVersions = map[int]int{}
	}
	if t.PrereleaseRingSetAt == nil {
		t.PrereleaseRingSetAt = map[int]time.Time{}
	}
	return t
}

func (st *State) job(id int) *model.Job {
	for _, j := range st.Jobs {
		if j.ID == id {
			return j
		}
	}
	return nil
}

func (st *State) patch(id string) *model.Patch {
	for _, p := range st.Patches {
		if p.ID == id {
			return p
		}
	}
	return nil
}

// activePatches 는 커널의 활성 패치를 추가된 순서대로 돌려줍니다.
func (st *State) activePatches(kernel string) []*model.Patch {
	var out []*model.Patch
	for _, p := range st.Patches {
		if p.Kernel == kernel && !p.Prerelease && p.State == model.PatchActive {
			out = append(out, p)
		}
	}
	return out
}

// releasedJob 은 커널의 특정 버전으로 배포된 작업을 찾습니다.
func (st *State) releasedJob(kernel string, version int) *model.Job {
	for _, j := range st.Jobs {
		if j.Kernel == kernel && j.Version == version && j.Status == model.JobReleased {
			return j
		}
	}
	return nil
}

// latestReleased 는 커널에서 가장 높은 버전의 배포 작업을 찾습니다.
func (st *State) latestReleased(kernel string) *model.Job {
	var best *model.Job
	for _, j := range st.Jobs {
		if j.Kernel == kernel && !j.Prerelease && j.Status == model.JobReleased && (best == nil || j.Version > best.Version) {
			best = j
		}
	}
	return best
}

// knownCommits는 패치·이전 판정·관리자 제외로 이미 처리한 Ubuntu 커밋 목록입니다.
func (st *State) knownCommits(kernel string) []string {
	var out []string
	for _, p := range st.Patches {
		if p.Kernel == kernel && !p.Prerelease && p.Commit != "" {
			if p.Debian != nil {
				for _, u := range p.Debian.Units {
					out = append(out, u.SHA, u.SHA256)
				}
			}
			if p.CandidateID != "" {
				out = append(out, p.CandidateID)
			} else {
				out = append(out, p.Commit)
			}
		}
	}
	for _, u := range st.Unpatchable {
		if u.Kernel == kernel && u.Commit != "" {
			out = append(out, u.Commit)
		}
	}
	return out
}

func (st *State) excludedCommit(kernel, commit string) *model.Unpatchable {
	for _, u := range st.Unpatchable {
		if u.Kernel == kernel && u.Commit == commit && u.Decision != nil {
			return u
		}
	}
	return nil
}

// hostKernels 는 등록된 호스트들이 지금 쓰는 커널 목록입니다 (커널 이름순).
// uname -r 이 같아도 HWE 커널(예: 22.04 의 6.8)은 GA 커널과 다른 커널이므로 따로 셉니다.
func (st *State) hostKernels(family string) []model.HostKernel {
	type key struct {
		kernel string
		hwe    bool
	}
	byKernel := map[key]*model.HostKernel{}
	for _, h := range st.Hosts {
		k := h.Status.TrackKey()
		if k == "" {
			continue
		}
		if family != "all" && model.IsDistributionKernelKey(k) != (family == model.KernelFamilyDistribution) {
			continue
		}
		kk := key{k, model.IsHWESignature(h.Status.KernelSignature)}
		hk := byKernel[kk]
		if hk == nil {
			hk = &model.HostKernel{Kernel: k}
			byKernel[kk] = hk
		}
		hk.Hosts++
		if hk.Signature == "" {
			hk.Signature = h.Status.KernelSignature
		}
	}
	out := make([]model.HostKernel, 0, len(byKernel))
	for _, hk := range byKernel {
		out = append(out, *hk)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kernel != out[j].Kernel {
			return out[i].Kernel < out[j].Kernel
		}
		return out[i].Signature < out[j].Signature
	})
	return out
}

// deleteHost 는 호스트와 그 호스트 ID 에 묶인 MOK 등록 요청(평문 일회용 비밀번호)을 함께 지웁니다.
func (st *State) deleteHost(id string) {
	delete(st.Hosts, id)
	delete(st.MOKRequests, id)
}
