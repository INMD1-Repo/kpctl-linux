// 이 파일: 빌더가 수집한 패치를 검증하고 누적 작업과 패치 본문을 함께 저장합니다.
package controller

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"kpctl/internal/model"
)

// POST /api/builder/kernels/{kernel}/discovered — 빌드 서버가 Ubuntu git 에서 찾은 CVE 패치 등록
// 새 패치가 하나라도 있으면 누적 빌드 작업을 자동으로 만듭니다.
func (s *Server) handleDiscovered(w http.ResponseWriter, r *http.Request) {
	kernel := r.PathValue("kernel")
	if !validKernel(kernel) {
		writeErr(w, fail(http.StatusBadRequest, "커널 이름이 잘못됐습니다: %q", kernel))
		return
	}
	if reason := model.KernelBuildBlock(kernel); reason != "" {
		writeErr(w, fail(http.StatusConflict, "%s", reason))
		return
	}
	var req model.DiscoveredRequest
	if !decodeRequest(w, r, &req) {
		return
	}

	for _, patch := range req.Patches {
		if patch.Debian != nil {
			if err := s.checkDebianPolicy(r.Context(), kernel, patch, req.Prerelease); err != nil {
				writeErr(w, err)
				return
			}
		}
	}
	resp, ignoredReview, err := s.storeDiscovered(kernel, req)
	if err != nil {
		writeErr(w, err)
		return
	}
	if ignoredReview > 0 {
		s.audit("builder", "패키징 Git 수집 kernel=%s: 원인 검토가 필요한 시험 빌드 %d건은 '불가'로 기록하지 않음", kernel, ignoredReview)
	}
	if resp.AddedPatches > 0 {
		s.audit("builder", "패키징 Git 수집 kernel=%s: 패치 %d건 추가, 라이브패치 불가 %d건, job %d",
			kernel, resp.AddedPatches, 0, resp.JobID)
	}
	writeJSON(w, http.StatusOK, resp)
}

// 하나의 수집 보고에서 패치들이 공유하는 커널, 기준 시각과 중복·부모 판정 자료입니다.
type discoveryBatch struct {
	kernel       string
	report       *model.DiscoveredRequest
	native       bool
	known        map[string]bool
	latestByPath map[string]string
	activeIDs    []string
	collectedAt  time.Time
}

type pendingPatch struct{ id, content string }

// 복제 상태에서 작업 생성이 끝난 뒤 본문을 씁니다. 저장 실패 시 같은 잠금 안에서 쓴 파일을 정리합니다.
func (s *Server) storeDiscovered(kernel string, req model.DiscoveredRequest) (model.DiscoveredResponse, int, error) {
	var resp model.DiscoveredResponse
	var ignoredReview int
	_, native := model.DistributionTrack(kernel)
	var pending []pendingPatch
	var written []string
	err := s.store.UpdateAtomicWithRollback(func(st *State) error {
		known := map[string]bool{}
		commits := st.knownCommits(kernel)
		if req.Prerelease {
			commits = st.knownPrereleaseCommits(kernel)
		}
		for _, c := range commits {
			known[c] = true
		}
		now := time.Now()

		latestByPath, activeIDs, err := s.discoveredParents(st, kernel, native, req)
		if err != nil {
			return err
		}
		batch := discoveryBatch{
			kernel: kernel, report: &req, native: native, known: known,
			latestByPath: latestByPath, activeIDs: activeIDs, collectedAt: now,
		}
		for _, dp := range req.Patches {
			patch, identity, err := s.discoveredPatch(st, batch, dp)
			if err != nil {
				return err
			}
			if patch == nil {
				continue
			}
			pending = append(pending, pendingPatch{id: patch.ID, content: dp.Content})
			st.NextPatchID++
			st.Patches = append(st.Patches, patch)
			known[identity] = true
			resp.AddedPatches++
		}

		for _, u := range req.Unpatchable {
			if u.Commit == "" || known[u.Commit] {
				continue
			}
			// 예전 빌더의 명시적 도구 제약도 새 영구 판정으로 받지 않습니다.
			ignoredReview++
		}

		if ignoredReview > 0 {
			u := st.upstream(kernel)
			u.Problem = fmt.Sprintf("시험 빌드 %d건의 실패 원인 검토 필요 — 라이브패치 불가로 확정하지 않았습니다", ignoredReview)
			u.ProblemAt = now
			u.ProblemKind, u.ProblemResolvedRef = "", ""
			u.ProblemFailure, u.ProblemResolution = nil, ""
			upstreamHold(st.track(kernel), u)
		}
		if !model.IsNativeTrack(kernel) && !req.Prerelease && ignoredReview == 0 && req.LatestTag != "" && validTag(req.LatestTag) {
			st.upstream(kernel).CollectedTag = req.LatestTag
		}
		if resp.AddedPatches > 0 {
			job, err := s.createJobChannel(st, kernel, "builder", false, req.Prerelease)
			if err != nil {
				return err
			}
			resp.JobID = job.ID
		}
		var writeErr error
		written, writeErr = s.writeDiscoveredPatches(pending)
		return writeErr
	}, func() {
		for _, path := range written {
			_ = os.Remove(path) // 커밋되지 않은 패치 ID 의 내용 파일 (store 잠금 안)
		}
	})
	return resp, ignoredReview, err
}

// 각 파일을 마지막으로 바꾼 후보를 찾아 새 패치의 부모를 검증할 때 사용합니다.
func (s *Server) discoveredParents(st *State, kernel string, native bool, req model.DiscoveredRequest) (map[string]string, []string, error) {
	latest := map[string]string{}
	var activeIDs []string
	if !native {
		return latest, activeIDs, nil
	}
	if len(req.Patches) != 1 || len(req.Unpatchable) != 0 {
		return nil, nil, fail(http.StatusBadRequest, "submit one reviewed native candidate")
	}
	incoming, err := candidatePaths([]byte(req.Patches[0].Content))
	if err != nil {
		return nil, nil, fail(http.StatusBadRequest, "%v", err)
	}
	active := st.activePatches(kernel)
	if req.Prerelease {
		active = st.activePrereleasePatches(kernel)
	}
	for _, p := range active {
		activeIDs = append(activeIDs, p.CandidateID)
		body, err := os.ReadFile(s.patchFile(p.ID))
		if err != nil {
			return nil, nil, err
		}
		paths, err := verifiedCandidatePaths(p, body)
		if err != nil {
			return nil, nil, fail(http.StatusConflict, "%v", err)
		}
		for _, path := range paths {
			// A per-file delta assumes that its parent contains the whole
			// previous release of this file. A commit can change just one hunk.
			if (p.Debian == nil) != (req.Patches[0].Debian == nil) && slices.Contains(incoming, path) {
				return nil, nil, fail(http.StatusConflict, "cannot mix file and commit deltas for %s", path)
			}
			latest[path] = p.CandidateID
		}
	}
	return latest, activeIDs, nil
}

// 중복은 건너뛰고 신규 패치는 본문을 쓰기 전에 채널별 증거와 부모를 확인합니다.
func (s *Server) discoveredPatch(st *State, batch discoveryBatch, candidate model.DiscoveredPatch) (*model.Patch, string, error) {
	if candidate.Commit == "" || !looksLikePatch(candidate.Content) {
		if batch.native {
			return nil, "", fail(http.StatusBadRequest, "invalid native candidate")
		}
		return nil, "", nil
	}
	source := "ubuntu"
	identity := candidate.Commit
	candidateID := ""
	if k, ok := model.DistributionTrack(batch.kernel); ok {
		if !validNativeSource(k, candidate.FixedRelease, candidate.Commit, candidate.Debian, batch.report.Prerelease) {
			return nil, "", fail(http.StatusBadRequest, "공식 수정 릴리스의 버전·Git·서명 증거가 필요합니다")
		}
		source = k.Distro
		candidateID = fmt.Sprintf("%s/%x", candidate.Commit, sha256.Sum256([]byte(candidate.Content)))
		identity = candidateID
	}
	var paths []string
	if batch.known[identity] || batch.known[candidate.Commit] {
		return nil, "", nil
	}
	cves := normalizeCVEs(candidate.CVEs)
	if batch.native {
		var err error
		paths, err = s.verifyDiscoveredCandidate(st, batch, candidate, candidateID, cves)
		if err != nil {
			return nil, "", err
		}
	}
	id := "p" + leftPad(st.NextPatchID+1)
	return &model.Patch{
		ID: id, Debian: candidate.Debian, Paths: paths, ParentCandidate: candidate.ParentCandidate, Kernel: batch.kernel, Source: source, Commit: candidate.Commit, CandidateID: candidateID, FixedRelease: candidate.FixedRelease,
		Prerelease: batch.report.Prerelease,
		CVEs:       cves, Title: candidate.Title, State: model.PatchActive,
		AddedBy: "builder", AddedAt: batch.collectedAt,
	}, identity, nil
}

// 자동 승인 핀을 기록한 경우에도 빌드 때 사용한 후보 정보와 재검토한 핀이 일치해야 합니다.
func (s *Server) verifyDiscoveredCandidate(st *State, batch discoveryBatch, candidate model.DiscoveredPatch, candidateID string, cves []string) ([]string, error) {
	if batch.report.ExpectedActive == nil || !slices.Equal(batch.report.ExpectedActive, batch.activeIDs) {
		return nil, fail(http.StatusConflict, "active candidates changed; repeat collect")
	}
	paths, err := candidatePaths([]byte(candidate.Content))
	if err != nil {
		return nil, fail(http.StatusBadRequest, "%v", err)
	}
	if err = checkNativeParents(batch.latestByPath, batch.activeIDs, paths, candidate.ParentCandidate, candidate.Debian); err != nil {
		return nil, fail(http.StatusConflict, "%v", err)
	}
	if candidate.Debian != nil {
		return paths, s.verifyDebianCommit(st, batch, candidate, candidateID, paths, cves)
	}
	if batch.report.AutoPin {
		if !s.settings().NativeAutoPin {
			return nil, fail(http.StatusForbidden, "네이티브 자동 승인 핀 등록이 비활성화되어 있습니다")
		}
		if batch.report.ReviewedBase == nil {
			return nil, fail(http.StatusBadRequest, "자동 승인 핀 등록에는 기준 영수증(reviewed_base)이 필요합니다")
		}
		_, sum, _ := strings.Cut(candidateID, "/")
		if err := s.installAutoCandidatePins(*batch.report.ReviewedBase, *candidate.FixedRelease, paths, cves, candidate.ParentCandidate, candidate.Title, sum); err != nil {
			return nil, err
		}
	}
	if batch.report.ReviewedBase != nil {
		k, _ := model.DistributionTrack(batch.kernel)
		pending, err := s.reviewedCandidates(st, k)
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(pending, func(item model.ReviewedCandidate) bool {
			p := item.Pin
			return p.CandidateID == candidateID && p.Base == *batch.report.ReviewedBase && p.Fixed == *candidate.FixedRelease &&
				p.Parent == candidate.ParentCandidate && slices.Equal(p.Paths, paths) && slices.Equal(p.CVEs, cves) &&
				(p.Title == "" || p.Title == candidate.Title)
		}) {
			return nil, fail(http.StatusConflict, "candidate review changed during trial: %s", candidateID)
		}
	}
	return paths, nil
}

// 실패한 파일은 즉시 지우고 먼저 쓴 경로를 반환해 저장소 잠금 안에서 되돌릴 수 있게 합니다.
func (s *Server) writeDiscoveredPatches(patches []pendingPatch) ([]string, error) {
	var written []string
	for _, patch := range patches {
		path := s.patchFile(patch.id)
		if err := os.WriteFile(path, []byte(patch.content), 0o640); err != nil {
			_ = os.Remove(path)
			return written, err
		}
		written = append(written, path)
	}
	return written, nil
}
