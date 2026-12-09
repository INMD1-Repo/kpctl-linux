// 이 파일: 빌더가 조회하는 커널·커밋 목록과 업스트림 태그·수집 문제 보고를 처리합니다.
package controller

import (
	"fmt"
	"net/http"
	"os"
	"reflect"
	"strings"
	"time"

	"kpctl/internal/model"
)

// GET /api/builder/kernels — 등록된 호스트들이 지금 쓰는 커널 목록
// 빌드 서버가 설정에 kernels 를 적지 않았으면 이 목록에서 자기 시리즈의 커널을 골라 자동 수집합니다.
func (s *Server) handleHostKernels(w http.ResponseWriter, r *http.Request) {
	family := r.URL.Query().Get("family")
	switch family {
	case "", model.KernelFamilyUbuntu, model.KernelFamilyDistribution, "all":
	default:
		writeErr(w, fail(http.StatusBadRequest, "family 는 ubuntu, distribution, all 중 하나여야 합니다"))
		return
	}
	var body []byte
	s.store.View(func(st *State) {
		body = mustJSON(model.HostKernelsResponse{Kernels: st.hostKernels(family)})
	})
	writeRaw(w, http.StatusOK, body)
}

// GET /api/builder/kernels/{kernel}/known — 이미 처리한 Ubuntu 커밋 목록
func (s *Server) handleKnownCommits(w http.ResponseWriter, r *http.Request) {
	kernel := r.PathValue("kernel")
	var body []byte
	var readErr error
	s.store.View(func(st *State) {
		resp := model.KnownCommitsResponse{Commits: st.knownCommits(kernel)}
		active := st.activePatches(kernel)
		if r.URL.Query().Get("prerelease") == "true" {
			resp.Commits = st.knownPrereleaseCommits(kernel)
			active = st.activePrereleasePatches(kernel)
		}
		for _, p := range active {
			content, err := os.ReadFile(s.patchFile(p.ID))
			if err != nil {
				readErr = fmt.Errorf("선행 패치 %s 읽기 실패: %w", p.ID, err)
				return
			}
			resp.ActivePatches = append(resp.ActivePatches, model.DiscoveredPatch{CandidateID: p.CandidateID, ParentCandidate: p.ParentCandidate, FixedRelease: p.FixedRelease, Commit: p.Commit, CVEs: p.CVEs, Title: p.Title, Content: string(content)})
		}
		body = mustJSON(resp)
	})
	if readErr != nil {
		writeErr(w, readErr)
		return
	}
	writeRaw(w, http.StatusOK, body)
}

// POST /api/builder/kernels/{kernel}/upstream — 빌드 서버가 확인한 최신 태그와 수집 기준 태그
func (s *Server) handleUpstream(w http.ResponseWriter, r *http.Request) {
	kernel := r.PathValue("kernel")
	if k, native := model.DistributionTrack(kernel); native {
		s.handleNativeUpstream(w, r, kernel, k)
		return
	}
	if !validKernel(kernel) {
		writeErr(w, fail(http.StatusBadRequest, "커널 이름이 잘못됐습니다: %q", kernel))
		return
	}
	var req model.UpstreamReport
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	if err := validateUpstreamReport(&req); err != nil {
		writeErr(w, err)
		return
	}
	err := s.store.Update(func(st *State) error {
		u := st.upstream(kernel)
		u.CheckedAt = time.Now()
		if req.LatestTag != "" {
			u.LatestTag = req.LatestTag
		}
		if req.Outside != nil {
			u.Outside = *req.Outside
		}
		applyUpstreamProblem(st, kernel, u, req)
		if req.Purged != nil {
			u.PurgedAt, u.PurgeResult = time.Now(), *req.Purged
		}
		// 예전 빌드 서버가 미확인 "불가" 보고 뒤 수집 완료 태그를 보내도 진행시키지 않습니다.
		if req.CollectedTag != "" && u.Problem == "" {
			u.CollectedTag = req.CollectedTag
		}
		if req.Problem != nil && *req.Problem != "" && u.Problem != "" {
			upstreamHold(st.track(kernel), u)
		}
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w)
}

// 배포판 트랙은 공식 최신 태그 보고만 허용하며 릴리스 제한보다 입력 검증을 먼저 수행합니다.
func (s *Server) handleNativeUpstream(w http.ResponseWriter, r *http.Request, kernel string, k model.DistributionKernel) {
	var req model.UpstreamReport
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	if req.CollectedTag != "" || req.Problem != nil || req.ProblemKind != "" || req.ProblemFailure != nil ||
		req.Recovered || req.Outside != nil || req.Purged != nil {
		writeErr(w, fail(http.StatusBadRequest, "배포판 패키징 변경에는 공식 서명 패키지의 fixed_release 증거가 필요합니다"))
		return
	}
	if req.LatestTag == "" {
		writeErr(w, fail(http.StatusBadRequest, "배포판 최신 태그가 필요합니다"))
		return
	}
	version, ok := model.NativeTagVersion(k.Distro, k.Release, req.LatestTag)
	if !ok {
		writeErr(w, fail(http.StatusBadRequest, "배포판 최신 태그 형식이 잘못됐습니다: %q", req.LatestTag))
		return
	}
	if req.LatestABI != "" && !model.NativeReleaseABI(k.Distro, k.Release, req.LatestABI, version) {
		writeErr(w, fail(http.StatusBadRequest, "배포판 최신 ABI 형식이 잘못됐습니다: %q", req.LatestABI))
		return
	}
	if reason := k.BuildBlock(); reason != "" {
		writeErr(w, fail(http.StatusConflict, "%s", reason))
		return
	}
	err := s.store.Update(func(st *State) error {
		u := st.upstream(kernel)
		u.LatestTag, u.LatestABI = req.LatestTag, req.LatestABI
		u.CheckedAt = time.Now()
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w)
}

const (
	upstreamTextLimit        = 1000
	upstreamProblemKindLimit = 64
	upstreamFailureCVELimit  = 100
	upstreamProfileLimit     = 1024
	upstreamImageLimit       = 128
	upstreamPurgeResultLimit = 4000
)

// 빌더의 실패 근거와 태그를 저장하기 전에 형식과 크기를 검사합니다.
func validateUpstreamReport(req *model.UpstreamReport) error {
	if req.Problem != nil && len(*req.Problem) > upstreamTextLimit {
		return fail(http.StatusBadRequest, "problem 이 너무 깁니다")
	}
	if len(req.ProblemKind) > upstreamProblemKindLimit {
		return fail(http.StatusBadRequest, "problem_kind 가 너무 깁니다")
	}
	if f := req.ProblemFailure; f != nil {
		if req.Problem == nil || *req.Problem == "" || !commitSHA.MatchString(f.Commit) || len(f.Title) > upstreamTextLimit || len(f.CVEs) > upstreamFailureCVELimit ||
			len(f.Input.Profile) > upstreamProfileLimit || len(f.Input.Image) > upstreamImageLimit || f.Input.BaseTag != "" && !validTag(f.Input.BaseTag) ||
			(f.Input.BuildTool != "kpatch" && f.Input.BuildTool != "klp") {
			return fail(http.StatusBadRequest, "시험 실패 입력이 잘못됐습니다")
		}
		f.CVEs = normalizeCVEs(f.CVEs)
	}
	if req.Outside != nil && len(*req.Outside) > upstreamTextLimit || req.Purged != nil && len(*req.Purged) > upstreamPurgeResultLimit {
		return fail(http.StatusBadRequest, "outside·purged 가 너무 깁니다")
	}
	for _, t := range []string{req.LatestTag, req.CollectedTag} {
		if t != "" && !validTag(t) {
			return fail(http.StatusBadRequest, "태그 이름이 잘못됐습니다: %q", t)
		}
	}
	return nil
}

// 수집 실패의 종류가 바뀌거나 복구된 시점에만 기존 경고와 보류 근거를 갱신합니다.
func applyUpstreamProblem(st *State, kernel string, u *model.Upstream, req model.UpstreamReport) {
	if req.Problem == nil {
		return
	}
	// 종류가 있는 해제는 같은 종류만 지웁니다. 태그 경고는 기존 빌드 문제를 덮지 않습니다.
	clearOther := *req.Problem == "" && req.ProblemKind != "" && req.ProblemKind != u.ProblemKind
	tagOverOther := *req.Problem != "" && req.ProblemKind == "tag_fetch" && u.Problem != "" && u.ProblemKind != "tag_fetch"
	excluded := req.ProblemFailure != nil && st.excludedCommit(kernel, req.ProblemFailure.Commit) != nil
	if clearOther || tagOverOther || excluded {
		return
	}
	if *req.Problem == "" {
		if u.Problem != "" {
			u.ProblemResolvedRef, u.ProblemResolution = "", ""
			if req.Recovered && u.Outside == "" && !u.ProblemAt.IsZero() {
				u.ProblemResolvedRef = u.ProblemAt.UTC().Format(time.RFC3339Nano)
			}
		}
		u.Problem, u.ProblemKind, u.ProblemFailure = "", "", nil
	} else if *req.Problem != u.Problem || req.ProblemKind != u.ProblemKind || !reflect.DeepEqual(req.ProblemFailure, u.ProblemFailure) {
		if u.Problem == "" || req.ProblemKind != u.ProblemKind || !reflect.DeepEqual(req.ProblemFailure, u.ProblemFailure) {
			u.ProblemAt = time.Now()
		}
		u.Problem, u.ProblemKind = *req.Problem, req.ProblemKind
		u.ProblemFailure = req.ProblemFailure
		u.ProblemResolvedRef, u.ProblemResolution = "", ""
	}
}

// validTag 는 Ubuntu 커널 태그 모양인지 봅니다. 예: Ubuntu-6.8.0-90.90
func validTag(t string) bool {
	if len(t) > 100 || !strings.HasPrefix(t, "Ubuntu-") {
		return false
	}
	for _, c := range t {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '.' || c == '-' || c == '_' || c == '~' || c == '+') {
			return false
		}
	}
	return true
}
