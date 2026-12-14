// 이 파일: 수집 범위의 새 CVE 커밋을 순서대로 검사하고 검증한 패치를 등록합니다.
package builder

import (
	"fmt"
	"log"
	"strings"

	"kpctl/internal/model"
)

// discoveryRun은 한 커널의 한 번의 수집에서만 공유하는 입력과 시험 진행 상태입니다.
type discoveryRun struct {
	builder            *Builder
	kernel             KernelConfig
	latest             string
	prerelease, force  bool
	feed               cveFeedIndex
	known, inactive    map[string]bool
	decisions          []string
	prerequisites      []model.DiscoveredPatch
	request            model.DiscoveredRequest
	trials, total      int
	environment        string
	environmentChecked bool
	reviewErr          error
	failedCommit       **model.TrialFailure
	diverged           *divergedPlan // 기준과 상한의 이력이 갈라졌을 때만 (discover_diverged.go)
}

// discoverRange는 공식/출시 전 채널의 경로 필터·의존성·시험 실패 정책을 공유합니다.
// lower는 후보 선택 경계이며, 실제 시험 소스 기준은 언제나 원래 k.BaseTag입니다.
// diverged 는 갈라진 이력일 때만 주며, 후보 목록은 같고 호스트 쪽과 같은 내용의 커밋만 실제 반영 여부로 거릅니다.
func (b *Builder) discoverRange(k KernelConfig, lower, latest string, force, prerelease bool, failedCommit **model.TrialFailure, diverged *divergedPlan) (more bool, err error) {
	// 켠 feed를 읽지 못하면 후보 일부도 등록하기 전에 멈춰 검토를 기다립니다.
	feed, err := b.loadCVEFeed()
	if err != nil {
		return false, fmt.Errorf("%w: 커널 CNA CVE feed 검토 필요: %w", errBuildEnv, err)
	}

	commits, err := b.candidateCommits(k, lower, latest)
	if err != nil {
		return false, err
	}
	run := discoveryRun{builder: b, kernel: k, latest: latest, prerelease: prerelease, force: force, feed: feed, failedCommit: failedCommit, diverged: diverged}
	if err := run.loadKnownCommits(commits); err != nil {
		return false, err
	}
	return run.collect(commits)
}

// CNA 피드 사용 여부에 맞춰 대상 경로에서 후보 커밋을 오래된 순서로 읽습니다.
func (b *Builder) candidateCommits(k KernelConfig, lower, latest string) ([]string, error) {
	args := []string{"log", "--reverse", "--format=%H"}
	if b.cfg.CVEFeed == nil || !b.cfg.CVEFeed.Enabled {
		args = append(args, "-E", `--grep=CVE-[0-9]{4}-[0-9]+`)
	}
	args = append(args, lower+".."+latest, "--")
	args = append(args, k.paths()...)
	out, err := git(k.GitDir, args...)
	if err != nil {
		return nil, err
	}
	return lines(out), nil
}

// 컨트롤러의 처리 이력으로 중복 수집을 막고 시험에 쓸 활성 패치를 준비합니다.
func (run *discoveryRun) loadKnownCommits(commits []string) error {
	var known model.KnownCommitsResponse
	knownURL := "/api/builder/kernels/" + run.kernel.Kernel + "/known"
	if run.prerelease {
		knownURL += "?prerelease=true"
	}
	if err := run.builder.c.Do("GET", knownURL, nil, &known); err != nil {
		return fmt.Errorf("%w: 이미 처리한 커밋 조회 실패: %v", errBuildEnv, err)
	}
	run.known = map[string]bool{}
	run.inactive = map[string]bool{}
	for _, c := range known.Commits {
		run.known[c] = true
		run.inactive[c] = true
	}
	for _, p := range known.ActivePatches {
		delete(run.inactive, p.Commit)
	}

	for sha := range run.inactive {
		run.decisions = append(run.decisions, sha)
	}
	run.request = model.DiscoveredRequest{LatestTag: run.latest}
	if run.prerelease {
		run.request.Prerelease, run.request.LatestTag = true, ""
	}
	run.prerequisites = append([]model.DiscoveredPatch(nil), known.ActivePatches...)
	for _, sha := range commits {
		if !run.known[sha] {
			run.total++
		}
	}
	return nil
}

// 한도나 관리자 검토로 중단해도 앞서 검증한 패치는 먼저 등록합니다.
func (run *discoveryRun) collect(commits []string) (bool, error) {
	b, k := run.builder, run.kernel
	more := false
	for _, sha := range commits {
		if b.stopping() {
			more = true // 이미 검증한 결과만 등록합니다.
			break
		}
		if run.known[sha] {
			continue
		}
		if !b.cfg.SkipTrialBuild && run.trials >= b.cfg.MaxTrialsPerRun {
			log.Printf("[%s] 시험 빌드 한도(%d) 도달, 나머지는 이 결과를 올린 뒤 바로 이어서", k.Kernel, b.cfg.MaxTrialsPerRun)
			more = true
			break
		}
		if err := run.collectCommit(sha); err != nil {
			return false, err
		}
		if run.reviewErr != nil {
			break
		}
	}
	return run.publish(more)
}

// 되돌리기와 선행 커밋 판정을 거친 뒤 검증이 끝난 후보만 다음 시험의 입력에 포함합니다.
func (run *discoveryRun) collectCommit(sha string) error {
	b, k := run.builder, run.kernel
	msg, err := git(k.GitDir, "log", "-1", "--format=%B", sha)
	if err != nil {
		return err
	}
	title, _ := git(k.GitDir, "log", "-1", "--format=%s", sha)
	title = strings.TrimSpace(title)
	cves := mappedCVEs(msg, run.feed)
	if len(cves) == 0 {
		return nil
	}
	if isRevertCommit(msg) {
		run.reviewErr = fmt.Errorf("CVE 수정의 되돌리기 커밋 %s 은 관리자 검토가 필요해 수집을 멈췄습니다: %s", sha[:shortCommitLength], title)
		return nil
	}
	patch := model.DiscoveredPatch{Commit: sha, CVEs: cves, Title: title}
	if run.diverged != nil {
		skip, err := run.checkDiverged(&patch)
		if err != nil || skip || run.reviewErr != nil {
			return err
		}
	}
	needsActive, err := run.preparePatch(&patch)
	if err != nil || run.reviewErr != nil {
		return err
	}
	if !b.cfg.SkipTrialBuild {
		run.reviewErr = run.verifyCandidate(patch, needsActive)
		if run.reviewErr != nil {
			return nil
		}
	}
	run.request.Patches = append(run.request.Patches, patch)
	run.prerequisites = append(run.prerequisites, patch)
	return nil
}

// checkDiverged 는 갈라진 이력에서 호스트 쪽과 같은 내용인 CVE 커밋의 실제 반영 여부를 봅니다.
// 반영됨 → 제외(skip), 빠짐 → 표시를 붙여 후보, 판단 불가 → 관리자 검토로 수집을 멈춤.
func (run *discoveryRun) checkDiverged(patch *model.DiscoveredPatch) (skip bool, err error) {
	k, sha := run.kernel, patch.Commit
	if !run.diverged.equivalent[sha] {
		return false, nil
	}
	presence, err := run.diverged.check(sha)
	if err != nil {
		return false, err
	}
	switch presence {
	case presencePresent:
		log.Printf("[%s] %s %v: 호스트 갈래(%s)에 같은 내용이 이미 반영됨 → 제외", k.Kernel, shortSHA(sha), patch.CVEs, k.BaseTag)
		return true, nil
	case presenceMissing:
		log.Printf("[%s] %s %v: 호스트 갈래에 같은 내용의 커밋이 있었지만 %s 소스에는 없음 (되돌림 등) → 후보로 시험", k.Kernel, shortSHA(sha), patch.CVEs, k.BaseTag)
		patch.Title += " [호스트 갈래에서 빠진 동등 커밋]"
		return false, nil
	}
	run.reviewErr = fmt.Errorf("갈라진 이력의 CVE 커밋 %s 이 호스트 소스 %s 에 반영됐는지 판단할 수 없어 관리자 검토가 필요합니다 (같은 내용의 커밋이 있으나 역적용·정적용 모두 안 됨): %s",
		sha[:shortCommitLength], k.BaseTag, patch.Title)
	return true, nil
}

// 완료한 범위에만 태그를 기록하고 등록 오류는 커밋의 시험 실패와 구분합니다.
func (run *discoveryRun) publish(more bool) (bool, error) {
	b, k := run.builder, run.kernel
	req := run.request
	if more || run.reviewErr != nil {
		req.LatestTag = "" // 한도에 걸려 latest 까지 다 보지 못함 → "어디까지 반영" 은 다음 결과에서
	}
	if len(req.Patches) == 0 && len(req.Unpatchable) == 0 {
		log.Printf("[%s] %s..%s 새 대상 커밋 없음", k.Kernel, k.BaseTag, run.latest)
		return more, run.reviewErr
	}
	var resp model.DiscoveredResponse
	b.setStep("검증한 수집 결과 등록")
	if err := b.c.Do("POST", "/api/builder/kernels/"+k.Kernel+"/discovered", req, &resp); err != nil {
		*run.failedCommit = nil // 통신 실패를 앞선 시험 커밋의 문제로 보고하지 않습니다.
		return false, fmt.Errorf("%w: 수집 결과 등록 실패: %v", errBuildEnv, err)
	}
	log.Printf("[%s] 등록: 패치 %d건, 불가 %d건, 빌드 작업 %d",
		k.Kernel, resp.AddedPatches, len(req.Unpatchable), resp.JobID)
	return more, run.reviewErr
}

func isRevertCommit(message string) bool {
	for i, line := range strings.Split(strings.ToLower(message), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "this reverts commit ") {
			return true
		}
		if i == 0 && (strings.HasPrefix(line, "revert ") || strings.Contains(line, ": revert ")) {
			return true
		}
	}
	return false
}
