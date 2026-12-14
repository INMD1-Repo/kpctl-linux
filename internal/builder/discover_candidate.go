// 이 파일: 후보 커밋의 선행 패치와 수정본을 확인하고 시험 실패의 검토 기록을 남깁니다.
package builder

import (
	"errors"
	"fmt"
	"log"
	"strings"

	"kpctl/internal/model"
)

// 선행 커밋을 해결하고 검토된 수정본이 있으면 그 본문과 제목을 선택합니다.
func (run *discoveryRun) preparePatch(patch *model.DiscoveredPatch) (bool, error) {
	b, k, sha := run.builder, run.kernel, patch.Commit
	content, err := git(k.GitDir, "format-patch", "-1", "--stdout", sha)
	if err != nil {
		return false, err
	}
	// 이 커밋이 기대는 선행·보완 커밋(CVE 가 아닌 것 포함)을 빌드 전에 git 만으로 찾아 한 묶음으로 만듭니다 (prereq.go).
	// 단독 패치가 적용은 되지만 선언이 없어 컴파일이 깨지는 경우를 긴 빌드 없이 걸러 냅니다.
	var present func(string) bool
	if run.diverged != nil {
		present = run.diverged.alreadyPresent // 호스트 갈래에 이미 반영된 커밋은 선행 커밋으로 다시 넣지 않음
	}
	ps, err := resolvePatchSetSkipping(k.GitDir, k.BaseTag, run.latest, sha, b.cfg.MaxPrereqs, present)
	if err == nil {
		err = validatePatchSet(k.GitDir, ps, run.inactive)
	}
	if err == nil {
		ps, err = independentPatchSet(k.GitDir, ps, sha, content, run.prerequisites)
	}
	var unresolved *unresolvedError
	if errors.As(err, &unresolved) {
		run.recordFailedCommit(*patch)
		run.reviewErr = fmt.Errorf("시험 빌드 검토가 필요해 수집을 멈췄습니다: %w", &buildFailure{model.FailureUnsupported, err})
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if n := len(ps.Commits) - 1; n > 0 {
		content = ps.Content
		log.Printf("[%s] %s 선행·보완 커밋 %d개 포함:\n  %s", k.Kernel, sha[:shortCommitLength], n, strings.Join(ps.Notes, "\n  "))
	}
	if adaptation := selectAdaptation(k, sha); adaptation != nil {
		if b.cfg.SkipTrialBuild {
			return false, fmt.Errorf("%s 수정본은 시험 빌드 생략을 허용하지 않습니다", adaptation.name)
		}
		content, err = adaptation.verifiedContent(k)
		if err != nil {
			return false, err
		}
		patch.Title += " [" + adaptation.label + "]"
		log.Printf("[%s] %s: 검토한 라이브패치 수정본으로 시험 (원본 %s)", k.Kernel, adaptation.name, sha[:shortCommitLength])
	}
	patch.Content = content
	return ps.ActivePrerequisites, nil
}

// 실패 시점의 커널 입력과 후보를 함께 남겨 관리자 검토에 사용합니다.
func (run *discoveryRun) recordFailedCommit(patch model.DiscoveredPatch) {
	*run.failedCommit = &model.TrialFailure{Commit: patch.Commit, CVEs: patch.CVEs, Title: patch.Title, Input: run.builder.trialInput(run.kernel)}
}

// 같은 입력의 실패 기록을 확인한 뒤 단독 또는 누적 시험을 수행합니다.
func (run *discoveryRun) verifyCandidate(patch model.DiscoveredPatch, needsActive bool) error {
	b, k, sha := run.builder, run.kernel, patch.Commit
	fingerprint := run.candidateFingerprint(patch.Content)
	if !run.force {
		if previous := b.previousTrialFailure(k.Kernel, sha, fingerprint, run.prerelease); previous != nil {
			log.Printf("[%s] %s: 같은 입력의 실패 재시험 보류 (입력 변경 또는 관리자 빌드 요청 때 재시도)", k.Kernel, shortSHA(sha))
			run.recordFailedCommit(patch)
			return previous
		}
	}
	run.trials++
	b.setActivity(model.BuilderActivity{Phase: "trial", Kernel: k.Kernel, Commit: sha, CVEs: patch.CVEs, Current: run.trials, Total: run.total, Message: patch.Title})
	log.Printf("[%s] 시험 빌드 %s %v", k.Kernel, sha[:shortCommitLength], patch.CVEs)
	var prerequisites []model.DiscoveredPatch
	if needsActive {
		prerequisites = run.prerequisites
	}
	_, envErr := b.trialBuildPatches(k, sha, patch.Content, prerequisites, run.prerelease)
	if !needsActive && errors.Is(envErr, errPatchDependency) && len(run.prerequisites) > 0 {
		log.Printf("[%s] %s 단독 적용 문맥 불일치 → 기존 활성 패치와 앞서 검증한 CVE %d건을 포함해 재시험", k.Kernel, sha[:shortCommitLength], len(run.prerequisites))
		_, envErr = b.trialBuildPatches(k, sha, patch.Content, run.prerequisites, run.prerelease)
	}
	if envErr == nil {
		b.clearTrialFailure(k.Kernel, run.prerelease)
		return nil
	}
	if errors.Is(envErr, errBuildDeferred) {
		return envErr
	}
	run.recordFailedCommit(patch)
	reviewErr := fmt.Errorf("시험 빌드 검토가 필요해 수집을 멈췄습니다: %w", envErr)
	if saveErr := b.saveTrialFailure(k.Kernel, sha, fingerprint, reviewErr, run.prerelease); saveErr != nil {
		log.Printf("[%s] 시험 실패 입력 기록 저장 실패: %v", k.Kernel, saveErr)
	}
	return reviewErr
}

// 환경 지문은 첫 시험에 한 번만 읽고 각 후보의 본문과 선행 패치를 결합합니다.
func (run *discoveryRun) candidateFingerprint(content string) string {
	b, k := run.builder, run.kernel
	if !run.environmentChecked {
		run.environmentChecked = true
		var fingerprintErr error
		run.environment, fingerprintErr = b.trialEnvironmentFingerprint(k, run.latest)
		if fingerprintErr != nil {
			log.Printf("[%s] 시험 입력 식별 실패, 재시험 보류 기록을 사용하지 않습니다: %v", k.Kernel, fingerprintErr)
		}
	}
	if run.environment == "" {
		return ""
	}
	return trialFingerprint(run.environment, content, run.prerequisites, run.decisions)
}
