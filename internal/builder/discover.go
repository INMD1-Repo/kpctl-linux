// 이 파일: 자동 및 수동 수집 주기를 실행하고 공식 배포 태그의 변화를 보고합니다.
package builder

import (
	"errors"
	"fmt"
	"log"
	"os"
	"strings"

	"kpctl/internal/model"
)

// DiscoverAll 은 설정된 모든 커널에 대해 자동 수집을 실행합니다.
// 시험 빌드 한도에 걸려 남은 커밋이 있으면 true (Run 이 다음 주기를 기다리지 않고 이어서 부름).
func (b *Builder) DiscoverAll() (more bool) {
	b.retryDiscovery = false
	for _, k := range b.kernels() {
		if b.stopping() {
			return more
		}
		m, err := b.discover(k)
		if errors.Is(err, errBuildDeferred) {
			b.retryDiscovery = true
		}
		if err != nil {
			log.Printf("[%s] 자동 수집 실패: %v", k.Kernel, err)
		}
		more = more || m
	}
	return more
}

// DiscoverKernels 는 지정한 커널만 바로 수집합니다 (관리자 요청). 한도에 걸린 나머지도 끝까지 이어서 합니다.
func (b *Builder) DiscoverKernels(names []string) {
	want := map[string]error{}
	for _, n := range names {
		want[n] = nil
	}
	for _, k := range b.availableKernels(want) {
		if b.stopping() {
			return
		}
		if _, requested := want[k.Kernel]; !requested {
			continue
		}
		delete(want, k.Kernel)
		delete(b.deferredDiscovery, k.Kernel)
		for {
			if b.stopping() {
				return
			}
			more, err := b.discoverWithForce(k, true)
			if err != nil {
				if errors.Is(err, errBuildDeferred) {
					b.deferDiscovery(k.Kernel)
				}
				log.Printf("[%s] 수집 실패: %v", k.Kernel, err)
				break
			}
			if !more {
				break
			}
		}
	}
	for n, err := range want {
		if err != nil {
			b.deferDiscovery(n)
			log.Printf("[%s] 수동 수집 요청 보류: %v", n, err)
			continue
		}
		log.Printf("[%s] 이 빌드 서버에서 수집할 수 없는 커널입니다", n)
	}
}

// reportUpstream 은 Ubuntu 최신 태그와 수집 기준 태그를 컨트롤러에 알립니다 (웹의 호스트 화면에 표시).
func (b *Builder) reportUpstream(kernel, latest, collected string) {
	if latest == "" && collected == "" {
		return
	}
	req := model.UpstreamReport{LatestTag: latest, CollectedTag: collected}
	if err := b.sendUpstreamReport(kernel, req); err != nil {
		log.Printf("[%s] Ubuntu 최신 태그 보고 실패: %v", kernel, err)
	}
}

// tagFailureLimit 은 fetch·태그 확인의 커널별 연속 실패 허용 횟수입니다.
const tagFailureLimit = 3

const problemTagFetch = "tag_fetch"

// 원격 확인과 정기 수집의 fetch·태그 실패가 같은 커널별 카운터를 사용합니다.
func (b *Builder) tagCheckResult(kernel string, err error) {
	if b.tagFailures == nil {
		b.tagFailures = map[string]int{}
	}
	if err != nil {
		b.tagFailures[kernel]++
		log.Printf("[%s] fetch·태그 확인 실패 (연속 %d회, %d회부터 문제로 보고): %v", kernel, b.tagFailures[kernel], tagFailureLimit, err)
		if b.tagFailures[kernel] >= tagFailureLimit {
			b.reportProblemKind(kernel, fmt.Sprintf("fetch·태그 확인이 %d회 연속 실패: %v", b.tagFailures[kernel], err), problemTagFetch, false)
		}
		return
	}
	delete(b.tagFailures, kernel)
	// 재시작 뒤에도 컨트롤러의 같은 종류만 해제합니다.
	b.reportProblemKind(kernel, "", problemTagFetch, true)
}

// UpdatesAvailable 은 정식 APT 배포 상한이 마지막 수집에서 확인한 태그와 다른지 확인합니다.
func (b *Builder) UpdatesAvailable() bool {
	type tagResult struct {
		tag string
		err error
	}
	seen := map[string]tagResult{} // git+계열 → 정식 배포 태그 또는 실패
	found := false
	for _, k := range b.kernels() {
		key := k.GitDir + " " + k.TagGlob
		r, ok := seen[key]
		if !ok {
			r.tag, r.err = b.latestTargetTag(k, true)
			seen[key] = r
		}
		b.tagCheckResult(k.Kernel, r.err)
		if r.err != nil {
			continue
		}
		remote := r.tag
		b.reportUpstream(k.Kernel, remote, "")
		if remote != "" && remote != b.lastTarget[k.Kernel] {
			log.Printf("[%s] 정식 배포 태그 %s (이전 확인 %s) → 수집·빌드 확인", k.Kernel, remote, dash(b.lastTarget[k.Kernel]))
			found = true
		}
	}
	return found
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// discover 는 Ubuntu 커널 git 에서 새 CVE 수정 커밋을 찾아 컨트롤러에 등록합니다.
//
// 흐름:
//  1. git fetch --tags 로 새 태그 받기
//  2. base_tag 이후 정식 배포 태그까지, 메시지에 CVE 가 있고 대상 경로를 건드린 커밋 찾기
//  3. 컨트롤러가 이미 아는 커밋은 건너뛰기
//  4. 커밋마다 시험 → 성공하면 패치, 실패하면 유형과 입력을 보고하고 검토 대기
//  5. 결과를 컨트롤러에 올림 (새 패치가 있으면 컨트롤러가 누적 빌드 작업을 만듦)
func (b *Builder) discover(k KernelConfig) (more bool, err error) {
	return b.discoverWithForce(k, false)
}

func (b *Builder) discoverWithForce(k KernelConfig, force bool) (more bool, err error) {
	b.setActivity(model.BuilderActivity{Phase: "discovering", Kernel: k.Kernel, Message: "정식 배포 태그·CVE 수집"})
	defer func() {
		if errors.Is(err, errDiskSpace) {
			b.finishActivity(k.Kernel, "디스크 부족 · 빌드 보류", nil)
		} else if errors.Is(err, errBuildDeferred) {
			b.finishActivity(k.Kernel, firstLineOf(err.Error()), nil)
		} else {
			b.finishActivity(k.Kernel, "수집 주기 완료", err)
		}
	}()
	var latest string
	var failedCommit *model.TrialFailure
	tagFailed := false
	defer func() {
		if errors.Is(err, errBuildDeferred) {
			b.retryDiscovery = true
		} else if err != nil && !tagFailed {
			b.reportTrialFailure(k, err, failedCommit)
		} else if err == nil && !more && latest != "" {
			b.reportProblem(k.Kernel, "")
			b.reportUpstream(k.Kernel, latest, latest)
		}
	}()
	if _, err := git(k.GitDir, "fetch", "--tags", "--quiet"); err != nil {
		tagFailed = true
		b.tagCheckResult(k.Kernel, err)
		return false, err
	}
	if k.BaseTag == "" {
		tag, err := resolveBaseTag(k)
		if err != nil {
			tagFailed = true
			b.tagCheckResult(k.Kernel, err)
			return false, err
		}
		k.BaseTag = tag
	}
	latest, err = b.latestTargetTag(k, false)
	if err != nil {
		tagFailed = true
		b.tagCheckResult(k.Kernel, err)
		return false, err
	}
	b.tagCheckResult(k.Kernel, nil)
	// 환경·시험 빌드 오류는 fetch·태그 카운터에 넣지 않습니다.
	if !b.cfg.SkipTrialBuild {
		if _, err := os.Stat(k.Vmlinux); err != nil {
			return false, fmt.Errorf("%w: 디버그 심볼 %s 이 없어 시험 빌드를 할 수 없습니다 (linux-image-%s-dbgsym 설치)", errBuildEnv, k.Vmlinux, k.Kernel)
		}
	}
	if b.lastTarget == nil {
		b.lastTarget = map[string]string{}
	}
	b.lastTarget[k.Kernel] = latest
	b.reportUpstream(k.Kernel, latest, "")
	if latest == "" || latest == k.BaseTag {
		log.Printf("[%s] 새 태그 없음 (기준 %s)", k.Kernel, k.BaseTag)
		return false, nil
	}
	var diverged *divergedPlan
	if _, err := git(k.GitDir, "merge-base", "--is-ancestor", k.BaseTag, latest); err != nil {
		// 보안 전용 브랜치 태그처럼 이력이 갈라진 경우만 별도 경로로 (discover_diverged.go). 확인하지 못하면 예전처럼 중단합니다.
		diverged, err = planDivergedRange(k, k.BaseTag, latest)
		if err != nil {
			return false, fmt.Errorf("기준 커널 %s → 정식 배포 %s 의 순방향 이력이 없고 갈라진 이력으로도 수집할 수 없어 중단합니다: %w", k.BaseTag, latest, err)
		}
		log.Printf("[%s] %s 와 %s 의 이력이 갈라짐 (공통 조상 %s, 호스트 쪽과 같은 내용 %d건은 실제 반영 여부를 확인)",
			k.Kernel, k.BaseTag, latest, shortSHA(diverged.mergeBase), len(diverged.equivalent))
	}
	log.Printf("[%s] %s..%s 에서 CVE 커밋 확인", k.Kernel, k.BaseTag, latest)
	return b.discoverRange(k, k.BaseTag, latest, force, false, &failedCommit, diverged)
}
func firstLineOf(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
