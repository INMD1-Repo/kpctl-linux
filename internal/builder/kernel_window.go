// 이 파일: 정식 배포 ABI로 수집 범위를 정하고 범위 밖의 커널을 보고합니다.
package builder

import (
	"context"
	"fmt"
	"log"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"kpctl/internal/model"
)

// 제한 없는 수집 모드에서 확인할 수 있는 ABI 개수입니다.
const unlimitedKernelWindow = 1 << 20

// kernelRange 는 자동 모드에서 수집할 ABI 범위입니다. floor 가 0 이면 제한하지 않습니다.
// latest 는 정식 배포 최신 ABI 입니다. 디스크 정리는 이 범위를 바꾸지 않습니다.
type kernelRange struct {
	floor     int
	kept      []int
	latest    int
	latestTag string // APT 공식 색인에서 확인한 정확한 패키지 버전 (같은 ABI 재배포 포함)
}

type kernelRangeReport struct {
	reason, latestTag string
}

var genericABI = regexp.MustCompile(`-([0-9]+)-generic$`)

func (r kernelRange) contains(kernel string) bool {
	if r.floor == 0 {
		return true
	}
	m := genericABI.FindStringSubmatch(kernel)
	if m == nil {
		return true
	}
	abi, _ := strconv.Atoi(m[1])
	return abi >= r.floor
}

func (r kernelRange) outsideReason() string {
	names := make([]string, len(r.kept))
	for i, abi := range r.kept {
		names[i] = strconv.Itoa(abi)
	}
	return fmt.Sprintf("최근 %d개 ABI(%s) 밖 · 자동 수집하지 않음", len(r.kept), strings.Join(names, "·"))
}

// reportOutside 는 범위 밖 여부를 컨트롤러에 알립니다. 범위 밖이 되면 이전 수집 문제도 지웁니다.
func (b *Builder) reportOutside(kernel, reason, latestTag string) {
	if b.lastOutside == nil {
		b.lastOutside = map[string]kernelRangeReport{}
	}
	report := kernelRangeReport{reason: reason, latestTag: latestTag}
	if old, ok := b.lastOutside[kernel]; ok && old == report {
		return
	}
	// 범위 밖 호스트는 discover 를 실행하지 않으므로 최신 공식 태그도 여기서
	// 보고해야 준비된 부팅 대상이 지금의 공식 최신 패키지와 같은지 확인할 수 있습니다.
	req := model.UpstreamReport{Outside: &reason, LatestTag: latestTag}
	if reason != "" {
		cleared := ""
		req.Problem = &cleared
	}
	if err := b.sendUpstreamReport(kernel, req); err != nil {
		log.Printf("[%s] 커널 범위 보고 실패: %v", kernel, err)
		return
	}
	b.lastOutside[kernel] = report
	if reason != "" {
		if b.lastProblem == nil {
			b.lastProblem = map[string]string{}
		}
		b.lastProblem[kernel] = ""
	}
}

// kernelWindow 는 정식 배포 최신 ABI 를 포함해 Git 태그에 있는 최근 max_kernels 개 ABI 를 고릅니다.
// 오래된 커널일수록 CVE 이외 커밋이 문맥을 바꿔 시험 빌드가 멈추기 쉬우므로 범위를 좁게 유지합니다.
func (b *Builder) kernelWindow() (kernelRange, error) {
	s := model.LTSByCodename(b.cfg.Series)
	if s == nil {
		return kernelRange{}, fmt.Errorf("시리즈 %q 를 모릅니다", b.cfg.Series)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	version, err := publishedKernelVersion(ctx, s.Codename, s.Kernel)
	if err != nil {
		return kernelRange{}, err
	}
	tags, err := exec.CommandContext(ctx, "git", "-C", filepath.Join(b.cfg.GitRoot, "ubuntu-"+s.Codename),
		"tag", "-l", "Ubuntu-"+s.Kernel+"-*").Output()
	if err != nil {
		return kernelRange{}, fmt.Errorf("커널 Git 태그 확인 실패: %w", err)
	}
	n := b.cfg.MaxKernels
	if n <= 0 {
		n = unlimitedKernelWindow
	}
	r, err := recentABIs(s.Kernel, "Ubuntu-"+version, strings.Fields(string(tags)), n)
	if err != nil {
		return r, err
	}
	r.latest = r.kept[0]
	if b.cfg.MaxKernels <= 0 {
		r.floor = 0
	}
	return r, nil
}

// recentABIs 는 최신 정식 배포 태그 이하의 ABI 중 최근 n개를 고릅니다. 같은 ABI 의 재배포 태그는 하나로 셉니다.
func recentABIs(kernel, latestTag string, tags []string, n int) (kernelRange, error) {
	tagRE := regexp.MustCompile(`^Ubuntu-` + regexp.QuoteMeta(kernel) + `-([0-9]+)\.[0-9]+$`)
	abiOf := func(tag string) int {
		m := tagRE.FindStringSubmatch(tag)
		if m == nil {
			return 0
		}
		abi, _ := strconv.Atoi(m[1])
		return abi
	}
	latest := abiOf(latestTag)
	if latest == 0 {
		return kernelRange{}, fmt.Errorf("정식 배포 태그 %s 에서 ABI 를 읽지 못했습니다", latestTag)
	}
	seen := map[int]bool{latest: true}
	abis := []int{latest}
	for _, tag := range tags {
		if abi := abiOf(tag); abi > 0 && abi < latest && !seen[abi] {
			seen[abi] = true
			abis = append(abis, abi)
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(abis)))
	if len(abis) > n {
		abis = abis[:n]
	}
	return kernelRange{floor: abis[len(abis)-1], kept: abis, latest: latest, latestTag: latestTag}, nil
}
